# apiaryID demo — JavaScript (Express, server-rendered)

Sign in with apiaryID, turn its claims into an app session, gate the app on them, and keep them
current — all in a plain server-rendered Node/Express app. No hardcoded role or permission names:
every apiaryID integration defines its own roles, permissions, subscriptions, and flags, so this demo
reads whatever yours emits and gates generically.

This is the **server-rendered** integration: Express does the OAuth work, holds the tokens, and
renders every page itself. Nothing runs in the browser but the HTML — no SPA, no client-side OIDC
library, no token in page script. (A browser-only app that talks to apiaryID from page script and
handles tokens itself is a different style — that's a separate repo.)

Standard libraries, used the standard way — what you read here is what you'd write yourself.

- **Node + Express** — [`openid-client`](https://github.com/panva/openid-client) runs the
  authorization-code + PKCE exchange server-side and holds the tokens; `express-session` holds the
  session; **EJS** renders the pages.

## What it shows

Three things, each the same for every integration:

1. **The ID token — or `/userinfo` — becomes a session.** The server exchanges the code, reads the
   four entitlement claims (`role` / `permission` / `subscription` / `flag`) out of the ID token, and
   projects them into a server-side session. The home page also fetches `/userinfo` live and shows
   the **same** claims beside them — either is a valid source. The JWT never reaches the browser.
2. **You gate on those claims.** One kind-agnostic primitive, `requireEntitlement(kind, value)`,
   covers role/permission gating and feature flags alike. The demo lets you check any value against
   your live session, and mounts one **real** gated route so you can see a 403 for real.
3. **Claims stay current, three ways.** The server silently re-reads your entitlements as they age (a
   claims refresh, not an access-token renewal), and apiaryID's advertised **account** and
   **subscription** areas each round-trip you back through `initiate_login_uri` to refresh on return.

## Run it

This repo stands alone. It needs an apiaryID instance to point at and a client registered on it —
nothing else, and no changes on the apiaryID side.

```bash
npm install
cp .env.example .env        # then set OIDC_ISSUER + OIDC_CLIENT_ID
npm run dev
```

Open <http://localhost:3000>.

One process, one port. Express serves the pages **and** does the OIDC work on the same origin, so
apiaryID only ever knows one URL for this app.

> Pointing at an apiaryID dev instance with a self-signed certificate? Use `npm run local`, which
> sets `NODE_TLS_REJECT_UNAUTHORIZED=0` for local dev only.

## Register the app in apiaryID

In the apiaryID admin UI, create an app and put its client id in `OIDC_CLIENT_ID`. Leave it
**secretless** — PKCE is then forced automatically and there's nothing to keep out of git.

On the app's **URLs** page (values must match `APP_ORIGIN` **exactly** — apiaryID compares redirect
URIs by exact string, and `localhost` is not interchangeable with `127.0.0.1`):

| Setting                  | Value                                        |
| ------------------------ | -------------------------------------------- |
| Redirect URI             | `http://localhost:3000/auth/callback`        |
| Post-logout redirect URI | `http://localhost:3000/auth/logout/callback` |
| Initiate login URI       | `http://localhost:3000/auth/signin-init`     |

You need **no CORS origin**: every call to apiaryID is either a top-level redirect (`/authorize`,
`/endsession`) or a server-to-server call from Node (discovery, `/token`, `/userinfo`). The browser
never calls apiaryID directly.

Make sure the app has **at least one auto-provisioning role** (the **Starter** preset sets one up for
you). Without it, apiaryID denies every first sign-in and you'll have no way in — see
[Sign-in can be denied](#sign-in-can-be-denied-and-thats-normal). Beyond that, set up whatever roles,
permissions, subscriptions, and flags your app needs and assign them to a few test users — the demo
doesn't require any particular scheme. Signing in as different users and watching the app change shape
is the point.

## The claims

apiaryID projects four entitlement claims onto the **ID token**, the **access token** and the
**`/userinfo`** response:

| Claim          | Format                    | Example         |
| -------------- | ------------------------- | --------------- |
| `role`         | bare value, no prefix     | `editor`        |
| `permission`   | `<resource>:<permission>` | `articles:read` |
| `subscription` | bare plan value           | `pro`           |
| `flag`         | bare value                | `beta`          |

An app with organizations turned on gets two more when the user signs in as one: `org`, the
organization's id as a single string, and `org_subscription`, an array of the plans it holds. This demo
doesn't read them.

The access token's copy is for an API of yours: it validates the token and gates on the same claims.
The app that signed the user in reads the **ID token** it already holds after login, or calls
**`/userinfo`** with the access token. This demo has no API, so it builds the session from the ID token
(no extra call) and shows the userinfo equivalent alongside it.

### Claims are an array, or absent

These four are emitted as JSON arrays — one value or many, always an array:

```jsonc
{ "role": ["viewer"] }                // user holds one role
{ "role": ["viewer", "editor"] }      // user holds two
```

When a user holds none of a kind, the claim is **absent** — not `[]`, not `null`, just missing:

```jsonc
{} // no roles at all
```

So this looks right, passes every test where the user has a role, and is broken:

```ts
if (claims.role.includes("editor")) {
  /* ... */
}
// no-role user: claims.role is undefined — throws Cannot read properties of undefined.
```

Normalize the absent case away before you touch it. See [`server/entitlements.ts`](server/entitlements.ts):

```ts
const values = Array.isArray(claim) ? claim : [];
```

## ID token or userinfo

Both carry the same four entitlement claims, so the choice is about *when* you want them, not *what*
you get:

- **ID token** — you already have it after login (and after every refresh). No extra network call.
  This demo builds the session from it. Best default.
- **`/userinfo`** — a live server-to-server call with the access token, current at the moment you ask.
  Useful if you'd rather not decode the ID token, or want the freshest read without a refresh. The
  home page fetches it on every render and shows it beside the session's copy — see
  `fetchUserInfoClaims` in [`server/auth.ts`](server/auth.ts).

They'll usually match. When they don't, the session (read from the ID token at sign-in) is lagging a
change userinfo already reflects — which is exactly what the refresh flows below fix.

## Gating & feature flags

Gating is one call, and it's the same call whatever the kind:

```ts
// server/gates.ts — the value is yours to define in apiaryID; the middleware only asks "held?"
export function requireEntitlement(kind: EntitlementKind, value: string) { … }

app.get("/reports", requireEntitlement("permission", "reports:read"), handler); // permission gate
app.get("/beta", requireEntitlement("flag", "beta"), handler); // feature flag — same mechanism
```

Gate on **permissions** where you can — a role is a bundle of them, and the role behind a permission
isn't recoverable from the claim — but roles, subscriptions, and flags all check the same way. Prefer
a permission like `analytics:export` (which several roles or a `pro` subscription might grant) over
naming a role directly, and your gate keeps working when the roles behind it change.

The demo's **Gating & feature flags** panel runs this against the live session: pick a kind, type a
value, and the server returns granted or denied. `GET /report` mounts the real thing — navigate
straight to it and you get the page or a 403, decided on the server, link or no link.

## Sign-in can be denied, and that's normal

apiaryID won't issue a token for a user who holds no role on your app. Your callback gets
`access_denied` — the answer to "should this person be here?", not an error. Handle it; `/auth/callback`
does.

With an auto-provisioning role set up as above, nobody is denied: an ungated auto-provisioning role
admits anyone who authenticates and grants it on the spot. Approval is **per app**, so a user locked
out elsewhere still gets in here. That's what most apps want — without such a role, every first sign-in
is denied and you need an out-of-band way to grant them. To see the denial path, clear auto-provision
on that role.

## Keeping your claims current

The session never holds stale entitlements. Refreshing them **re-reads the claims** — it does not
renew an access token to call an API with (this app calls none). Three flows do it, and the demo's
**Keeping your claims current** panel exposes all three:

**1. Periodic refresh — claims only (silent).** When the token the claims were read from is about to
age out, the server runs a `refresh_token` grant, takes the fresh ID token it returns, and re-projects
the user's current entitlements into the session — no user interaction. So any change (a role an admin
assigned, a role newly qualified for by subscribing, a flag someone set) appears within one
access-token lifetime. The **Force refresh now** button forces one and shows the entitlements before
and after. That the refresh token stays server-side is the whole reason it's requested
(`offline_access`) — it's the clean, server-to-server way to do this, with no browser round-trip.

**2 & 3. Account and subscription management (round-trip).** apiaryID advertises
`account_management_uri` and `subscription_management_uri` in its discovery document. Linking to either
with your `client_id` and a `return_uri` sends the user to apiaryID's hosted area and lands them back
through `initiate_login_uri` (this app's `/auth/signin-init`), which refreshes their claims on the way
in — so a plan they just changed is reflected the moment they return. Both build the same way in
[`server/pages.ts`](server/pages.ts); either link is simply omitted if the OP doesn't advertise it.

```
"Manage subscriptions" → apiaryID subscription area (client_id + return_uri)
                       → user changes plan → "Done — return to app"
                       → apiaryID /connect/initiate-login
                       → your /auth/signin-init?iss=…&target_link_uri=…
                       → normal /authorize → your /auth/callback → back, claims refreshed
```

Third-party-initiated login is [OIDC Core §4](https://openid.net/specs/openid-connect-core-1_0.html#ThirdPartyInitiatedLogin);
`initiate_login_uri` is [Dynamic Client Registration 1.0 §2](https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata).

### What this flow obliges you to get right

**Validate `target_link_uri`. This is not ceremonial.**
apiaryID's `/connect/initiate-login` passes the parameter through to you **without validating it** — it
relies on having origin-checked it earlier in the flow. Anyone can hand-craft an initiate-login URL. If
you trust the value, you are an open redirect that launders a real login through itself. Absolute
http(s) on your own host, or nothing — see `isSafeTargetLinkUri` in [`server/auth.ts`](server/auth.ts).

## Things worth copying

| File                                               | What's in it                                                                    |
| -------------------------------------------------- | ------------------------------------------------------------------------------- |
| [`server/auth.ts`](server/auth.ts)                 | Discovery, PKCE, callback, claims refresh, userinfo fetch, `signin-init`, `isSafeTargetLinkUri` |
| [`server/entitlements.ts`](server/entitlements.ts) | Claim normalization (array-or-absent) and the kind-agnostic `holds`             |
| [`server/gates.ts`](server/gates.ts)               | `requireSession` and the generic `requireEntitlement`                           |
| [`server/session.ts`](server/session.ts)           | `express-session` setup, cookie hardening, id rotation at login                 |
| [`server/pages.ts`](server/pages.ts)               | The routes: home, the gate checker, the real gated route, forced refresh, management links |
| [`views/`](views)                                  | The EJS templates — nothing here is apiaryID-specific                           |

Stock libraries throughout: `openid-client` for the protocol, `express-session` for the session, EJS
for the views. No wrapper to see through, no in-house abstraction hiding a decision you'd have to make
anyway.

## What the library doesn't do for you

`openid-client` handles the protocol. These three are yours — and each one is quiet: no crash, no
warning, just wrong behaviour later.

**1. `client.None()` for a secretless client.** `discovery()` defaults to `ClientSecretPost`, so a
public client must say otherwise or fail at the token endpoint with an error that doesn't name the
cause:

```ts
await client.discovery(issuer, clientId, undefined, client.None());
```

A server can hold a secret — register one and pass it instead. This demo stays secretless so nothing
sensitive lives in the repo.

**2. Normalizing entitlement claims.** apiaryID emits these as JSON arrays, or omits them entirely when
a user holds none. The library hands you the payload as-is, correctly.
[Details](#claims-are-an-array-or-absent) — this is the one most likely to ship broken.

**3. Validating `target_link_uri`.** OIDC Core §4 makes this the RP's job, and apiaryID's
`/connect/initiate-login` passes the parameter through unvalidated. Skip it and you're an open redirect.
[Details](#what-this-flow-obliges-you-to-get-right).

## Troubleshooting

**`invalid_request` / redirect URI mismatch.**
apiaryID matches redirect URIs by **exact string comparison** — no wildcards, no trailing-slash
tolerance, and `localhost` is not interchangeable with `127.0.0.1`. `APP_ORIGIN` must match the
registration character for character. (Upgrading from an earlier build of this demo that ran on
`:5173`? Update all three registered URIs to `:3000`.)

**Sign-in loops or lands signed-out.**
The session is in-memory, so restarting the server drops every session. `--watch` restarts on file
changes; swap in Redis (`express-session` store) for anything real.

## License

MIT
