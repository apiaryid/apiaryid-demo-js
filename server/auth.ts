import { Router, type Request } from 'express'
import type { Session, SessionData } from 'express-session'
import * as client from 'openid-client'
import { config, routes } from './config.ts'
import { readEntitlements, type Entitlements } from './entitlements.ts'
import {
  SESSION_COOKIE_NAME,
  destroySession,
  regenerateSession,
  saveSession,
  type Grant,
  type Tokens,
} from './session.ts'

type AppSession = Session & Partial<SessionData>

/**
 * Discovery — a server-to-server call, like the token exchange. The browser only ever reaches the OP
 * by top-level redirect (`/authorize`, `/endsession`), so this app needs no CORS origin and never
 * handles a token in page script.
 *
 * `client.None()` is required. This client has no secret, so it authenticates by client_id and
 * PKCE protects the code — but openid-client defaults to `ClientSecretPost`, and omitting this
 * fails at the token endpoint with a client-authentication error that doesn't name the cause.
 * A production server can hold a secret; this one doesn't, so nothing sensitive lives in the repo.
 */
export const oidc = await client.discovery(
  config.issuer,
  config.clientId,
  undefined,
  client.None(),
)

// offline_access is what makes apiaryID return a refresh token — which this app uses for exactly
// one thing: refreshing the user's claims server-side. It never calls a downstream API on their behalf.
const SCOPES = 'openid profile email offline_access'

/**
 * Reads a token response into a plain value. Pure: the caller assigns it to the session, which is
 * what lets the authorization-code and refresh paths share this.
 */
function readGrant(response: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers): Grant {
  const tokens: Tokens = {
    accessToken: response.access_token,
    refreshToken: response.refresh_token,
    idToken: response.id_token,
    expiresAt: Date.now() + (response.expiresIn() ?? 0) * 1000,
  }

  // Entitlements come from the ID token — apiaryID projects `role` / `permission` / `subscription`
  // / `flag` onto the ID token and `/userinfo`, and deliberately NOT onto the access token (that one
  // is a bearer credential for calling the OP's own endpoints, not a carrier of your app's
  // authorization). The refresh grant returns a fresh ID token too, so this same path runs on every
  // refresh and picks up entitlement changes with no user interaction.
  const claims = response.claims()
  const user = claims
    ? {
        sub: claims.sub,
        name: typeof claims.name === 'string' ? claims.name : undefined,
        email: typeof claims.email === 'string' ? claims.email : undefined,
        claims: claims as Record<string, unknown>,
        entitlements: readEntitlements(claims as Record<string, unknown>),
      }
    : undefined

  return { tokens, user }
}

/** The same entitlement claims, fetched live from `/userinfo` with the access token. */
export interface UserInfoResult {
  ok: boolean
  /** The four entitlement kinds read out of the userinfo response — identical set to the ID token's. */
  entitlements?: Entitlements
  /** The raw userinfo response, for display. */
  raw?: Record<string, unknown>
  error?: string
}

/**
 * Calls the OP's `/userinfo` endpoint with the session's access token. apiaryID returns the same four
 * entitlement claims here that it puts on the ID token, so this is the *other* place you can source
 * them: build the session from the ID token at sign-in (no extra call, what this app does), or fetch
 * them live from userinfo. openid-client validates the `sub` in the response against the one we pass.
 */
export async function fetchUserInfoClaims(session: AppSession): Promise<UserInfoResult> {
  const accessToken = session.tokens?.accessToken
  const sub = session.user?.sub
  if (!accessToken || !sub) return { ok: false, error: 'no access token in session' }

  try {
    const info = await client.fetchUserInfo(oidc, accessToken, sub)
    const raw = info as Record<string, unknown>
    return { ok: true, raw, entitlements: readEntitlements(raw) }
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) }
  }
}

/**
 * Absolute http(s) on our own host, or nothing. OIDC Core §4 puts this on the RP, and it is not
 * ceremonial: /connect/initiate-login passes `target_link_uri` through unvalidated, so anyone can
 * hand-craft one. Trust it and you're an open redirect that launders a real login through itself.
 */
export function isSafeTargetLinkUri(target: string | undefined, host: string): boolean {
  if (!target) return false
  let parsed: URL
  try {
    parsed = new URL(target)
  } catch {
    return false // not absolute — reject rather than guess
  }
  // Excludes javascript:, data:, file: and friends.
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
  return parsed.hostname.toLowerCase() === host.toLowerCase()
}

async function startLogin(req: Request, target: string): Promise<URL> {
  const codeVerifier = client.randomPKCECodeVerifier()
  const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier)
  const state = client.randomState()
  const nonce = client.randomNonce()

  req.session.pending = { codeVerifier, state, nonce, target }
  // Persist before redirecting: the OP will bounce the user straight back to /auth/callback, and
  // that request must find this verifier in the store.
  await saveSession(req)

  return client.buildAuthorizationUrl(oidc, {
    redirect_uri: routes.callback,
    scope: SCOPES,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    state,
    nonce,
  })
}

export const authRouter = Router()

authRouter.get('/login', async (req, res) => {
  res.redirect((await startLogin(req, config.appOrigin + '/')).href)
})

/**
 * Third-party-initiated login (OIDC Core §4), registered as this client's `initiate_login_uri`.
 * apiaryID sends users here after the account or subscription area to land them back in the app
 * through a fresh `/authorize` — which is how a change they just made shows up in their claims.
 *
 * No `prompt=none`: a plain authorize is already silent when the OP session is fresh and shows a
 * login page when it isn't; `prompt=none` would instead dead-end at `login_required`.
 */
authRouter.get('/signin-init', async (req, res) => {
  // OIDC Core §4 makes `iss` optional, so absence is not an error — but a value that
  // disagrees with our configured OP means someone is trying to start a login against an
  // issuer we didn't choose.
  const iss = typeof req.query.iss === 'string' ? req.query.iss : undefined
  if (iss && iss.replace(/\/$/, '') !== config.issuer.href.replace(/\/$/, '')) {
    res.status(400).send('Unexpected issuer')
    return
  }

  const target = typeof req.query.target_link_uri === 'string' ? req.query.target_link_uri : undefined
  const safe = isSafeTargetLinkUri(target, req.hostname) ? target! : config.appOrigin + '/'

  res.redirect((await startLogin(req, safe)).href)
})

authRouter.get('/callback', async (req, res) => {
  const pending = req.session.pending
  if (!pending) {
    res.redirect(config.appOrigin + '/')
    return
  }

  const currentUrl = new URL(config.appOrigin + req.originalUrl)

  try {
    const response = await client.authorizationCodeGrant(oidc, currentUrl, {
      pkceCodeVerifier: pending.codeVerifier,
      expectedState: pending.state,
      expectedNonce: pending.nonce,
    })

    // Rotate the session id now that this session is privileged. regenerate() empties the
    // session, so this has to happen before the tokens go in, not after.
    await regenerateSession(req)
    const grant = readGrant(response)
    req.session.tokens = grant.tokens
    req.session.user = grant.user
    await saveSession(req)

    res.redirect(pending.target)
  } catch (error) {
    req.session.pending = undefined

    // The OP denies sign-in for a user with no role on this app. That is not a crash, it is
    // a normal outcome an integrator must handle, so surface it as itself.
    const message = error instanceof Error ? error.message : String(error)
    if (message.includes('access_denied')) {
      res.redirect(config.appOrigin + '/?error=access_denied')
      return
    }
    console.error('[auth] callback failed:', message)
    res.redirect(config.appOrigin + '/?error=login_failed')
  }
})

authRouter.get('/logout', async (req, res) => {
  const idToken = req.session.tokens?.idToken
  await destroySession(req)
  res.clearCookie(SESSION_COOKIE_NAME)

  if (!idToken) {
    res.redirect(config.appOrigin + '/')
    return
  }

  res.redirect(
    client.buildEndSessionUrl(oidc, {
      id_token_hint: idToken,
      post_logout_redirect_uri: routes.logoutCallback,
    }).href,
  )
})

authRouter.get('/logout/callback', (_req, res) => res.redirect(config.appOrigin + '/'))

/**
 * The access token's remaining life is our proxy for "how stale might the claims be?": we refresh
 * once it's within this window of expiring. Nothing here spends the access token — its lifetime is
 * just apiaryID telling us how often to re-check the claims.
 */
const REFRESH_SKEW_MS = 60_000

/** Are the session's claims due for a refresh? Gauged by the age of the token they were read from. */
export function shouldRefreshClaims(session: AppSession): boolean {
  if (!session.tokens?.refreshToken) return false
  return Date.now() >= session.tokens.expiresAt - REFRESH_SKEW_MS
}

/**
 * Refreshes the user's claims. Mechanically this runs a refresh_token grant — which does rotate the
 * tokens — but the app calls it for one reason: the grant returns a fresh ID token, and re-reading
 * it re-projects the user's *current* entitlements into the session. So any change — a role an admin
 * assigned, a role the user newly qualifies for by subscribing, a flag someone set — appears within
 * an access-token lifetime, with no user interaction and without spending a token on anything.
 */
export async function refreshClaims(req: Request): Promise<void> {
  const refreshToken = req.session.tokens?.refreshToken
  if (!refreshToken) throw new Error('no refresh token')

  const grant = readGrant(await client.refreshTokenGrant(oidc, refreshToken))

  // Both fields together: the grant carries a fresh ID token, so storing the rotated tokens
  // without the user they came with would drop the entitlements this refresh just picked up.
  req.session.tokens = grant.tokens
  req.session.user = grant.user
  await saveSession(req)
}

/**
 * The silent, periodic refresh: re-read the claims from a fresh ID token when the current one is
 * about to age out, and otherwise do nothing. Shared by every request that reads the session — the
 * `requireSession` gate and the home page both call it, so claims stay current on their own.
 */
export async function refreshIfStale(req: Request): Promise<void> {
  if (shouldRefreshClaims(req.session)) await refreshClaims(req)
}
