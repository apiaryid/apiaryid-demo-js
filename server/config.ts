import 'dotenv/config'

function required(name: string): string {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required — copy .env.example to .env`)
  return value
}

export const config = {
  /** The OP's issuer identifier. Discovery hangs off this. */
  issuer: new URL(required('OIDC_ISSUER')),

  /** The client_id registered at the OP. This client has no secret — see auth.ts. */
  clientId: required('OIDC_CLIENT_ID'),

  /**
   * This app's public origin — the single URL the browser and the OP both know it by. This is a
   * server-rendered Express app: one origin serves the HTML and does the OIDC work. The OP matches
   * redirect URIs by exact string, so this must match the registration exactly: no wildcards, and
   * `localhost` ≠ `127.0.0.1`.
   */
  appOrigin: required('APP_ORIGIN').replace(/\/$/, ''),

  /** The port Express listens on. In dev this is APP_ORIGIN's port; in prod behind a proxy, the internal one. */
  port: Number(process.env.PORT ?? 3000),

  /** Signs the session id cookie. */
  cookieSecret: required('COOKIE_SECRET'),
} as const

/**
 * The three URLs the OP knows this app by; all must match the registration exactly. The first two
 * are sent as `redirect_uri` / `post_logout_redirect_uri`. `signinInit` is listed for the record —
 * nothing sends it: you register it as the app's `initiate_login_uri` and the OP redirects there.
 */
export const routes = {
  callback: `${config.appOrigin}/auth/callback`,
  logoutCallback: `${config.appOrigin}/auth/logout/callback`,
  signinInit: `${config.appOrigin}/auth/signin-init`,
} as const
