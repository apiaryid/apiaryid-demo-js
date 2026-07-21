import session from 'express-session'
import type { Request } from 'express'
import { config } from './config.ts'
import type { Entitlements } from './entitlements.ts'

export interface Tokens {
  accessToken: string
  refreshToken?: string
  idToken?: string
  /** Epoch ms. */
  expiresAt: number
}

export interface SessionUser {
  sub: string
  name?: string
  email?: string
  /** The decoded ID token payload, verbatim — the raw material the session is built from. */
  claims: Record<string, unknown>
  /** The entitlement claims, read out of `claims` into arrays the gates check. */
  entitlements: Entitlements
}

/**
 * Everything a grant — authorization-code or refresh — tells us about the session, read out of the
 * token response. See `readGrant` in auth.ts.
 */
export interface Grant {
  tokens: Tokens
  user?: SessionUser
}

/** In-flight authorization request state; cleared at the callback. */
export interface PendingLogin {
  codeVerifier: string
  state: string
  nonce: string
  /** Where to land the user once login completes. */
  target: string
}

/**
 * One-shot result of a forced claims refresh, stashed across the POST → redirect → GET so the home
 * page can show the before/after once and then drop it. See `POST /claims/refresh` in pages.ts.
 */
export interface RefreshFlash {
  before: Entitlements
  after: Entitlements
}

declare module 'express-session' {
  interface SessionData {
    tokens?: Tokens
    user?: SessionUser
    pending?: PendingLogin
    flash?: RefreshFlash
  }
}

/**
 * A stock `express-session`, configured the stock way. The tokens live in the session — server-side —
 * and the browser only ever gets the opaque session id cookie. Nothing here renders a token into a
 * page or hands one to script; the app runs off the session it built from the ID token at sign-in.
 *
 * The default MemoryStore is the demo part: sessions die on restart and it cannot run on more than
 * one instance. Swap in Redis for anything real.
 */
/** The session id cookie's name. Also cleared by hand at logout — destroy() empties the store, not the browser. */
export const SESSION_COOKIE_NAME = 'apiary-demo.sid'

export const sessions = session({
  name: SESSION_COOKIE_NAME,
  secret: config.cookieSecret,
  // Load-bearing: only a request that modified the session writes. Otherwise a request that loaded
  // before a refresh could save its stale copy back over the rotated token and burn the chain.
  resave: false,
  // No session for anonymous visitors; the login route creates one to hold its PKCE verifier.
  saveUninitialized: false,
  cookie: {
    httpOnly: true, // page script must not read this
    sameSite: 'lax', // the OIDC callback is a top-level GET, which Lax allows
    secure: config.appOrigin.startsWith('https://'),
    maxAge: 8 * 60 * 60 * 1000,
  },
})

const promisify = (fn: (cb: (err?: unknown) => void) => void) =>
  new Promise<void>((resolve, reject) => fn((err) => (err ? reject(err) : resolve())))

export const saveSession = (req: Request) => promisify((cb) => req.session.save(cb))
export const destroySession = (req: Request) => promisify((cb) => req.session.destroy(cb))

/**
 * Rotates the session id — session-fixation defence, run at the privilege change (login), so a
 * pre-login id can't be fixated and then ridden into an authenticated session. Empties the
 * session, so the caller re-populates it afterwards.
 */
export const regenerateSession = (req: Request) => promisify((cb) => req.session.regenerate(cb))
