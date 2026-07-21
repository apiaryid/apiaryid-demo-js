import { Router, type Request } from 'express'
import { fetchUserInfoClaims, oidc, refreshClaims, refreshIfStale } from './auth.ts'
import { config } from './config.ts'
import { heldValues, isEntitlementKind, type Entitlements } from './entitlements.ts'
import { requireEntitlement, requireSession } from './gates.ts'
import { destroySession, saveSession, type SessionUser } from './session.ts'

export const pagesRouter = Router()

/** First string of a possibly-repeated query parameter. */
function strQuery(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined
}

/**
 * Builds a link to one of apiaryID's hosted management areas, read by key from the discovery
 * document. Both the account and subscription URIs take our client_id and a return_uri — the OP
 * validates return_uri by origin against our registered redirect URIs before honouring it. Absent
 * if the OP doesn't advertise that area.
 */
function buildManagementUrl(metadataKey: string): string | undefined {
  const base = oidc.serverMetadata()[metadataKey]
  if (typeof base !== 'string') return undefined

  const url = new URL(base)
  url.searchParams.set('client_id', config.clientId)
  url.searchParams.set('return_uri', config.appOrigin + '/')
  return url.href
}

/** The interactive gate checker's result, or an input error, or null when the form wasn't submitted. */
interface GateOutcome {
  kind: string
  value: string
  granted?: boolean
  held?: string[]
  error?: 'unknown_kind' | 'missing_value'
}

/**
 * Reads the gate-checker form (a GET so it's shareable and re-runnable) and runs the same
 * held-or-not test a real `requireEntitlement(kind, value)` route runs — against whatever the
 * signed-in user actually holds, no name baked in. Returns null when the form hasn't been used.
 */
function readGateQuery(req: Request, user: SessionUser): GateOutcome | null {
  const kind = strQuery(req.query.gate_kind)
  const value = strQuery(req.query.gate_value)?.trim()
  if (!kind && !value) return null

  if (!kind || !isEntitlementKind(kind)) return { kind: kind ?? '', value: value ?? '', error: 'unknown_kind' }
  if (!value) return { kind, value: '', error: 'missing_value' }

  const held = heldValues(user.entitlements, kind)
  return { kind, value, granted: held.includes(value), held }
}

/**
 * Home. Signed out → the landing page with a sign-in button. Signed in → the dashboard: the
 * entitlements read from the ID token into the session, the same claims fetched live from
 * /userinfo alongside them, the interactive gate checker, and the three ways to keep claims current.
 */
pagesRouter.get('/', async (req, res) => {
  const error = strQuery(req.query.error)

  // Keep claims current on the way in, like any real route — but a dead refresh token here means
  // the session can't be kept alive, so end it and fall through to the signed-out page.
  if (req.session.user) {
    try {
      await refreshIfStale(req)
    } catch {
      await destroySession(req)
      res.redirect('/?error=session_expired')
      return
    }
  }

  if (!req.session.user) {
    res.render('signed-out', { me: null, error })
    return
  }

  const user = req.session.user

  // The same four entitlement claims, fetched live from /userinfo — proof the session could be
  // built from either source. One extra server-to-server call per page view; fine for a demo.
  const userinfo = await fetchUserInfoClaims(req.session)

  // One-shot force-refresh result, shown once then dropped (POST → redirect → GET).
  const flash = req.session.flash ?? null
  if (req.session.flash) {
    req.session.flash = undefined
    await saveSession(req)
  }

  res.render('home', {
    me: {
      sub: user.sub,
      name: user.name,
      email: user.email,
      entitlements: user.entitlements,
      claims: user.claims,
      accessTokenExpiresAt: req.session.tokens?.expiresAt,
    },
    userinfo,
    management: {
      account: buildManagementUrl('account_management_uri'),
      subscription: buildManagementUrl('subscription_management_uri'),
    },
    gate: readGateQuery(req, user),
    refresh: flash,
    error,
  })
})

/**
 * A genuinely gated page. `requireSession` guarantees a signed-in user with fresh claims;
 * `requireEntitlement` returns the 403 page unless they hold the permission. The value here is
 * illustrative — swap `reports:read` for one your apiaryID setup actually defines.
 */
pagesRouter.get(
  '/report',
  requireSession,
  requireEntitlement('permission', 'reports:read'),
  (req, res) => {
    res.render('report', { me: req.session.user })
  },
)

/**
 * Forces a claims refresh so its effect is observable: it re-reads the ID token via a refresh_token
 * grant and stashes the before/after entitlements for the home page to show once. Spends no access
 * token. POST → redirect → GET so a reload doesn't re-fire it.
 */
pagesRouter.post('/claims/refresh', async (req, res) => {
  if (!req.session.user) {
    res.redirect('/')
    return
  }

  const before: Entitlements = req.session.user.entitlements
  try {
    await refreshClaims(req)
    req.session.flash = { before, after: req.session.user!.entitlements }
    await saveSession(req)
  } catch (error) {
    console.error('[pages] forced refresh failed:', error instanceof Error ? error.message : error)
    await destroySession(req)
    res.redirect('/?error=session_expired')
    return
  }

  res.redirect('/')
})
