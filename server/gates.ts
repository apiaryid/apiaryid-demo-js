import type { NextFunction, Request, Response } from 'express'
import { refreshIfStale } from './auth.ts'
import { heldValues, holds, type EntitlementKind } from './entitlements.ts'

/**
 * The real gates — server-side, where they can't be bypassed. A page hiding a link is presentation;
 * these decide whether the route runs at all. `GET /report` mounts both of them, so navigating
 * straight to it is denied for a user who doesn't hold the entitlement, link or no link.
 */

export async function requireSession(req: Request, res: Response, next: NextFunction) {
  if (!req.session.user) {
    // A browser navigation to a gated page while signed out: send them home, which shows sign-in.
    res.redirect('/')
    return
  }

  // Keep the claims current: if the token they were read from is about to age out, re-read them
  // from a fresh ID token before this request sees them. This is the silent, periodic refresh —
  // no access token is spent, only the claims are renewed.
  try {
    await refreshIfStale(req)
  } catch (error) {
    console.error('[gates] claims refresh failed:', error instanceof Error ? error.message : error)
    res.redirect('/?error=session_expired')
    return
  }

  next()
}

/**
 * Gate a route on one entitlement, whatever it's called. The kind is fixed (role / permission /
 * subscription / flag), but the value is the integrator's to define in apiaryID — this middleware
 * only asks "does the session hold it?", so nothing here is tied to a specific name. Role/permission
 * gating and feature flags are all the same call with a different kind.
 *
 * A named wrapper is a one-liner when you want the intent to read at the call site, e.g.
 *   const requirePermission = (p: string) => requireEntitlement('permission', p)
 *
 * Mount it after `requireSession`, which guarantees a signed-in user with fresh claims.
 */
export function requireEntitlement(kind: EntitlementKind, value: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    const held = req.session.user?.entitlements
    if (!held || !holds(held, kind, value)) {
      res.status(403).render('forbidden', {
        me: req.session.user ?? null,
        needed: { kind, value },
        held: held ? heldValues(held, kind) : [],
      })
      return
    }
    next()
  }
}
