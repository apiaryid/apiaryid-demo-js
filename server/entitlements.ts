/**
 * apiaryID's entitlement claims, as carried on the ID and access tokens. Each is a JSON array of
 * bare values, or absent when the user holds none of that kind:
 *
 *   role          bare value                  ["editor"]
 *   permission    "<resource>:<permission>"   ["articles:read"]
 *   subscription  bare plan value             ["pro"]
 *   flag          bare value                  ["beta"]
 *
 * The values themselves are the integrator's to define in apiaryID — this file reads the four kinds
 * into the session generically and never hardcodes a name. What any given value *means* is the app's
 * decision, made on top of these.
 */

export interface Entitlements {
  roles: string[]
  permissions: string[]
  subscriptions: string[]
  flags: string[]
}

/** The four entitlement kinds, named as they appear in the claims (singular). */
export const ENTITLEMENT_KINDS = ['role', 'permission', 'subscription', 'flag'] as const
export type EntitlementKind = (typeof ENTITLEMENT_KINDS)[number]

export function isEntitlementKind(value: string): value is EntitlementKind {
  return (ENTITLEMENT_KINDS as readonly string[]).includes(value)
}

/**
 * Reads a claim into an array. These arrive as JSON arrays, or absent when the user holds none — so
 * the only case to handle is the missing claim. Skip it and `claims.role.includes('admin')` throws
 * `Cannot read properties of undefined` the first time a user turns up with no roles.
 */
export function claimValues(claim: unknown): string[] {
  if (!Array.isArray(claim)) return []
  return claim.filter((value): value is string => typeof value === 'string')
}

export function readEntitlements(claims: Record<string, unknown>): Entitlements {
  return {
    roles: claimValues(claims.role),
    permissions: claimValues(claims.permission),
    subscriptions: claimValues(claims.subscription),
    flags: claimValues(claims.flag),
  }
}

/** The values held for one kind — `role` → roles, `flag` → flags, and so on. */
export function heldValues(entitlements: Entitlements, kind: EntitlementKind): string[] {
  switch (kind) {
    case 'role':
      return entitlements.roles
    case 'permission':
      return entitlements.permissions
    case 'subscription':
      return entitlements.subscriptions
    case 'flag':
      return entitlements.flags
  }
}

/**
 * Does the user hold this entitlement? The one primitive every gate is built on, kind-agnostic so a
 * permission check, a role check, and a feature-flag check are the same call. Gate on permissions
 * where you can — a role is a bundle of them, and the role behind a permission isn't recoverable
 * from the claim — but the mechanism is identical either way.
 */
export function holds(entitlements: Entitlements, kind: EntitlementKind, value: string): boolean {
  return heldValues(entitlements, kind).includes(value)
}
