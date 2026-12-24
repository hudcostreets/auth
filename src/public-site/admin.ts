/**
 * Who may read a public site's telemetry. A site with no sign-in signs its admins in through the org's broker
 * (`login.hccs.dev`, `login.oa.dev`), on its own admin pages only: the rest of the site stays sign-in-free.
 */
import { createGate } from '../core/gate.js'
import type { GrantStore } from '../core/store.js'
import { OA_CALLBACK_PATH, OA_START_PATH, oaCallback, oaLoginOptions, oaStart } from '../adapters/oa-login.js'

/** What the telemetry routes and pages need to know about admins. */
export interface AdminAccess {
  /** An admin's name for the record, or the refusal to send (401 / 403). */
  requireAdmin(req: Request): Promise<{ who: string } | Response>
  /** The signed-in admin's address, so their own visits are named; null for everyone else. */
  viewer?(req: Request): Promise<string | null>
  /** Where a signed-out visitor to an admin page is sent (`next`: the page, a path). */
  signInUrl?(next: string): string
  /** Sign-out: the cookies that end the admin session. */
  signOutCookies?(req: Request): Promise<string[]>
  /** The access's own routes (the broker's start and callback): a Response, or null. */
  fetch?(req: Request): Promise<Response | null>
}

/** A gate that signs people in only through a provider: no share links, so no grant table to set up. */
const NO_GRANTS: GrantStore = {
  byId: async () => null,
  byTokenHash: async () => null,
  insert: async () => { throw new Error('telemetry admin: share links are not set up here') },
  redeem: async () => null,
  touch: async () => {},
  revoke: async () => false,
  setDisabled: async () => false,
  update: async () => null,
  rotate: async () => null,
  keptToken: async () => null,
  keepToken: async () => false,
  list: async () => [],
}

export interface BrokerAdminOptions {
  /** The broker: `https://login.hccs.dev`. */
  issuer: string
  /** This site's client at the broker, registered with the callback `https://<site>/auth/oa/callback`. */
  clientId: string
  clientSecret: string
  /** Signs the admin session cookie: a random secret of its own (not the visitor-hash one). */
  secret: string
  /** Who may read: everyone else the broker signs in is refused. */
  emails: readonly string[]
  /** Where failed sign-ins land (`?error=oa:<why>`), and signed-in ones without a `next`: the admin pages. */
  home: string
  /** Default `telemetry_admin`. */
  cookieName?: string
  startPath?: string
  callbackPath?: string
}

const json = (value: unknown, status: number): Response =>
  Response.json(value, { status, headers: { 'cache-control': 'no-store' } })

/**
 * Admins signed in through the broker: its start and callback routes, an admin session on this site only, and
 * `requireAdmin` for the telemetry routes and pages. Unconfigured (an empty client id or secret) it refuses everyone,
 * and its routes 404.
 */
export function brokerAdmin(o: BrokerAdminOptions): AdminAccess {
  const emails = o.emails.map(e => e.trim().toLowerCase()).filter(Boolean)
  if (!emails.length) throw new TypeError('telemetry: brokerAdmin needs at least one admin email')
  const startPath = o.startPath ?? OA_START_PATH
  const callbackPath = o.callbackPath ?? OA_CALLBACK_PATH
  const gate = o.secret
    ? createGate({ store: NO_GRANTS, secret: o.secret, adminEmails: emails, cookieName: o.cookieName ?? 'telemetry_admin' })
    : null
  const env = { OA_LOGIN_ISSUER: o.issuer, OA_LOGIN_CLIENT_ID: o.clientId, OA_LOGIN_CLIENT_SECRET: o.clientSecret }
  const cfg = (req: Request) => oaLoginOptions(gate, env, req, { startPath, callbackPath, signInPath: o.home, home: o.home })
  const admin = async (req: Request): Promise<string | null> => {
    const auth = gate ? await gate.authenticate(req, Date.now(), { logView: false }) : null
    return auth?.kind === 'sso' && auth.admin ? auth.email : null
  }
  return {
    async requireAdmin(req) {
      const auth = gate ? await gate.authenticate(req, Date.now(), { logView: false }) : null
      if (!auth) return json({ error: 'sign in' }, 401)
      if (auth.kind !== 'sso' || !auth.admin) return json({ error: 'forbidden' }, 403)
      return { who: auth.email }
    },
    viewer: admin,
    signInUrl: next => `${startPath}?next=${encodeURIComponent(next)}`,
    signOutCookies: async req => (gate ? gate.signOutCookies(req) : []),
    async fetch(req) {
      const { pathname } = new URL(req.url)
      if (pathname === startPath) return oaStart(cfg(req), req)
      if (pathname === callbackPath) return oaCallback(cfg(req), req)
      return null
    },
  }
}
