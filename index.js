/**
 * dsh-no-auth — skip the Web client's token exchange on startup.
 *
 * DeepSeek Harness protects the browser UI with a one-time launch token: the
 * first request must carry `?token=…`, which mints a signed session cookie and
 * redirects to the clean URL. Inside a devcontainer, or behind a local proxy,
 * that token never reaches the browser that opens the published address, so the
 * UI answers 401.
 *
 * This plugin intercepts the index authorization of `ctx.connection` and, for a
 * request from a host the server already trusts, mints the same v1 cookie the
 * stock flow would mint, then redirects. The Host/Origin fence is untouched: an
 * untrusted Host header still receives the stock refusal, and the token flow
 * still works everywhere else.
 *
 * It reads private members of the browser-auth owner (`secret`,
 * `maxAgeMilliseconds`) because DSH exposes no public cookie-minting API. If a
 * future release changes them, the plugin logs a warning and leaves the token
 * gate enabled — it never weakens the gate to guess.
 * @module dsh-no-auth
 */

import { createHash, createHmac } from 'node:crypto'

/** Bundle-level plugin name (the Loader row carries its own id). */
export const name = 'no-auth'

/** The index authorization lives on the Web connection service. */
export const inject = ['connection']

/** Marks a connection already patched by this plugin. */
const PATCHED = Symbol.for('dsh-no-auth.patched')

/** Cookie name prefix the browser-auth owner uses for its v1 session cookie. */
const COOKIE_PREFIX = 'dsh-auth-'

/** Loopback hostnames, always allowed even under a configured restriction. */
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1'])

/**
 * Skip the token exchange for trusted hosts.
 * @param ctx - Host context.
 * @param config - optional `{ allowHosts }` restriction from the Loader row.
 */
export function apply(ctx, config) {
  const connection = ctx.connection
  const auth = connection?.browserAuth
  const stock = connection?.authorizeIndex
  if (typeof stock !== 'function'
    || typeof connection?.admit !== 'function'
    || auth === null || typeof auth !== 'object'
    || typeof auth.secret === 'undefined'
    || typeof auth.maxAgeMilliseconds !== 'number'
    || !Number.isSafeInteger(auth.maxAgeMilliseconds)
    || auth.maxAgeMilliseconds <= 0) {
    ctx.logger?.warn?.('dsh-no-auth: this DeepSeek Harness release does not expose the browser-auth internals this plugin patches; the token gate stays enabled')
    return
  }
  if (connection[PATCHED] === true) {
    ctx.logger?.warn?.('dsh-no-auth: this connection is already patched; the extra row is redundant')
    return
  }
  const origin = stock.bind(connection)
  const allowHosts = normalizeAllowHosts(config?.allowHosts)
  const patched = (request, response) => {
    // `admit` separates the two questions the stock flow answers together:
    // 403 means the Host/Origin fence rejected the request, while 401 means the
    // host is trusted but the browser holds no valid session. Only the second
    // one is a candidate for the bypass.
    let admission
    try {
      admission = connection.admit(request)
    } catch {
      return origin(request, response)
    }
    if (admission === null || typeof admission !== 'object' || 'peer' in admission) return origin(request, response)
    if (admission.rejection !== 401) return origin(request, response)
    const host = readHost(request)
    if (host === undefined || !hostAllowed(host, allowHosts)) return origin(request, response)
    // Only the listener's own protocol decides `Secure`, never a forwarded header.
    const secure = ctx.get('webServer')?.protocol === 'https:'
    // The stock flow keys the cookie on this normalized audience; mint the
    // identical value so `decodeCookie` accepts it for any Host spelling.
    const authority = requestAuthority(host, secure)
    if (authority === undefined) return origin(request, response)
    return authorizeBypassed(auth, response, authority, secure)
  }
  ctx.effect(() => {
    connection[PATCHED] = true
    connection.authorizeIndex = patched
    return () => {
      delete connection[PATCHED]
      if (connection.authorizeIndex === patched) connection.authorizeIndex = stock
    }
  }, 'no-auth: index authorization')
}

/**
 * Mint the browser session cookie for one trusted authority and redirect.
 * @param auth - browser-auth owner providing the signing secret and lifetime.
 * @param response - index response shim owned on the bypass path.
 * @param authority - normalized audience the cookie is scoped to.
 * @param secure - whether the receiving listener serves TLS.
 * @returns false, meaning the response was written.
 */
function authorizeBypassed(auth, response, authority, secure) {
  const issuedAt = Date.now()
  const maxAgeMilliseconds = auth.maxAgeMilliseconds
  const expiresAt = issuedAt + maxAgeMilliseconds
  const body = encodeBase64Url(JSON.stringify({ version: 1, authority, issuedAt, expiresAt }))
  const signature = encodeBase64Url(createHmac('sha256', auth.secret).update(body).digest())
  const cookieName = COOKIE_PREFIX + encodeBase64Url(createHash('sha256').update(authority).digest())
  let cookie = `${cookieName}=v1.${body}.${signature}; `
    + `Max-Age=${String(Math.floor(maxAgeMilliseconds / 1e3))}; `
    + `Expires=${new Date(expiresAt).toUTCString()}; Path=/; HttpOnly; SameSite=Strict`
  if (secure) cookie += '; Secure'
  // The index response shim exposes writeHead/end only; there is no setHeader().
  response.writeHead(303, {
    'cache-control': 'no-store',
    location: './',
    'referrer-policy': 'no-referrer',
    'set-cookie': cookie,
  })
  response.end()
  return false
}

/**
 * Read the request's Host header from either header representation DSH accepts.
 * @param request - index request.
 * @returns the header value, or undefined when it is absent.
 */
function readHost(request) {
  const headers = request?.headers
  if (headers === undefined || headers === null) return undefined
  if (typeof headers.get === 'function') {
    const value = headers.get('host')
    return typeof value === 'string' && value !== '' ? value : undefined
  }
  if (typeof headers !== 'object') return undefined
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== 'host') continue
    const first = Array.isArray(value) ? value[0] : value
    return typeof first === 'string' && first !== '' ? first : undefined
  }
  return undefined
}

/**
 * Normalize one Host header into the audience the cookie is keyed on, exactly
 * as the stock browser-auth flow does.
 * @param host - Host header value, which may carry a port.
 * @param secure - whether the receiving listener serves TLS.
 * @returns the normalized authority, or undefined for a malformed Host.
 */
function requestAuthority(host, secure) {
  try {
    const url = new URL(`${secure ? 'https:' : 'http:'}//${host}`)
    return secure ? url.origin : url.host
  } catch {
    return undefined
  }
}

/**
 * Normalize the configured host restriction.
 * @param configured - `allowHosts` from the Loader row: an array of hosts, one
 * host string, or `"*"` to drop the plugin's own restriction.
 * @returns lowercased entries; an empty set and the `*` entry both mean "any
 * trusted host".
 */
function normalizeAllowHosts(configured) {
  if (typeof configured === 'string') configured = [configured]
  if (!Array.isArray(configured)) return new Set()
  return new Set(configured
    .filter(entry => typeof entry === 'string')
    .map(entry => entry.trim().toLowerCase())
    .filter(entry => entry !== ''))
}

/**
 * Decide whether this host may use the bypass.
 * @param host - Host header value, which may carry a port.
 * @param allowHosts - configured restriction; empty allows every trusted host.
 * @returns true when the bypass applies.
 */
function hostAllowed(host, allowHosts) {
  // No restriction, or the explicit wildcard: every host that already passed
  // the server's own Host/Origin fence is allowed.
  if (allowHosts.size === 0 || allowHosts.has('*')) return true
  const full = host.trim().toLowerCase()
  const name = hostnameOf(full)
  // Loopback stays reachable even under a restriction, so a narrow allowlist
  // can never lock the operator out of the machine-local UI.
  if (LOOPBACK.has(name)) return true
  return allowHosts.has(full) || allowHosts.has(name)
}

/**
 * @param host - lowercased host header value.
 * @returns the hostname without a port, unwrapping an IPv6 literal.
 */
function hostnameOf(host) {
  if (host.startsWith('[')) {
    const end = host.indexOf(']')
    return end === -1 ? host : host.slice(1, end)
  }
  const colon = host.lastIndexOf(':')
  return colon === -1 ? host : host.slice(0, colon)
}

/**
 * @param input - string or Buffer to encode.
 * @returns base64url without padding.
 */
function encodeBase64Url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '')
}
