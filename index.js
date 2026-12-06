/**
 * dsh-no-auth — disable every Web authentication gate in DeepSeek Harness.
 *
 * DSH protects its browser UI and API with several independent gates:
 *
 *  1. a per-process launch token, exchanged at `GET /` and `GET /connect`;
 *  2. an authority-bound signed session cookie, required by the index and
 *     every `/api` request;
 *  3. a signed API credential for non-browser clients and WebSocket upgrades;
 *  4. a Host/Origin trust fence that rejects undeclared remote authorities;
 *  5. the tokenized startup URL that `dsh web` prints and opens.
 *
 * This plugin replaces the connection service's policy gates so every request
 * is admitted as the Harness owner Peer: no token, no cookie, no API
 * credential, no Host/Origin fence, and no tokenized URL. Loopback and remote
 * hosts behave identically; a reverse proxy does not need `trustedHosts`.
 *
 * This is intentionally unsafe. Anyone who can reach the listener has full
 * owner control of the Harness. Use it only behind network isolation or an
 * authenticating reverse proxy, and never expose it to an untrusted network.
 *
 * The plugin fails closed: if a DSH release does not expose the same gates,
 * it logs a warning and leaves authentication enabled rather than guessing at
 * a weaker seam.
 * @module dsh-no-auth
 */

/** Bundle-level plugin name (the Loader row carries its own id). */
export const name = 'no-auth'

/** The authentication gates live on the Web connection service. */
export const inject = ['connection']

/** Marks a connection already patched by this plugin. */
const PATCHED = Symbol.for('dsh-no-auth.patched')

/**
 * Connection-service methods that enforce authentication or trust. Replacing
 * all of them disables the complete Web authentication boundary; every stock
 * consumer (index, `/api`, RPC channels, WebSocket upgrades, the inspector and
 * open-in-app routes) reads one of these methods.
 */
const GATES = [
  'admit',
  'requestRejection',
  'admitConnection',
  'authorizeIndex',
  'authorizeConnect',
  'authenticatedUrl',
  'isTrusted',
]

/**
 * Patch the connection service for this plugin's lifetime.
 * @param ctx - Host context carrying `connection`.
 */
export function apply(ctx) {
  const connection = ctx.connection
  if (!isPatchable(connection)) {
    ctx.logger?.warn?.('dsh-no-auth: this DeepSeek Harness release does not expose the connection gates this plugin patches; authentication stays enabled')
    return
  }
  if (connection[PATCHED] === true) {
    ctx.logger?.warn?.('dsh-no-auth: this connection is already patched; the extra row is redundant')
    return
  }

  const peer = connection.browserPeer
  const originals = new Map(GATES.map(gate => [gate, connection[gate]]))
  const remoteAuthorities = connection.allowsRemoteAuthorities

  const replacements = {
    /** Every request speaks for the owner Peer; no credential is consulted. */
    admit: () => ({ peer }),
    /** Helper consumers see no refusal, matching the admitted `/api` routes. */
    requestRejection: () => undefined,
    /** Every WebSocket upgrade is admitted; the shared Peer has no socket. */
    admitConnection: () => ({ peer, release: () => Promise.resolve() }),
    /** Serve the index directly: no token exchange, cookie, or redirect. */
    authorizeIndex: () => true,
    /** Redirect API callers to the mux without requiring a launch token. */
    authorizeConnect: tokenlessConnect,
    /** Print and open the clean application URL instead of a tokenized one. */
    authenticatedUrl: cleanUrl,
    /** The Host/Origin fence no longer rejects any authority. */
    isTrusted: () => true,
  }

  ctx.effect(() => {
    connection[PATCHED] = true
    for (const gate of GATES) connection[gate] = replacements[gate]
    // Other Host features sample this flag to decide whether remote browsers
    // can reach the machine (for example the adaptive directory picker).
    connection.allowsRemoteAuthorities = true
    return () => {
      delete connection[PATCHED]
      for (const gate of GATES) {
        if (connection[gate] === replacements[gate]) connection[gate] = originals.get(gate)
      }
      connection.allowsRemoteAuthorities = remoteAuthorities
    }
  }, 'no-auth: connection authentication gates')
}

/**
 * Whether this connection exposes every gate this plugin replaces. A missing
 * member means the release changed its authentication seam; refusing to patch
 * keeps the stock authentication in place instead of disabling only part of it.
 * @param connection - `ctx.connection`.
 * @returns true when every required member is present.
 */
function isPatchable(connection) {
  if (connection === null || typeof connection !== 'object') return false
  if (connection.browserPeer === null || typeof connection.browserPeer !== 'object') return false
  if (typeof connection.allowsRemoteAuthorities !== 'boolean') return false
  return GATES.every(gate => typeof connection[gate] === 'function')
}

/**
 * Complete a `/connect` request without a launch token.
 *
 * The stock endpoint validates the token and mints a signed API cookie bound
 * to a freshly published Peer. With authentication disabled no cookie is
 * needed: every API request already admits as the shared owner Peer, so the
 * redirect skips credential creation while preserving the endpoint's input
 * validation and mux destination.
 * @param request - index request reaching `GET /connect`.
 * @param response - response owned by this handler.
 */
function tokenlessConnect(request, response) {
  const url = new URL(request?.url ?? '/', 'http://dsh.invalid')
  const declarations = url.searchParams.getAll('interactions')
  const interactions = declarations[0] ?? 'none'
  if (declarations.length > 1 || (interactions !== 'answer' && interactions !== 'none')) {
    response.writeHead(400, {
      'cache-control': 'no-store',
      'content-type': 'text/plain; charset=utf-8',
    })
    response.end('interactions must be declared once as answer or none\n')
    return
  }
  if (request?.method !== 'GET') {
    response.writeHead(405, {
      allow: 'GET',
      'cache-control': 'no-store',
    })
    response.end()
    return
  }
  response.writeHead(302, {
    'cache-control': 'no-store',
    location: './api/remote.mux',
    'referrer-policy': 'no-referrer',
  })
  response.end()
}

/**
 * Remove the launch token from a URL while preserving its authority, path,
 * query string, and fragment.
 * @param baseUrl - clean or tokenized application URL.
 * @returns the same URL without a `token` query parameter.
 */
function cleanUrl(baseUrl) {
  let url
  try {
    url = new URL(baseUrl)
  } catch {
    return baseUrl
  }
  if (!url.searchParams.has('token')) return baseUrl
  url.searchParams.delete('token')
  return url.href
}
