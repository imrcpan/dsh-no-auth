import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { apply } from '../index.js'

const SECRET = Buffer.from('0123456789abcdef0123456789abcdef')
const MAX_AGE = 7 * 24 * 60 * 60 * 1000

const b64url = input => Buffer.from(input).toString('base64')
  .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')

/**
 * Build one fake connection whose `admit` answers the two questions the real
 * service answers: 403 for an untrusted host, 401 for a trusted host without a
 * session, and a peer once authenticated.
 */
function createHarness({ authenticated = false, trusted = true, protocol = 'http:' } = {}) {
  const calls = { stock: 0, admit: 0 }
  const warnings = []
  const disposers = []
  const connection = {
    browserAuth: { secret: SECRET, maxAgeMilliseconds: MAX_AGE },
    authorizeIndex(request, response) {
      calls.stock += 1
      return 'stock'
    },
    admit() {
      calls.admit += 1
      if (!trusted) return { rejection: 403 }
      return authenticated ? { peer: { id: 'peer' } } : { rejection: 401 }
    },
  }
  const ctx = {
    connection,
    logger: { warn: message => warnings.push(message) },
    get: name => (name === 'webServer' ? { protocol } : undefined),
    effect(fn) {
      disposers.push(fn())
    },
  }
  return { ctx, connection, calls, warnings, disposers }
}

/** One index request carrying a Host header. */
function request(host) {
  return { url: '/', method: 'GET', headers: new Headers({ host }) }
}

/** Response shim exposing the two methods the index flow owns. */
function response() {
  const shim = { status: undefined, headers: undefined, ended: false }
  shim.writeHead = (status, headers) => { shim.status = status; shim.headers = headers }
  shim.end = () => { shim.ended = true }
  return shim
}

/** Parse the minted Set-Cookie header into its name, payload, and attributes. */
function parseCookie(header) {
  const [pair, ...attributes] = header.split(';').map(part => part.trim())
  const separator = pair.indexOf('=')
  return {
    name: pair.slice(0, separator),
    value: pair.slice(separator + 1),
    attributes,
  }
}

test('a trusted host without a session mints the v1 cookie and redirects', () => {
  const { ctx, connection } = createHarness()
  apply(ctx)
  const host = 'game-dev.orb.local:3080'
  const res = response()
  const served = connection.authorizeIndex(request(host), res)

  assert.equal(served, false)
  assert.equal(res.ended, true)
  assert.equal(res.status, 303)
  assert.equal(res.headers.location, './')
  assert.equal(res.headers['cache-control'], 'no-store')

  const cookie = parseCookie(res.headers['set-cookie'])
  const authority = new URL(`http://${host}`).host
  assert.equal(cookie.name, `dsh-auth-${b64url(createHash('sha256').update(authority).digest())}`)
  const [version, body, signature] = cookie.value.split('.')
  assert.equal(version, 'v1')
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'))
  assert.equal(payload.version, 1)
  assert.equal(payload.authority, authority)
  assert.equal(payload.expiresAt - payload.issuedAt, MAX_AGE)
  assert.equal(signature, b64url(createHmac('sha256', SECRET).update(body).digest()))
  assert.deepEqual(cookie.attributes, [
    `Max-Age=${String(MAX_AGE / 1000)}`,
    `Expires=${new Date(payload.expiresAt).toUTCString()}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
  ])
})

test('a TLS listener mints a Secure cookie for the https audience', () => {
  const { ctx, connection } = createHarness({ protocol: 'https:' })
  apply(ctx)
  const res = response()
  connection.authorizeIndex(request('example.test'), res)
  const cookie = parseCookie(res.headers['set-cookie'])
  const body = cookie.value.split('.')[1]
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'))
  assert.equal(payload.authority, 'https://example.test')
  assert.ok(cookie.attributes.includes('Secure'))
})

test('an untrusted host keeps the stock refusal', () => {
  const { ctx, connection, calls } = createHarness({ trusted: false })
  apply(ctx)
  const res = response()
  assert.equal(connection.authorizeIndex(request('evil.test'), res), 'stock')
  assert.equal(calls.stock, 1)
  assert.equal(res.status, undefined)
})

test('an authenticated session keeps the stock behavior', () => {
  const { ctx, connection, calls } = createHarness({ authenticated: true })
  apply(ctx)
  const res = response()
  assert.equal(connection.authorizeIndex(request('game-dev.orb.local:3080'), res), 'stock')
  assert.equal(calls.stock, 1)
})

test('allowHosts narrows the bypass but loopback always works', () => {
  const { ctx, connection } = createHarness()
  apply(ctx, { allowHosts: ['Other.Test'] })
  const foreign = response()
  assert.equal(connection.authorizeIndex(request('game-dev.orb.local:3080'), foreign), 'stock')

  const listed = response()
  assert.equal(connection.authorizeIndex(request('other.test:3080'), listed), false)
  assert.equal(listed.status, 303)

  const loopback = response()
  assert.equal(connection.authorizeIndex(request('localhost:3080'), loopback), false)
  assert.equal(loopback.status, 303)
})

test('the "*" entry drops the plugin host restriction but not the server fence', () => {
  for (const allowHosts of ['*', ['*'], ['other.test', '*']]) {
    const { ctx, connection } = createHarness()
    apply(ctx, { allowHosts })
    const res = response()
    assert.equal(connection.authorizeIndex(request('game-dev.orb.local:3080'), res), false, `allowHosts=${JSON.stringify(allowHosts)}`)
    assert.equal(res.status, 303)
  }
  // The wildcard never admits a host the server itself rejects.
  const { ctx, connection, calls } = createHarness({ trusted: false })
  apply(ctx, { allowHosts: '*' })
  assert.equal(connection.authorizeIndex(request('evil.test'), response()), 'stock')
  assert.equal(calls.stock, 1)
})

test('a single host string is accepted like a one-entry list', () => {
  const { ctx, connection } = createHarness()
  apply(ctx, { allowHosts: 'Other.Test' })
  assert.equal(connection.authorizeIndex(request('game-dev.orb.local:3080'), response()), 'stock')
  const listed = response()
  assert.equal(connection.authorizeIndex(request('other.test:3080'), listed), false)
  assert.equal(listed.status, 303)
})

test('an unsupported release leaves the token gate enabled', () => {
  const { ctx, connection, warnings } = createHarness()
  connection.browserAuth = { maxAgeMilliseconds: MAX_AGE }
  const original = connection.authorizeIndex
  apply(ctx)
  assert.equal(connection.authorizeIndex, original)
  assert.match(warnings.join('\n'), /token gate stays enabled/u)
})

test('unloading restores the stock authorization', () => {
  const { ctx, connection, disposers } = createHarness()
  const original = connection.authorizeIndex
  apply(ctx)
  assert.notEqual(connection.authorizeIndex, original)
  assert.equal(disposers.length, 1)
  disposers[0]()
  assert.equal(connection.authorizeIndex, original)
})

test('a second row on the same connection is redundant, not wrapped twice', () => {
  const { ctx, connection, warnings, disposers } = createHarness()
  apply(ctx)
  const patched = connection.authorizeIndex
  apply(ctx)
  assert.equal(connection.authorizeIndex, patched)
  assert.equal(disposers.length, 1)
  assert.match(warnings.join('\n'), /already patched/u)
})
