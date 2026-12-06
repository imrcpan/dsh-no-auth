import test from 'node:test'
import assert from 'node:assert/strict'
import { apply, inject, name } from '../index.js'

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
 * Fake connection service exposing the same policy gates as DeepSeek
 * Harness's HostConnectionService. Every stock gate refuses, so any patched
 * gate that still calls through is visible instead of accidentally passing.
 */
function createHarness() {
  const warnings = []
  const disposers = []
  const calls = {
    admit: 0,
    requestRejection: 0,
    admitConnection: 0,
    authorizeIndex: 0,
    authorizeConnect: 0,
    authenticatedUrl: 0,
    isTrusted: 0,
  }
  const browserPeer = {
    id: 'browser-peer',
    principal: { kind: 'owner' },
    interactions: 'answer',
  }
  const connection = {
    browserPeer,
    allowsRemoteAuthorities: false,
    admit() {
      calls.admit += 1
      return { rejection: 401 }
    },
    requestRejection() {
      calls.requestRejection += 1
      return 401
    },
    admitConnection() {
      calls.admitConnection += 1
      return { rejection: 401 }
    },
    authorizeIndex() {
      calls.authorizeIndex += 1
      return false
    },
    authorizeConnect() {
      calls.authorizeConnect += 1
    },
    authenticatedUrl(baseUrl) {
      calls.authenticatedUrl += 1
      return `${baseUrl}?token=stock`
    },
    isTrusted() {
      calls.isTrusted += 1
      return false
    },
  }
  const ctx = {
    connection,
    logger: { warn: message => warnings.push(message) },
    effect(fn) {
      disposers.push(fn())
    },
  }
  return { ctx, connection, browserPeer, warnings, disposers, calls }
}

/** Minimal index response shim, mirroring the one Connection owns. */
function response() {
  const shim = { status: undefined, headers: undefined, body: undefined }
  shim.writeHead = (status, headers) => {
    shim.status = status
    shim.headers = headers
  }
  shim.end = body => {
    shim.body = body
  }
  return shim
}

/** One index request, optionally tokenized and from an undeclared host. */
function request(url, method = 'GET') {
  return {
    method,
    url,
    headers: new Headers({ host: 'evil.test', cookie: 'dsh-auth-nope=v1.nope.nope' }),
  }
}

test('the bundle exports the expected plugin identity', () => {
  assert.equal(name, 'no-auth')
  assert.deepEqual(inject, ['connection'])
})

test('every gate admits an anonymous, untrusted host', () => {
  const { ctx, connection, browserPeer, calls } = createHarness()
  apply(ctx)

  assert.equal(connection.authorizeIndex(request('/'), response()), true)
  assert.deepEqual(connection.admit(request('/api/remote')), { peer: browserPeer })
  assert.equal(connection.requestRejection(request('/api/remote')), undefined)
  assert.equal(connection.isTrusted(request('/')), true)
  assert.equal(connection.allowsRemoteAuthorities, true)

  // No patched gate consults the stock implementation.
  assert.deepEqual(calls, {
    admit: 0,
    requestRejection: 0,
    admitConnection: 0,
    authorizeIndex: 0,
    authorizeConnect: 0,
    authenticatedUrl: 0,
    isTrusted: 0,
  })
})

test('the index is served even when it carries a stale token', () => {
  const { ctx, connection } = createHarness()
  apply(ctx)
  for (const url of ['/', '/?token=', '/?token=stale-token']) {
    const res = response()
    assert.equal(connection.authorizeIndex(request(url), res), true, url)
    assert.equal(res.status, undefined, url)
    assert.equal(res.headers, undefined, url)
    assert.equal(res.body, undefined, url)
  }
})

test('every WebSocket upgrade is admitted as the shared owner Peer', async () => {
  const { ctx, connection, browserPeer } = createHarness()
  apply(ctx)

  const first = connection.admitConnection(request('/api/remote.mux'))
  assert.equal(first.peer, browserPeer)
  assert.equal(typeof first.release, 'function')
  await first.release()

  // The stock service rejects a second socket for one API Peer with 409; the
  // anonymous shared Peer owns no socket, so repeated upgrades stay admitted.
  const second = connection.admitConnection(request('/api/remote.mux'))
  assert.equal(second.peer, browserPeer)
  await second.release()
})

test('/connect redirects to the mux without a launch token or cookie', () => {
  const { ctx, connection } = createHarness()
  apply(ctx)

  for (const url of [
    '/connect',
    '/connect?interactions=answer',
    '/connect?interactions=none',
    '/connect?interactions=answer&token=stale-token',
  ]) {
    const res = response()
    connection.authorizeConnect(request(url), res)
    assert.equal(res.status, 302, url)
    assert.equal(res.headers.location, './api/remote.mux', url)
    assert.equal(res.headers['cache-control'], 'no-store', url)
    assert.equal(res.headers['referrer-policy'], 'no-referrer', url)
    assert.equal(res.headers['set-cookie'], undefined, url)
  }
})

test('/connect keeps the stock interactions validation', () => {
  const { ctx, connection } = createHarness()
  apply(ctx)

  for (const url of [
    '/connect?interactions=answer&interactions=none',
    '/connect?interactions=maybe',
    '/connect?interactions=',
  ]) {
    const res = response()
    connection.authorizeConnect(request(url), res)
    assert.equal(res.status, 400, url)
    assert.equal(res.headers['content-type'], 'text/plain; charset=utf-8', url)
    assert.match(res.body, /interactions must be declared once/u, url)
  }

  const res = response()
  connection.authorizeConnect(request('/connect', 'POST'), res)
  assert.equal(res.status, 405)
  assert.equal(res.headers.allow, 'GET')
})

test('the startup URL is printed and opened without its launch token', () => {
  const { ctx, connection } = createHarness()
  apply(ctx)

  assert.equal(
    connection.authenticatedUrl('http://127.0.0.1:3080/?token=secret'),
    'http://127.0.0.1:3080/',
  )
  assert.equal(
    connection.authenticatedUrl('http://app.test/ui/?token=secret&theme=dark#pane'),
    'http://app.test/ui/?theme=dark#pane',
  )
  // A clean URL is returned byte-for-byte, not re-normalized.
  assert.equal(
    connection.authenticatedUrl('http://app.test/ui/?theme=dark#pane'),
    'http://app.test/ui/?theme=dark#pane',
  )
  assert.equal(connection.authenticatedUrl('not a URL'), 'not a URL')
})

test('unloading restores every stock gate', () => {
  const { ctx, connection, warnings, disposers } = createHarness()
  const originals = Object.fromEntries(GATES.map(gate => [gate, connection[gate]]))
  apply(ctx)
  assert.equal(disposers.length, 1)

  disposers[0]()
  assert.equal(connection.allowsRemoteAuthorities, false)
  for (const gate of GATES) assert.equal(connection[gate], originals[gate], gate)
  assert.deepEqual(connection.admit(request('/')), { rejection: 401 })
  assert.equal(connection.requestRejection(request('/')), 401)
  assert.equal(connection.authorizeIndex(request('/'), response()), false)
  assert.equal(warnings.length, 0)
})

test('a second row on the same connection is redundant, not wrapped twice', () => {
  const { ctx, connection, warnings, disposers } = createHarness()
  apply(ctx)
  const patched = connection.admit
  apply(ctx)
  assert.equal(connection.admit, patched)
  assert.equal(disposers.length, 1)
  assert.match(warnings.join('\n'), /already patched/u)
})

test('a release without the patched gates leaves authentication enabled', () => {
  const { ctx, connection, warnings, disposers } = createHarness()
  connection.authorizeConnect = undefined
  const originals = Object.fromEntries(GATES.map(gate => [gate, connection[gate]]))
  apply(ctx)

  assert.equal(disposers.length, 0)
  assert.match(warnings.join('\n'), /authentication stays enabled/u)
  for (const gate of GATES) assert.equal(connection[gate], originals[gate], gate)
  assert.equal(connection.allowsRemoteAuthorities, false)
})

test('a malformed connection shape fails closed', () => {
  for (const mutate of [
    connection => { connection.browserPeer = undefined },
    connection => { connection.allowsRemoteAuthorities = 'yes' },
    connection => { connection.isTrusted = undefined },
  ]) {
    const { ctx, connection, warnings, disposers } = createHarness()
    mutate(connection)
    const originals = Object.fromEntries(GATES.map(gate => [gate, connection[gate]]))
    apply(ctx)
    assert.equal(disposers.length, 0)
    assert.match(warnings.join('\n'), /authentication stays enabled/u)
    for (const gate of GATES) assert.equal(connection[gate], originals[gate], gate)
  }
})
