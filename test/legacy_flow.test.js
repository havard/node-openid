const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('./helpers');
const crypto = require('crypto');
const http = require('http');
const openid = require('../openid');

const returnTo = 'http://rp.example/verify?app=1';
const delegate = 'http://op.example/accounts/shared';

// One server that is both identity pages (which all delegate to the same
// account at the provider) and an OpenID 1.1 provider that confirms any
// signature it is asked about
let server, base, checks, invalidate;
beforeAll(done => {
  server = http.createServer((req, res) => {
    res.setHeader('connection', 'close');
    if (req.method === 'POST') {
      let data = '';
      req.on('data', chunk => { data += chunk; });
      req.on('end', () => {
        checks.push(new URLSearchParams(data));
        res.end('is_valid:true\n' + (invalidate ? 'invalidate_handle:' + invalidate + '\n' : ''));
      });
      return;
    }
    res.setHeader('content-type', 'text/html');
    res.end('<html><head><link rel="openid.server" href="' + base + '/server">' +
      '<link rel="openid.delegate" href="' + delegate + '"></head></html>');
  });
  server.listen(0, '127.0.0.1', () => {
    base = 'http://127.0.0.1:' + server.address().port;
    done();
  });
});
afterAll(done => { server.close(() => done()); });
beforeEach(() => { checks = []; invalidate = null; });

const authenticate = (identifier) => new Promise((resolve, reject) =>
  openid.authenticate(identifier, returnTo, null, false, true, (error, authUrl) => error ? reject(new Error(error.message)) : resolve(new URL(authUrl))));

// What the provider sends back for an authentication request
const respond = (authUrl, overrides) => Object.assign({
  'openid.mode': 'id_res',
  'openid.identity': authUrl.searchParams.get('openid.identity'),
  'openid.return_to': authUrl.searchParams.get('openid.return_to'),
  'openid.assoc_handle': 'stateless-handle',
  'openid.signed': 'mode,identity,return_to,assoc_handle',
  'openid.sig': 'c2lnbmF0dXJl'
}, overrides);

const verifyUrl = (url) => new Promise(resolve =>
  openid.verifyAssertion(url, returnTo, (error, result) => resolve({ error, result }), true));
const verify = (params) => verifyUrl(params['openid.return_to'] + '&' + new URLSearchParams(params).toString());

test('OpenID 1.x request carries the claimed identifier and a nonce in the return URL', async () => {
  const authUrl = await authenticate(base + '/alice');
  const sent = new URL(authUrl.searchParams.get('openid.return_to'));
  expect(authUrl.origin + authUrl.pathname).toBe(base + '/server');
  expect(authUrl.searchParams.get('openid.identity')).toBe(delegate);
  expect(sent.origin + sent.pathname).toBe('http://rp.example/verify');
  expect(sent.searchParams.get('app')).toBe('1');
  expect(sent.searchParams.get('openid1_claimed_id')).toBe(base + '/alice');
  expect(sent.searchParams.get('openid1_nonce')).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ[0-9a-f]{24}$/);
});

test('Response is verified for the identifier of its own login, and only once', async () => {
  const response = respond(await authenticate(base + '/alice'));
  expect((await verify(response)).result).toEqual({ authenticated: true, claimedIdentifier: base + '/alice' });
  expect(checks.length).toBe(1);
  expect(checks[0].get('openid.mode')).toBe('check_authentication');

  const replay = await verify(response);
  expect(replay.result).toBeFalsy();
  expect(replay.error.message).toBe('Invalid or replayed nonce');
});

test('A login started for another identifier with the same delegate does not change the result', async () => {
  const alice = respond(await authenticate(base + '/alice'));
  // Someone else starts a login for a page of their own that delegates to
  // the same account, while the first login is still under way
  const mallory = respond(await authenticate(base + '/mallory'));
  expect((await verify(alice)).result).toEqual({ authenticated: true, claimedIdentifier: base + '/alice' });
  expect((await verify(mallory)).result).toEqual({ authenticated: true, claimedIdentifier: base + '/mallory' });
});

test('Identity that is not the delegate of the claimed identifier is rejected', async () => {
  const response = respond(await authenticate(base + '/alice'), { 'openid.identity': 'http://op.example/accounts/other' });
  const { error, result } = await verify(response);
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Identity in assertion response does not match discovered local identifier');
  expect(checks.length).toBe(0);
});

test('Response with an old nonce in the return URL is rejected', async () => {
  const response = respond(await authenticate(base + '/alice'));
  const sent = new URL(response['openid.return_to']);
  sent.searchParams.set('openid1_nonce', new Date(Date.now() - 2 * 3600 * 1000).toISOString().replace(/\.\d+Z$/, 'Z') + 'abc');
  response['openid.return_to'] = sent.toString();
  const { error, result } = await verify(response);
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Invalid or replayed nonce');
});

test('Response whose return URL has another parameter than the original is rejected', async () => {
  const response = respond(await authenticate(base + '/alice'));
  response['openid.return_to'] += '&app2=1';
  expect((await verify(response)).error.message).toBe('Invalid return URL');
});

test('Response received by POST has its return URL checked too', async () => {
  const post = (params) => new Promise(resolve => {
    const { Readable } = require('stream');
    const request = Readable.from([new URLSearchParams(params).toString()]);
    request.method = 'POST';
    request.headers = { 'content-type': 'application/x-www-form-urlencoded' };
    openid.verifyAssertion(request, returnTo, (error, result) => resolve({ error, result }), true);
  });

  const forOtherSite = respond(await authenticate(base + '/alice'));
  forOtherSite['openid.return_to'] = forOtherSite['openid.return_to'].replace('rp.example', 'other.example');
  expect((await post(forOtherSite)).error.message).toBe('Invalid return URL');
  expect(checks.length).toBe(0);

  const { result } = await post(respond(await authenticate(base + '/alice')));
  expect(result).toEqual({ authenticated: true, claimedIdentifier: base + '/alice' });
});

test('Response with a repeated openid parameter is rejected', async () => {
  const response = respond(await authenticate(base + '/alice'));
  const url = response['openid.return_to'] + '&' + new URLSearchParams(response).toString() + '&openid.identity=http%3A%2F%2Fother.example%2F';
  const { error, result } = await verifyUrl(url);
  expect(result).toBeFalsy();
  expect(error.message).toBe('Assertion request is malformed');
});

test.each([['setup_needed', 'Authentication requires interaction with the user'], ['associate', 'Response is not an authentication response'],
  ['error', 'Error response from OpenID provider']])('Response with mode %s is not an authentication', async (mode, message) => {
  const { error, result } = await verify(respond(await authenticate(base + '/alice'), { 'openid.mode': mode }));
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe(message);
});

test('Association that the provider declares invalid is removed, but only its own', async () => {
  const save = (provider, handle) => new Promise(resolve => openid.saveAssociation(provider, 'sha256', handle, 'c2VjcmV0', 3600, resolve));
  const load = (handle) => new Promise(resolve => openid.loadAssociation(handle, (error, association) => resolve(association)));
  await save({ endpoint: base + '/server', version: 'http://openid.net/signon/1.1' }, 'own-handle');
  await save({ endpoint: 'http://other.example/server', version: 'http://openid.net/signon/1.1' }, 'other-handle');

  invalidate = 'other-handle';
  await verify(respond(await authenticate(base + '/alice')));
  expect(await load('other-handle')).toBeTruthy();

  invalidate = 'own-handle';
  await verify(respond(await authenticate(base + '/alice')));
  expect(await load('own-handle')).toBeFalsy();
});

test('Association that the provider declares invalid is removed, and not that of another provider with the same handle', async () => {
  const own = { endpoint: base + '/server', version: 'http://openid.net/signon/1.1' };
  const other = { endpoint: 'http://other.example/server', version: 'http://openid.net/signon/1.1' };
  const save = (provider) => new Promise(resolve => openid.saveAssociation(provider, 'sha256', 'shared-handle', 'c2VjcmV0', 3600, resolve));
  const load = (provider) => new Promise(resolve => openid.loadAssociation('shared-handle', (error, association) => resolve(association), provider));
  await save(other);
  await save(own);

  invalidate = 'shared-handle';
  await verify(respond(await authenticate(base + '/alice')));
  expect(await load(own)).toBeNull();
  expect((await load(other)).provider.endpoint).toBe('http://other.example/server');
  openid.removeAssociation('shared-handle', other);
});

test('Nonce store is told which provider an OpenID 1.x assertion is from, in stateless mode', async () => {
  const original = openid.saveNonce;
  const seen = [];
  openid.saveNonce = (nonce, expiry, callback, from) => { seen.push(from); callback(null, true); };
  try {
    expect((await verify(respond(await authenticate(base + '/alice')))).result.authenticated).toBe(true);
  }
  finally {
    openid.saveNonce = original;
  }
  expect(seen).toEqual([base + '/server']);
});

test('Response with invalidate_handle is verified with the provider even when associations are used', async () => {
  const response = respond(await authenticate(base + '/alice'), { 'openid.invalidate_handle': 'old-handle' });
  const { result } = await new Promise(resolve => openid.verifyAssertion(
    response['openid.return_to'] + '&' + new URLSearchParams(response).toString(), returnTo,
    (error, result) => resolve({ error, result }), false));
  expect(result).toEqual({ authenticated: true, claimedIdentifier: base + '/alice' });
  expect(checks.length).toBe(1);
});

test('Default discovery cache forgets its oldest entries', async () => {
  const save = (key) => new Promise(resolve => openid.saveDiscoveredInformation(key, { endpoint: key }, resolve));
  const load = (key) => new Promise(resolve => openid.loadDiscoveredInformation(key, (error, provider) => resolve(provider)));
  await save('http://first.example/');
  for (let i = 0; i < 1000; i++) {
    await save('http://filler.example/' + i);
  }
  expect(await load('http://first.example/')).toBeNull();
  expect(await load('http://filler.example/999')).toEqual({ endpoint: 'http://filler.example/999' });
});
