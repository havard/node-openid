const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('./helpers');
const crypto = require('crypto');
const openid = require('../openid');

const endpoint = 'http://op.example/server';
const returnTo = 'http://rp.example/verify';
const identifier = 'http://op.example/user';
const secret = crypto.randomBytes(32).toString('base64');
const provider = { endpoint: endpoint, version: 'http://specs.openid.net/auth/2.0/signon', claimedIdentifier: identifier, discovery: 2 };
const signed = ['op_endpoint', 'claimed_id', 'identity', 'return_to', 'response_nonce', 'assoc_handle'];

const defaultSaveNonce = openid.saveNonce;
afterEach(() => { openid.saveNonce = defaultSaveNonce; });

beforeAll(done => {
  openid.saveDiscoveredInformation(identifier, provider, () =>
    openid.saveAssociation(provider, 'sha256', 'stores-handle', secret, 3600, done));
});

let counter = 0;
const newNonce = (ageInSeconds) =>
  new Date(Date.now() - (ageInSeconds || 0) * 1000).toISOString().replace(/\.\d+Z$/, 'Z') + 'stores' + (counter++);

const assertion = (nonce, overrides) => {
  const params = {
    'openid.ns': 'http://specs.openid.net/auth/2.0',
    'openid.mode': 'id_res',
    'openid.op_endpoint': endpoint,
    'openid.claimed_id': identifier,
    'openid.identity': identifier,
    'openid.return_to': returnTo,
    'openid.response_nonce': nonce,
    'openid.assoc_handle': 'stores-handle',
    'openid.signed': signed.join(',')
  };
  const message = signed.map(field => field + ':' + params['openid.' + field] + '\n').join('');
  params['openid.sig'] = crypto.createHmac('sha256', Buffer.from(secret, 'base64')).update(message, 'utf8').digest('base64');
  Object.assign(params, overrides);
  return returnTo + '?' + new URLSearchParams(params).toString();
};

const verify = (url) => new Promise(resolve =>
  openid.verifyAssertion(url, returnTo, (error, result) => resolve({ error, result })));

const load = (handle) => new Promise(resolve =>
  openid.loadAssociation(handle, (error, association) => resolve(association)));

test('Association that expires in 30 days is kept', async () => {
  await new Promise(resolve => openid.saveAssociation(provider, 'sha256', 'long', secret, 30 * 24 * 3600, resolve));
  await new Promise(resolve => setTimeout(resolve, 50));
  expect(await load('long')).toBeTruthy();
  openid.removeAssociation('long');
});

test('Association is removed when it expires', async () => {
  await new Promise(resolve => openid.saveAssociation(provider, 'sha256', 'short', secret, 0.05, resolve));
  expect(await load('short')).toBeTruthy();
  await new Promise(resolve => setTimeout(resolve, 150));
  expect(await load('short')).toBeFalsy();
});

test('Replayed assertion is rejected', async () => {
  const url = assertion(newNonce());
  expect((await verify(url)).result).toEqual({ authenticated: true, claimedIdentifier: identifier });
  const { error, result } = await verify(url);
  expect(result).toBeFalsy();
  expect(error.message).toBe('Invalid or replayed nonce');
});

test('Assertion with an old nonce is rejected', async () => {
  const { error, result } = await verify(assertion(newNonce(301)));
  expect(result).toBeFalsy();
  expect(error.message).toBe('Invalid or replayed nonce');
});

test('Assertion with an invalid signature does not use up the nonce', async () => {
  const nonce = newNonce();
  const forged = await verify(assertion(nonce, { 'openid.sig': 'AAAA' }));
  expect(forged.error.message).toBe('Invalid signature');
  expect((await verify(assertion(nonce))).result).toEqual({ authenticated: true, claimedIdentifier: identifier });
});

test('Custom nonce store is used', async () => {
  const saved = [];
  openid.saveNonce = (nonce, expiry, callback) => {
    saved.push({ nonce, expiry });
    callback(null, saved.length === 1);
  };

  const nonce = newNonce();
  expect((await verify(assertion(nonce))).result.authenticated).toBe(true);
  expect(saved[0].nonce).toBe(endpoint + ' ' + nonce);
  expect(saved[0].expiry).toBeGreaterThan(290);
  expect(saved[0].expiry).toBeLessThanOrEqual(300);

  const { error } = await verify(assertion(newNonce()));
  expect(error.message).toBe('Invalid or replayed nonce');
  expect(saved.length).toBe(2);
});

test('Error from nonce store rejects the assertion', async () => {
  openid.saveNonce = (nonce, expiry, callback) => callback(new Error('store is down'));
  const { error, result } = await verify(assertion(newNonce()));
  expect(result).toBeFalsy();
  expect(error.message).toBe('Invalid or replayed nonce');
});

test('Association with an expiry time that is not a number is removed', async () => {
  await new Promise(resolve => openid.saveAssociation(provider, 'sha256', 'nan', secret, NaN, resolve));
  await new Promise(resolve => setTimeout(resolve, 100));
  expect(await load('nan')).toBeFalsy();
});

test('Assertion cannot be replayed by removing openid.ns', async () => {
  const url = assertion(newNonce());
  expect((await verify(url)).result.authenticated).toBe(true);

  const replay = new URL(url);
  replay.searchParams.delete('openid.ns');
  const { error, result } = await verify(replay.toString());
  expect(result && result.authenticated).toBeFalsy();
  // Without openid.ns it is an OpenID 1.x response, which needs the nonce that
  // authentication puts in the return URL
  expect(error.message).toBe('Invalid or replayed nonce');
});

test('Assertion cannot be replayed by moving a signed field into the nonce', async () => {
  const nonce = newNonce();
  const params = {
    'openid.ns': 'http://specs.openid.net/auth/2.0',
    'openid.mode': 'id_res',
    'openid.op_endpoint': endpoint,
    'openid.claimed_id': identifier,
    'openid.identity': identifier,
    'openid.return_to': returnTo,
    'openid.assoc_handle': 'stores-handle',
    'openid.response_nonce': nonce,
    'openid.sreg.email': 'user@op.example',
    'openid.signed': 'op_endpoint,claimed_id,identity,return_to,assoc_handle,response_nonce,sreg.email'
  };
  const message = params['openid.signed'].split(',').map(field => field + ':' + params['openid.' + field] + '\n').join('');
  params['openid.sig'] = crypto.createHmac('sha256', Buffer.from(secret, 'base64')).update(message, 'utf8').digest('base64');
  const toUrl = (p) => returnTo + '?' + new URLSearchParams(p).toString();
  expect((await verify(toUrl(params))).result.authenticated).toBe(true);

  // Same signed message, but the nonce is now a different string
  const replay = Object.assign({}, params, {
    'openid.response_nonce': nonce + '\nsreg.email:user@op.example',
    'openid.signed': 'op_endpoint,claimed_id,identity,return_to,assoc_handle,response_nonce'
  });
  const { error, result } = await verify(toUrl(replay));
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Invalid or replayed nonce');
});

test('Signed value with a line break is rejected', async () => {
  const { error, result } = await verify(assertion(newNonce(), { 'openid.signed': signed.join(',') + ',sreg.email', 'openid.sreg.email': 'a\nb' }));
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Signature does not cover all fields that are required to be signed');
});

test('Default nonce store gives each provider a share, refuses a nonce when there is no room, and accepts again when nonces have expired', async () => {
  const save = (nonce, expiry, endpoint) => new Promise(resolve => openid.saveNonce(nonce, expiry, (error, saved) => resolve({ error, saved }), endpoint));
  // One provider can fill its share and no more
  for (let i = 0; i < 10000; i++) {
    await save('hostile ' + i, 300, 'http://hostile.example/op');
  }
  expect((await save('hostile one too many', 300, 'http://hostile.example/op')).error.message).toBe('Nonce store is full');
  // which leaves room for the others, also for callers that name no provider
  expect((await save('other 1', 300, 'http://other.example/op')).saved).toBe(true);
  expect((await save('unnamed 1', 300)).saved).toBe(true);
  // A replay is still a replay, whoever it is said to be from
  expect((await save('hostile 5', 300, 'http://other.example/op')).saved).toBe(false);

  // Many providers together can fill the store
  for (let p = 0; p < 9; p++) {
    for (let i = 0; i < 10000; i++) {
      await save('p' + p + ' ' + i, 300, 'http://p' + p + '.example/op');
    }
  }
  expect((await save('other 2', 300, 'http://other.example/op')).error.message).toBe('Nonce store is full');

  const now = Date.now;
  Date.now = () => now() + 301 * 1000;
  try {
    expect((await save('after expiry', 300, 'http://other.example/op')).saved).toBe(true);
    // The share of the provider is free again as well
    expect((await save('hostile again', 300, 'http://hostile.example/op')).saved).toBe(true);
  }
  finally {
    Date.now = now;
  }
});

test('Nonce store is told which provider the assertion is from, for OpenID 2.0 and 1.x', async () => {
  const original = openid.saveNonce;
  const seen = [];
  openid.saveNonce = (nonce, expiry, callback, from) => { seen.push(from); callback(null, true); };
  try {
    expect((await verify(assertion(newNonce()))).result.authenticated).toBe(true);
  }
  finally {
    openid.saveNonce = original;
  }
  expect(seen).toEqual([endpoint]);
});
