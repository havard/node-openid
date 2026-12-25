const crypto = require('crypto');
const openid = require('../openid');

const endpoint = 'http://op.example/server';
const returnTo = 'http://rp.example/verify';
const identifier = 'http://op.example/user';
const secret = crypto.randomBytes(32).toString('base64');
const provider = { endpoint: endpoint, version: 'http://specs.openid.net/auth/2.0/signon' };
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
