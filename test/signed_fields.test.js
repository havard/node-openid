const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('./helpers');
const crypto = require('crypto');
const openid = require('../openid');

const endpoint = 'http://op.example/server';
const returnTo = 'http://rp.example/verify';
const attacker = 'http://op.example/attacker';
const victim = 'http://op.example/victim';
const secret = crypto.randomBytes(32).toString('base64');
const provider = { endpoint: endpoint, version: 'http://specs.openid.net/auth/2.0/signon' };

openid.loadAssociation = (handle, callback) =>
  callback(null, handle === 'handle' ? { provider: provider, type: 'sha256', secret: secret } : null);
openid.loadDiscoveredInformation = (key, callback) =>
  callback(null, key === attacker || key === victim ? Object.assign({ claimedIdentifier: key, discovery: 2 }, provider) : null);

let counter = 0;
const assertion = (signed, overrides) => {
  const params = {
    'openid.ns': 'http://specs.openid.net/auth/2.0',
    'openid.mode': 'id_res',
    'openid.op_endpoint': endpoint,
    'openid.claimed_id': attacker,
    'openid.identity': attacker,
    'openid.return_to': returnTo,
    'openid.response_nonce': new Date().toISOString().replace(/\.\d+Z$/, 'Z') + (counter++),
    'openid.assoc_handle': 'handle',
    'openid.signed': signed.join(',')
  };
  const message = signed.map(field => field + ':' + params['openid.' + field] + '\n').join('');
  params['openid.sig'] = crypto.createHmac('sha256', Buffer.from(secret, 'base64')).update(message, 'utf8').digest('base64');
  Object.assign(params, overrides);
  return returnTo + '?' + new URLSearchParams(params).toString();
};

const verify = (url, stateless) => new Promise(resolve =>
  openid.verifyAssertion(url, returnTo, (error, result) => resolve({ error, result }), stateless));

const all = ['op_endpoint', 'claimed_id', 'identity', 'return_to', 'response_nonce', 'assoc_handle'];

test('Assertion with all required fields signed is accepted', async () => {
  const { error, result } = await verify(assertion(all));
  expect(error).toBeFalsy();
  expect(result).toEqual({ authenticated: true, claimedIdentifier: attacker });
});

test('Assertion with tampered signed identifier is rejected', async () => {
  const { error, result } = await verify(assertion(all, { 'openid.claimed_id': victim, 'openid.identity': victim }));
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Invalid signature');
});

test.each(all)('Assertion whose signature does not cover %s is rejected', async (field) => {
  const { error, result } = await verify(assertion(all.filter(f => f !== field)));
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Signature does not cover all fields that are required to be signed');
});

test('Unsigned identifiers cannot be swapped for another identifier', async () => {
  const signed = ['op_endpoint', 'return_to', 'response_nonce', 'assoc_handle'];
  const { error, result } = await verify(assertion(signed, { 'openid.claimed_id': victim, 'openid.identity': victim }));
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Signature does not cover all fields that are required to be signed');
});

test('Stateless verification also requires the identifiers to be signed', async () => {
  const signed = ['op_endpoint', 'return_to', 'response_nonce', 'assoc_handle'];
  const { error, result } = await verify(assertion(signed, { 'openid.claimed_id': victim, 'openid.identity': victim }), true);
  expect(result && result.authenticated).toBeFalsy();
  expect(error.message).toBe('Signature does not cover all fields that are required to be signed');
});
