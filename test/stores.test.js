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
  expect(saved[0].expiry).toBeLessThanOrEqual(301);

  const { error } = await verify(assertion(newNonce()));
  expect(error.message).toBe('Invalid or replayed nonce');
  expect(saved.length).toBe(2);
});

test('Error from nonce store rejects the assertion', async () => {
  openid.saveNonce = (nonce, expiry, callback) => callback(new Error('store is down'));
  const { error, result } = await verify(assertion(newNonce()));
  expect(result).toBeFalsy();
  // Not reported as a replay, so that the two can be told apart
  expect(error.message).toBe('Nonce could not be saved');
});

test('Assertion cannot be replayed at the last millisecond at which its nonce is accepted', async () => {
  const now = Date.now;
  const made = Math.floor(now() / 1000) * 1000;
  const url = assertion(new Date(made).toISOString().replace(/\.\d+Z$/, 'Z') + 'lastms');
  try {
    Date.now = () => made + 10000;
    expect((await verify(url)).result.authenticated).toBe(true);
    for (const age of [299999, 300000, 300001]) {
      Date.now = () => made + age;
      const { error, result } = await verify(url);
      expect(result && result.authenticated).toBeFalsy();
      expect(error.message).toBe('Invalid or replayed nonce');
    }
  }
  finally {
    Date.now = now;
  }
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

test('Nonce store is told which provider an OpenID 2.0 assertion is from, with an association', async () => {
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

describe('Default nonce store', () => {
  const save = (nonce, expiry, endpoint) => new Promise(resolve => openid.saveNonce(nonce, expiry, (error, saved) => resolve({ error, saved }), endpoint));
  const fill = async (prefix, count, endpoint) => {
    let saved = 0;
    for (let i = 0; i < count; i++) {
      saved += (await save(prefix + ' ' + i, 300, endpoint)).saved ? 1 : 0;
    }
    return saved;
  };
  // Runs with a clock of its own, days ahead of that of the other tests, so
  // that what those have saved has expired here. What is saved here has not
  // expired for tests that run later: keep these tests last in the file.
  const now = Date.now;
  let offset = 10 * 24 * 60 * 60 * 1000;
  beforeEach(() => { offset += 24 * 60 * 60 * 1000; Date.now = () => now() + offset; });
  afterEach(() => { Date.now = now; });

  test('lets one host fill all but the reserve, which stays free for other hosts', async () => {
    // One provider alone has room for 100,000 nonces, at any of its URLs
    expect(await fill('busy', 60000, 'http://busy.example/op')).toBe(60000);
    expect(await fill('busy other url', 40000, 'http://busy.example/op?other')).toBe(40000);
    expect((await save('busy one too many', 300, 'https://BUSY.example:8443/third')).error.message).toBe('Nonce store is full');
    // A replay is a replay also then, whoever it is said to be from
    expect((await save('busy 5', 300, 'http://other.example/op')).saved).toBe(false);
    expect((await save('busy 5', 300)).saved).toBe(false);

    // Other hosts, and callers that name none, get 2000 each of the reserve
    expect(await fill('other', 2001, 'http://other.example/op')).toBe(2000);
    expect(await fill('unnamed', 2001)).toBe(2000);
    expect(await fill('not a url', 5, 'not a url')).toBe(0); // counts as unnamed

    // until that is full as well
    for (let host = 0; host < 8; host++) {
      expect(await fill('host' + host, 2000, 'http://host' + host + '.example/op')).toBe(2000);
    }
    expect((await save('late', 300, 'http://late.example/op')).error.message).toBe('Nonce store is full');
  });

  test('has room again when nonces have expired, also for a host that had filled its part', async () => {
    expect(await fill('busy', 100001, 'http://busy.example/op')).toBe(100000);
    offset += 301 * 1000;
    expect((await save('busy after expiry', 300, 'http://busy.example/op')).saved).toBe(true);
    // A nonce that has expired can be saved again, and is then counted once
    expect((await save('busy 5', 300, 'http://busy.example/op')).saved).toBe(true);
    expect(await fill('busy again', 100000, 'http://busy.example/op')).toBe(99998);
  });

  test('counts a nonce once when it is saved again after it has expired', async () => {
    expect(await fill('busy', 100000, 'http://busy.example/op')).toBe(100000);
    offset += 61 * 1000;
    await save('prune now', 300); // so that the store does not look for expired nonces during what follows
    // 2001 times the same nonce, each time after the last has expired: a
    // store that counted each would take the host to have 2000 and refuse
    for (let i = 0; i < 2001; i++) {
      expect((await save('short', 0.0001, 'http://again.example/op')).saved).toBe(true);
      offset += 0.2; // all within the second in which the store does not look again
    }
  });

  test('keeps a nonce that is saved with a lifetime that is not a positive number', async () => {
    for (const lifetime of [NaN, 'abc', undefined, null, {}, 0, -5, Infinity]) {
      const nonce = 'odd lifetime ' + String(lifetime);
      expect((await save(nonce, lifetime)).saved).toBe(true);
      expect((await save(nonce, lifetime)).saved).toBe(false);
      offset += 60 * 60 * 1000;
      expect((await save(nonce, 300)).saved).toBe(false);
      offset += 61 * 60 * 1000;
      expect((await save(nonce, 300)).saved).toBe(true);
    }
  });

  test('takes any value as a nonce and as an endpoint', async () => {
    for (const value of ['__proto__', 'constructor', '', 'x'.repeat(100000), '\ud800', 5, null, undefined, {}, ['a'], 'http://' + 'h'.repeat(60) + '.' + 'x'.repeat(60) + '.example/op']) {
      expect((await save(value, 300, value)).saved).toBe(true);
      expect((await save(value, 300, value)).saved).toBe(false);
    }
  });
});
