const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('./helpers');
const crypto = require('crypto');
const http = require('http');
const openid = require('../openid');

const returnTo = 'http://rp.example/verify';
const victim = 'http://legit.example/victim';
const attacker = 'http://evil.example/attacker';
const legitProvider = { endpoint: 'http://legit.example/server', version: 'http://openid.net/signon/1.1', claimedIdentifier: victim, discovery: 2 };
const evilProvider = { endpoint: 'http://evil.example/server', version: 'http://specs.openid.net/auth/2.0/signon', claimedIdentifier: attacker, discovery: 2 };
const secret = crypto.randomBytes(32).toString('base64');
const required = ['op_endpoint', 'claimed_id', 'identity', 'return_to', 'response_nonce', 'assoc_handle'];

const save = (f) => new Promise(resolve => f(resolve));
beforeAll(async () => {
  await save(done => openid.saveDiscoveredInformation(victim, legitProvider, done));
  await save(done => openid.saveDiscoveredInformation(attacker, evilProvider, done));
  // The attacker runs a provider of their own, so they know this secret
  await save(done => openid.saveAssociation(evilProvider, 'sha256', 'evil-handle', secret, 3600, done));
});

let counter = 0;
const response = (overrides) => Object.assign({
  'openid.ns': 'http://specs.openid.net/auth/2.0',
  'openid.mode': 'id_res',
  'openid.op_endpoint': evilProvider.endpoint,
  'openid.claimed_id': attacker,
  'openid.identity': attacker,
  'openid.return_to': returnTo,
  'openid.response_nonce': new Date().toISOString().replace(/\.\d+Z$/, 'Z') + 'binding' + (counter++),
  'openid.assoc_handle': 'evil-handle'
}, overrides);

const sign = (params, signed) => {
  params['openid.signed'] = signed.join(',');
  const message = signed.map(field => field + ':' + params['openid.' + field] + '\n').join('');
  params['openid.sig'] = crypto.createHmac('sha256', Buffer.from(secret, 'base64')).update(message, 'utf8').digest('base64');
  return params;
};

const verify = (params, stateless, extensions) => new Promise(resolve =>
  openid.verifyAssertion(returnTo + '?' + new URLSearchParams(params).toString(), returnTo,
    (error, result) => resolve({ error, result }), stateless, extensions));

const returnToFor = (claimedIdentifier) => returnTo + '?openid1_claimed_id=' + encodeURIComponent(claimedIdentifier) +
  '&openid1_nonce=' + new Date().toISOString().replace(/\.\d+Z$/, 'Z') + 'binding' + (counter++);

const rejected = ({ error, result }) => {
  expect(result && result.authenticated).toBeFalsy();
  return error.message;
};

test('Genuine assertion from the attacker for their own identifier is accepted', async () => {
  const { result } = await verify(sign(response(), required));
  expect(result).toEqual({ authenticated: true, claimedIdentifier: attacker });
});

test.each(['http://openid.net/signon/1.1', 'http://openid.net/signon/1.0', 'h', '', undefined])(
  'Association with another provider cannot sign for the victim (openid.ns = %p)', async (ns) => {
    const params = response({ 'openid.claimed_id': victim, 'openid.identity': victim });
    if (ns === undefined) {
      delete params['openid.ns'];
    }
    else {
      params['openid.ns'] = ns;
    }
    rejected(await verify(sign(params, required)));
  });

test('Stateless verification asks the discovered provider, not the endpoint in the response', async () => {
  let asked = false;
  const server = http.createServer((req, res) => { asked = true; res.setHeader('connection', 'close'); res.end('is_valid:true\n'); });
  await save(done => server.listen(0, '127.0.0.1', done));
  const params = response({
    'openid.ns': 'http://openid.net/signon/1.1',
    'openid.op_endpoint': 'http://127.0.0.1:' + server.address().port + '/',
    'openid.claimed_id': victim,
    'openid.identity': victim,
    'openid.signed': required.join(','),
    'openid.sig': 'AAAA'
  });
  rejected(await verify(params, true));
  expect(asked).toBe(false);
  await save(done => server.close(done));
});

test('Response with an unknown openid.ns is rejected', async () => {
  expect(rejected(await verify(sign(response({ 'openid.ns': 'http://specs.openid.net/auth/2.0/' }), required))))
    .toBe('Unsupported OpenID version in response');
});

test('Extension values that are not signed are ignored', async () => {
  const params = sign(response({ 'openid.sreg.nickname': 'signed-nick' }), required.concat(['sreg.nickname']));
  params['openid.sreg.email'] = 'admin@victim.example';
  const { result } = await verify(params, false, [new openid.SimpleRegistration({ email: true, nickname: true })]);
  expect(result).toEqual({ authenticated: true, claimedIdentifier: attacker, nickname: 'signed-nick' });
});

test.each(['constructor', '__proto__', 'toString'])('Association handle "%s" is not found', async (handle) => {
  const params = response({ 'openid.assoc_handle': handle, 'openid.signed': required.join(','), 'openid.sig': 'AAAA' });
  expect(rejected(await verify(params))).toBe('Invalid association handle');
});

test.each(['constructor', '__proto__'])('Claimed identifier "%s" is not found in the discovery cache', (key, done) => {
  openid.loadDiscoveredInformation(key, (error, provider) => {
    expect(error).toBeFalsy();
    expect(provider).toBeNull();
    done();
  });
});

describe('Two identifiers at one OpenID 1.1 endpoint', () => {
  const endpoint = 'http://shared.example/server';
  const alice = 'http://shared.example/alice';
  const bob = 'http://shared.example/bob';
  const version = 'http://openid.net/signon/1.1';
  const sharedSecret = crypto.randomBytes(32).toString('base64');

  // The return URL of an OpenID 1.x request says which identifier the login
  // was started for, and has a nonce
  const assertionFor = (identity, handle, startedFor) => {
    const params = {
      'openid.mode': 'id_res',
      'openid.identity': identity,
      'openid.return_to': returnToFor(startedFor || identity),
      'openid.assoc_handle': handle,
      'openid.signed': 'mode,identity,return_to,assoc_handle'
    };
    const message = params['openid.signed'].split(',').map(field => field + ':' + params['openid.' + field] + '\n').join('');
    params['openid.sig'] = crypto.createHmac('sha256', Buffer.from(sharedSecret, 'base64')).update(message, 'utf8').digest('base64');
    return params;
  };

  beforeAll(async () => {
    // A login was started for each identifier, so each has an association
    for (const [identifier, handle] of [[alice, 'alice-handle'], [bob, 'bob-handle']]) {
      const provider = { endpoint: endpoint, version: version, claimedIdentifier: identifier, discovery: 2 };
      await save(done => openid.saveDiscoveredInformation(identifier, provider, done));
      await save(done => openid.saveAssociation(provider, 'sha256', handle, sharedSecret, 3600, done));
    }
  });

  test('Assertion for an identifier is accepted for that identifier', async () => {
    const { result } = await verify(assertionFor(alice, 'alice-handle'));
    expect(result).toEqual({ authenticated: true, claimedIdentifier: alice });
  });

  test('Assertion made with the association of another login is for the asserted identifier', async () => {
    // Alice signs in at the provider, but has it use the association that
    // was made when a login for Bob was started
    const { result } = await verify(assertionFor(alice, 'bob-handle'));
    expect(result).toEqual({ authenticated: true, claimedIdentifier: alice });
  });

  test('Assertion for another identity than the one the login was started for is rejected', async () => {
    // Alice signs in at the provider as herself, in a login started for Bob
    expect(rejected(await verify(assertionFor(alice, 'bob-handle', bob))))
      .toBe('Identity in assertion response does not match discovered identifier');
    expect(rejected(await verify(assertionFor(alice, 'alice-handle', bob))))
      .toBe('Identity in assertion response does not match discovered identifier');
  });

  test('Assertion without the claimed identifier and nonce in the return URL is rejected', async () => {
    const params = assertionFor(alice, 'alice-handle');
    params['openid.return_to'] = returnTo;
    const message = params['openid.signed'].split(',').map(field => field + ':' + params['openid.' + field] + '\n').join('');
    params['openid.sig'] = crypto.createHmac('sha256', Buffer.from(sharedSecret, 'base64')).update(message, 'utf8').digest('base64');
    expect(rejected(await verify(params))).toBe('Invalid or replayed nonce');
  });

  test('Association of another provider cannot sign for an identifier', async () => {
    const other = { endpoint: 'http://other.example/server', version: version, claimedIdentifier: 'http://other.example/mallory', discovery: 2 };
    await save(done => openid.saveAssociation(other, 'sha256', 'other-handle', sharedSecret, 3600, done));
    // The default store does not find it for the provider of alice
    expect(rejected(await verify(assertionFor(alice, 'other-handle')))).toBe('Invalid association handle');
  });

  test('Association of another provider cannot sign for an identifier with a store that is keyed by handle only', async () => {
    const other = { endpoint: 'http://other.example/server', version: version, claimedIdentifier: 'http://other.example/mallory', discovery: 2 };
    const original = openid.loadAssociation;
    openid.loadAssociation = (handle, callback) => callback(null, { provider: other, type: 'sha256', secret: sharedSecret });
    try {
      expect(rejected(await verify(assertionFor(alice, 'custom-handle'))))
        .toBe('Association handle does not match the discovered provider');
    }
    finally {
      openid.loadAssociation = original;
    }
  });

  test('Information stored under an identifier that is about another identifier is not used', async () => {
    // As stores written by versions up to 2.0.23 can have: an entry keyed by
    // a local identifier, for another claimed identifier
    const carol = 'http://127.0.0.1:1/carol';
    const provider = { endpoint: endpoint, version: version, claimedIdentifier: 'http://shared.example/dave', discovery: 2 };
    await save(done => openid.saveDiscoveredInformation(carol, provider, done));
    await save(done => openid.saveAssociation(provider, 'sha256', 'dave-handle', sharedSecret, 3600, done));
    // Nothing is discovered for carol (the address refuses connections)
    expect(rejected(await verify(assertionFor(carol, 'dave-handle'))))
      .toBe('No OpenID provider was discovered for the asserted claimed identifier');
  });
});

test('Stateless OpenID 1.x verification reports the claimed identifier, not the delegate', async () => {
  // The attacker's own identifier delegates to a "local identifier" at their
  // own provider that is spelled like the victim's identifier
  const server = http.createServer((req, res) => { res.setHeader('connection', 'close'); res.end('is_valid:true\n'); });
  await save(done => server.listen(0, '127.0.0.1', done));
  const delegating = 'http://evil.example/delegating';
  const provider = {
    endpoint: 'http://127.0.0.1:' + server.address().port + '/',
    version: 'http://openid.net/signon/1.1',
    claimedIdentifier: delegating, discovery: 2,
    localIdentifier: 'http://other.example/victim'
  };
  await save(done => openid.saveDiscoveredInformation(delegating, provider, done));
  const { result } = await verify({
    'openid.mode': 'id_res',
    'openid.identity': provider.localIdentifier,
    'openid.return_to': returnToFor(delegating),
    'openid.assoc_handle': 'x',
    'openid.signed': 'mode,identity,return_to,assoc_handle',
    'openid.sig': 'AAAA'
  }, true);
  expect(result).toEqual({ authenticated: true, claimedIdentifier: delegating });
  await save(done => server.close(done));
});

test('Extension values cannot replace the authentication result', async () => {
  const extra = {
    'openid.ns.ax': 'http://openid.net/srv/ax/1.0',
    'openid.ax.type.claimedIdentifier': 'authenticated',
    'openid.ax.value.claimedIdentifier': victim,
    'openid.ax.type.email': 'http://axschema.org/contact/email',
    'openid.ax.value.email': 'attacker@evil.example',
    'openid.ns.pape': 'http://specs.openid.net/extensions/pape/1.0',
    'openid.pape.claimedIdentifier': victim,
    'openid.pape.authenticated': 'yes',
    'openid.pape.__proto__': 'x'
  };
  const signed = required.concat(Object.keys(extra).map(key => key.replace('openid.', '')));
  const { error, result } = await verify(sign(response(extra), signed), false,
    [new openid.AttributeExchange({ 'http://axschema.org/contact/email': 'required' }), new openid.PAPE({})]);
  expect(error).toBeFalsy();
  expect(result.authenticated).toBe(true);
  expect(result.claimedIdentifier).toBe(attacker);
  expect(result.email).toBe('attacker@evil.example');
  expect(Object.getPrototypeOf(result)).toBe(Object.prototype);
});

test('XRDS document cannot name another claimed identifier', async () => {
  // The URL contains what used to be taken for the XRI resolver, which was
  // allowed to say what the claimed identifier is
  const xrdsDocument = '<xrds:XRDS><XRD><Service><Type>http://specs.openid.net/auth/2.0/signon</Type>' +
    '<URI>http://evil.example/server</URI><LocalID>' + victim + '</LocalID></Service></XRD></xrds:XRDS>';
  const server = http.createServer((req, res) => {
    res.setHeader('connection', 'close');
    res.setHeader('content-type', 'application/xrds+xml');
    res.end(xrdsDocument);
  });
  await save(done => server.listen(0, '127.0.0.1', done));
  const identifier = 'http://127.0.0.1:' + server.address().port + '/id?http://xri.example/';
  const providers = await new Promise(resolve => openid.discover(identifier, false, (error, providers) => resolve(providers)));
  await save(done => server.close(done));
  expect(providers.length).toBe(1);
  expect(providers[0].endpoint).toBe('http://evil.example/server');
  expect(providers[0].claimedIdentifier).toBe(identifier);
});
