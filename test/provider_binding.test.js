const crypto = require('crypto');
const http = require('http');
const openid = require('../openid');

const returnTo = 'http://rp.example/verify';
const victim = 'http://legit.example/victim';
const attacker = 'http://evil.example/attacker';
const legitProvider = { endpoint: 'http://legit.example/server', version: 'http://openid.net/signon/1.1', claimedIdentifier: victim };
const evilProvider = { endpoint: 'http://evil.example/server', version: 'http://specs.openid.net/auth/2.0/signon' };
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
  const server = http.createServer((req, res) => { asked = true; res.end('is_valid:true\n'); });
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

  const assertionFor = (identity, handle) => {
    const params = {
      'openid.mode': 'id_res',
      'openid.identity': identity,
      'openid.return_to': returnTo,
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
      const provider = { endpoint: endpoint, version: version, claimedIdentifier: identifier };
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

  test('Assertion for another identity than the discovered one is rejected', async () => {
    const provider = { endpoint: endpoint, version: version, claimedIdentifier: 'http://shared.example/carol' };
    await save(done => openid.saveDiscoveredInformation('http://shared.example/carol-local', provider, done));
    await save(done => openid.saveAssociation(provider, 'sha256', 'carol-handle', sharedSecret, 3600, done));
    expect(rejected(await verify(assertionFor('http://shared.example/carol-local', 'carol-handle'))))
      .toBe('Identity in assertion response does not match discovered identifier');
  });
});

test('Stateless OpenID 1.x verification reports the claimed identifier, not the delegate', async () => {
  // The attacker's own identifier delegates to a "local identifier" at their
  // own provider that is spelled like the victim's identifier
  const server = http.createServer((req, res) => { res.setHeader('connection', 'close'); res.end('is_valid:true\n'); });
  await save(done => server.listen(0, '127.0.0.1', done));
  const provider = {
    endpoint: 'http://127.0.0.1:' + server.address().port + '/',
    version: 'http://openid.net/signon/1.1',
    claimedIdentifier: attacker,
    localIdentifier: 'http://other.example/victim'
  };
  await save(done => openid.saveDiscoveredInformation(provider.localIdentifier, provider, done));
  const { result } = await verify({
    'openid.mode': 'id_res',
    'openid.identity': provider.localIdentifier,
    'openid.return_to': returnTo,
    'openid.assoc_handle': 'x',
    'openid.signed': 'mode,identity,return_to,assoc_handle',
    'openid.sig': 'AAAA'
  }, true);
  expect(result).toEqual({ authenticated: true, claimedIdentifier: attacker });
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
  const { result } = await verify(sign(response(extra), signed), false,
    [new openid.AttributeExchange({ 'http://axschema.org/contact/email': 'required' }), new openid.PAPE({})]);
  expect(result.authenticated).toBe(true);
  expect(result.claimedIdentifier).toBe(attacker);
  expect(result.email).toBe('attacker@evil.example');
  expect(Object.getPrototypeOf(result)).toBe(Object.prototype);
});

test('XRDS from an ordinary URL cannot name another claimed identifier', async () => {
  // Only XRDS documents from the XRI resolver may say what the claimed
  // identifier is; this URL merely contains something that looks like it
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
