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
