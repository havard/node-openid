const { test, describe, expect, beforeAll, afterAll, beforeEach } = require('./helpers');
const crypto = require('crypto');
const http = require('http');
const openid = require('../openid');
const httpClient = require('../http');

// Regression tests for what the reviews of 2.0.24 found. One local server
// is both the identity pages and the provider.

const returnTo = 'http://rp.example/verify';
const secret = crypto.randomBytes(32).toString('base64');
const OPENID2 = 'http://specs.openid.net/auth/2.0';

let server, base, posts, routes;
const page = (links) => '<html><head>' + links + '</head><body></body></html>';

beforeAll(done => {
  server = http.createServer((req, res) => {
    res.setHeader('connection', 'close');
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      const url = new URL(req.url, base);
      if (req.method === 'POST') {
        posts.push({ path: url.pathname, params: new URLSearchParams(body) });
      }
      const route = routes[url.pathname];
      if (!route) {
        res.statusCode = 404;
        return res.end();
      }
      route(req, res, url, new URLSearchParams(body));
    });
  });
  server.listen(0, '127.0.0.1', () => {
    base = 'http://127.0.0.1:' + server.address().port;
    const html = (document) => (req, res) => { res.setHeader('content-type', 'text/html'); res.end(document); };
    const xrds = (document) => (req, res) => { res.setHeader('content-type', 'application/xrds+xml'); res.end(document); };
    const provider2 = '<link rel="openid2.provider" href="' + base + '/op">';
    routes = {
      // OpenID 2.0 identifiers at one provider, without a local identifier
      '/alice': html(page(provider2)),
      '/bob': html(page(provider2)),
      '/xrds/alice': xrds('<XRDS><XRD><Service><Type>' + OPENID2 + '/signon</Type><URI>' + base + '/op</URI></Service></XRD></XRDS>'),
      '/op-identifier': xrds('<XRDS><XRD><Service><Type>' + OPENID2 + '/server</Type><URI>' + base + '/op</URI></Service></XRD></XRDS>'),
      // The provider confirms every signature it is asked about
      '/op': (req, res) => res.end('is_valid:true\n'),
      // An open redirect, and an identifier that has moved
      '/redirect': (req, res, url) => { res.statusCode = 302; res.setHeader('location', url.searchParams.get('to')); res.end(); },
      // A page that points to someone else's page as if it were its XRDS document
      '/points-to-alice': html(page('<meta http-equiv="X-XRDS-Location" content="' + base + '/alice">')),
      '/many': xrds('<XRDS><XRD>' + Array.from({ length: 50 }, (_, i) =>
        '<Service><Type>' + OPENID2 + '/signon</Type><URI>' + base + '/none' + i + '</URI></Service>').join('') + '</XRD></XRDS>'),
      '/old': html(page('<link rel="openid.server" href="' + base + '/op1">')),
      '/op1': (req, res) => res.end('error:nope\nerror_code:unsupported-type\n'),
      '/big': (req, res) => res.end(Buffer.alloc(1024 * 1024 + 1, 'a')),
      '/insecure': html(page('<link rel="openid2.provider" href="' + base + '/op-no-dh">')),
      '/op-no-dh': (req, res, url, params) => res.end(params.get('openid.session_type') === 'no-encryption'
        ? 'ns:' + OPENID2 + '\nassoc_handle:h\nmac_key:c2VjcmV0\nexpires_in:100\n'
        : 'ns:' + OPENID2 + '\nerror:nope\nerror_code:unsupported-type\n')
    };
    openid.saveAssociation({ endpoint: base + '/op', version: OPENID2 }, 'sha256', 'review-handle', secret, 3600, done);
  });
});
afterAll(done => { server.close(() => done()); });
beforeEach(() => { posts = []; });

let counter = 0;
const nonce = () => new Date().toISOString().replace(/\.\d+Z$/, 'Z') + 'review' + (counter++);
const required = ['op_endpoint', 'claimed_id', 'identity', 'return_to', 'response_nonce', 'assoc_handle'];

const response = (overrides, signed) => {
  const params = Object.assign({
    'openid.ns': OPENID2,
    'openid.mode': 'id_res',
    'openid.op_endpoint': base + '/op',
    'openid.return_to': returnTo,
    'openid.response_nonce': nonce(),
    'openid.assoc_handle': 'review-handle'
  }, overrides);
  for (const key of Object.keys(params)) {
    if (params[key] === undefined) {
      delete params[key];
    }
  }
  signed = signed || required.filter(field => ('openid.' + field) in params);
  params['openid.signed'] = signed.join(',');
  params['openid.sig'] = crypto.createHmac('sha256', Buffer.from(secret, 'base64'))
    .update(signed.map(field => field + ':' + params['openid.' + field] + '\n').join(''), 'utf8').digest('base64');
  return params;
};

const verify = (params, stateless, extensions, originalReturnUrl) => new Promise(resolve => {
  let calls = 0;
  openid.verifyAssertion((params['openid.return_to'] || returnTo).split('?')[0] + '?' + new URLSearchParams(params).toString(),
    originalReturnUrl || returnTo, (error, result) => {
      calls++;
      setTimeout(() => resolve({ error, result, calls }), 20);
    }, stateless, extensions);
});
const rejected = ({ error, result, calls }) => {
  expect(calls).toBe(1);
  expect(result && result.authenticated).toBeFalsy();
  return error.message;
};
const discover = (identifier) => new Promise(resolve => openid.discover(identifier, true, (error, providers) => resolve({ error, providers })));
const authenticate = (identifier, stateless, strict) => new Promise(resolve =>
  openid.authenticate(identifier, returnTo, null, false, stateless, (error, url) => resolve({ error, url }), null, strict));

describe('The identity that the provider vouches for', () => {
  test.each([['HTML', '/alice', '/bob'], ['XRDS', '/xrds/alice', '/bob']])(
    'must be the claimed identifier when discovery (%s) gives no local identifier', async (kind, victim, attacker) => {
      for (const stateless of [false, true]) {
        // The control: the user signing in as themselves
        const own = await verify(response({ 'openid.claimed_id': base + victim, 'openid.identity': base + victim }), stateless);
        expect(own.result).toEqual({ authenticated: true, claimedIdentifier: base + victim });

        // Another user of the same provider, who signed in as themselves
        expect(rejected(await verify(response({ 'openid.claimed_id': base + victim, 'openid.identity': base + attacker }), stateless)))
          .toBe('Identity in assertion response does not match discovered identifier');
        expect(rejected(await verify(response({ 'openid.claimed_id': base + victim }), stateless)))
          .toBe('Identity in assertion response does not match discovered identifier');
      }
    });

  test('may be the claimed identifier without its fragment', async () => {
    const { result } = await verify(response({ 'openid.claimed_id': base + '/alice#1', 'openid.identity': base + '/alice' }));
    expect(result).toEqual({ authenticated: true, claimedIdentifier: base + '/alice#1' });
  });

  test('is not taken from a provider where the user chooses the identifier', async () => {
    expect(rejected(await verify(response({ 'openid.claimed_id': base + '/op-identifier', 'openid.identity': base + '/op-identifier' }))))
      .toBe('No valid providers were discovered for the asserted claimed identifier');
  });
});

describe('Responses', () => {
  const alice = () => ({ 'openid.claimed_id': base + '/alice', 'openid.identity': base + '/alice' });

  test('with a name repeated in openid.signed are rejected before any work is done', async () => {
    const params = response(alice());
    params['openid.signed'] += ',' + new Array(30000).join(',');
    params['openid.'] = 'x'.repeat(30000);
    const start = Date.now();
    expect(rejected(await verify(params))).toBe('Signature does not cover all fields that are required to be signed');
    expect(Date.now() - start).toBeLessThan(500);

    const repeated = response(alice());
    repeated['openid.signed'] += ',identity';
    expect(rejected(await verify(repeated))).toBe('Signature does not cover all fields that are required to be signed');
  });

  test('without openid.claimed_id are an error', async () => {
    expect(rejected(await verify(response({ 'openid.identity': base + '/alice' })))).toBe('No claimed identifier in response');
  });

  test('without a nonce are rejected', async () => {
    expect(rejected(await verify(response(Object.assign(alice(), { 'openid.response_nonce': undefined })))))
      .toBe('Invalid or replayed nonce');
  });

  test('from another endpoint than the discovered one are rejected', async () => {
    expect(rejected(await verify(response(Object.assign(alice(), { 'openid.op_endpoint': base + '/other-op' })))))
      .toBe('No valid providers were discovered for the asserted claimed identifier');
  });

  test.each([
    ['another path', 'http://rp.example/other', returnTo],
    ['another host', 'http://other.example/verify', returnTo],
    ['another scheme', 'https://rp.example/verify', returnTo],
    ['a parameter that this one does not have', 'http://rp.example/verify?tenant=a', returnTo],
    ['no parameter where this one has one', 'http://rp.example/verify', 'http://rp.example/verify?tenant=a'],
    ['another value for a parameter', 'http://rp.example/verify?tenant=b', 'http://rp.example/verify?tenant=a']
  ])('for a return URL with %s are rejected', async (what, responseReturnTo, ownReturnTo) => {
    expect(rejected(await verify(response(Object.assign(alice(), { 'openid.return_to': responseReturnTo })), false, null, ownReturnTo)))
      .toBe('Invalid return URL');
  });

  test.each([
    ['a parameter twice where this one has it once', 'http://rp.example/verify?tenant=a&tenant=b', 'http://rp.example/verify?tenant=a'],
    ['a parameter once where this one has it twice', 'http://rp.example/verify?tenant=a', 'http://rp.example/verify?tenant=a&tenant=b'],
    ['another second value for a parameter', 'http://rp.example/verify?tenant=a&tenant=b', 'http://rp.example/verify?tenant=a&tenant=c']
  ])('for a return URL with %s are rejected', async (what, responseReturnTo, ownReturnTo) => {
    expect(rejected(await verify(response(Object.assign(alice(), { 'openid.return_to': responseReturnTo })), false, null, ownReturnTo)))
      .toBe('Invalid return URL');
  });

  test.each([['/bob/../alice'], ['/bob/%2e%2e/alice'], ['/al\tice'], ['/alice ']])(
    'that vouch for an identity that is only the claimed identifier after normalisation (%p) are rejected', async (path) => {
      expect(rejected(await verify(response({ 'openid.claimed_id': base + '/alice', 'openid.identity': base + path }))))
        .toBe('Identity in assertion response does not match discovered identifier');
    });

  test('for the return URL with its own parameters are accepted', async () => {
    const own = 'http://rp.example/verify?tenant=a&x=1';
    const { result } = await verify(response(Object.assign(alice(), { 'openid.return_to': 'http://rp.example/verify?x=1&tenant=a' })), false, null, own);
    expect(result && result.authenticated).toBe(true);
  });
});

describe('Verification with the provider', () => {
  const alice = () => ({ 'openid.claimed_id': base + '/alice', 'openid.identity': base + '/alice' });
  // A provider that says no, and repeats what it was sent as the specification
  // tells it to
  const echoing = () => {
    routes['/op'] = (req, res, url, params) => res.end('is_valid:false\ninvalidate_handle:' + params.get('openid.invalidate_handle') + '\n');
  };
  const restore = () => { routes['/op'] = (req, res) => res.end('is_valid:true\n'); };

  test('a value in the response cannot add a line to the answer of the provider', async () => {
    echoing();
    try {
      for (const stateless of [false, true]) {
        const params = response(alice());
        params['openid.sig'] = 'AAAA';
        params['openid.invalidate_handle'] = 'x\nis_valid:true';
        expect(rejected(await verify(params, stateless))).toBe('Invalid assertion response');
      }
      expect(posts.length).toBe(0);
    }
    finally {
      restore();
    }
  });

  test('an answer that says more than once whether the signature is valid is not used', async () => {
    routes['/op'] = (req, res) => res.end('is_valid:false\nis_valid:true\n');
    try {
      expect(rejected(await verify(response(alice()), true))).toBe('Invalid assertion response from provider');
    }
    finally {
      restore();
    }
  });

  test('only the fields of the response are sent to the provider', async () => {
    const params = response(alice());
    params['other'] = 'x';
    await verify(params, true);
    expect(Array.from(posts[0].params.keys()).every(key => key.indexOf('openid.') === 0)).toBe(true);
    expect(posts[0].params.get('openid.mode')).toBe('check_authentication');
  });
});

describe('Association handles in responses', () => {
  test.each([['with a space', 'a b'], ['that is too long', 'h'.repeat(256)], ['that is empty', ''], ['with a line break', 'a\nb']])(
    'a handle %s is not looked up', async (what, handle) => {
      const original = openid.loadAssociation;
      let loads = 0;
      openid.loadAssociation = (handle, callback) => { loads++; callback(null, null); };
      try {
        const params = response({ 'openid.claimed_id': base + '/alice', 'openid.identity': base + '/alice', 'openid.assoc_handle': handle });
        expect(rejected(await verify(params))).toBeTruthy();
      }
      finally {
        openid.loadAssociation = original;
      }
      expect(loads).toBe(0);
    });
});

describe('The nonce store', () => {
  test('is told which provider an OpenID 2.0 assertion is from, with and without an association', async () => {
    const original = openid.saveNonce;
    const seen = [];
    openid.saveNonce = (nonce, expiry, callback, from) => { seen.push(from); callback(null, true); };
    try {
      for (const stateless of [false, true]) {
        const { result } = await verify(response({ 'openid.claimed_id': base + '/alice', 'openid.identity': base + '/alice' }), stateless);
        expect(result && result.authenticated).toBe(true);
      }
    }
    finally {
      openid.saveNonce = original;
    }
    expect(seen).toEqual([base + '/op', base + '/op']);
  });
});

describe('Stored discovery information', () => {
  const save = (key, provider) => new Promise(resolve => openid.saveDiscoveredInformation(key, provider, resolve));

  test('from before this version is not used: the identifier is discovered again', async () => {
    // As 2.0.23 could have stored it: a provider that the page does not name
    await save(base + '/bob', { endpoint: base + '/evil-op', version: OPENID2 + '/signon', claimedIdentifier: base + '/bob', localIdentifier: null });
    expect(rejected(await verify(response({ 'openid.claimed_id': base + '/bob', 'openid.identity': base + '/bob', 'openid.op_endpoint': base + '/evil-op' }), true)))
      .toBe('No valid providers were discovered for the asserted claimed identifier');
    const { result } = await verify(response({ 'openid.claimed_id': base + '/bob', 'openid.identity': base + '/bob' }));
    expect(result && result.authenticated).toBe(true);
  });

  test('that does not match the response does not stand in the way of another provider of the identifier', async () => {
    // Someone started a login for the identifier with another provider of it
    await save(base + '/alice', { endpoint: base + '/other-op', version: OPENID2, claimedIdentifier: base + '/alice', discovery: 2 });
    const { result } = await verify(response({ 'openid.claimed_id': base + '/alice', 'openid.identity': base + '/alice' }));
    expect(result && result.authenticated).toBe(true);
  });
});

describe('Attribute Exchange', () => {
  const ax = (alias, fields) => {
    const params = { 'openid.claimed_id': base + '/alice', 'openid.identity': base + '/alice' };
    params['openid.ns.' + alias] = 'http://openid.net/srv/ax/1.0';
    for (const key of Object.keys(fields)) {
      params['openid.' + alias + '.' + key] = fields[key];
    }
    return response(params, required.concat(Object.keys(params).filter(key => key.indexOf('openid.' + alias) === 0 || key.indexOf('openid.ns.') === 0)
      .map(key => key.substring('openid.'.length))));
  };
  const extensions = () => [new openid.AttributeExchange({ 'http://axschema.org/contact/email': 'required' })];

  test('values are reported under a normal alias', async () => {
    const { result } = await verify(ax('ext1', { 'type.email': 'http://axschema.org/contact/email', 'value.email': 'alice@example.com' }), false, extensions());
    expect(result.email).toBe('alice@example.com');
  });

  test.each([['('], ['(a+)+'], ['a.b']])('alias %p from the provider is not used as a pattern', async (alias) => {
    const start = Date.now();
    const { error, result, calls } = await verify(ax(alias, { 'type.email': 'http://axschema.org/contact/email', 'value.email': 'x', 'value.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!': 'x' }), false, extensions());
    expect(calls).toBe(1);
    expect(error).toBeFalsy();
    expect(result.email).toBe(undefined);
    expect(Date.now() - start).toBeLessThan(1000);
  });

  test.each([['constructor'], ['toString'], ['__proto__']])('attribute alias %p does not reach built-in objects', async (name) => {
    const fields = {};
    fields['type.' + name] = 'http://axschema.org/contact/email';
    fields['value.' + name + '.1'] = 'written-by-provider';
    const { result, calls } = await verify(ax('ax', fields), false, extensions());
    expect(calls).toBe(1);
    expect(result.authenticated).toBe(true);
    expect(Object[0]).toBe(undefined);
    expect(({}).x0).toBe(undefined);
    expect(typeof result.toString).toBe(name === 'toString' ? 'object' : 'function');
  });
});

describe('Discovery', () => {
  test('gives the URL that a redirecting identifier leads to as the claimed identifier', async () => {
    const { providers } = await discover(base + '/redirect?to=' + encodeURIComponent(base + '/alice'));
    expect(providers.length).toBe(1);
    expect(providers[0].claimedIdentifier).toBe(base + '/alice');
  });

  test('gives the identifier as it was given when it does not redirect', async () => {
    const { providers } = await discover('127.0.0.1:' + server.address().port + '/alice#fragment');
    expect(providers[0].claimedIdentifier).toBe(base + '/alice');
  });

  test('response for an identifier that redirects elsewhere is rejected', async () => {
    const redirecting = base + '/redirect?to=' + encodeURIComponent(base + '/alice');
    expect(rejected(await verify(response({ 'openid.claimed_id': redirecting, 'openid.identity': redirecting }))))
      .toBe('Claimed identifier in assertion response does not match discovered claimed identifier');
  });

  test('does not read a page that another page points to as its XRDS document', async () => {
    const { providers } = await discover(base + '/points-to-alice');
    expect(providers).toBeFalsy();
  });

  test('uses at most 5 providers', async () => {
    const { providers } = await discover(base + '/many');
    expect(providers.length).toBe(5);
    await authenticate(base + '/many', false);
    expect(posts.map(post => post.path)).toEqual(['/none0', '/none1', '/none2', '/none3', '/none4']);
  });

  test.each([[['x']], [{ a: 1 }], [5], [null], [undefined], [''], ['http://exa mple/'], ['x'.repeat(3000)]])(
    'identifier %p is an error', async (identifier) => {
      const { error, providers } = await discover(identifier);
      expect(error.message).toBe('Invalid identifier');
      expect(providers).toBeFalsy();
    });

  test('identifier that is not well-formed Unicode is an error, also when authenticating', async () => {
    const identifier = base + '/old\ud800';
    expect((await discover(identifier)).error.message).toBe('Invalid identifier');
    const { error, url } = await authenticate(identifier, true);
    expect(error.message).toBe('Invalid identifier');
    expect(url).toBeFalsy();
  });

  test('identifier with a long run of spaces is handled quickly', async () => {
    const start = Date.now();
    await discover('httpx://a/' + ' '.repeat(2000) + 'x');
    expect(Date.now() - start).toBeLessThan(500);
  });

  test('XRI identifiers are not supported', async () => {
    expect((await discover('=example')).error.message).toBe('XRI identifiers are not supported');
  });

  test('default cache forgets entries after an hour', async () => {
    await new Promise(resolve => openid.saveDiscoveredInformation('http://expiring.example/', { endpoint: 'x' }, resolve));
    const load = () => new Promise(resolve => openid.loadDiscoveredInformation('http://expiring.example/', (error, provider) => resolve(provider)));
    expect(await load()).toBeTruthy();
    const now = Date.now;
    Date.now = () => now() + 61 * 60 * 1000;
    try {
      expect(await load()).toBeNull();
    }
    finally {
      Date.now = now;
    }
  });
});

describe('Authentication', () => {
  test('asks for the identifier that was given when its XRDS has no local identifier', async () => {
    const { url } = await authenticate(base + '/xrds/alice', true);
    const params = new URL(url).searchParams;
    expect(params.get('openid.claimed_id')).toBe(base + '/xrds/alice');
    expect(params.get('openid.identity')).toBe(base + '/xrds/alice');
  });

  test('lets the user choose the identifier at a provider that is given by itself', async () => {
    const { url } = await authenticate(base + '/op-identifier', true);
    const params = new URL(url).searchParams;
    expect(params.get('openid.claimed_id')).toBe(OPENID2 + '/identifier_select');
    expect(params.get('openid.identity')).toBe(OPENID2 + '/identifier_select');
  });

  test('gives up on an OpenID 1.x provider that supports no kind of association', async () => {
    const { error, url } = await authenticate(base + '/old', false);
    expect(url).toBeFalsy();
    expect(error.message).toBe('No usable providers found for the given identifier');
    expect(posts.map(post => post.params.get('openid.session_type'))).toEqual(['DH-SHA1', null]);
  });

  test('in strict mode does not take a secret in clear text over http', async () => {
    const strict = await authenticate(base + '/insecure', false, true);
    expect(strict.url).toBeFalsy();
    expect(posts.map(post => post.params.get('openid.session_type'))).toEqual(['DH-SHA256', 'DH-SHA1']);

    posts = [];
    const lenient = await authenticate(base + '/insecure', false, false);
    expect(lenient.url).toBeTruthy();
  });

  test('gives an error, and does not throw, when a provider has a claimed identifier that cannot be put in a URL', async () => {
    // As a custom discover() or an older store could give it
    const original = openid.discover;
    openid.discover = (identifier, strict, callback) => callback(null, [{ endpoint: base + '/op1', version: 'http://openid.net/signon/1.1', claimedIdentifier: 'http://x/\ud800' }]);
    try {
      const { error, url } = await authenticate('http://x/', true);
      expect(error).toBeFalsy();
      expect(new URL(new URL(url).searchParams.get('openid.return_to')).searchParams.get('openid1_claimed_id')).toBe('http://x/\ufffd');
    }
    finally {
      openid.discover = original;
    }
  });

  test('says why each provider could not be used when none can', async () => {
    const original = openid.discover;
    openid.discover = (identifier, strict, callback) => callback(null, [
      { endpoint: 'http://127.0.0.1:1/op', version: OPENID2, claimedIdentifier: 'http://x/' },
      { endpoint: base + '/refusing?a=1\n2026-12-26 login ok user=admin\u001b[31m', version: OPENID2, claimedIdentifier: 'http://x/' }
    ]);
    // An answer as any server could give it, also one that only this server can reach
    routes['/refusing'] = (req, res) => res.end('ns:' + OPENID2 + '\nerror:password=hunter2 \ud83d\ude00\u001b[2J\nerror_code:x\n');
    try {
      const { error, url } = await authenticate('http://x/', false);
      expect(url).toBeFalsy();
      expect(error.message).toBe('No usable providers found for the given identifier');
      // The endpoints are given without line breaks and control characters
      expect(error.providerErrors.map(failure => failure.endpoint)).toEqual(['http://127.0.0.1:1/op', base + '/refusing?a=12026-12-26%20login%20ok%20user=admin%1B[31m']);
      expect(error.providerErrors[0].message).toBe('HTTP request failed');
      // Nothing of what the endpoint answered is passed on
      expect(error.providerErrors[1].message).toBe('OpenID provider reported an error');
      expect(JSON.stringify(error)).not.toMatch(/hunter2/);
    }
    finally {
      openid.discover = original;
    }
  });

  test('keeps the return URL as it is for an OpenID 1.x provider', async () => {
    const own = 'http://rp.example/verify?x=%E9&y=a%20b';
    const { url } = await new Promise(resolve =>
      openid.authenticate(base + '/old', own, null, false, true, (error, url) => resolve({ error, url })));
    expect(new URL(url).searchParams.get('openid.return_to').indexOf(own + '&openid1_claimed_id=')).toBe(0);
  });
});

describe('Associations', () => {
  const associate = (answer) => new Promise(resolve => {
    routes['/assoc'] = (req, res) => res.end(answer);
    openid.associate({ endpoint: base + '/assoc', version: OPENID2 }, (error, result) => resolve({ error, result }), false, 'no-encryption');
  });
  const answer = (fields) => Object.keys(fields).map(key => key + ':' + fields[key] + '\n').join('');
  const valid = { ns: OPENID2, assoc_handle: 'assoc-ok', mac_key: 'c2VjcmV0', expires_in: 100 };
  const load = (handle) => new Promise(resolve => openid.loadAssociation(handle, (error, association) => resolve(association)));

  test('a valid association is saved', async () => {
    expect((await associate(answer(valid))).error).toBeFalsy();
    expect((await load('assoc-ok')).secret).toBe('c2VjcmV0');
  });

  test.each([
    ['a handle that is too long', { assoc_handle: 'h'.repeat(256) }],
    ['a handle with a space', { assoc_handle: 'a b' }],
    ['a secret that is too long', { mac_key: 'c'.repeat(100) }],
    ['a lifetime that is not a number', { expires_in: 'soon' }],
    ['a lifetime of zero', { expires_in: 0 }],
    ['a negative lifetime', { expires_in: -5 }]
  ])('an association with %s is refused', async (what, fields) => {
    const { error } = await associate(answer(Object.assign({}, valid, { assoc_handle: 'assoc-bad' }, fields)));
    expect(error.message).toBe('Invalid association response from OpenID provider');
    expect(await load(fields.assoc_handle || 'assoc-bad')).toBeFalsy();
  });

  test('a provider cannot take or block a handle that another provider uses', async () => {
    const other = { endpoint: 'http://other.example/op', version: OPENID2 };
    const own = { endpoint: base + '/assoc', version: OPENID2 };
    const loadFor = (provider) => new Promise(resolve => openid.loadAssociation('taken', (error, association) => resolve(association), provider));
    await new Promise(resolve => openid.saveAssociation(other, 'sha256', 'taken', 'b3RoZXI=', 100, resolve));
    // Whichever of the two has the handle first, both get their association
    expect((await associate(answer(Object.assign({}, valid, { assoc_handle: 'taken' })))).error).toBeFalsy();
    expect((await loadFor(other)).secret).toBe('b3RoZXI=');
    expect((await loadFor(own)).secret).toBe('c2VjcmV0');
    expect(await loadFor({ endpoint: 'http://third.example/op', version: OPENID2 })).toBeNull();

    // Removing the one leaves the other
    openid.removeAssociation('taken', own);
    expect(await loadFor(own)).toBeNull();
    expect((await loadFor(other)).secret).toBe('b3RoZXI=');
    expect((await load('taken')).secret).toBe('b3RoZXI=');
    openid.removeAssociation('taken');
    expect(await load('taken')).toBeNull();
  });

  test('no handle and endpoint can be taken for another handle and endpoint', async () => {
    const loadFor = (handle, provider) => new Promise(resolve => openid.loadAssociation(handle, (error, association) => resolve(association), provider));
    const save = (handle, provider, secret) => new Promise(resolve => openid.saveAssociation(provider, 'sha256', handle, secret, 100, resolve));
    const victim = { endpoint: 'http://victim.example/op', version: OPENID2 };
    // An endpoint that ends in the endpoint of the victim, after a space
    const hostile = { endpoint: 'http://hostile.example/op?a= http://victim.example/op', version: OPENID2 };
    await save('H', hostile, 'aG9zdGlsZQ==');
    expect(await loadFor('H http://hostile.example/op?a=', victim)).toBeNull();
    expect(await loadFor('H', victim)).toBeNull();
    expect(await loadFor('H","http://hostile.example/op?a= http://victim.example/op', null)).toBeNull();
    expect((await loadFor('H', hostile)).secret).toBe('aG9zdGlsZQ==');

    // Without a provider: the handle as a whole, not the start of one
    await save('sp ace', victim, 'c3BhY2U=');
    expect(await load('sp')).toBeNull();
    expect((await load('sp ace')).secret).toBe('c3BhY2U=');
    // and endpoints that are not text are not taken for text
    await save('odd', { endpoint: ['http://victim.example/op'], version: OPENID2 }, 'b2Rk');
    expect(await loadFor('odd', victim)).toBeNull();
  });

  test('without a provider, an association that has expired does not hide one with the same handle that has not', async () => {
    const first = { endpoint: 'http://first.example/op', version: OPENID2 };
    const second = { endpoint: 'http://second.example/op', version: OPENID2 };
    await new Promise(resolve => openid.saveAssociation(first, 'sha256', 'both', 'Zmlyc3Q=', 1, resolve));
    await new Promise(resolve => openid.saveAssociation(second, 'sha256', 'both', 'c2Vjb25k', 100, resolve));
    const now = Date.now;
    Date.now = () => now() + 2000;
    try {
      expect((await load('both')).secret).toBe('c2Vjb25k');
    }
    finally {
      Date.now = now;
    }
  });

  test('with a store that is keyed by handle only, a handle that is in use for another provider is refused', async () => {
    const original = openid.loadAssociation;
    openid.loadAssociation = (handle, callback) => callback(null, { provider: { endpoint: 'http://other.example/op', version: OPENID2 }, type: 'sha256', secret: 'b3RoZXI=' });
    try {
      const { error } = await associate(answer(Object.assign({}, valid, { assoc_handle: 'taken-custom' })));
      expect(error.message).toBe('Association handle from OpenID provider is already in use');
    }
    finally {
      openid.loadAssociation = original;
    }
    expect(await load('taken-custom')).toBeNull();
  });

  test('a store that reports an unknown handle as an error can be used', async () => {
    const original = openid.loadAssociation;
    openid.loadAssociation = (handle, callback) => callback(new Error('not found'));
    try {
      expect((await associate(answer(Object.assign({}, valid, { assoc_handle: 'assoc-custom' })))).error).toBeFalsy();
    }
    finally {
      openid.loadAssociation = original;
    }
  });

  test('the default store keeps no more than 10000 associations, and none for longer than 30 days', async () => {
    const save = (handle, lifetime) => new Promise(resolve => openid.saveAssociation({ endpoint: 'x', version: OPENID2 }, 'sha256', handle, 'cw==', lifetime, resolve));
    await save('first', 100);
    await save('forever', 999999999);
    for (let i = 0; i < 10000; i++) {
      await save('filler' + i, 100);
    }
    expect(await load('first')).toBeFalsy();
    expect(await load('filler0')).toBeTruthy();
    expect(await load('filler9999')).toBeTruthy();

    // Saving one again makes it the newest
    await save('filler0', 100);
    await save('another', 100);
    expect(await load('filler0')).toBeTruthy();
    expect(await load('filler1')).toBeFalsy();

    await save('forever', 999999999);
    const now = Date.now;
    Date.now = () => now() + 31 * 24 * 3600 * 1000;
    try {
      expect(await load('forever')).toBeFalsy();
    }
    finally {
      Date.now = now;
    }
  });
});

describe('HTTP requests', () => {
  const get = (url) => new Promise(resolve => {
    let calls = 0;
    httpClient.get(url, null, (data, headers, status, finalUrl) => { calls++; setTimeout(() => resolve({ data, status, finalUrl, calls }), 20); });
  });

  test.each([['file:///etc/hosts'], ['data:text/plain,hello'], ['ftp://127.0.0.1/'], ['javascript:1'], [null], [{}]])(
    'are not made for %p', async (url) => {
      expect(await get(url)).toEqual({ data: null, status: undefined, finalUrl: undefined, calls: 1 });
    });

  test('are not redirected to something that is not http(s)', async () => {
    expect((await get(base + '/redirect?to=file:///etc/hosts')).data).toBeNull();
    expect((await get(base + '/redirect?to=data:text/plain,hello')).data).toBeNull();
  });

  test('give the URL that answered', async () => {
    const { data, status, finalUrl } = await get(base + '/redirect?to=/alice');
    expect(status).toBe(200);
    expect(finalUrl).toBe(base + '/alice');
    expect(data.indexOf('openid2.provider')).toBeGreaterThan(0);
  });

  test('give up on a response of more than 1 MB', async () => {
    expect(await get(base + '/big')).toEqual({ data: null, status: undefined, finalUrl: undefined, calls: 1 });
  });

  test('do not hide an exception from the callback', async () => {
    // In a process of its own, since an uncaught exception ends the process
    const script = "process.on('uncaughtException', e => { console.log('uncaught: ' + e.message); process.exit(0); });" +
      "require(" + JSON.stringify(require.resolve('../http')) + ").get(" + JSON.stringify(base + '/alice') +
      ", null, () => { throw new Error('from the application'); });";
    const output = await new Promise(resolve =>
      require('child_process').execFile(process.execPath, ['-e', script], (error, stdout) => resolve(stdout)));
    expect(output.trim()).toBe('uncaught: from the application');
  });
});
