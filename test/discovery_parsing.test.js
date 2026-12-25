const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('./helpers');
const http = require('http');
const openid = require('../openid');
const xrds = require('../lib/xrds');

const service = (content, attributes) => '<xrds:XRDS xmlns:xrds="xri://$xrds" xmlns="xri://$xrd*($v*2.0)"><XRD>' +
  '<Service' + (attributes || '') + '>' + content + '</Service></XRD></xrds:XRDS>';

describe('XRDS documents', () => {
  test('Entities and CDATA are decoded, and surrounding white space is removed', () => {
    expect(xrds.parse(service('<Type> http://specs.openid.net/auth/2.0/signon </Type>' +
      '<URI>\n  http://op.example/server?a=1&amp;b=2\n</URI><LocalID><![CDATA[http://op.example/<me>]]></LocalID>')))
      .toEqual([{ priority: 0, type: 'http://specs.openid.net/auth/2.0/signon', uri: 'http://op.example/server?a=1&b=2', id: 'http://op.example/<me>' }]);
  });

  test('Comments and unknown elements are not read as services', () => {
    expect(xrds.parse('<XRD><!-- <Service><Type>t</Type><URI>http://evil.example/</URI></Service> -->' +
      '<Other><Type>t</Type><URI>http://evil.example/</URI></Other></XRD>')).toEqual([]);
  });

  test('Only direct children of a Service are read', () => {
    expect(xrds.parse(service('<Type>t</Type><Wrapper><URI>http://evil.example/</URI></Wrapper><URI>http://op.example/</URI>')))
      .toEqual([{ priority: 0, type: 't', uri: 'http://op.example/' }]);
  });

  test('Element names may have a namespace prefix', () => {
    expect(xrds.parse('<xrd:XRD><xrd:Service priority="5"><xrd:Type>http://openid.net/signon/1.1</xrd:Type>' +
      '<xrd:URI>http://op.example/</xrd:URI><openid:Delegate>http://op.example/me</openid:Delegate></xrd:Service></xrd:XRD>'))
      .toEqual([{ priority: 5, type: 'http://openid.net/signon/1.1', uri: 'http://op.example/', delegate: 'http://op.example/me' }]);
  });

  test('Every type of a service gets its delegate and identifier', () => {
    const services = xrds.parse(service('<Type>http://openid.net/signon/1.0</Type><Type>http://openid.net/signon/1.1</Type>' +
      '<Type match="null"/><URI>http://op.example/</URI><openid:Delegate>http://op.example/me</openid:Delegate>'));
    expect(services.map(s => s.type)).toEqual(['http://openid.net/signon/1.0', 'http://openid.net/signon/1.1']);
    expect(services.map(s => s.delegate)).toEqual(['http://op.example/me', 'http://op.example/me']);
  });

  test('Services are ordered by priority, and a priority that is not a number counts as 0', () => {
    const services = xrds.parse('<XRD><Service priority="20"><Type>a</Type><URI>http://a.example/</URI></Service>' +
      '<Service priority="x"><Type>b</Type><URI>http://b.example/</URI></Service>' +
      '<Service priority="10"><Type>c</Type><URI>http://c.example/</URI></Service></XRD>');
    expect(services.map(s => s.type)).toEqual(['b', 'c', 'a']);
  });

  test('A document that ends early gives the services before that', () => {
    const services = xrds.parse('<XRD><Service><Type>a</Type><URI>http://a.example/</URI></Service><Service><Type>b</Type><URI>http://b.exa');
    expect(services.map(s => s.type)).toEqual(['a']);
  });

  test('Entities declared in the document are not expanded', () => {
    const services = xrds.parse('<!DOCTYPE x [<!ENTITY e "http://evil.example/">]>' + service('<Type>t</Type><URI>&e;</URI>'));
    expect(services.map(s => s.uri)).toEqual(['&e;']);
  });

  test('Something that is not a string gives no services', () => {
    expect(xrds.parse(null)).toEqual([]);
    expect(xrds.parse({})).toEqual([]);
  });
});

describe('Discovery', () => {
  let server, body, type;
  beforeAll(done => {
    server = http.createServer((req, res) => {
      res.setHeader('content-type', type);
      res.setHeader('connection', 'close');
      res.end(body);
    });
    server.listen(0, '127.0.0.1', () => done());
  });
  afterAll(done => { server.close(() => done()); });

  const discover = (document, contentType) => new Promise(resolve => {
    body = document;
    type = contentType || 'text/html';
    openid.discover('http://127.0.0.1:' + server.address().port + '/id', true, (error, providers) => resolve(providers));
  });
  const page = (head, rest) => '<!DOCTYPE html><html><head><title>Me</title>' + head + '</head><body>' + (rest || '') + '</body></html>';
  const link = '<link rel="openid2.provider" href="http://evil.example/server">';

  test('Provider and local identifier are found in the head', async () => {
    const providers = await discover(page('<meta charset="utf-8"><LINK HREF=\'http://op.example/server?a=1&amp;b=2\' REL="openid.server openid2.provider">' +
      '<link rel=openid2.local_id href=http://op.example/me>'));
    expect(providers).toEqual([{
      version: 'http://specs.openid.net/auth/2.0/signon',
      endpoint: 'http://op.example/server?a=1&b=2',
      claimedIdentifier: 'http://127.0.0.1:' + server.address().port + '/id',
      localIdentifier: 'http://op.example/me',
      discovery: 2
    }]);
  });

  test('OpenID 1.1 provider and delegate are found', async () => {
    const providers = await discover(page('<link rel="openid.server" href="http://op.example/server"/><link rel="openid.delegate" href="http://op.example/me"/>'));
    expect(providers[0].version).toBe('http://openid.net/signon/1.1');
    expect(providers[0].endpoint).toBe('http://op.example/server');
    expect(providers[0].localIdentifier).toBe('http://op.example/me');
  });

  test.each([
    ['in the body', page('', '<p>A comment by someone else: ' + link + '</p>')],
    ['after the head has ended without an end tag', '<html><title>Me</title><p>Hello</p>' + link],
    ['after text', '<html><head>Hello ' + link + '</head></html>'],
    ['in a comment', page('<!-- ' + link + ' -->')],
    ['in a script', page('<script>var s = \'' + link + '\';</script>')],
    ['in a style sheet', page('<style>a::after { content: \'' + link + '\'; }</style>')],
    ['in the title', page('<title>' + link + '</title>')],
    ['with another rel that contains the name', page('<link rel="xopenid2.providerx" href="http://evil.example/server">')],
    ['without href', page('<link rel="openid2.provider">')],
    ['with a relative href', page('<link rel="openid2.provider" href="/server">')],
    ['with a javascript: href', page('<link rel="openid2.provider" href="javascript:alert(1)">')],
    ['with a data: href', page('<link rel="openid2.provider" href="data:text/plain,is_valid:true">')]
  ])('A provider link %s is not used', async (where, document) => {
    expect(await discover(document)).toBeFalsy();
  });

  test.each([
    ['after a script with an upper-case end tag', '<HTML><HEAD><SCRIPT>var a = "<p>";</SCRIPT><LINK REL="openid2.provider" HREF="http://op.example/server"></HEAD></HTML>'],
    ['after a script whose end tag has a space', page('<script>var a = 1;</script ><link rel="openid2.provider" href="http://op.example/server">')],
    ['in a page without html and head elements', '<!DOCTYPE html><title>Me</title><link rel="openid2.provider" href="http://op.example/server"><p>Hello'],
    ['after a meta element that closes itself', '<meta charset="utf-8" /><link rel="openid2.provider" href="http://op.example/server">'],
    ['after a noscript element in the head', page('<noscript><img src="http://tracker.example/pixel"></noscript><link rel="openid2.provider" href="http://op.example/server">')],
    ['with unquoted attributes and line breaks', page('<link\n  rel=openid2.provider\n  href=http://op.example/server\n>')]
  ])('A provider link %s is found', async (where, document) => {
    const providers = await discover(document);
    expect(providers[0].endpoint).toBe('http://op.example/server');
  });

  test.each([
    ['after a script that is closed in the body', '<html><head><script>var a = 1;</SCRIPT></head><body><script>x</script>' + link + '</body></html>'],
    ['after a no-break space', '<html><head>\u00a0' + link + '</head></html>'],
    ['after a no-break space written as an entity', '<html><head>&nbsp;' + link + '</head></html>'],
    ['in a tag that starts with a space', page('< link rel="openid2.provider" href="http://evil.example/server">')],
    ['inside a noscript element', page('<noscript>' + link + '</noscript>')],
    ['after the head was closed', '<html><head></head>' + link + '</html>']
  ])('A provider link %s is not used', async (where, document) => {
    expect(await discover(document)).toBeFalsy();
  });

  test('Markup in a style sheet does not end the head', async () => {
    const providers = await discover(page('<style>@property --x { syntax: "<length-percentage>"; }</style>' +
      '<link rel="openid2.provider" href="http://op.example/server">'));
    expect(providers[0].endpoint).toBe('http://op.example/server');
  });

  test('XRDS service with an endpoint that is not an http(s) URL is not used', async () => {
    const providers = await discover(service('<Type>http://specs.openid.net/auth/2.0/signon</Type><URI>javascript:alert(1)</URI>') , 'application/xrds+xml');
    expect(providers && providers.length).toBeFalsy();
  });

  // The most time-consuming inputs found for parsers, of the largest size
  // that a response may have
  test.each([
    ['<', 'text/html'], ['&#', 'text/html'], ['&', 'application/xrds+xml'], ['</', 'application/xrds+xml'],
    ['<Service>', 'application/xrds+xml'], ['<!--', 'text/html'], ['<a b="', 'application/xrds+xml'],
    ['<link rel="openid2.provider', 'text/html'], ['<meta http-equiv="x-xrds-location" ', 'text/html']
  ])('1 MB of %p as %s is handled quickly', async (unit, contentType) => {
    const document = unit.repeat(Math.floor(1000000 / unit.length));
    const start = Date.now();
    await discover(document, contentType);
    expect(Date.now() - start).toBeLessThan(1000);
  });
});
