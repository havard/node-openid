const { test, describe, expect, beforeAll, afterAll, beforeEach } = require('./helpers');
const http = require('http');
const zlib = require('zlib');
const openid = require('../openid');
const client = require('../http');
const markup = require('../lib/markup');
const xrds = require('../lib/xrds');

const OPENID2 = 'http://specs.openid.net/auth/2.0';

const tokens = (document, html) => {
  const events = [];
  markup.tokenize(document, {
    open: (name, attributes) => { events.push('<' + name + Object.keys(attributes).map(key => ' ' + key + '=' + attributes[key]).join('') + '>'); },
    close: name => { events.push('</' + name + '>'); },
    text: text => { if (text.trim()) { events.push(text.trim()); } }
  }, { html: html });
  return events;
};

describe('Tokenizer', () => {
  test('reads elements, attributes and text', () => {
    expect(tokens('<A B="1" c=\'2\' d=3 e><b/>x &amp; y</A>')).toEqual(['<a b=1 c=2 d=3 e=>', '<b>', '</b>', 'x & y', '</a>']);
  });

  test('does not read comments, declarations and instructions as markup', () => {
    expect(tokens('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "<b>">]><!-- <c> --><a>&e;</a>')).toEqual(['<a>', '&e;', '</a>']);
    expect(tokens('<a><![CDATA[<b>&amp;]]></a>')).toEqual(['<a>', '<b>&amp;', '</a>']);
  });

  test('the first of two attributes with the same name counts', () => {
    expect(tokens('<a b="1" b="2">')).toEqual(['<a b=1>']);
  });

  test('character references outside of the valid range are left as they are', () => {
    expect(tokens('<a>&#65;&#x42;&#0;&#xD800;&#x110000;&bogus;</a>')).toEqual(['<a>', 'AB&#0;&#xD800;&#x110000;&bogus;', '</a>']);
  });

  test.each([
    ['comment', '<a><!-- <b>'], ['CDATA section', '<a><![CDATA[ <b>'], ['quoted attribute', '<a><b c="<d>'],
    ['tag', '<a><b c'], ['end tag', '<a></b'], ['declaration', '<a><!DOCTYPE x [ <b>']
  ])('nothing is read after a %s that does not end', (what, document) => {
    expect(tokens(document + ' <x ')).toEqual(['<a>']);
  });

  test('in HTML, only the letters A to Z are lower-cased', () => {
    // U+0130 becomes two characters and U+212A becomes k in lower case
    expect(tokens('<title>\u0130\u0130\u0130</title><LIN\u212A rel="x">', true)).toEqual(['<title>', '\u0130\u0130\u0130', '</title>', '<lin\u212A rel=x>']);
  });

  test('in HTML, the content of a script ends where a browser ends it', () => {
    expect(tokens('<script>a = "</scriptx><b>";</SCRIPT ><c>', true)).toEqual(['<script>', 'a = "</scriptx><b>";', '</script>', '<c>']);
    expect(tokens('<script><!-- <script> </script> <b> --></script><c>', true)).toEqual(['<script>', '<!-- <script> </script> <b> -->', '</script>', '<c>']);
    expect(tokens('<script><!-- x --> </script><c>', true)).toEqual(['<script>', '<!-- x -->', '</script>', '<c>']);
    expect(tokens('<title>a </titlefoo> b</title><c>', true)).toEqual(['<title>', 'a </titlefoo> b', '</title>', '<c>']);
  });

  test('in HTML, comments end where a browser ends them', () => {
    expect(tokens('<!--><a><!---><b><!-- x --!><c><!-- y --><d>', true)).toEqual(['<a>', '<b>', '<c>', '<d>']);
  });

  test('a handler can stop the tokenizer', () => {
    const seen = [];
    markup.tokenize('<a><b><c>', { open: name => { seen.push(name); return name !== 'b'; }, close: () => { }, text: () => { } });
    expect(seen).toEqual(['a', 'b']);
  });

  test.each([['<!>'], ['<!DOCTYPE x>'], ['<!DOCTYPE ['], ['<'], ['</'], ['<a '], ['<!--'], ['<!-- -'], ['--'], ['<script>'], ['</script'], ['<![CDATA['], ['&'], ['<a b="'], ['<a b=c ']])(
    'takes time in proportion to the document for %p repeated', (unit) => {
      for (const html of [false, true]) {
        for (const prefix of ['', '<script><!--', '<!--', '<title>']) {
          const document = (prefix + unit.repeat(Math.ceil(1000000 / unit.length))).substring(0, 1000000);
          const start = Date.now();
          tokens(document, html);
          expect(Date.now() - start).toBeLessThan(1000);
        }
      }
    });
});

describe('XRDS reader', () => {
  const service = (type, uri, priority) => '<Service' + (priority === undefined ? '' : ' priority="' + priority + '"') + '><Type>' + type + '</Type><URI>' + uri + '</URI></Service>';

  test('gives the 20 services with the best priority', () => {
    const services = xrds.parse('<XRD>' + Array.from({ length: 30 }, (_, i) => service('t', 'http://a/' + i, 100 - i)).join('') + '</XRD>');
    expect(services.length).toBe(20);
    expect(services[0].uri).toBe('http://a/29');
  });

  test('uses the first URI of a service, and no value longer than 2048 characters', () => {
    expect(xrds.parse('<Service><Type>t</Type><URI>http://first/</URI><URI>http://second/</URI></Service>')[0].uri).toBe('http://first/');
    expect(xrds.parse(service('t', 'http://a/' + 'x'.repeat(2048)))).toEqual([]);
  });
});

describe('HTTP client', () => {
  let server, base, requests;
  beforeAll(done => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://x');
      let body = '';
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => {
        requests.push(req.method + ' ' + url.pathname + (body ? ' ' + body : ''));
        const status = Number(url.searchParams.get('status'));
        const to = url.searchParams.get('to');
        switch (url.pathname) {
          case '/redirect': res.writeHead(status || 302, { location: to }); return res.end();
          case '/hop': {
            const n = Number(url.searchParams.get('n'));
            res.writeHead(302, { location: n > 0 ? '/hop?n=' + (n - 1) : '/ok' });
            return res.end();
          }
          case '/gzip': res.writeHead(200, { 'content-encoding': 'gzip' }); return res.end(zlib.gzipSync('compressed'));
          case '/deflate': res.writeHead(200, { 'content-encoding': 'deflate' }); return res.end(zlib.deflateSync('compressed'));
          case '/bomb': res.writeHead(200, { 'content-encoding': 'gzip' }); return res.end(zlib.gzipSync(Buffer.alloc(20 * 1024 * 1024)));
          case '/brotli': res.writeHead(200, { 'content-encoding': 'br' }); return res.end(zlib.brotliCompressSync('compressed'));
          case '/cut': res.writeHead(200, { 'content-length': '100' }); res.write('partial'); return setTimeout(() => res.destroy(), 20);
          case '/bom': return res.end('\ufeffdocument');
          case '/chunks': {
            let sent = 0;
            const send = () => {
              for (let i = 0; i < 2000 && sent < 100000; i++, sent++) { res.write('a'); }
              return sent < 100000 ? setImmediate(send) : res.end();
            };
            return send();
          }
          default: return res.end(req.method + ' ' + body);
        }
      });
    });
    server.listen(0, '127.0.0.1', () => { base = 'http://127.0.0.1:' + server.address().port; done(); });
  });
  afterAll(done => { server.close(() => done()); });
  beforeEach(() => { requests = []; });

  const call = (method, url, data) => new Promise(resolve => {
    let calls = 0;
    client[method](url, data, (body, headers, status, finalUrl) => { calls++; setTimeout(() => resolve({ body, status, finalUrl, calls }), 30); });
  });
  const failed = { body: null, status: undefined, finalUrl: undefined, calls: 1 };

  test('follows 5 redirects and no more', async () => {
    expect((await call('get', base + '/hop?n=4')).body).toBe('GET ');
    expect(await call('get', base + '/hop?n=5')).toEqual(failed);
    expect(requests.length).toBe(6 + 6);
  });

  test('sends parameters in the query of a GET and in the body of a POST', async () => {
    await call('get', base + '/ok?a=1', { b: 'x y', c: undefined });
    expect((await call('post', base + '/ok', { 'openid.mode': 'a+b &c', none: null })).body).toBe('POST openid.mode=a%2Bb+%26c');
  });

  test.each([[301], [302], [303]])('does not follow a %s redirect of a POST', async (status) => {
    const result = await call('post', base + '/redirect?status=' + status + '&to=/ok', { a: 1 });
    expect(result.status).toBe(status);
    expect(requests).toEqual(['POST /redirect a=1']);
  });

  test.each([[307], [308]])('follows a %s redirect of a POST with its body', async (status) => {
    const result = await call('post', base + '/redirect?status=' + status + '&to=/ok', { a: 1 });
    expect(result.body).toBe('POST a=1');
    expect(result.finalUrl).toBe(base + '/ok');
  });

  test('reads gzip and deflate, and nothing else', async () => {
    expect((await call('get', base + '/gzip')).body).toBe('compressed');
    expect((await call('get', base + '/deflate')).body).toBe('compressed');
    expect(await call('get', base + '/brotli')).toEqual(failed);
  });

  test('gives up on a body that is more than 1 MB when decompressed', async () => {
    expect(await call('get', base + '/bomb')).toEqual(failed);
  });

  test('gives up on a body that is cut off', async () => {
    expect(await call('get', base + '/cut')).toEqual(failed);
  });

  test('removes a byte order mark', async () => {
    expect((await call('get', base + '/bom')).body).toBe('document');
  });

  test('reads a body that comes in many small pieces', async () => {
    expect((await call('get', base + '/chunks')).body.length).toBe(100000);
  });

  test('closes its connection', async () => {
    await call('get', base + '/ok');
    const open = await new Promise(resolve => server.getConnections((error, count) => resolve(count)));
    expect(open).toBe(0);
  });
});

describe('Discovery', () => {
  let server, base, requests, routes;
  const signon = (uri) => '<XRDS><XRD><Service><Type>' + OPENID2 + '/signon</Type><URI>' + uri + '</URI></Service></XRD></XRDS>';
  beforeAll(done => {
    server = http.createServer((req, res) => {
      res.setHeader('connection', 'close');
      const path = new URL(req.url, base).pathname;
      requests.push(path);
      const route = routes[path];
      if (!route) {
        res.statusCode = 404;
        return res.end('<html><head><link rel="openid2.provider" href="http://not-found.example/op"></head></html>');
      }
      for (const name of Object.keys(route.headers || {})) {
        res.setHeader(name, route.headers[name]);
      }
      res.statusCode = route.status || 200;
      res.end(route.body || '');
    });
    server.listen(0, '127.0.0.1', () => {
      base = 'http://127.0.0.1:' + server.address().port;
      const xrdsType = { 'content-type': 'application/xrds+xml' };
      routes = {
        '/header': { headers: { 'x-xrds-location': base + '/xrds' }, body: '<html><head></head></html>' },
        '/xrds': { headers: xrdsType, body: signon('http://op.example/from-xrds') },
        '/header-gone': { headers: { 'x-xrds-location': base + '/missing' }, body: '<html><head><link rel="openid2.provider" href="http://op.example/from-html"></head></html>' },
        '/xrds-and-header-gone': { headers: Object.assign({ 'x-xrds-location': base + '/missing' }, xrdsType), body: signon('http://op.example/from-itself') },
        '/nothing': { body: '<html><head></head></html>' },
        '/.well-known/host-meta': { body: 'Link: <' + base + '/site-xrds>; rel="describedby"\n' },
        '/site-xrds': { headers: xrdsType, body: '<XRDS><XRD><Service><Type>' + OPENID2 + '/server</Type><URI>http://op.example/site</URI></Service></XRD></XRDS>' },
        '/twice': { headers: xrdsType, body: '<XRDS><XRD>' + (signon('http://op.example/a').replace(/<\/?XRDS?>/g, '')).repeat(3) + '</XRD></XRDS>' },
        '/both': {
          headers: xrdsType, body: '<XRDS><XRD><Service><Type>' + OPENID2 + '/signon</Type><Type>' + OPENID2 + '/server</Type>' +
            '<URI>http://op.example/both</URI></Service></XRD></XRDS>'
        },
        '/body': { body: '<html><head><title>x</title></head><body><link rel="openid2.provider" href="http://evil.example/op"></body></html>' },
        '/div': { body: '<html><title>x</title><div><link rel="openid2.provider" href="http://evil.example/op"></div></html>' },
        '/redirect': { status: 302, headers: { location: '/header#fragment' } }
      };
      done();
    });
  });
  afterAll(done => { server.close(() => done()); });
  beforeEach(() => { requests = []; });

  const discover = (path) => new Promise(resolve => openid.discover(base + path, true, (error, providers) => resolve(providers)));

  test('follows the X-XRDS-Location header', async () => {
    const providers = await discover('/header');
    expect(providers.map(provider => provider.endpoint)).toEqual(['http://op.example/from-xrds']);
    expect(providers[0].claimedIdentifier).toBe(base + '/header');
  });

  test('uses the document itself when the one that it points to cannot be had', async () => {
    expect((await discover('/header-gone'))[0].endpoint).toBe('http://op.example/from-html');
    expect((await discover('/xrds-and-header-gone'))[0].endpoint).toBe('http://op.example/from-itself');
  });

  test('does not use a document that is answered with an error status', async () => {
    routes['/.well-known/host-meta'].status = 404;
    try {
      expect(await discover('/missing')).toBeNull();
    }
    finally {
      delete routes['/.well-known/host-meta'].status;
    }
  });

  test('falls back to the host-meta document of the host of the identifier', async () => {
    const providers = await discover('/nothing');
    expect(requests).toEqual(['/nothing', '/.well-known/host-meta', '/site-xrds']);
    expect(providers.map(provider => provider.endpoint)).toEqual(['http://op.example/site']);
    // A provider for all of the host: the user chooses the identifier there
    expect(providers[0].claimedIdentifier).toBe(undefined);
  });

  test('gives a provider once', async () => {
    expect((await discover('/twice')).length).toBe(1);
  });

  test('gives a provider that is listed both for choosing an identifier and for this identifier as both, the first first', async () => {
    const providers = await discover('/both');
    expect(providers.map(provider => provider.claimedIdentifier)).toEqual([undefined, base + '/both']);
  });

  test('does not use links after the head, whether it was closed or not', async () => {
    // What is found instead is the provider of the host-meta document
    expect((await discover('/body')).map(provider => provider.endpoint)).toEqual(['http://op.example/site']);
    expect((await discover('/div')).map(provider => provider.endpoint)).toEqual(['http://op.example/site']);
  });

  test('gives the URL after a redirect, without its fragment, as the claimed identifier', async () => {
    expect((await discover('/redirect'))[0].claimedIdentifier).toBe(base + '/header');
  });

  test('gives the identifier as it was given when it leads to the same URL', async () => {
    const port = server.address().port;
    const given = 'HTTP://127.0.0.1:' + port + '/header';
    const providers = await new Promise(resolve => openid.discover(given, true, (error, providers) => resolve(providers)));
    expect(providers[0].claimedIdentifier).toBe(given);
  });

  test('authentication saves what was discovered under the claimed identifier', async () => {
    await new Promise(resolve => openid.authenticate(base + '/header', 'http://rp.example/verify', null, false, true, resolve));
    const saved = await new Promise(resolve => openid.loadDiscoveredInformation(base + '/header', (error, provider) => resolve(provider)));
    expect(saved.endpoint).toBe('http://op.example/from-xrds');
    expect(saved.claimedIdentifier).toBe(base + '/header');
  });
});
