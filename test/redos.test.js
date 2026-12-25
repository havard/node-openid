const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('./helpers');
const http = require('http');
const openid = require('../openid');
const xrds = require('../lib/xrds');

// Each of these documents took seconds to minutes to parse before the
// parsing was made linear. They are far larger than what was needed then.
const n = 20000;
const inService = (x) => '<Service><Type>t</Type><URI>u</URI>' + x + '</Service>';
const xrdsDocuments = [
  ['<Service> without </Service>', '<Service>'.repeat(n)],
  ['<Service priority without >', '<Service priority="1" '.repeat(n)],
  ['<Type > without </Type>', '<Service>' + '<Type >'.repeat(n) + '</Service>'],
  ['<URI > without </URI>', '<Service><Type>t</Type>' + '<URI >'.repeat(n) + '</Service>'],
  ['<LocalID> without </LocalID>', inService('<LocalID>'.repeat(n))],
  ['<Delegate> without </Delegate>', inService('<Delegate>'.repeat(n))],
  ['<Delegate> with other end tags', inService('<a:Delegate>'.repeat(n) + '</b:Delegate>'.repeat(n))]
];

const htmlDocuments = [
  ['<meta http-equiv never closed', '<meta http-equiv="x-xrds-location" '.repeat(n)],
  ['<meta followed by whitespace', '<meta' + ' '.repeat(n * 10)],
  ['<link rel never closed', '<link rel="openid2.provider'.repeat(n)],
  ['<link rel closed without href', '<link rel="openid2.provider" '.repeat(n)]
];

test.each(xrdsDocuments)('XRDS with %s is parsed quickly', (name, document) => {
  const start = Date.now();
  xrds.parse(document);
  expect(Date.now() - start).toBeLessThan(1000);
});

describe('HTML discovery', () => {
  let server, body;
  beforeAll(done => {
    server = http.createServer((req, res) => {
      res.setHeader('content-type', 'text/html');
      res.setHeader('connection', 'close');
      res.end(body);
    });
    server.listen(0, '127.0.0.1', () => done());
  });
  afterAll(done => { server.close(() => done()); });

  test.each(htmlDocuments)('HTML with %s is parsed quickly', (name, document, done) => {
    body = document;
    const start = Date.now();
    openid.discover('http://127.0.0.1:' + server.address().port + '/id', false, () => {
      expect(Date.now() - start).toBeLessThan(2000);
      done();
    });
  });

  test('HTML discovery still finds provider and local identifier', done => {
    body = '<html><head>\n<link rel="openid2.provider openid.server" href="http://op.example/server">\n' +
      "<link href='http://op.example/me' rel='openid2.local_id'/>\n</head></html>";
    openid.discover('http://127.0.0.1:' + server.address().port + '/id', false, (error, providers) => {
      expect(error).toBeFalsy();
      expect(providers[0].endpoint).toBe('http://op.example/server');
      expect(providers[0].localIdentifier).toBe('http://op.example/me');
      done();
    });
  });
});

test('XRDS with LocalID and Delegate is parsed as before', () => {
  const services = xrds.parse('<XRD><Service priority="10"><Type>http://specs.openid.net/auth/2.0/signon</Type>' +
    '<URI>http://op.example/server</URI><LocalID>http://op.example/me</LocalID></Service>\n' +
    '<Service priority="20"><Type>http://openid.net/server/1.0</Type><URI append="none">http://op.example/old</URI>' +
    '<openid:Delegate>http://op.example/delegate</openid:Delegate></Service></XRD>');
  expect(services).toEqual([
    { priority: 10, type: 'http://specs.openid.net/auth/2.0/signon', uri: 'http://op.example/server', id: 'http://op.example/me' },
    { priority: 20, type: 'http://openid.net/server/1.0', uri: 'http://op.example/old', delegate: 'http://op.example/delegate' }
  ]);
});
