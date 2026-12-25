/* OpenID for node.js
 *
 * http://ox.no/software/node-openid
 * http://github.com/havard/node-openid
 *
 * Copyright (C) 2010 by Håvard Stranden
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 */

const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('./helpers');
const openid = require('../openid');

test('Wrong URL in assertion is rejected using functions', done => {
  openid.verifyAssertion(
    'http://fu',
    'http://example.com/verify',
    (error, result) => {
      expect(result && result.authenticated).toBeFalsy();
      expect(error.message).toBe('Response is not an authentication response');
      done();
    });
});

test('Wrong URL in assertion is rejected using RelyingParty API', done => {
  const rp = new openid.RelyingParty(
    'http://example.com/verify',
    null,
    false,
    false,
    null);

  rp.verifyAssertion('http://fu?openid.mode=id_res', (error, result) => {
    expect(result).toBeFalsy();
    expect(error.message).toBe('Invalid return URL');
    done();
  });
});

test.each([[null], [undefined], [5], [{}], [{ method: 'PUT' }], [{ method: 'GET' }], [{ method: 'POST' }], [{ method: 'POST', headers: { 'content-type': 'text/plain' } }]])(
  'Something that is not a request (%p) gives an error', (request, done) => {
    openid.verifyAssertion(request, 'http://example.com/verify', (error, result) => {
      expect(result).toBeFalsy();
      expect(error.message).toBeTruthy();
      done();
    });
  });

const post = () => {
  const { PassThrough } = require('stream');
  const request = new PassThrough();
  request.method = 'POST';
  request.headers = { 'content-type': 'application/x-www-form-urlencoded' };
  return request;
};

test('POST request that is cut off before its end gives an error, once', done => {
  const request = post();
  let calls = 0;
  openid.verifyAssertion(request, 'http://example.com/verify', (error) => {
    calls++;
    expect(error.message).toBe('Invalid POST response from OpenID provider');
  });
  request.write('openid.mode=id_res&openid.re');
  request.destroy();
  setTimeout(() => { expect(calls).toBe(1); done(); }, 50);
});

test('POST request with a body that is too large gives an error, once', done => {
  const request = post();
  request.resume();
  let calls = 0;
  openid.verifyAssertion(request, 'http://example.com/verify', (error) => {
    calls++;
    expect(error.message).toBe('Invalid POST response from OpenID provider');
  });
  request.write('openid.mode=id_res&x=' + 'a'.repeat(40000));
  request.write('a'.repeat(40000));
  request.end();
  setTimeout(() => { expect(calls).toBe(1); done(); }, 50);
});

test('POST request whose body has already been read gives an error', done => {
  const request = post();
  request.resume();
  request.end('openid.mode=id_res');
  request.on('end', () => setImmediate(() => {
    openid.verifyAssertion(request, 'http://example.com/verify', (error, result) => {
      expect(result).toBeFalsy();
      expect(error.message).toBe('The body of the POST request has already been read');
      done();
    });
  }));
});
