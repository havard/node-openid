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

const { test, describe, expect, beforeAll, afterAll, beforeEach, afterEach } = require('../helpers');
const openid = require('../../openid');

const relyingParty = new openid.RelyingParty(
  `http://localhost:12345/verify`, // Verification URL (yours)
  null, // Realm (optional, specifies realm for OpenID authentication)
  false, // Use stateless verification
  false, // Strict mode
  []); // List of extensions to enable and include

// A browser, as far as the provider needs one: it keeps cookies and follows
// redirects. Returns the body of the page it ends up at.
const browser = (origin) => {
  const cookies = new Map();
  const request = async (url, body) => {
    for (let redirects = 0; redirects < 10; redirects++) {
      const response = await fetch(new URL(url, origin), {
        method: body === undefined ? 'GET' : 'POST',
        body: body,
        redirect: 'manual',
        headers: Object.assign({ cookie: Array.from(cookies, ([name, value]) => name + '=' + value).join('; ') },
          body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' })
      });
      for (const cookie of response.headers.getSetCookie()) {
        const pair = cookie.split(';')[0];
        cookies.set(pair.substring(0, pair.indexOf('=')), pair.substring(pair.indexOf('=') + 1));
      }
      const location = response.headers.get('location');
      if (response.status < 300 || response.status >= 400 || !location) {
        return response.text();
      }
      url = new URL(location, new URL(url, origin)).toString();
      body = undefined;
    }
    throw new Error('Too many redirects');
  };
  return { get: url => request(url), post: (url, body) => request(url, body) };
};

const between = (str, before, after) => {
  const startIndex = str.indexOf(before);
  if (startIndex == -1) {
    return null;
  }
  const endIndex = str.indexOf(after, startIndex + before.length);
  if (endIndex == -1) {
    return null;
  }
  return str.substring(startIndex + before.length, endIndex);
};

test('Authenticate with https://www.peercraft.com/', async () => {
  const client = browser('https://www.peercraft.com');
  const authUrl = await new Promise((resolve, reject) =>
    relyingParty.authenticate('https://www.peercraft.com/', false, (error, url) => error ? reject(new Error(error.message)) : resolve(url)));

  let page = await client.get(authUrl);
  expect(page.indexOf('action="/login/"')).not.toBe(-1);
  page = await client.post('/login/', 'action=password&login=nodeopenidtest@gmail.com&password=' +
    Buffer.from('VGVoU2VjcmV0IQ==', 'base64').toString('utf-8'));

  const subscribeAction = between(page, 'action="/portals/settings', '"');
  if (subscribeAction) {
    page = await client.post(subscribeAction, 'action=update&goto=0&hash=' + between(page, 'name="hash" value="', '"'));
  }
  const assertionUrl = between(page, 'seconds, you may <a href="', '"');
  expect(assertionUrl).not.toBeNull();

  const { error, result } = await new Promise(resolve =>
    relyingParty.verifyAssertion(assertionUrl, (error, result) => resolve({ error, result })));
  expect(error).toBeFalsy();
  expect(result.authenticated).toBeTruthy();
}, 30000);
