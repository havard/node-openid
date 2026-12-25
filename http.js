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

const http = require('http');
const https = require('https');
const zlib = require('zlib');

// Discovery documents and provider responses are small. Bound what we accept
// from servers that the identifier (and so the user) chooses.
const TIMEOUT = 30000;
const MAX_RESPONSE_SIZE = 1024 * 1024;
const MAX_REDIRECTS = 5;

const parseUrl = (value, base) => {
    try {
        const parsed = new URL(value, base);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed : null;
    }
    catch (e) {
        return null;
    }
};

// Calls back exactly once with (data, headers, statusCode, finalUrl). The
// data is the response body as a string, whatever its content type, and
// finalUrl is the URL that answered, which differs from the one requested
// if there were redirects. If the request failed, data is null, headers is
// empty and statusCode and finalUrl are undefined.
//
// Only http(s) URLs are requested, also when redirected. The whole exchange,
// redirects included, must finish within the timeout, and the body must not
// be larger than the maximum size, compressed or not.
const request = (method, requestUrl, headers, body, redirects, callback) => {
    let finished = false;
    let current = null;
    const finish = (data, responseHeaders, statusCode, finalUrl) => {
        if (finished) {
            return;
        }
        finished = true;
        clearTimeout(timer);
        if (current) {
            current.destroy();
        }
        callback(data, responseHeaders, statusCode, finalUrl);
    };
    const fail = () => finish(null, {}, undefined, undefined);
    const timer = setTimeout(fail, TIMEOUT);

    const send = (target, redirectsLeft) => {
        const options = {
            // A connection of its own, which is closed afterwards
            agent: false,
            method: method,
            headers: Object.assign({ 'Accept-Encoding': 'gzip, deflate' }, headers)
        };
        if (body !== null) {
            options.headers['Content-Length'] = Buffer.byteLength(body);
        }

        let req;
        try {
            req = (target.protocol === 'https:' ? https : http).request(target, options);
        }
        catch (e) {
            return fail();
        }
        current = req;
        req.on('error', fail);
        req.on('response', response => {
            const status = response.statusCode;
            const location = response.headers.location;
            // A redirect that would turn a POST into a GET is not followed:
            // only 307 and 308 keep the method
            const follows = method === 'GET' ? [301, 302, 303, 307, 308] : [307, 308];
            if (follows.indexOf(status) !== -1 && typeof location === 'string') {
                response.resume();
                const next = parseUrl(location, target);
                if (!next || redirectsLeft <= 0) {
                    return fail();
                }
                req.destroy();
                return send(next, redirectsLeft - 1);
            }

            let stream = response;
            const encoding = String(response.headers['content-encoding'] || 'identity').toLowerCase();
            if (encoding === 'gzip' || encoding === 'x-gzip') {
                stream = response.pipe(zlib.createGunzip());
            }
            else if (encoding === 'deflate') {
                stream = response.pipe(zlib.createInflate());
            }
            else if (encoding !== 'identity') {
                return fail();
            }

            // The body is collected in one buffer that grows as needed: a
            // body that arrives in very many small pieces would otherwise
            // take far more memory than its size
            let body = Buffer.allocUnsafe(16 * 1024);
            let size = 0;
            response.on('error', fail);
            response.on('aborted', fail);
            stream.on('error', fail);
            stream.on('data', chunk => {
                if (size + chunk.length > MAX_RESPONSE_SIZE) {
                    return fail();
                }
                if (size + chunk.length > body.length) {
                    const larger = Buffer.allocUnsafe(Math.min(Math.max(body.length * 2, size + chunk.length), MAX_RESPONSE_SIZE));
                    body.copy(larger, 0, 0, size);
                    body = larger;
                }
                chunk.copy(body, size);
                size += chunk.length;
            });
            stream.on('end', () => {
                let text = body.toString('utf8', 0, size);
                if (text.charCodeAt(0) === 0xfeff) {
                    text = text.substring(1); // Byte order mark
                }
                finish(text, response.headers, status, target.toString());
            });
        });
        req.end(body === null ? undefined : body);
    };

    const target = typeof requestUrl === 'string' ? parseUrl(requestUrl) : null;
    if (!target) {
        return fail();
    }
    send(target, redirects);
};

const redirectLimit = (redirects) => typeof redirects === 'number' && redirects >= 0 ? Math.min(redirects, MAX_REDIRECTS) : MAX_REDIRECTS;

const encode = (params) => {
    const encoded = new URLSearchParams();
    for (const key of Object.keys(params || {})) {
        if (params[key] !== undefined && params[key] !== null) {
            encoded.append(key, params[key]);
        }
    }
    return encoded;
};

exports.get = (getUrl, params, callback, redirects) => {
    let target = getUrl;
    const parsed = params && typeof getUrl === 'string' ? parseUrl(getUrl) : null;
    if (parsed) {
        encode(params).forEach((value, key) => parsed.searchParams.append(key, value));
        target = parsed.toString();
    }
    request('GET', target, {
        'Accept': 'application/xrds+xml,text/html,text/plain,*/*;q=0.9'
    }, null, redirectLimit(redirects), callback);
};

exports.post = (postUrl, data, callback, redirects) => {
    request('POST', postUrl, {
        'Content-Type': 'application/x-www-form-urlencoded'
    }, encode(data).toString(), redirectLimit(redirects), callback);
};
