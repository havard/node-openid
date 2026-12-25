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

const axios = require('axios').default;

// Discovery documents and provider responses are small. Bound what we accept
// from servers that the identifier (and so the user) chooses.
const TIMEOUT = 30000;
const MAX_RESPONSE_SIZE = 1024 * 1024;

// Calls back exactly once with (data, headers, statusCode). The data is the
// response body as a string, whatever its content type. If the request
// failed, data is null and statusCode is undefined.
const request = (options, callback) => {
    // Only http(s): the HTTP client also understands other kinds of URLs,
    // such as data: URLs, which are of no use here
    if (typeof options.url !== 'string' || !/^https?:\/\//i.test(options.url)) {
        return callback(null, {}, undefined);
    }
    axios(Object.assign({
        maxRedirects: 5,
        timeout: TIMEOUT,
        maxContentLength: MAX_RESPONSE_SIZE,
        responseType: 'text',
        transformResponse: data => data,
        validateStatus: () => true
    }, options)).then(
        response => [typeof response.data === 'string' ? response.data : null, response.headers || {}, response.status],
        () => [null, {}, undefined]
    ).then(result => callback(result[0], result[1], result[2]))
        // An exception from the callback must not become an unhandled
        // rejection, which would end the process
        .catch(() => { });
};

exports.get = (getUrl, params, callback, redirects) => {
    request({
        method: 'GET',
        url: getUrl,
        maxRedirects: redirects || 5,
        params: params || undefined,
        headers: {
            'Accept': 'application/xrds+xml,text/html,text/plain,*/*;q=0.9'
        }
    }, callback);
};

exports.post = (postUrl, data, callback, redirects) => {
    const body = new URLSearchParams();
    for (const key of Object.keys(data || {})) {
        if (data[key] !== undefined && data[key] !== null) {
            body.append(key, data[key]);
        }
    }
    request({
        method: 'POST',
        url: postUrl,
        maxRedirects: redirects || 5,
        data: body.toString(),
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
        }
    }, callback);
};
