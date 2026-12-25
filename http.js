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
const stringify = require("qs").stringify;

// Discovery documents and provider responses are small. Bound what we accept
// from servers that the identifier (and so the user) chooses.
const TIMEOUT = 30000;
const MAX_RESPONSE_SIZE = 1024 * 1024;


exports.get = (getUrl, params, callback, redirects) => {
    axios.get(getUrl, {
        maxRedirects: redirects || 5,
        timeout: TIMEOUT,
        maxContentLength: MAX_RESPONSE_SIZE,
        qs: params,
        headers: {
            'Accept': 'application/xrds+xml,text/html,text/plain,*/*;q=0.9'
        },
        transformResponse: a => a
    }).then(result => {
        callback(result.data, result.headers, result.status);
    }).catch(err => {
        callback(err);
    });
};

exports.post = function (postUrl, data, callback, redirects) {
    const options = {
        method: "POST",
        url: postUrl,
        maxRedirects: redirects || 5,
        timeout: TIMEOUT,
        maxContentLength: MAX_RESPONSE_SIZE,
        data: stringify(data),
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
        }
    };
    axios(options).then(response =>
        callback(response.data, response.headers, response.status)
    ).catch(err => {
        if (err.response) {
            callback(err.response.data, err.response.headers, err.response.status);
        }
        callback(err)
    });
};
