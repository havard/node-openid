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
 *
 * -*- Mode: JS; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- 
 * vim: set sw=2 ts=2 et tw=80 : 
 */


var Buffer = require('buffer').Buffer,
  crypto = require('crypto'),
  http = require('./http'),
  markup = require('./lib/markup'),
  xrds = require('./lib/xrds');

// Without a prototype, so that keys such as "constructor" are not found
var _associations = new Map();
var _discoveries = new Map();
var _nonces = new Map(); // hash of key -> { expires, host }
var _nonceCounts = new Map(); // host of provider -> number of nonces

var OPENID_2_NS = 'http://specs.openid.net/auth/2.0';
var OPENID_1_NS = ['http://openid.net/signon/1.1', 'http://openid.net/signon/1.0'];
var OPENID1_CLAIMED_ID_PARAM = 'openid1_claimed_id';
var OPENID1_NONCE_PARAM = 'openid1_nonce';
// Marks discovered information as made by the discovery rules of this version
var DISCOVERY_RULES = 2;

// How long the default store keeps discovered information, and how much
var DISCOVERY_CACHE_LIFETIME = 60 * 60 * 1000;
var DISCOVERY_CACHE_SIZE = 1000;
// How many associations the default store keeps, and the longest it keeps one
var ASSOCIATION_STORE_SIZE = 10000;
var MAX_ASSOCIATION_LIFETIME = 30 * 24 * 60 * 60; // seconds
// How many nonces the default store keeps. Each is kept for minutes.
var NONCE_STORE_SIZE = 120000;
// The last part of the store is only for hosts with few nonces in it
var NONCE_STORE_RESERVE = 20000;
var NONCE_STORE_RESERVE_PER_HOST = 2000;
var NONCE_MAX_LIFETIME = 2 * 60 * 60; // seconds
var _noncesPruned = 0;

var AX_MAX_VALUES_COUNT = 1000;
var MAX_POST_SIZE = 64 * 1024;

var openid = exports;

var _get = http.get;
var _post = http.post;

function hasOwnProperty(obj, prop) {
  return Object.prototype.hasOwnProperty.call(obj, prop);
}

openid.RelyingParty = function (returnUrl, realm, stateless, strict, extensions) {
  this.returnUrl = returnUrl;
  this.realm = realm || null;
  this.stateless = stateless;
  this.strict = strict;
  this.extensions = extensions;
}

openid.RelyingParty.prototype.authenticate = function (identifier, immediate, callback) {
  openid.authenticate(identifier, this.returnUrl, this.realm,
    immediate, this.stateless, callback, this.extensions, this.strict);
}

openid.RelyingParty.prototype.verifyAssertion = function (requestOrUrl, callback) {
  openid.verifyAssertion(requestOrUrl, this.returnUrl, callback, this.stateless, this.extensions, this.strict);
}



var _btwoc = function (i) {
  if (i.charCodeAt(0) > 127) {
    return String.fromCharCode(0) + i;
  }
  return i;
}

var _unbtwoc = function (i) {
  if (i[0] === String.fromCharCode(0)) {
    return i.substr(1);
  }

  return i;
}

var _isDef = function (e) {
  var undefined;
  return e !== undefined;
}

// Find the most up-to-date and usable way to create buffers
var _buffer = null;
if (typeof (Buffer.from) === 'function') {
  // Some older Node versions throw an exception when 
  // buffers with binary encoding are created using the
  // from function, so if that happens we have to resort
  // to constructor based creation.
  try {
    Buffer.from('openid', 'binary');
    _buffer = Buffer.from;
  }
  catch (_) {
  }
}
if (_buffer === null) {
  // Either the Node version is too old to have a Buffer.from,
  // or the Buffer.from call failed with binary encoding.
  // Either way, use the (deprecated from node v6) constructor.
  _buffer = function (str, enc) { return new Buffer(str, enc); };
}

var _base64encode = function (str) {
  return _buffer(str, 'binary').toString('base64');
};

var _base64decode = function (str) {
  return _buffer(str, 'base64').toString('binary');
};

var _bigIntToBase64 = function (binary) {
  return _base64encode(_btwoc(binary));
}

var _bigIntFromBase64 = function (str) {
  return _unbtwoc(_base64decode(str));
}

var _xor = function (a, b) {
  if (a.length != b.length) {
    throw new Error('Length must match for xor');
  }

  var r = '';
  for (var i = 0; i < a.length; ++i) {
    r += String.fromCharCode(a.charCodeAt(i) ^ b.charCodeAt(i));
  }

  return r;
}

// The default association store keeps a bounded number of associations, the
// most recently saved ones, each until it expires
// The default store keeps an association under its handle and the endpoint
// of its provider. Providers choose their own handles, so two providers can
// use the same one, and neither must be able to take the place of the other.
// The key is JSON, so that no handle and endpoint can be read as another
// handle and endpoint.
var _associationKey = function (handle, provider) {
  return JSON.stringify([String(handle), provider && typeof provider.endpoint === 'string' ? provider.endpoint : null]);
}

// Without a provider: the key of the first association with the handle that
// has not expired
var _findAssociationKey = function (handle, provider) {
  if (provider) {
    return _associationKey(handle, provider);
  }
  // The start of every key with this handle, up to and including the comma
  var prefix = JSON.stringify([String(handle)]).slice(0, -1) + ',';
  var now = Date.now();
  for (var entry of _associations) {
    if (entry[0].lastIndexOf(prefix, 0) === 0 && entry[1].expires > now) {
      return entry[0];
    }
  }
  return undefined;
}

openid.saveAssociation = function (provider, type, handle, secret, expiry_time_in_seconds, callback) {
  var lifetime = Number(expiry_time_in_seconds);
  var key = _associationKey(handle, provider);
  _associations.delete(key);
  if (lifetime > 0) {
    _associations.set(key, {
      association: { provider: provider, type: type, secret: secret },
      expires: Date.now() + Math.min(lifetime, MAX_ASSOCIATION_LIFETIME) * 1000
    });
    while (_associations.size > ASSOCIATION_STORE_SIZE) {
      _associations.delete(_associations.keys().next().value);
    }
  }
  callback(null); // Custom implementations may report error as first argument
}

// Calls back with the association, or with null if there is none with the
// handle. Custom implementations may report error as first argument. The
// provider that the association must be with is given when it is known, so
// that a store can keep associations of different providers apart.
openid.loadAssociation = function (handle, callback, provider) {
  var key = _findAssociationKey(handle, provider);
  var entry = key === undefined ? null : _associations.get(key);
  if (entry && entry.expires <= Date.now()) {
    _associations.delete(key);
    entry = null;
  }
  callback(null, entry ? entry.association : null);
}

openid.removeAssociation = function (handle, provider) {
  var key = _findAssociationKey(handle, provider);
  if (key !== undefined) {
    _associations.delete(key);
  }
  return true;
}

// The default store for discovered information is a cache: entries expire,
// and the oldest are dropped when there are too many, so that it cannot grow
// without bound. Information that is no longer there is discovered again.
openid.saveDiscoveredInformation = function (key, provider, callback) {
  _discoveries.delete(key);
  _discoveries.set(key, { provider: provider, expires: Date.now() + DISCOVERY_CACHE_LIFETIME });
  while (_discoveries.size > DISCOVERY_CACHE_SIZE) {
    _discoveries.delete(_discoveries.keys().next().value);
  }
  return callback(null);
}

openid.loadDiscoveredInformation = function (key, callback) {
  var entry = _discoveries.get(key);
  if (!entry) {
    return callback(null, null);
  }
  if (entry.expires <= Date.now()) {
    _discoveries.delete(key);
    return callback(null, null);
  }

  return callback(null, entry.provider);
}

// Saves a nonce so that the assertion it came with cannot be used again.
// Calls back with (error, saved), where saved is false if the nonce was
// already saved, which means that the assertion is replayed. The nonce does
// not need to be kept for longer than expiry_time_in_seconds. The endpoint of
// the provider that the assertion is from is given when it is known.
//
// The default store is bounded, and a nonce that cannot be remembered cannot
// be accepted: forgetting others to make room would let those be used again.
// Whoever runs a provider can make it sign any number of assertions, and so
// fill the store. The last part of the store is therefore reserved for
// providers that have few nonces in it: a host that fills the rest stops its
// own users from signing in, and limits other hosts to their part of the
// reserve, where before it stopped them too. Many hosts together can still
// fill the reserve. A lower limit per host would make it cheaper for a user
// of a provider that many share to lock out its other users.
openid.saveNonce = function (nonce, expiry_time_in_seconds, callback, endpoint) {
  var now = Date.now();
  // A lifetime that is not a positive number is taken to be the longest
  var lifetime = Number(expiry_time_in_seconds);
  if (!(lifetime > 0) || lifetime > NONCE_MAX_LIFETIME) {
    lifetime = NONCE_MAX_LIFETIME;
  }
  // Providers are told apart by host: other URLs at a host cost nothing
  var parsed = typeof endpoint === 'string' ? _parseUrl(endpoint) : null;
  var host = parsed ? parsed.hostname : '';
  if (host.length > 64) {
    host = crypto.createHash('sha256').update(host, 'utf8').digest('base64');
  }
  // Keys can be long: as a hash they all take the same room
  var key = crypto.createHash('sha256').update(String(nonce), 'utf8').digest('base64');
  var isFull = function () {
    return _nonces.size >= NONCE_STORE_SIZE ||
      (_nonces.size >= NONCE_STORE_SIZE - NONCE_STORE_RESERVE && (_nonceCounts.get(host) || 0) >= NONCE_STORE_RESERVE_PER_HOST);
  };

  // Expired nonces are removed once a minute, or once a second when there is
  // no room (and also if the clock has been set back)
  if (now < _noncesPruned || now - _noncesPruned > (isFull() ? 1000 : 60000)) {
    _noncesPruned = now;
    _nonces.forEach(function (entry, key) {
      if (entry.expires <= now) {
        _removeNonce(key, entry);
      }
    });
  }

  var existing = _nonces.get(key);
  if (existing && existing.expires > now) {
    return callback(null, false);
  }
  if (existing) {
    _removeNonce(key, existing);
  }
  if (isFull()) {
    return callback({ message: 'Nonce store is full' });
  }

  _nonces.set(key, { expires: now + lifetime * 1000, host: host });
  _nonceCounts.set(host, (_nonceCounts.get(host) || 0) + 1);
  return callback(null, true);
}

var _removeNonce = function (key, entry) {
  _nonces.delete(key);
  var count = _nonceCounts.get(entry.host) - 1;
  if (count > 0) {
    _nonceCounts.set(entry.host, count);
  }
  else {
    _nonceCounts.delete(entry.host);
  }
}

// Parses an absolute http(s) URL. Returns null for anything else.
var _parseUrl = function (value) {
  if (typeof value !== 'string') {
    return null;
  }
  try {
    var parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed : null;
  }
  catch (e) {
    return null;
  }
}

// Parses a query string into an object without a prototype. Returns null if
// an openid.* parameter occurs more than once, since it is then not clear
// which value the provider signed.
var _parseQuery = function (query) {
  var params = Object.create(null);
  var valid = true;
  new URLSearchParams(query).forEach(function (value, key) {
    if (key in params) {
      if (key.indexOf('openid.') === 0) {
        valid = false;
      }
      return;
    }
    params[key] = value;
  });
  return valid ? params : null;
}

// Adds query parameters to an http(s) URL. Returns null if it is not one.
var _buildUrl = function (theUrl, params) {
  var parsed = _parseUrl(theUrl);
  if (!parsed) {
    return null;
  }
  for (var key in params) {
    if (hasOwnProperty(params, key)) {
      parsed.searchParams.set(key, params[key]);
    }
  }
  return parsed.toString();
}

var _decodePostData = function (data) {
  var lines = data.split('\n');
  var result = Object.create(null);
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i];
    if (line.length > 0 && line[line.length - 1] == '\r') {
      line = line.substring(0, line.length - 1);
    }
    var colon = line.indexOf(':');
    if (colon === -1) {
      continue;
    }
    var key = line.substr(0, line.indexOf(':'));
    var value = line.substr(line.indexOf(':') + 1);
    result[key] = value;
  }

  return result;
}
// Longer identifiers and URLs than this are not used
var MAX_URL_LENGTH = 2048;
// At most this many of the providers of an identifier are used
var MAX_PROVIDERS = 5;

var _normalizeIdentifier = function (identifier) {
  if (typeof identifier !== 'string' || identifier.length > MAX_URL_LENGTH) {
    return null;
  }
  identifier = identifier.trim();
  if (!identifier) {
    return null;
  }
  // Text that is not well-formed Unicode (half of a surrogate pair) cannot
  // be put in a URL
  try {
    encodeURIComponent(identifier);
  }
  catch (e) {
    return null;
  }
  if (identifier.indexOf('xri://') === 0) {
    identifier = identifier.substring(6);
  }

  if (/^[(=@\+\$!]/.test(identifier)) {
    return identifier;
  }

  if (/^https?:\/\//i.test(identifier)) {
    return identifier;
  }
  return 'http://' + identifier;
}

// Whether two URLs are the same when written in the same way
var _isSameUrl = function (first, second) {
  if (first === second) {
    return true;
  }
  first = _parseUrl(first);
  second = _parseUrl(second);
  return !!first && !!second && first.toString() === second.toString();
}

// Whether a URL is written the way the URL parser writes it, but for the
// slash of an empty path
var _isNormalUrl = function (value) {
  var parsed = _parseUrl(value);
  return !!parsed && (parsed.toString() === value || parsed.toString() === value + '/');
}

// Providers that were discovered through an OP Identifier element
// (http://specs.openid.net/auth/2.0/server). With such a provider the user
// chooses the identifier at the provider, so it has no claimed identifier.
var _opIdentifierProviders = new WeakSet();

var _parseXrds = function (xrdsData) {
  var services = xrds.parse(xrdsData);
  var providers = [];
  for (var i = 0, len = services.length; i < len; ++i) {
    var service = services[i];
    var provider = {};

    // The endpoint is where the user is sent, and where this server sends
    // requests, so it must be an http(s) URL
    if (!_parseUrl(service.uri)) {
      continue;
    }
    provider.endpoint = service.uri;
    // The claimed identifier is never taken from the XRDS document, which is
    // under the control of whoever the identifier belongs to and could name
    // someone else. discover() sets it.
    if (service.type == 'http://specs.openid.net/auth/2.0/signon') {
      provider.version = 'http://specs.openid.net/auth/2.0';
      provider.localIdentifier = service.id;
    }
    else if (service.type == 'http://specs.openid.net/auth/2.0/server') {
      provider.version = 'http://specs.openid.net/auth/2.0';
      _opIdentifierProviders.add(provider);
    }
    else if (service.type == 'http://openid.net/signon/1.0' ||
      service.type == 'http://openid.net/signon/1.1') {
      provider.version = service.type;
      provider.localIdentifier = service.delegate;
    }
    else {
      continue;
    }
    providers.push(provider);
  }

  return providers;
}

// Elements that can be in the head of an HTML page. The first other element
// means that the head has ended, whether it was closed or not.
var HTML_HEAD_ELEMENTS = { html: true, head: true, title: true, meta: true, link: true, base: true, style: true, script: true, noscript: true };

// Returns the attributes of the meta and link elements in the head of an
// HTML page. Only the head counts: the body of a page often has content
// from other people than the owner of the page.
var _findHeadElements = function (html) {
  var found = { meta: [], link: [] };
  // Each handler returns false once the head has ended, which stops the
  // tokenizer: the rest of the page is not read at all
  markup.tokenize(html, {
    open: function (name, attributes) {
      if (HTML_HEAD_ELEMENTS[name] !== true) {
        return false;
      }
      if ((name === 'meta' || name === 'link') && found[name].length < 100) {
        found[name].push(attributes);
      }
    },

    close: function (name) {
      if (name === 'head' || name === 'html' || name === 'body') {
        return false;
      }
    },

    // The tokenizer gives the content of title, style, script and the like
    // as raw text straight after their start tag
    text: function (text, raw) {
      // Text other than HTML white space starts the body
      if (!raw && /[^ \t\n\f\r]/.test(text)) {
        return false;
      }
    }
  }, { html: true });

  return found;
}

var _matchMetaTag = function (head) {
  for (var i = 0; i < head.meta.length; i++) {
    var meta = head.meta[i];
    if (meta['http-equiv'] && meta['http-equiv'].toLowerCase() === 'x-xrds-location' && meta.content) {
      return meta.content.trim();
    }
  }

  return null;
}

// The href of the first link element whose rel has the given token
var _matchLinkTag = function (head, rel) {
  for (var i = 0; i < head.link.length; i++) {
    var link = head.link[i];
    if (!link.rel || link.rel.length > MAX_URL_LENGTH || link.rel.toLowerCase().split(/[ \t\n\f\r]+/).indexOf(rel) === -1) {
      continue;
    }
    return link.href ? link.href.trim() : null;
  }

  return null;
}

// The provider that the link elements of an HTML page name, if any
var _parseHtml = function (head) {
  var version = 'http://specs.openid.net/auth/2.0/signon';
  var endpoint = _matchLinkTag(head, 'openid2.provider');
  var localId = _matchLinkTag(head, 'openid2.local_id');
  if (endpoint == null) {
    version = 'http://openid.net/signon/1.1';
    endpoint = _matchLinkTag(head, 'openid.server');
    localId = _matchLinkTag(head, 'openid.delegate');
  }

  // The endpoint is where the user is sent, and where this server sends
  // requests, so it must be an http(s) URL
  if (!endpoint || endpoint.length > MAX_URL_LENGTH || !_parseUrl(endpoint)) {
    return [];
  }

  return [{
    version: version,
    endpoint: endpoint,
    localIdentifier: localId && localId.length <= MAX_URL_LENGTH ? localId : null
  }];
}

// Fetches an XRDS document that another document pointed to, and calls back
// with its providers. What is fetched is only ever read as XRDS: a pointer
// to someone else's HTML page must not make that page's provider ours.
var _fetchXrds = function (xrdsUrl, callback) {
  if (typeof xrdsUrl !== 'string' || xrdsUrl.length > MAX_URL_LENGTH || !_parseUrl(xrdsUrl)) {
    return callback([]);
  }
  _get(xrdsUrl, null, function (data, headers, statusCode) {
    callback(statusCode == 200 && typeof data === 'string' ? _parseXrds(data) : []);
  });
}

// Yadis and HTML discovery on a URL. Calls back with the providers and with
// the URL that the document came from, after redirects.
var _resolveUrl = function (identifier, callback) {
  _get(identifier, null, function (data, headers, statusCode, finalUrl) {
    finalUrl = finalUrl || identifier;
    if (statusCode != 200 || typeof data !== 'string') {
      return callback([], finalUrl);
    }
    headers = headers || {};

    var head = null;
    var fromDocument = function () {
      return head ? _parseHtml(head) : _parseXrds(data);
    };
    var orFromDocument = function (providers) {
      callback(providers.length ? providers : fromDocument(), finalUrl);
    };

    var contentType = typeof headers['content-type'] === 'string' ? headers['content-type'].toLowerCase() : '';
    // text/xml is not compliant, but some hosting providers refuse header
    // changes, so text/xml is encountered
    var isXrds = contentType.indexOf('application/xrds+xml') === 0 || contentType.indexOf('text/xml') === 0;
    if (!isXrds) {
      head = _findHeadElements(data);
    }

    var xrdsLocation = headers['x-xrds-location'];
    if (typeof xrdsLocation === 'string') {
      return _fetchXrds(xrdsLocation, orFromDocument);
    }
    if (isXrds) {
      return callback(fromDocument(), finalUrl);
    }
    var metaUrl = _matchMetaTag(head);
    if (metaUrl != null) {
      return _fetchXrds(metaUrl, orFromDocument);
    }
    callback(fromDocument(), finalUrl);
  });
}

// Discovery through the host-meta document of the host of the identifier,
// which may point to an XRDS document for all identifiers on the host
var _resolveHostMeta = function (identifier, callback) {
  var host = _parseUrl(identifier);
  if (!host) {
    return callback([]);
  }
  _get(host.protocol + '//' + host.host + '/.well-known/host-meta', null, function (data, headers, statusCode) {
    if (statusCode != 200 || typeof data !== 'string') {
      return callback([]);
    }
    var match = /^Link: <([^\n\r<>]{1,2048})>;/.exec(data);
    if (!match) {
      return callback([]);
    }
    _fetchXrds(match[1], callback);
  });
}

// Calls back with the OpenID providers of an identifier, at most
// MAX_PROVIDERS of them. Each provider has
//
//   - endpoint: the URL of the provider
//   - version: the version of OpenID that it speaks
//   - claimedIdentifier: the identifier that the user claims by signing in
//     with it. This is the URL that the identifier led to, after redirects
//     (OpenID Authentication 2.0, section 7.2). It is not set for a provider
//     where the user chooses the identifier (an OP Identifier).
//   - localIdentifier: the name of the user at the provider, if it is not
//     the claimed identifier
//
// The strict parameter is no longer used by discovery.
openid.discover = function (identifier, strict, callback) {
  identifier = _normalizeIdentifier(identifier);
  if (!identifier) {
    return callback({ message: 'Invalid identifier' }, null);
  }
  if (!/^https?:\/\//i.test(identifier)) {
    // The service that resolved XRI identifiers (xri.net) no longer exists
    return callback({ message: 'XRI identifiers are not supported' }, null);
  }
  var fragment = identifier.indexOf('#');
  if (fragment !== -1) {
    identifier = identifier.substring(0, fragment);
  }
  if (!_parseUrl(identifier)) {
    return callback({ message: 'Invalid identifier' }, null);
  }

  var finish = function (providers, finalUrl) {
    // The identifier is the URL as it was given, unless that redirected
    var claimedIdentifier = _isSameUrl(finalUrl, identifier) ? identifier : finalUrl;
    fragment = claimedIdentifier.indexOf('#');
    if (fragment !== -1) {
      claimedIdentifier = claimedIdentifier.substring(0, fragment);
    }

    // A provider where the user chooses the identifier goes before the
    // others (OpenID Authentication 2.0, section 7.3.2.2)
    providers = providers.filter(function (provider) { return _opIdentifierProviders.has(provider); })
      .concat(providers.filter(function (provider) { return !_opIdentifierProviders.has(provider); }));

    var seen = Object.create(null);
    var result = [];
    for (var i = 0; i < providers.length && result.length < MAX_PROVIDERS; i++) {
      var provider = providers[i];
      if (provider.localIdentifier && provider.localIdentifier.length > MAX_URL_LENGTH) {
        continue;
      }
      var key = _opIdentifierProviders.has(provider) + '\n' + provider.version + '\n' + provider.endpoint + '\n' + (provider.localIdentifier || '');
      if (seen[key]) {
        continue;
      }
      seen[key] = true;
      if (!_opIdentifierProviders.has(provider)) {
        provider.claimedIdentifier = claimedIdentifier;
      }
      provider.discovery = DISCOVERY_RULES;
      result.push(provider);
    }
    callback(null, result.length ? result : null);
  };

  _resolveUrl(identifier, function (providers, finalUrl) {
    if (providers.length) {
      return finish(providers, finalUrl);
    }
    _resolveHostMeta(finalUrl, function (providers) {
      finish(providers, finalUrl);
    });
  });
}

var _createDiffieHellmanKeyExchange = function (algorithm) {
  var defaultPrime = 'ANz5OguIOXLsDhmYmsWizjEOHTdxfo2Vcbt2I3MYZuYe91ouJ4mLBX+YkcLiemOcPym2CBRYHNOyyjmG0mg3BVd9RcLn5S3IHHoXGHblzqdLFEi/368Ygo79JRnxTkXjgmY0rxlJ5bU1zIKaSDuKdiI+XUkKJX8Fvf8W8vsixYOr';

  var dh = crypto.createDiffieHellman(defaultPrime, 'base64');

  dh.generateKeys();

  return dh;
}

// Associates with a provider. The last parameter is for internal use: it
// holds the Diffie-Hellman key pair, which is costly to make, so that the
// attempts of one authentication can share it.
openid.associate = function (provider, callback, strict, algorithm, keyExchange) {
  keyExchange = keyExchange || {};
  if (!provider || typeof provider.version !== 'string' || typeof provider.endpoint !== 'string') {
    return callback({ message: 'Invalid OpenID provider' }, null);
  }
  var associationParameters = _generateAssociationRequestParameters(provider.version, algorithm);
  algorithm = associationParameters.algorithm;
  var params = associationParameters.params;

  var dh = null;
  if (algorithm.indexOf('no-encryption') === -1) {
    dh = keyExchange.dh = keyExchange.dh || _createDiffieHellmanKeyExchange(algorithm);
    params['openid.dh_modulus'] = _bigIntToBase64(dh.getPrime('binary'));
    params['openid.dh_gen'] = _bigIntToBase64(dh.getGenerator('binary'));
    params['openid.dh_consumer_public'] = _bigIntToBase64(dh.getPublicKey('binary'));
  }

  _post(provider.endpoint, params, function (data, headers, statusCode) {
    if ((statusCode != 200 && statusCode != 400) || data === null) {
      return callback({
        message: 'HTTP request failed'
      }, {
        error: 'HTTP request failed',
        error_code: '' + statusCode,
        ns: 'http://specs.openid.net/auth/2.0'
      });
    }

    data = _decodePostData(data);

    if (data.error_code == 'unsupported-type' || (provider.version.indexOf('2.0') !== -1 && !_isDef(data.ns))) {
      if (algorithm == 'DH-SHA1') {
        if (strict && provider.endpoint.toLowerCase().indexOf('https:') !== 0) {
          return callback({ message: 'Channel is insecure and no encryption method is supported by provider' }, null);
        }
        else {
          return openid.associate(provider, callback, strict, 'no-encryption-256', keyExchange);
        }
      }
      else if (algorithm == 'no-encryption-256') {
        if (strict && provider.endpoint.toLowerCase().indexOf('https:') !== 0) {
          return callback({ message: 'Channel is insecure and no encryption method is supported by provider' }, null);
        }
        /*else if(provider.version.indexOf('2.0') === -1)
        {
          // 2011-07-22: This is an OpenID 1.0/1.1 provider which means
          // HMAC-SHA1 has already been attempted with a blank session
          // type as per the OpenID 1.0/1.1 specification.
          // (See http://openid.net/specs/openid-authentication-1_1.html#mode_associate)
          // However, providers like wordpress.com don't follow the 
          // standard and reject these requests, but accept OpenID 2.0
          // style requests without a session type, so we have to give
          // those a shot as well.
          callback({ message: 'Provider is OpenID 1.0/1.1 and does not support OpenID 1.0/1.1 association.' });
        }*/
        else {
          return openid.associate(provider, callback, strict, 'no-encryption', keyExchange);
        }
      }
      else if (algorithm == 'DH-SHA256') {
        return openid.associate(provider, callback, strict, 'DH-SHA1', keyExchange);
      }
    }

    if (data.error) {
      return callback({ message: data.error, reportedByProvider: true }, data);
    }

    var hashAlgorithm = algorithm.indexOf('256') !== -1 ? 'sha256' : 'sha1';
    var secret = null;
    // The response is from a provider that the user chose, so it may be
    // anything: no value in it can be relied on to be present or valid
    try {
      if (algorithm.indexOf('no-encryption') !== -1) {
        secret = data.mac_key;
      }
      else {
        var serverPublic = _bigIntFromBase64(data.dh_server_public);
        var sharedSecret = _btwoc(dh.computeSecret(serverPublic, 'binary', 'binary'));
        var hash = crypto.createHash(hashAlgorithm);
        hash.update(_buffer(sharedSecret, 'binary'));
        sharedSecret = hash.digest('binary');
        var encMacKey = _base64decode(data.enc_mac_key);
        secret = _base64encode(_xor(encMacKey, sharedSecret));
      }
    }
    catch (e) {
      secret = null;
    }

    if (typeof data.assoc_handle !== 'string' || !data.assoc_handle) {
      return callback({ message: 'OpenID provider does not seem to support association; you need to use stateless mode' }, null);
    }
    // A handle is at most 255 printable ASCII characters, and the secret is
    // as long as the output of the hash function
    var lifetime = Number(data.expires_in);
    if (!/^[\x21-\x7e]{1,255}$/.test(data.assoc_handle) ||
      typeof secret !== 'string' || !secret || secret.length > 64 ||
      !(lifetime > 0)) {
      return callback({ message: 'Invalid association response from OpenID provider' }, null);
    }

    // A provider chooses its own handles, so it could choose one that is in
    // use for another provider. Such an association is not saved.
    openid.loadAssociation(data.assoc_handle, function (error, existing) {
      // A store may report an association that it does not have as an error.
      // The default store keeps the associations of different providers
      // apart; a store that does not must not let one replace another.
      if (!error && existing && (!existing.provider || existing.provider.endpoint !== provider.endpoint)) {
        return callback({ message: 'Association handle from OpenID provider is already in use' }, null);
      }

      openid.saveAssociation(provider, hashAlgorithm,
        data.assoc_handle, secret, Math.min(lifetime, MAX_ASSOCIATION_LIFETIME), function (error) {
          if (error) {
            return callback(error);
          }
          callback(null, data);
        });
    }, provider);
  });
}

var _generateAssociationRequestParameters = function (version, algorithm) {
  var params = {
    'openid.mode': 'associate',
  };

  if (version.indexOf('2.0') !== -1) {
    params['openid.ns'] = 'http://specs.openid.net/auth/2.0';
  }

  if (version.indexOf('2.0') === -1 && _isDef(algorithm) && algorithm.indexOf('no-encryption') === 0) {
    // OpenID 1.0/1.1 has one association without encryption, which is asked
    // for by leaving out the session type. It is the last one that is tried.
    algorithm = 'no-encryption';
    params['openid.assoc_type'] = 'HMAC-SHA1';
  }
  else if (version.indexOf('2.0') === -1 || algorithm == 'DH-SHA1') {
    algorithm = 'DH-SHA1';
    params['openid.assoc_type'] = 'HMAC-SHA1';
    params['openid.session_type'] = 'DH-SHA1';
  }
  else if (algorithm == 'no-encryption-256') {
    if (version.indexOf('2.0') === -1) {
      params['openid.session_type'] = ''; // OpenID 1.0/1.1 requires blank
      params['openid.assoc_type'] = 'HMAC-SHA1';
    }
    else {
      params['openid.session_type'] = 'no-encryption';
      params['openid.assoc_type'] = 'HMAC-SHA256';
    }
  }
  else if (algorithm == 'no-encryption') {
    if (version.indexOf('2.0') !== -1) {
      params['openid.session_type'] = 'no-encryption';
    }
    params['openid.assoc_type'] = 'HMAC-SHA1';
  }
  else {
    algorithm = 'DH-SHA256';
    params['openid.assoc_type'] = 'HMAC-SHA256';
    params['openid.session_type'] = 'DH-SHA256';
  }

  return { algorithm: algorithm, params: params };
}

openid.authenticate = function (identifier, returnUrl, realm, immediate, stateless, callback, extensions, strict) {
  openid.discover(identifier, strict, function (error, providers) {
    if (error) {
      return callback(error);
    }
    if (!providers || providers.length === 0) {
      return callback({ message: 'No providers found for the given identifier' }, null);
    }

    var providerIndex = -1;
    var keyExchange = {};
    // Why each provider that was tried could not be used
    var providerErrors = [];

    (function chooseProvider(error, authUrl) {
      if (!error && authUrl) {
        var provider = providers[providerIndex];

        if (provider.claimedIdentifier) {
          return openid.saveDiscoveredInformation(provider.claimedIdentifier,
            provider, function (error) {
              if (error) {
                return callback(error);
              }
              return callback(null, authUrl);
            });
        }
        else if (provider.version.indexOf('2.0') !== -1) {
          return callback(null, authUrl);
        }
        else {
          error = { message: 'OpenID 1.0/1.1 provider cannot be used without a claimed identifier' };
        }
      }
      if (providerIndex >= 0) {
        // Text from the provider is not passed on: the endpoint can be any
        // URL that the page of the identifier names, also one that only this
        // server can reach. The endpoint is given as the URL parser writes it,
        // which has no line breaks or other control characters.
        var failed = _parseUrl(providers[providerIndex].endpoint);
        providerErrors.push({
          endpoint: failed ? failed.href : '',
          message: error && error.reportedByProvider ? 'OpenID provider reported an error' :
            String(error && error.message || 'Unknown error').substring(0, 200)
        });
      }
      if (++providerIndex >= providers.length) {
        return callback({ message: 'No usable providers found for the given identifier', providerErrors: providerErrors }, null);
      }

      var currentProvider = providers[providerIndex];
      if (stateless) {
        _requestAuthentication(currentProvider, null, returnUrl,
          realm, immediate, extensions || {}, chooseProvider);
      }

      else {
        openid.associate(currentProvider, function (error, answer) {
          if (error || !answer || answer.error) {
            chooseProvider(error || { message: 'Association with OpenID provider failed' }, null);
          }
          else {
            _requestAuthentication(currentProvider, answer.assoc_handle, returnUrl,
              realm, immediate, extensions || {}, chooseProvider);
          }
        }, strict, undefined, keyExchange);

      }
    })();
  });
}

var _requestAuthentication = function (provider, assoc_handle, returnUrl, realm, immediate, extensions, callback) {
  var params = {
    'openid.mode': immediate ? 'checkid_immediate' : 'checkid_setup'
  };

  if (provider.version.indexOf('2.0') !== -1) {
    params['openid.ns'] = 'http://specs.openid.net/auth/2.0';
  }

  for (var i in extensions) {
    if (!hasOwnProperty(extensions, i)) {
      continue;
    }

    var extension = extensions[i];
    for (var key in extension.requestParams) {
      if (!hasOwnProperty(extension.requestParams, key)) { continue; }
      params[key] = extension.requestParams[key];
    }
  }

  if (provider.claimedIdentifier) {
    params['openid.claimed_id'] = provider.claimedIdentifier;
    if (provider.localIdentifier) {
      params['openid.identity'] = provider.localIdentifier;
    }
    else {
      params['openid.identity'] = provider.claimedIdentifier;
    }
  }
  else if (provider.version.indexOf('2.0') !== -1) {
    params['openid.claimed_id'] = params['openid.identity'] =
      'http://specs.openid.net/auth/2.0/identifier_select';
  }
  else {
    return callback({ message: 'OpenID 1.0/1.1 provider cannot be used without a claimed identifier' });
  }

  if (assoc_handle) {
    params['openid.assoc_handle'] = assoc_handle;
  }

  if (returnUrl) {
    // Value should be missing if RP does not want
    // user to be sent back
    if (provider.version.indexOf('2.0') === -1) {
      // An OpenID 1.x response does not say which claimed identifier it is
      // for, so the return URL, which the provider signs, carries it
      // OpenID 1.x responses have no nonce either, so the return URL also
      // carries one of ours
      // They are added to the URL as it is, so that the rest of it is sent
      // on unchanged.
      if (!_parseUrl(returnUrl)) {
        return callback({ message: 'Invalid return URL' });
      }
      var fragmentStart = returnUrl.indexOf('#');
      if (fragmentStart !== -1) {
        returnUrl = returnUrl.substring(0, fragmentStart);
      }
      var claimed = new URLSearchParams(); // which, unlike encodeURIComponent, does not throw
      claimed.set(OPENID1_CLAIMED_ID_PARAM, provider.claimedIdentifier);
      returnUrl += (returnUrl.indexOf('?') === -1 ? '?' : '&') + claimed.toString() + '&' +
        OPENID1_NONCE_PARAM + '=' + new Date().toISOString().replace(/\.\d+Z$/, 'Z') + crypto.randomBytes(12).toString('hex');
    }
    params['openid.return_to'] = returnUrl;
  }

  if (realm) {
    if (provider.version.indexOf('2.0') !== -1) {
      params['openid.realm'] = realm;
    }
    else {
      params['openid.trust_root'] = realm;
    }
  }
  else if (!returnUrl) {
    return callback({ message: 'No return URL or realm specified' });
  }

  var authUrl = _buildUrl(provider.endpoint, params);
  if (!authUrl) {
    return callback({ message: 'Invalid OpenID provider endpoint' });
  }
  callback(null, authUrl);
}

openid.verifyAssertion = function (requestOrUrl, originalReturnUrl, callback, stateless, extensions, strict) {
  extensions = extensions || {};
  var assertionUrl = requestOrUrl;
  if (typeof (requestOrUrl) !== typeof ('')) {
    if (!requestOrUrl || typeof requestOrUrl.method !== 'string') {
      return callback({ message: 'Assertion request is malformed' });
    }
    if (requestOrUrl.method.toUpperCase() == 'POST') {
      if (String((requestOrUrl.headers || {})['content-type'] || '').toLowerCase().indexOf('application/x-www-form-urlencoded') === 0) {
        // POST response received
        if (requestOrUrl.readableEnded === true || requestOrUrl.destroyed === true) {
          return callback({ message: 'The body of the POST request has already been read' });
        }
        var data = '';
        var ended = false;
        var end = function (valid) {
          if (ended) {
            return;
          }
          ended = true;
          if (!valid) {
            return callback({ message: 'Invalid POST response from OpenID provider' });
          }
          return _verifyAssertionParams(_parseQuery(data), originalReturnUrl, callback, stateless, extensions, strict);
        };

        requestOrUrl.on('data', function (chunk) {
          if (data.length + chunk.length > MAX_POST_SIZE) {
            end(false);
          }
          else if (!ended) {
            data += chunk;
          }
        });
        requestOrUrl.on('end', function () { end(true); });
        // A request that is cut off before its end
        requestOrUrl.on('error', function () { end(false); });
        requestOrUrl.on('aborted', function () { end(false); });
        requestOrUrl.on('close', function () { end(false); });
      }
      else {
        return callback({ message: 'Invalid POST response from OpenID provider' });
      }

      return; // Avoid falling through to GET method assertion
    }
    else if (requestOrUrl.method.toUpperCase() != 'GET') {
      return callback({ message: 'Invalid request method from OpenID provider' });
    }
    assertionUrl = requestOrUrl.url;
  }

  if (typeof assertionUrl !== 'string') {
    return callback({ message: 'Assertion request is malformed' });
  }

  // The URL may be relative (as in request.url), so take the query as it is
  var query = assertionUrl.split('#')[0];
  var queryStart = query.indexOf('?');
  query = queryStart === -1 ? '' : query.substring(queryStart + 1);
  return _verifyAssertionParams(_parseQuery(query), originalReturnUrl, callback, stateless, extensions, strict);
}

// Common to responses received by GET and by POST
var _verifyAssertionParams = function (params, originalReturnUrl, callback, stateless, extensions, strict) {
  if (!params) {
    return callback({ message: 'Assertion request is malformed' });
  }
  // A response that is not an assertion (the user cancelled, or the provider
  // reports an error) has no return URL to check
  var assertionError = _getAssertionError(params);
  if (assertionError) {
    return callback({ message: assertionError }, { authenticated: false });
  }
  if (!_verifyReturnUrl(params, originalReturnUrl)) {
    return callback({ message: 'Invalid return URL' });
  }
  return _verifyAssertionData(params, callback, stateless, extensions, strict);
}

var _verifyReturnUrl = function (params, originalReturnUrl) {
  var receivedReturnUrl = _parseUrl(params['openid.return_to']);
  if (!receivedReturnUrl) {
    return false;
  }
  originalReturnUrl = _parseUrl(originalReturnUrl);
  if (!originalReturnUrl) {
    return false;
  }

  if (originalReturnUrl.protocol !== receivedReturnUrl.protocol || // Verify scheme against original return URL
    originalReturnUrl.host !== receivedReturnUrl.host || // Verify authority against original return URL
    originalReturnUrl.pathname !== receivedReturnUrl.pathname) { // Verify path against original return URL
    return false;
  }

  // Any query parameters that are present in the "openid.return_to" URL MUST
  // also be present with the same values in the original return URL, except
  // for the ones that authentication adds for OpenID 1.x
  var receivedQuery = _parseQuery(receivedReturnUrl.search);
  var originalQuery = _parseQuery(originalReturnUrl.search);
  if (!receivedQuery || !originalQuery) {
    return false;
  }
  // Every name and value, also of names that occur more than once
  var pairs = function (parsed) {
    var list = [];
    parsed.searchParams.forEach(function (value, key) {
      if (key !== OPENID1_CLAIMED_ID_PARAM && key !== OPENID1_NONCE_PARAM) {
        list.push(JSON.stringify([key, value]));
      }
    });
    return list.sort().join('\n');
  };
  if (pairs(receivedReturnUrl) !== pairs(originalReturnUrl)) {
    return false;
  }
  for (var param in receivedQuery) {
    if (param !== OPENID1_CLAIMED_ID_PARAM && param !== OPENID1_NONCE_PARAM && receivedQuery[param] !== originalQuery[param]) {
      return false;
    }
  }
  // And the other way around: a response for a return URL without one of the
  // parameters of this one was not made for this one
  for (var original in originalQuery) {
    if (receivedQuery[original] !== originalQuery[original]) {
      return false;
    }
  }

  return true;
}

// The claimed identifier that authentication put in the return URL of an
// OpenID 1.x request. The return URL is signed by the provider.
var _getOpenId1ClaimedIdentifier = function (params) {
  var returnUrl = _parseUrl(params['openid.return_to']);
  return (returnUrl && returnUrl.searchParams.get(OPENID1_CLAIMED_ID_PARAM)) || undefined;
}

// Whether the response is an OpenID 2.0 response. Other values of openid.ns
// than the ones known here are rejected in _verifyAssertionData.
var _isOpenId2Response = function (params) {
  return params['openid.ns'] === OPENID_2_NS;
}

var _isOpenId2Provider = function (provider) {
  return !!provider && typeof provider.version === 'string' && provider.version.indexOf(OPENID_2_NS) === 0;
}

var _verifyAssertionData = function (params, callback, stateless, extensions, strict) {
  var ns = params['openid.ns'];
  if (_isDef(ns) && ns !== OPENID_2_NS && OPENID_1_NS.indexOf(ns) === -1) {
    return callback({ message: 'Unsupported OpenID version in response' }, { authenticated: false });
  }

  if (!_checkNonce(params)) {
    return callback({ message: 'Invalid or replayed nonce' });
  }

  _verifyDiscoveredInformation(params, stateless, extensions, strict, function (error, result) {
    if (error || !result || !result.authenticated) {
      return callback(error, result);
    }

    // The nonce is only saved once the assertion is known to be genuine, so
    // that unauthenticated requests cannot fill the nonce store
    _saveNonce(params, _verifiedBy.get(result), function (error, saved) {
      if (error) {
        // Not a replay: the store could not take the nonce
        return callback({ message: 'Nonce could not be saved' });
      }
      if (!saved) {
        return callback({ message: 'Invalid or replayed nonce' });
      }
      return callback(null, result);
    });
  });
};

var _getAssertionError = function (params) {
  if (!_isDef(params)) {
    return 'Assertion request is malformed';
  }
  else if (params['openid.mode'] == 'error') {
    return params['openid.error'] || 'Error response from OpenID provider';
  }
  else if (params['openid.mode'] == 'cancel') {
    return 'Authentication cancelled';
  }
  else if (params['openid.mode'] == 'setup_needed') {
    return 'Authentication requires interaction with the user';
  }
  else if (params['openid.mode'] != 'id_res') {
    return 'Response is not an authentication response';
  }

  return null;
}

var NONCE_MAX_SKEW = 300000; // 5 minutes
// An OpenID 1.x nonce is made when the user is sent to the provider, so it
// must stay valid for as long as signing in there may take
var OPENID1_NONCE_MAX_AGE = 3600000; // 1 hour

// The nonce of the response, its key in the nonce store and how old it may
// be. For OpenID 2.0 it is the provider's, for OpenID 1.x the one that
// authentication put in the return URL. A response without one is not valid.
var _getNonce = function (params) {
  var nonce, key, maxAge;
  if (_isOpenId2Response(params)) {
    nonce = params['openid.response_nonce'];
    // Nonces are unique per OP endpoint
    key = params['openid.op_endpoint'] + ' ' + nonce;
    maxAge = NONCE_MAX_SKEW;
  }
  else {
    var returnUrl = _parseUrl(params['openid.return_to']);
    nonce = returnUrl && returnUrl.searchParams.get(OPENID1_NONCE_PARAM);
    key = 'openid1 ' + nonce;
    maxAge = OPENID1_NONCE_MAX_AGE;
  }

  // At most 255 printable, non-whitespace ASCII characters
  if (typeof nonce !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(nonce)) {
    return { valid: false };
  }

  var timestampEnd = nonce.indexOf('Z');
  var timestamp = timestampEnd === -1 ? NaN : Date.parse(nonce.substring(0, timestampEnd + 1));
  if (isNaN(timestamp)) {
    return { valid: false };
  }

  var age = Date.now() - timestamp;
  return {
    valid: age <= maxAge && age >= -NONCE_MAX_SKEW,
    key: key,
    // The nonce can be forgotten once it is too old to be accepted, which is
    // after the last millisecond at which it is accepted
    expiry: Math.max(Math.ceil((maxAge - age) / 1000), 0) + 1
  };
}

// Checks that the nonce is well-formed and recent. Whether it is replayed is
// checked by _saveNonce, after the signature has been verified.
var _checkNonce = function (params) {
  return _getNonce(params).valid;
}

var _saveNonce = function (params, endpoint, callback) {
  var nonce = _getNonce(params);
  if (!nonce.valid) {
    return callback(null, false);
  }
  openid.saveNonce(nonce.key, nonce.expiry, callback, endpoint);
}

var _verifyDiscoveredInformation = function (params, stateless, extensions, strict, callback) {
  // OpenID 2.0 responses name the claimed identifier. OpenID 1.0/1.1
  // responses do not, so there it is the one that authentication put in the
  // return URL, which the provider signs.
  var claimedIdentifier = _isOpenId2Response(params) ? params['openid.claimed_id'] : _getOpenId1ClaimedIdentifier(params);
  if (typeof claimedIdentifier !== 'string' || !claimedIdentifier || claimedIdentifier.length > MAX_URL_LENGTH) {
    return callback({ message: 'No claimed identifier in response' }, { authenticated: false });
  }

  claimedIdentifier = _getCanonicalClaimedIdentifier(claimedIdentifier);
  openid.loadDiscoveredInformation(claimedIdentifier, function (error, provider) {
    if (error) {
      return callback({ message: 'An error occured when loading previously discovered information about the claimed identifier' });
    }

    // What is stored under an identifier is only used if it is about that
    // identifier. Stores may have entries from earlier versions, which also
    // saved under the local identifier.
    var discover = function () {
    openid.discover(claimedIdentifier, strict, function (error, providers) {
      if (error) {
        return callback(error);
      }
      if (!providers || !providers.length) {
        return callback({ message: 'No OpenID provider was discovered for the asserted claimed identifier' });
      }

      _verifyAssertionAgainstProviders(providers, claimedIdentifier, params, stateless, extensions, callback);
    });
    };

    if (provider && provider.discovery === DISCOVERY_RULES && _isSameUrl(provider.claimedIdentifier, claimedIdentifier)) {
      return _verifyAssertionAgainstProviders([provider], claimedIdentifier, params, stateless, extensions, callback, discover);
    }
    discover();
  });
}

// The endpoint of the provider that vouched for a result of verification
var _verifiedBy = new WeakMap();

var _verifyAssertionAgainstProviders = function (providers, claimedIdentifier, params, stateless, extensions, callback, noMatch) {
  for (var i = 0; i < providers.length; ++i) {
    var provider = providers[i];
    // The provider that was discovered for the identifier decides which
    // version of the protocol applies, and the response must be of that
    // version: the checks that follow differ between the versions.
    if (!provider || _isOpenId2Provider(provider) !== _isOpenId2Response(params)) {
      continue;
    }
    if (_isOpenId2Provider(provider) && provider.endpoint != params['openid.op_endpoint']) {
      continue;
    }

    // A provider where the user chooses the identifier (an OP Identifier)
    // does not speak for any identifier in particular
    if (!provider.claimedIdentifier) {
      continue;
    }
    // The discovered information must be about the claimed identifier. It is
    // not if the identifier redirects elsewhere.
    if (!_isSameUrl(provider.claimedIdentifier, claimedIdentifier)) {
      return callback({ message: 'Claimed identifier in assertion response does not match discovered claimed identifier' });
    }

    // The identity that the provider vouches for must be the one that was
    // discovered for the claimed identifier: its local identifier at the
    // provider or, if it has none, the claimed identifier itself. Otherwise
    // any user of the provider could be taken for any other.
    var identity = params['openid.identity'];
    if (provider.localIdentifier) {
      if (provider.localIdentifier != identity) {
        return callback({ message: 'Identity in assertion response does not match discovered local identifier' });
      }
    }
    else if (typeof identity !== 'string' ||
      (identity !== provider.claimedIdentifier && _getCanonicalClaimedIdentifier(identity) !== claimedIdentifier &&
        !(_isNormalUrl(_getCanonicalClaimedIdentifier(identity)) && _isSameUrl(_getCanonicalClaimedIdentifier(identity), claimedIdentifier)))) {
      return callback({ message: 'Identity in assertion response does not match discovered identifier' });
    }

    return _checkSignature(params, provider, stateless, function (error, result) {
      if (error) {
        return callback(error);
      }
      if (extensions && result.authenticated) {
        // Extensions only get to see what the provider has signed
        var signedParams = _getSignedParams(params);
        for (var ext in extensions) {
          if (!hasOwnProperty(extensions, ext)) {
            continue;
          }
          var instance = extensions[ext];
          // What an extension fills in comes from the provider, so it must
          // not replace the result of the authentication itself
          var filled = Object.create(null);
          try {
            instance.fillResult(signedParams, filled);
          }
          catch (e) {
            return callback({ message: 'Invalid extension response from OpenID provider' }, { authenticated: false });
          }
          for (var key in filled) {
            if (key !== 'authenticated' && key !== 'claimedIdentifier' && key !== '__proto__') {
              result[key] = filled[key];
            }
          }
        }
      }

      if (result && result.authenticated) {
        _verifiedBy.set(result, provider.endpoint);
      }
      return callback(null, result);
    });
  }

  if (noMatch) {
    return noMatch();
  }
  callback({ message: 'No valid providers were discovered for the asserted claimed identifier' });
}

var _checkSignature = function (params, provider, stateless, callback) {
  if (!_isDef(params['openid.signed']) ||
    !_isDef(params['openid.sig'])) {
    return callback({ message: 'No signature in response' }, { authenticated: false });
  }

  if (!_requiredFieldsAreSigned(params)) {
    return callback({ message: 'Signature does not cover all fields that are required to be signed' }, { authenticated: false });
  }

  // A provider that no longer accepts the association it was asked to use
  // says so with openid.invalidate_handle, and has then signed with a key of
  // its own. Such a response can only be verified by asking the provider.
  if (stateless || _isDef(params['openid.invalidate_handle'])) {
    _checkSignatureUsingProvider(params, provider, callback);
  }
  else {
    _checkSignatureUsingAssociation(params, provider, callback);
  }
}

// OpenID Authentication 2.0, sections 10.1 and 11.4: the signature must cover
// op_endpoint, return_to, response_nonce and assoc_handle, plus claimed_id and
// identity when they are present. For OpenID 1.x, identity and return_to.
var _requiredFieldsAreSigned = function (params) {
  if (typeof params['openid.signed'] !== 'string') {
    return false;
  }
  var signed = params['openid.signed'].split(',');
  // The signed message is a list of "name:value" lines, so a name with a
  // colon or a line break, or a value with a line break, would let the same
  // signature cover different fields. A name is signed once: repeating it
  // would only make the signed message, and the work of checking it, larger.
  var seen = Object.create(null);
  for (var k = 0; k < signed.length; k++) {
    var value = params['openid.' + signed[k]];
    if (!signed[k] || seen[signed[k]] || /[:\r\n]/.test(signed[k]) || (_isDef(value) && (typeof value !== 'string' || /[\r\n]/.test(value)))) {
      return false;
    }
    seen[signed[k]] = true;
  }
  var required = _isOpenId2Response(params)
    ? ['op_endpoint', 'return_to', 'response_nonce', 'assoc_handle']
    : ['return_to'];
  var whenPresent = ['claimed_id', 'identity'];
  for (var i = 0; i < whenPresent.length; i++) {
    if (_isDef(params['openid.' + whenPresent[i]])) {
      required.push(whenPresent[i]);
    }
  }
  for (var j = 0; j < required.length; j++) {
    if (signed.indexOf(required[j]) === -1) {
      return false;
    }
  }
  return true;
}

var _getSignedParams = function (params) {
  var signedParams = {};
  var signed = params['openid.signed'].split(',');
  for (var i = 0; i < signed.length; i++) {
    var key = 'openid.' + signed[i];
    if (hasOwnProperty(params, key)) {
      signedParams[key] = params[key];
    }
  }
  return signedParams;
}

var _checkSignatureUsingAssociation = function (params, provider, callback) {
  if (!_isDef(params['openid.assoc_handle'])) {
    return callback({ message: 'No association handle in provider response. Find out whether the provider supports associations and/or use stateless mode.' });
  }
  // A handle is at most 255 printable ASCII characters
  if (typeof params['openid.assoc_handle'] !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(params['openid.assoc_handle']) ||
    typeof provider.endpoint !== 'string') {
    return callback({ message: 'Invalid association handle' }, { authenticated: false });
  }
  openid.loadAssociation(params['openid.assoc_handle'], function (error, association) {
    if (error) {
      return callback({ message: 'Error loading association' }, { authenticated: false });
    }
    if (!association) {
      return callback({ message: 'Invalid association handle' }, { authenticated: false });
    }
    // The association must have been made with the provider that was
    // discovered for the identifier. Otherwise anyone who can get this relying
    // party to associate with a provider of their own could sign for others.
    if (!association.provider ||
      association.provider.endpoint !== provider.endpoint ||
      _isOpenId2Provider(association.provider) !== _isOpenId2Provider(provider)) {
      return callback({ message: 'Association handle does not match the discovered provider' }, { authenticated: false });
    }
    if (_isOpenId2Provider(provider) && association.provider.endpoint !== params['openid.op_endpoint']) {
      return callback({ message: 'Association handle does not match provided endpoint' }, { authenticated: false });
    }

    var message = '';
    var signedParams = params['openid.signed'].split(',');
    for (var i = 0; i < signedParams.length; i++) {
      var param = signedParams[i];
      var value = params['openid.' + param];
      if (!_isDef(value)) {
        return callback({ message: 'At least one parameter referred in signature is not present in response' }, { authenticated: false });
      }
      message += param + ':' + value + '\n';
    }

    var valid = false;
    try {
      var hmac = crypto.createHmac(association.type, _buffer(association.secret, 'base64'));
      hmac.update(message, 'utf8');
      var ourSignature = _buffer(hmac.digest('base64'), 'utf8');
      var theirSignature = _buffer(String(params['openid.sig']), 'utf8');
      valid = ourSignature.length === theirSignature.length && crypto.timingSafeEqual(ourSignature, theirSignature);
    }
    catch (e) {
      valid = false; // The association is not usable
    }

    if (valid) {
      callback(null, { authenticated: true, claimedIdentifier: _isOpenId2Provider(provider) ? params['openid.claimed_id'] : provider.claimedIdentifier });
    }
    else {
      callback({ message: 'Invalid signature' }, { authenticated: false });
    }
  }, provider);
}

// Removes an association that its provider has declared invalid
var _invalidateAssociation = function (handle, provider) {
  openid.loadAssociation(handle, function (error, association) {
    if (!error && association && association.provider && association.provider.endpoint === provider.endpoint) {
      openid.removeAssociation(handle, provider);
    }
  }, provider);
}

var _checkSignatureUsingProvider = function (params, provider, callback) {
  var requestParams =
  {
    'openid.mode': 'check_authentication'
  };
  for (var key in params) {
    // Only the fields of the response are sent, and none that could add a
    // line to an answer that echoes it
    if (hasOwnProperty(params, key) && key != 'openid.mode' && key.indexOf('openid.') === 0) {
      if (/[\r\n]/.test(key) || /[\r\n]/.test(params[key])) {
        return callback({ message: 'Invalid assertion response' }, { authenticated: false });
      }
      requestParams[key] = params[key];
    }
  }

  // Always ask the discovered provider, never an endpoint named by the response
  _post(provider.endpoint, requestParams, function (data, headers, statusCode) {
    if (statusCode != 200 || data == null) {
      return callback({ message: 'Invalid assertion response from provider' }, { authenticated: false });
    }
    else {
      // The answer must say whether the signature is valid exactly once
      if (data.split('\n').filter(function (line) { return line.indexOf('is_valid:') === 0; }).length !== 1) {
        return callback({ message: 'Invalid assertion response from provider' }, { authenticated: false });
      }
      data = _decodePostData(data);
      if (typeof data['invalidate_handle'] === 'string' && data['invalidate_handle']) {
        _invalidateAssociation(data['invalidate_handle'], provider);
      }
      if (data['is_valid'] == 'true') {
        return callback(null, { authenticated: true, claimedIdentifier: _isOpenId2Provider(provider) ? params['openid.claimed_id'] : provider.claimedIdentifier });
      }
      else {
        return callback({ message: 'Invalid signature' }, { authenticated: false });
      }
    }
  });

}


var _getCanonicalClaimedIdentifier = function (claimedIdentifier) {
  if (!claimedIdentifier) {
    return claimedIdentifier;
  }

  var index = claimedIdentifier.indexOf('#');
  if (index !== -1) {
    return claimedIdentifier.substring(0, index);
  }

  return claimedIdentifier;
};

/* ==================================================================
 * Extensions
 * ================================================================== 
 */

// The alias that the response uses for an extension. An alias is a short
// name; anything else is not used.
var _getExtensionAlias = function (params, ns) {
  for (var k in params) {
    if (k.indexOf('openid.ns.') === 0 && params[k] == ns) {
      var alias = k.substring('openid.ns.'.length);
      if (/^[A-Za-z0-9_-]{1,64}$/.test(alias)) {
        return alias;
      }
    }
  }
}

/* 
 * Simple Registration Extension
 * http://openid.net/specs/openid-simple-registration-extension-1_1-01.html
 */

var sreg_keys = ['nickname', 'email', 'fullname', 'dob', 'gender', 'postcode', 'country', 'language', 'timezone'];

openid.SimpleRegistration = function SimpleRegistration(options) {
  this.requestParams = { 'openid.ns.sreg': 'http://openid.net/extensions/sreg/1.1' };
  if (options.policy_url)
    this.requestParams['openid.sreg.policy_url'] = options.policy_url;
  var required = [];
  var optional = [];
  for (var i = 0; i < sreg_keys.length; i++) {
    var key = sreg_keys[i];
    if (options[key]) {
      if (options[key] == 'required') {
        required.push(key);
      }
      else {
        optional.push(key);
      }
    }
    if (required.length) {
      this.requestParams['openid.sreg.required'] = required.join(',');
    }
    if (optional.length) {
      this.requestParams['openid.sreg.optional'] = optional.join(',');
    }
  }
};

openid.SimpleRegistration.prototype.fillResult = function (params, result) {
  var extension = _getExtensionAlias(params, 'http://openid.net/extensions/sreg/1.1') || 'sreg';
  for (var i = 0; i < sreg_keys.length; i++) {
    var key = sreg_keys[i];
    if (params['openid.' + extension + '.' + key]) {
      result[key] = params['openid.' + extension + '.' + key];
    }
  }
};

/* 
 * User Interface Extension
 * http://svn.openid.net/repos/specifications/user_interface/1.0/trunk/openid-user-interface-extension-1_0.html 
 */
openid.UserInterface = function UserInterface(options) {
  if (typeof (options) != 'object') {
    options = { mode: options || 'popup' };
  }

  this.requestParams = { 'openid.ns.ui': 'http://specs.openid.net/extensions/ui/1.0' };
  for (var k in options) {
    this.requestParams['openid.ui.' + k] = options[k];
  }
};

openid.UserInterface.prototype.fillResult = function (params, result) {
  // TODO: Fill results
}

/* 
 * Attribute Exchange Extension
 * http://openid.net/specs/openid-attribute-exchange-1_0.html 
 * Also see:
 *  - http://www.axschema.org/types/ 
 *  - http://code.google.com/intl/en-US/apis/accounts/docs/OpenID.html#Parameters
 */

var attributeMapping =
{
  'http://axschema.org/contact/country/home': 'country'
  , 'http://axschema.org/contact/email': 'email'
  , 'http://axschema.org/namePerson/first': 'firstname'
  , 'http://axschema.org/pref/language': 'language'
  , 'http://axschema.org/namePerson/last': 'lastname'
  // The following are not in the Google document:
  , 'http://axschema.org/namePerson/friendly': 'nickname'
  , 'http://axschema.org/namePerson': 'fullname'
};

openid.AttributeExchange = function AttributeExchange(options) {
  this.requestParams = {
    'openid.ns.ax': 'http://openid.net/srv/ax/1.0',
    'openid.ax.mode': 'fetch_request'
  };
  var required = [];
  var optional = [];
  for (var ns in options) {
    if (!hasOwnProperty(options, ns)) { continue; }
    if (options[ns] == 'required') {
      required.push(ns);
    }
    else {
      optional.push(ns);
    }
  }
  var self = this;
  required = required.map(function (ns, i) {
    var attr = attributeMapping[ns] || 'req' + i;
    self.requestParams['openid.ax.type.' + attr] = ns;
    return attr;
  });
  optional = optional.map(function (ns, i) {
    var attr = attributeMapping[ns] || 'opt' + i;
    self.requestParams['openid.ax.type.' + attr] = ns;
    return attr;
  });
  if (required.length) {
    this.requestParams['openid.ax.required'] = required.join(',');
  }
  if (optional.length) {
    this.requestParams['openid.ax.if_available'] = optional.join(',');
  }
}

openid.AttributeExchange.prototype.fillResult = function (params, result) {
  var extension = _getExtensionAlias(params, 'http://openid.net/srv/ax/1.0') || 'ax';
  var regex = new RegExp('^openid\\.' + extension + '\\.(value|type|count)\\.(\\w+)(\\.(\\d+)){0,1}$');
  var aliases = Object.create(null);
  var counters = Object.create(null);
  var values = Object.create(null);
  for (var k in params) {
    if (!hasOwnProperty(params, k)) { continue; }
    var matches = k.match(regex);
    if (!matches) {
      continue;
    }
    if (matches[1] == 'type') {
      aliases[params[k]] = matches[2];
    }
    else if (matches[1] == 'count') {
      //counter sanitization
      var count = parseInt(params[k], 10);

      // values number limitation (potential attack by overflow ?)
      counters[matches[2]] = (count < AX_MAX_VALUES_COUNT) ? count : AX_MAX_VALUES_COUNT;
    }
    else {
      if (matches[3]) {
        //matches multi-value, aka "count" aliases

        //counter sanitization
        var count = parseInt(matches[4], 10);

        // "in bounds" verification
        if (count > 0 && count <= (counters[matches[2]] || AX_MAX_VALUES_COUNT)) {
          if (!Array.isArray(values[matches[2]])) {
            values[matches[2]] = [];
          }
          values[matches[2]][count - 1] = params[k];
        }
      }
      else {
        //matches single-value aliases
        values[matches[2]] = params[k];
      }
    }
  }
  for (var ns in aliases) {
    if (aliases[ns] in values) {
      result[aliases[ns]] = values[aliases[ns]];
      result[ns] = values[aliases[ns]];
    }
  }
}

openid.OAuthHybrid = function (options) {
  this.requestParams = {
    'openid.ns.oauth': 'http://specs.openid.net/extensions/oauth/1.0',
    'openid.oauth.consumer': options['consumerKey'],
    'openid.oauth.scope': options['scope']
  };
}

openid.OAuthHybrid.prototype.fillResult = function (params, result) {
  var extension = _getExtensionAlias(params, 'http://specs.openid.net/extensions/oauth/1.0') || 'oauth'
    , token_attr = 'openid.' + extension + '.request_token';


  if (params[token_attr] !== undefined) {
    result['request_token'] = params[token_attr];
  }
};

/* 
 * Provider Authentication Policy Extension (PAPE)
 * http://openid.net/specs/openid-provider-authentication-policy-extension-1_0.html
 * 
 * Note that this extension does not validate that the provider is obeying the
 * authentication request, it only allows the request to be made.
 *
 * TODO: verify requested 'max_auth_age' against response 'auth_time'
 * TODO: verify requested 'auth_level.ns.<cust>' (etc) against response 'auth_level.ns.<cust>'
 * TODO: verify requested 'preferred_auth_policies' against response 'auth_policies'
 *
 */

/* Just the keys that aren't open to customisation */
var pape_request_keys = ['max_auth_age', 'preferred_auth_policies', 'preferred_auth_level_types'];
var pape_response_keys = ['auth_policies', 'auth_time']

/* Some short-hand mappings for auth_policies */
var papePolicyNameMap =
{
  'phishing-resistant': 'http://schemas.openid.net/pape/policies/2007/06/phishing-resistant',
  'multi-factor': 'http://schemas.openid.net/pape/policies/2007/06/multi-factor',
  'multi-factor-physical': 'http://schemas.openid.net/pape/policies/2007/06/multi-factor-physical',
  'none': 'http://schemas.openid.net/pape/policies/2007/06/none'
}

openid.PAPE = function PAPE(options) {
  this.requestParams = { 'openid.ns.pape': 'http://specs.openid.net/extensions/pape/1.0' };
  for (var k in options) {
    if (k === 'preferred_auth_policies') {
      this.requestParams['openid.pape.' + k] = _getLongPolicyName(options[k]);
    } else {
      this.requestParams['openid.pape.' + k] = options[k];
    }
  }
};

/* you can express multiple pape 'preferred_auth_policies', so replace each
 * with the full policy URI as per papePolicyNameMapping. 
 */
var _getLongPolicyName = function (policyNames) {
  var policies = policyNames.split(' ');
  for (var i = 0; i < policies.length; i++) {
    if (policies[i] in papePolicyNameMap) {
      policies[i] = papePolicyNameMap[policies[i]];
    }
  }
  return policies.join(' ');
}

var _getShortPolicyName = function (policyNames) {
  var policies = policyNames.split(' ');
  for (var i = 0; i < policies.length; i++) {
    for (shortName in papePolicyNameMap) {
      if (papePolicyNameMap[shortName] === policies[i]) {
        policies[i] = shortName;
      }
    }
  }
  return policies.join(' ');
}

openid.PAPE.prototype.fillResult = function (params, result) {
  var extension = _getExtensionAlias(params, 'http://specs.openid.net/extensions/pape/1.0') || 'pape';
  var paramString = 'openid.' + extension + '.';
  var thisParam;
  for (var p in params) {
    if (hasOwnProperty(params, p)) {
      if (p.substr(0, paramString.length) === paramString) {
        thisParam = p.substr(paramString.length);
        if (thisParam === 'auth_policies') {
          result[thisParam] = _getShortPolicyName(params[p]);
        } else {
          result[thisParam] = params[p];
        }
      }
    }
  }
}
