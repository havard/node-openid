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

const { access } = require('fs');

var Buffer = require('buffer').Buffer,
  crypto = require('crypto'),
  http = require('./http'),
  querystring = require('querystring'),
  url = require('url'),
  xrds = require('./lib/xrds');

// Without a prototype, so that keys such as "constructor" are not found
var _associations = Object.create(null);
var _discoveries = Object.create(null);
var _nonces = Object.create(null);

var OPENID_2_NS = 'http://specs.openid.net/auth/2.0';
var OPENID_1_NS = ['http://openid.net/signon/1.1', 'http://openid.net/signon/1.0'];
var _noncesPruned = 0;

var AX_MAX_VALUES_COUNT = 1000;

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

// The longest delay setTimeout accepts; longer delays fire immediately
var MAX_TIMER_DELAY = 2147483647;

var _removeAssociationAt = function (handle, association, expiryTime) {
  var timer = setTimeout(function () {
    if (_associations[handle] !== association) {
      return; // Already removed or replaced
    }
    if (Date.now() < expiryTime) {
      _removeAssociationAt(handle, association, expiryTime);
    }
    else {
      // Also when the expiry time is not a number
      openid.removeAssociation(handle);
    }
  }, Math.max(0, Math.min(expiryTime - Date.now(), MAX_TIMER_DELAY)));
  if (timer.unref) {
    timer.unref(); // Do not keep the process alive for this
  }
}

openid.saveAssociation = function (provider, type, handle, secret, expiry_time_in_seconds, callback) {
  var association = { provider: provider, type: type, secret: secret };
  _associations[handle] = association;
  _removeAssociationAt(handle, association, Date.now() + expiry_time_in_seconds * 1000);
  callback(null); // Custom implementations may report error as first argument
}

openid.loadAssociation = function (handle, callback) {
  if (_isDef(_associations[handle])) {
    callback(null, _associations[handle]);
  }
  else {
    callback(null, null);
  }
}

openid.removeAssociation = function (handle) {
  delete _associations[handle];
  return true;
}

openid.saveDiscoveredInformation = function (key, provider, callback) {
  _discoveries[key] = provider;
  return callback(null);
}

openid.loadDiscoveredInformation = function (key, callback) {
  if (!_isDef(_discoveries[key])) {
    return callback(null, null);
  }

  return callback(null, _discoveries[key]);
}

// Saves a nonce so that the assertion it came with cannot be used again.
// Calls back with (error, saved), where saved is false if the nonce was
// already saved, which means that the assertion is replayed. The nonce does
// not need to be kept for longer than expiry_time_in_seconds.
openid.saveNonce = function (nonce, expiry_time_in_seconds, callback) {
  var now = Date.now();
  if (now - _noncesPruned > 60000) {
    _noncesPruned = now;
    for (var key in _nonces) {
      if (hasOwnProperty(_nonces, key) && _nonces[key] <= now) {
        delete _nonces[key];
      }
    }
  }

  if (hasOwnProperty(_nonces, nonce) && _nonces[nonce] > now) {
    return callback(null, false);
  }

  _nonces[nonce] = now + expiry_time_in_seconds * 1000;
  return callback(null, true);
}

var _buildUrl = function (theUrl, params) {
  theUrl = url.parse(theUrl, true);
  delete theUrl['search'];
  if (params) {
    if (!theUrl.query) {
      theUrl.query = params;
    }
    else {
      for (var key in params) {
        if (hasOwnProperty(params, key)) {
          theUrl.query[key] = params[key];
        }
      }
    }
  }

  return url.format(theUrl);
}
var _decodePostData = function (data) {
  var lines = data.split('\n');
  var result = {};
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
var _normalizeIdentifier = function (identifier) {
  identifier = identifier.replace(/^\s+|\s+$/g, '');
  if (!identifier)
    return null;
  if (identifier.indexOf('xri://') === 0) {
    identifier = identifier.substring(6);
  }

  if (/^[(=@\+\$!]/.test(identifier)) {
    return identifier;
  }

  if (identifier.indexOf('http') === 0) {
    return identifier;
  }
  return 'http://' + identifier;
}

var _parseXrds = function (xrdsUrl, xrdsData) {
  var services = xrds.parse(xrdsData);
  if (services == null) {
    return null;
  }

  var providers = [];
  for (var i = 0, len = services.length; i < len; ++i) {
    var service = services[i];
    var provider = {};

    provider.endpoint = service.uri;
    // Only the XRI resolver that discover() itself asks may say what the
    // claimed identifier is. Any other XRDS document is under the control of
    // whoever the identifier belongs to, and could name someone else.
    if (/^https:\/\/xri\.net\//.test(xrdsUrl)) {
      provider.claimedIdentifier = service.id;
    }
    if (service.type == 'http://specs.openid.net/auth/2.0/signon') {
      provider.version = 'http://specs.openid.net/auth/2.0';
      provider.localIdentifier = service.id;
    }
    else if (service.type == 'http://specs.openid.net/auth/2.0/server') {
      provider.version = 'http://specs.openid.net/auth/2.0';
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

// Finds the attribute text of every <name ...> tag in html. Each part of the
// page is scanned once: the lazy regular expressions used here before took
// cubic time on pages with many unclosed tags.
var _findTags = function (html, name) {
  var tagRegex = new RegExp('<' + name + '(\\s[^<>]*)>', 'ig');
  var tags = [];
  var match;
  while ((match = tagRegex.exec(html))) {
    tags.push(match[1]);
  }
  return tags;
}

var _matchMetaTag = function (html) {
  var tags = _findTags(html, 'meta');
  for (var i = 0; i < tags.length; i++) {
    if (!/http-equiv=["']x-xrds-location["']/i.test(tags[i])) {
      continue;
    }
    var contentMatches = /content=["']([^"']*)["']/i.exec(tags[i]);
    if (contentMatches) {
      return contentMatches[1];
    }
  }

  return null;
}

var _matchLinkTag = function (html, rel) {
  var tags = _findTags(html, 'link');
  for (var i = 0; i < tags.length; i++) {
    var relMatches = /rel=["']([^"']*)["']/i.exec(tags[i]);
    if (!relMatches || relMatches[1].toLowerCase().indexOf(rel) === -1) {
      continue;
    }
    var href = /href=["']([^"']*)["']/i.exec(tags[i]);
    return href ? href[1] : null;
  }

  return null;
}

var _parseHtml = function (htmlUrl, html, callback, hops) {
  var metaUrl = _matchMetaTag(html);
  if (metaUrl != null) {
    return _resolveXri(metaUrl, callback, hops + 1);
  }

  var provider = _matchLinkTag(html, 'openid2.provider');
  if (provider == null) {
    provider = _matchLinkTag(html, 'openid.server');
    if (provider == null) {
      callback(null);
    }
    else {
      var localId = _matchLinkTag(html, 'openid.delegate');
      callback([{
        version: 'http://openid.net/signon/1.1',
        endpoint: provider,
        claimedIdentifier: htmlUrl,
        localIdentifier: localId
      }]);
    }
  }
  else {
    var localId = _matchLinkTag(html, 'openid2.local_id');
    callback([{
      version: 'http://specs.openid.net/auth/2.0/signon',
      endpoint: provider,
      claimedIdentifier: htmlUrl,
      localIdentifier: localId
    }]);
  }
}

var _parseHostMeta = function (hostMeta, callback) {
  var match = /^Link: <([^\n\r]+?)>;/.exec(hostMeta);
  if (match != null && match.length > 0) {
    var xriUrl = match[1];
    _resolveXri(xriUrl, callback);
  }
  else {
    callback(null);
  }
}

var _resolveXri = function (xriUrl, callback, hops) {
  if (!hops) {
    hops = 1;
  }
  else if (hops >= 5) {
    return callback(null);
  }

  _get(xriUrl, null, function (data, headers, statusCode) {
    if (statusCode != 200) {
      return callback(null);
    }

    var xrdsLocation = headers['x-xrds-location'];
    if (_isDef(xrdsLocation)) {
      _get(xrdsLocation, null, function (data, headers, statusCode) {
        if (statusCode != 200 || data == null) {
          callback(null);
        }
        else {
          callback(_parseXrds(xrdsLocation, data));
        }
      });
    }
    else if (data != null) {
      var contentType = headers['content-type'];
      // text/xml is not compliant, but some hosting providers refuse header
      // changes, so text/xml is encountered
      if (contentType && (contentType.indexOf('application/xrds+xml') === 0 || contentType.indexOf('text/xml') === 0)) {
        return callback(_parseXrds(xriUrl, data));
      }
      else {
        return _resolveHtml(xriUrl, callback, hops + 1, data);
      }
    }
  });
}

var _resolveHtml = function (identifier, callback, hops, data) {
  if (!hops) {
    hops = 1;
  }
  else if (hops >= 5) {
    return callback(null);
  }

  if (data == null) {
    _get(identifier, null, function (data, headers, statusCode) {
      if (statusCode != 200 || data == null) {
        callback(null);
      }
      else {
        _parseHtml(identifier, data, callback, hops + 1);
      }
    });
  }
  else {
    _parseHtml(identifier, data, callback, hops);
  }

}

var _resolveHostMeta = function (identifier, strict, callback, fallBackToProxy) {
  var host = url.parse(identifier);
  var hostMetaUrl;
  if (fallBackToProxy && !strict) {
    hostMetaUrl = 'https://www.google.com/accounts/o8/.well-known/host-meta?hd=' + host.host;
  }
  else {
    hostMetaUrl = host.protocol + '//' + host.host + '/.well-known/host-meta';
  }
  if (!hostMetaUrl) {
    callback(null);
  }
  else {
    _get(hostMetaUrl, null, function (data, headers, statusCode) {
      if (statusCode != 200 || data == null) {
        if (!fallBackToProxy && !strict) {
          _resolveHostMeta(identifier, strict, callback, true);
        }
        else {
          callback(null);
        }
      }
      else {
        //Attempt to parse the data but if this fails it may be because
        //the response to hostMetaUrl was some other http/html resource.
        //Therefore fallback to the proxy if no providers are found.
        _parseHostMeta(data, function (providers) {
          if ((providers == null || providers.length == 0) && !fallBackToProxy && !strict) {
            _resolveHostMeta(identifier, strict, callback, true);
          }
          else {
            callback(providers);
          }
        });
      }
    });
  }
}

openid.discover = function (identifier, strict, callback) {
  identifier = _normalizeIdentifier(identifier);
  if (!identifier) {
    return callback({ message: 'Invalid identifier' }, null);
  }
  if (identifier.indexOf('http') !== 0) {
    // XRDS
    identifier = 'https://xri.net/' + identifier + '?_xrd_r=application/xrds%2Bxml';
  }

  // Try XRDS/Yadis discovery
  _resolveXri(identifier, function (providers) {
    if (providers == null || providers.length == 0) {
      // Fallback to HTML discovery
      _resolveHtml(identifier, function (providers) {
        if (providers == null || providers.length == 0) {
          _resolveHostMeta(identifier, strict, function (providers) {
            callback(null, providers);
          });
        }
        else {
          callback(null, providers);
        }
      });
    }
    else {
      // Add claimed identifier to providers with local identifiers
      // and OpenID 1.0/1.1 providers to ensure correct resolution 
      // of identities and services
      for (var i = 0, len = providers.length; i < len; ++i) {
        var provider = providers[i];
        if (!provider.claimedIdentifier &&
          (provider.localIdentifier || provider.version.indexOf('2.0') === -1)) {
          provider.claimedIdentifier = identifier;
        }
      }
      callback(null, providers);
    }
  });
}

var _createDiffieHellmanKeyExchange = function (algorithm) {
  var defaultPrime = 'ANz5OguIOXLsDhmYmsWizjEOHTdxfo2Vcbt2I3MYZuYe91ouJ4mLBX+YkcLiemOcPym2CBRYHNOyyjmG0mg3BVd9RcLn5S3IHHoXGHblzqdLFEi/368Ygo79JRnxTkXjgmY0rxlJ5bU1zIKaSDuKdiI+XUkKJX8Fvf8W8vsixYOr';

  var dh = crypto.createDiffieHellman(defaultPrime, 'base64');

  dh.generateKeys();

  return dh;
}

openid.associate = function (provider, callback, strict, algorithm) {
  var associationParameters = _generateAssociationRequestParameters(provider.version, algorithm);
  algorithm = associationParameters.algorithm;
  var params = associationParameters.params;

  var dh = null;
  if (algorithm.indexOf('no-encryption') === -1) {
    dh = _createDiffieHellmanKeyExchange(algorithm);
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
          return openid.associate(provider, callback, strict, 'no-encryption-256');
        }
      }
      else if (algorithm == 'no-encryption-256') {
        if (strict && provider.endpoint.toLowerCase().indexOf('https:') !== 0) {
          return callback('Channel is insecure and no encryption method is supported by provider', null);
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
          return openid.associate(provider, callback, strict, 'no-encryption');
        }
      }
      else if (algorithm == 'DH-SHA256') {
        return openid.associate(provider, callback, strict, 'DH-SHA1');
      }
    }

    if (data.error) {
      callback({ message: data.error }, data);
    }
    else {
      var secret = null;

      var hashAlgorithm = algorithm.indexOf('256') !== -1 ? 'sha256' : 'sha1';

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

      if (!_isDef(data.assoc_handle)) {
        return callback({ message: 'OpenID provider does not seem to support association; you need to use stateless mode' }, null);
      }

      openid.saveAssociation(provider, hashAlgorithm,
        data.assoc_handle, secret, data.expires_in * 1, function (error) {
          if (error) {
            return callback(error);
          }
          callback(null, data);
        });
    }
  });
}

var _generateAssociationRequestParameters = function (version, algorithm) {
  var params = {
    'openid.mode': 'associate',
  };

  if (version.indexOf('2.0') !== -1) {
    params['openid.ns'] = 'http://specs.openid.net/auth/2.0';
  }

  if (version.indexOf('2.0') === -1 || algorithm == 'DH-SHA1') {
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

    (function chooseProvider(error, authUrl) {
      if (!error && authUrl) {
        var provider = providers[providerIndex];

        if (provider.claimedIdentifier) {
          var useLocalIdentifierAsKey = provider.version.indexOf('2.0') === -1 && provider.localIdentifier && provider.claimedIdentifier != provider.localIdentifier;

          return openid.saveDiscoveredInformation(useLocalIdentifierAsKey ? provider.localIdentifier : provider.claimedIdentifier,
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
          chooseProvider({ message: 'OpenID 1.0/1.1 provider cannot be used without a claimed identifier' });
        }
      }
      if (++providerIndex >= providers.length) {
        return callback({ message: 'No usable providers found for the given identifier' }, null);
      }

      var currentProvider = providers[providerIndex];
      if (stateless) {
        _requestAuthentication(currentProvider, null, returnUrl,
          realm, immediate, extensions || {}, chooseProvider);
      }

      else {
        openid.associate(currentProvider, function (error, answer) {
          if (error || !answer || answer.error) {
            chooseProvider(error || answer.error, null);
          }
          else {
            _requestAuthentication(currentProvider, answer.assoc_handle, returnUrl,
              realm, immediate, extensions || {}, chooseProvider);
          }
        });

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

  callback(null, _buildUrl(provider.endpoint, params));
}

openid.verifyAssertion = function (requestOrUrl, originalReturnUrl, callback, stateless, extensions, strict) {
  extensions = extensions || {};
  var assertionUrl = requestOrUrl;
  if (typeof (requestOrUrl) !== typeof ('')) {
    if (requestOrUrl.method.toUpperCase() == 'POST') {
      if ((requestOrUrl.headers['content-type'] || '').toLowerCase().indexOf('application/x-www-form-urlencoded') === 0) {
        // POST response received
        var data = '';

        requestOrUrl.on('data', function (chunk) {
          data += chunk;
        });

        requestOrUrl.on('end', function () {
          var params = querystring.parse(data);
          return _verifyAssertionData(params, callback, stateless, extensions, strict);
        });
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

  assertionUrl = url.parse(assertionUrl, true);
  var params = assertionUrl.query;

  if (!_verifyReturnUrl(assertionUrl, originalReturnUrl)) {
    return callback({ message: 'Invalid return URL' });
  }
  return _verifyAssertionData(params, callback, stateless, extensions, strict);
}

var _verifyReturnUrl = function (assertionUrl, originalReturnUrl) {
  var receivedReturnUrl = assertionUrl.query['openid.return_to'];
  if (!_isDef(receivedReturnUrl)) {
    return false;
  }

  receivedReturnUrl = url.parse(receivedReturnUrl, true);
  if (!receivedReturnUrl) {
    return false;
  }
  originalReturnUrl = url.parse(originalReturnUrl, true);
  if (!originalReturnUrl) {
    return false;
  }

  if (originalReturnUrl.protocol !== receivedReturnUrl.protocol || // Verify scheme against original return URL
    originalReturnUrl.host !== receivedReturnUrl.host || // Verify authority against original return URL
    originalReturnUrl.pathname !== receivedReturnUrl.pathname) { // Verify path against current request URL
    return false;
  }

  // Any query parameters that are present in the "openid.return_to" URL MUST also be present 
  // with the same values in the URL of the HTTP request the RP received
  for (var param in receivedReturnUrl.query) {
    if (hasOwnProperty(receivedReturnUrl.query, param) && receivedReturnUrl.query[param] !== originalReturnUrl.query[param]) {
      return false;
    }
  }

  return true;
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
  var assertionError = _getAssertionError(params);
  if (assertionError) {
    return callback({ message: assertionError }, { authenticated: false });
  }

  var ns = params['openid.ns'];
  if (_isDef(ns) && ns !== OPENID_2_NS && OPENID_1_NS.indexOf(ns) === -1) {
    return callback({ message: 'Unsupported OpenID version in response' }, { authenticated: false });
  }

  if (!_invalidateAssociationHandleIfRequested(params)) {
    return callback({ message: 'Unable to invalidate association handle' });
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
    _saveNonce(params, function (error, saved) {
      if (error || !saved) {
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
    return params['openid.error'];
  }
  else if (params['openid.mode'] == 'cancel') {
    return 'Authentication cancelled';
  }

  return null;
}

var _invalidateAssociationHandleIfRequested = function (params) {
  if (params['is_valid'] == 'true' && _isDef(params['openid.invalidate_handle'])) {
    if (!openid.removeAssociation(params['openid.invalidate_handle'])) {
      return false;
    }
  }

  return true;
}

var NONCE_MAX_SKEW = 300000; // 5 minutes

var _getNonceTimestamp = function (params) {
  var nonce = params['openid.response_nonce'];
  // At most 255 printable, non-whitespace ASCII characters
  if (typeof nonce !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(nonce)) {
    return null;
  }

  var timestampEnd = nonce.indexOf('Z');
  if (timestampEnd == -1) {
    return null;
  }

  var timestamp = Date.parse(nonce.substring(0, timestampEnd + 1));
  return isNaN(timestamp) ? null : timestamp;
}

// Checks that the nonce is well-formed and recent. Whether it is replayed is
// checked by _saveNonce, after the signature has been verified.
var _checkNonce = function (params) {
  if (!_isOpenId2Response(params)) {
    return true; // OpenID 1.1 has no nonce
  }

  var timestamp = _getNonceTimestamp(params);
  return timestamp !== null && Math.abs(Date.now() - timestamp) <= NONCE_MAX_SKEW;
}

var _saveNonce = function (params, callback) {
  if (!_isOpenId2Response(params)) {
    return callback(null, true); // OpenID 1.1 has no nonce
  }

  // Nonces are unique per OP endpoint, and can be forgotten once their
  // timestamp is too old to be accepted
  var key = params['openid.op_endpoint'] + ' ' + params['openid.response_nonce'];
  var expiry = Math.ceil((_getNonceTimestamp(params) + NONCE_MAX_SKEW - Date.now()) / 1000);
  openid.saveNonce(key, Math.max(expiry, 1), callback);
}

var _verifyDiscoveredInformation = function (params, stateless, extensions, strict, callback) {
  var claimedIdentifier = params['openid.claimed_id'];
  var useLocalIdentifierAsKey = false;
  if (!_isDef(claimedIdentifier)) {
    if (!_isOpenId2Response(params)) {
      // OpenID 1.0/1.1 response without a claimed identifier
      // We need to load discovered information using the
      // local identifier
      useLocalIdentifierAsKey = true;
    }
    else {
      // OpenID 2.0+:
      // If there is no claimed identifier, then the
      // assertion is not about an identity
      return callback(null, { authenticated: false });
    }
  }

  if (useLocalIdentifierAsKey) {
    claimedIdentifier = params['openid.identity'];
  }

  claimedIdentifier = _getCanonicalClaimedIdentifier(claimedIdentifier);
  openid.loadDiscoveredInformation(claimedIdentifier, function (error, provider) {
    if (error) {
      return callback({ message: 'An error occured when loading previously discovered information about the claimed identifier' });
    }

    if (provider) {
      return _verifyAssertionAgainstProviders([provider], params, stateless, extensions, callback);
    }
    else if (useLocalIdentifierAsKey) {
      return callback({ message: 'OpenID 1.0/1.1 response received, but no information has been discovered about the provider. It is likely that this is a fraudulent authentication response.' });
    }

    openid.discover(claimedIdentifier, strict, function (error, providers) {
      if (error) {
        return callback(error);
      }
      if (!providers || !providers.length) {
        return callback({ message: 'No OpenID provider was discovered for the asserted claimed identifier' });
      }

      _verifyAssertionAgainstProviders(providers, params, stateless, extensions, callback);
    });
  });
}

var _verifyAssertionAgainstProviders = function (providers, params, stateless, extensions, callback) {
  for (var i = 0; i < providers.length; ++i) {
    var provider = providers[i];
    // The provider that was discovered for the identifier decides which
    // version of the protocol applies, and the response must be of that
    // version: the checks that follow differ between the versions.
    if (_isOpenId2Provider(provider) !== _isOpenId2Response(params)) {
      continue;
    }

    if (_isOpenId2Provider(provider)) {
      var endpoint = params['openid.op_endpoint'];
      if (provider.endpoint != endpoint) {
        continue;
      }
      if (provider.claimedIdentifier) {
        var claimedIdentifier = _getCanonicalClaimedIdentifier(params['openid.claimed_id']);
        if (provider.claimedIdentifier != claimedIdentifier) {
          return callback({ message: 'Claimed identifier in assertion response does not match discovered claimed identifier' });
        }
      }
    }

    if (!!provider.localIdentifier && provider.localIdentifier != params['openid.identity']) {
      return callback({ message: 'Identity in assertion response does not match discovered local identifier' });
    }

    // An OpenID 1.x response only says who the user is through openid.identity,
    // so it must be the identity that was asked for: the local identifier, or
    // else the claimed identifier, of the discovered provider
    if (!_isOpenId2Provider(provider) && !provider.localIdentifier &&
      (!provider.claimedIdentifier || provider.claimedIdentifier != params['openid.identity'])) {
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
          var filled = {};
          instance.fillResult(signedParams, filled);
          for (var key in filled) {
            if (hasOwnProperty(filled, key) && key !== 'authenticated' && key !== 'claimedIdentifier' && key !== '__proto__') {
              result[key] = filled[key];
            }
          }
        }
      }

      return callback(null, result);
    });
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

  if (stateless) {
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
  // signature cover different fields
  for (var k = 0; k < signed.length; k++) {
    var value = params['openid.' + signed[k]];
    if (/[:\r\n]/.test(signed[k]) || (_isDef(value) && (typeof value !== 'string' || /[\r\n]/.test(value)))) {
      return false;
    }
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

    var hmac = crypto.createHmac(association.type, _buffer(association.secret, 'base64'));
    hmac.update(message, 'utf8');
    var ourSignature = hmac.digest('base64');

    if (ourSignature == params['openid.sig']) {
      callback(null, { authenticated: true, claimedIdentifier: _isOpenId2Provider(provider) ? params['openid.claimed_id'] : provider.claimedIdentifier });
    }
    else {
      callback({ message: 'Invalid signature' }, { authenticated: false });
    }
  });
}

var _checkSignatureUsingProvider = function (params, provider, callback) {
  var requestParams =
  {
    'openid.mode': 'check_authentication'
  };
  for (var key in params) {
    if (hasOwnProperty(params, key) && key != 'openid.mode') {
      requestParams[key] = params[key];
    }
  }

  // Always ask the discovered provider, never an endpoint named by the response
  _post(provider.endpoint, requestParams, function (data, headers, statusCode) {
    if (statusCode != 200 || data == null) {
      return callback({ message: 'Invalid assertion response from provider' }, { authenticated: false });
    }
    else {
      data = _decodePostData(data);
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

var _getExtensionAlias = function (params, ns) {
  for (var k in params)
    if (k.indexOf('openid.ns.') === 0 && params[k] == ns)
      return k.replace("openid.ns.", "");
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
  var aliases = {};
  var counters = {};
  var values = {};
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
          if (!values[matches[2]]) {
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
  var util = require('util');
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
