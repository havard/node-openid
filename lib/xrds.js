/* A simple XRDS and Yadis parser written for OpenID for node.js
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

var markup = require('./markup');

// Longer values than this are not used: they are URLs
var MAX_VALUE_LENGTH = 2048;
// At most this many services are read from a document, and returned
var MAX_READ = 1000;
var MAX_SERVICES = 20;

// The elements of a Service that are read, by local name in lower case
var FIELDS = { type: true, uri: true, localid: true, canonicalid: true, delegate: true };

var localName = function (name) {
  return name.substring(name.indexOf(':') + 1);
}

// Returns the services in an XRDS document as a list of
// { priority, type, uri, id, delegate }, one for each Type of each Service,
// ordered by priority. A document that is not well-formed gives the services
// that could be read from it.
exports.parse = function (data) {
  var services = [];
  if (typeof data !== 'string') {
    return services;
  }

  var depth = 0;
  var service = null;
  var field = null;
  var text = '';

  var endService = function () {
    if (service.uri) {
      for (var i = 0; i < service.types.length && services.length < MAX_READ; i++) {
        var entry = { priority: service.priority, type: service.types[i], uri: service.uri };
        if (service.id) {
          entry.id = service.id;
        }
        if (service.delegate) {
          entry.delegate = service.delegate;
        }
        services.push(entry);
      }
    }
    service = null;
    field = null;
  };

  markup.tokenize(data, {
    open: function (name, attributes) {
      depth++;
      name = localName(name);
      if (!service) {
        if (name === 'service') {
          var priority = parseInt(attributes.priority, 10);
          service = { depth: depth, priority: isNaN(priority) ? 0 : priority, types: [] };
        }
      }
      else if (!field && depth === service.depth + 1 && FIELDS[name] === true) {
        field = name;
        text = '';
      }
    },

    text: function (value) {
      if (field && text.length <= MAX_VALUE_LENGTH) {
        text += value;
      }
    },

    close: function () {
      if (service) {
        if (field && depth === service.depth + 1) {
          var value = text.trim();
          if (value && value.length <= MAX_VALUE_LENGTH) {
            if (field === 'type') {
              // The same type more than once adds nothing
              if (service.types.indexOf(value) === -1 && service.types.length < MAX_SERVICES) {
                service.types.push(value);
              }
            }
            else if (field === 'uri') {
              service.uri = service.uri || value;
            }
            else if (field === 'delegate') {
              service.delegate = service.delegate || value;
            }
            else {
              service.id = service.id || value;
            }
          }
          field = null;
        }
        else if (depth === service.depth) {
          endService();
        }
      }
      // An end tag without a start tag does not take the depth below zero
      if (depth > 0) {
        depth--;
      }
    }
  });

  services.sort(function(a, b) 
  { 
    return a.priority < b.priority 
      ? -1 
      : (a.priority == b.priority ? 0 : 1);
  });

  // The ones with the best priority
  return services.slice(0, MAX_SERVICES);
}
