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

var sax = require('sax');

// Only this much of a document is parsed. XRDS documents are small, and
// the time the parser takes on hostile input grows faster than its size.
var MAX_PARSED_LENGTH = 128 * 1024;
exports.MAX_PARSED_LENGTH = MAX_PARSED_LENGTH;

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

  // Lenient parsing, with tag names in lower case: documents in the wild are
  // not always well-formed
  var parser = sax.parser(false, { lowercase: true });
  var depth = 0;
  var service = null;
  var field = null;
  var text = '';

  var endService = function () {
    if (service.types.length > 0 && service.uri) {
      for (var i = 0; i < service.types.length; i++) {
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

  parser.onerror = function () {
    parser.error = null;
    parser.resume();
  };

  parser.onopentag = function (node) {
    depth++;
    var name = localName(node.name);
    if (!service) {
      if (name === 'service') {
        var priority = parseInt(node.attributes.priority, 10);
        service = { depth: depth, priority: isNaN(priority) ? 0 : priority, types: [] };
      }
    }
    else if (!field && depth === service.depth + 1 && FIELDS[name] === true) {
      field = name;
      text = '';
    }
  };

  parser.ontext = parser.oncdata = function (value) {
    if (field) {
      text += value;
    }
  };

  parser.onclosetag = function () {
    if (service) {
      if (field && depth === service.depth + 1) {
        var value = text.replace(/^\s+|\s+$/g, '');
        if (value) {
          if (field === 'type') {
            service.types.push(value);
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
    depth--;
  };

  try {
    parser.write(data.substring(0, MAX_PARSED_LENGTH)).close();
  }
  catch (e) {
    // What was read before the parser gave up is used
  }

  services.sort(function(a, b) 
  { 
    return a.priority < b.priority 
      ? -1 
      : (a.priority == b.priority ? 0 : 1);
  });

  return services;
}
