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

// The helpers below scan the document once. They replace lazy regular
// expressions that took cubic time on documents with many unclosed tags.

// Finds all <name ...>body</name> elements in data, in document order.
// The body runs from the first '>' after the tag name to the first end tag.
// If anyAttributes is false, the tag name must be followed by '>' or whitespace.
function findElements(data, name, anyAttributes, firstOnly)
{
  var open = '<' + name;
  var close = new RegExp('<\\/' + name + '\\s*>', 'g');
  var found = [];
  var pos = 0;
  while(true)
  {
    var start = data.indexOf(open, pos);
    if(start === -1)
    {
      break;
    }
    var afterName = start + open.length;
    if(!anyAttributes && !/[>\s]/.test(data.charAt(afterName)))
    {
      pos = start + 1;
      continue;
    }
    var gt = data.indexOf('>', afterName);
    if(gt === -1)
    {
      break;
    }
    close.lastIndex = gt + 1;
    var end = close.exec(data);
    if(!end)
    {
      // No end tag from here on, so no later start tag can match either
      break;
    }
    pos = end.index + end[0].length;
    found.push({
      index: start,
      attributes: data.slice(afterName, gt),
      body: data.slice(gt + 1, end.index),
      text: data.slice(start, pos)
    });
    if(firstOnly)
    {
      break;
    }
  }
  return found;
}

// Finds the body of the first <prefix:Delegate>...</prefix:Delegate>, up to
// the last end tag with the same name.
function findDelegate(service)
{
  var lastClose = Object.create(null);
  var closeTag = /<\/([^<>\s]*Delegate)\s*>/g;
  var match;
  while((match = closeTag.exec(service)))
  {
    lastClose[match[1]] = match.index;
  }

  var openTag = /<([^<>\s]*Delegate)\s*>/g;
  while((match = openTag.exec(service)))
  {
    var end = lastClose[match[1]];
    if(end !== undefined && end >= openTag.lastIndex)
    {
      return service.slice(openTag.lastIndex, end);
    }
  }
  return null;
}

exports.parse  = function(data)
{
  data = data.replace(/\r|\n/g, '');
  var services = [];
  var serviceMatches = findElements(data, 'Service', true);

  for(var s = 0, len = serviceMatches.length; s < len; ++s)
  {
    var service = serviceMatches[s].text;
    var svcs = [];
    var priorityMatch = /priority="([^"]*)"/.exec(serviceMatches[s].attributes);
    var priority = 0;
    if(priorityMatch)
    {
      priority = parseInt(priorityMatch[1], 10);
    }

    var types = findElements(service, 'Type', false);
    for(var t = 0; t < types.length; t++)
    {
      svcs.push({ priority: priority, type: types[t].body });
    }

    if(svcs.length == 0)
    {
      continue;
    }

    var localId = findElements(service, 'LocalID', false, true)[0];
    var canonicalId = findElements(service, 'CanonicalID', false, true)[0];
    var idMatch = localId && canonicalId
      ? (localId.index < canonicalId.index ? localId : canonicalId)
      : (localId || canonicalId);
    if(idMatch)
    {
      for(var i = 0; i < svcs.length; i++)
      {
        var svc = svcs[i];
        svc.id = idMatch.body;
      }
    }
    
    var uriMatch = findElements(service, 'URI', false, true)[0];
    if(!uriMatch)
    {
      continue;
    }

    for(var i = 0; i < svcs.length; i++)
    {
      var svc = svcs[i];
      svc.uri = uriMatch.body;
    }

    var delegate = findDelegate(service);
    if(delegate !== null)
    {
      svc.delegate = delegate;
    }

    services.push.apply(services, svcs);
  }

  services.sort(function(a, b) 
  { 
    return a.priority < b.priority 
      ? -1 
      : (a.priority == b.priority ? 0 : 1);
  });

  return services;
}
