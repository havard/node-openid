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

// A small tokenizer for the markup that discovery reads: XRDS documents and
// the head of HTML pages. It reads the document once, from start to end, and
// never looks at a character more than a fixed number of times, so the time
// it takes grows with the size of the document and nothing else. A construct
// that is never closed (a comment, a quoted attribute value, a tag) ends the
// document: nothing after it is read.

var ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

// Only the predefined entities and character references. Entities declared
// in a document are never expanded.
var decode = function (text) {
  if (text.indexOf('&') === -1) {
    return text;
  }
  return text.replace(/&(?:#[xX]([0-9a-fA-F]{1,6})|#([0-9]{1,7})|(amp|lt|gt|quot|apos));/g, function (match, hex, decimal, name) {
    if (name) {
      return ENTITIES[name];
    }
    var code = hex ? parseInt(hex, 16) : parseInt(decimal, 10);
    if (code === 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
      return match;
    }
    return String.fromCodePoint(code);
  });
}

var isSpace = function (c) {
  return c === 32 || c === 9 || c === 10 || c === 13 || c === 12;
}

var isNameStart = function (c) {
  return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c === 95 || c === 58 || c >= 128;
}

// HTML elements whose content is text, not markup
var HTML_TEXT_ELEMENTS = { script: true, style: true, title: true, textarea: true, noscript: true, template: true, xmp: true, iframe: true, noembed: true, noframes: true, plaintext: true };

// Calls handlers.open(name, attributes), handlers.close(name) and
// handlers.text(text, raw) for the document. Names are in lower case. An element
// that closes itself (<a/>) gives open and then close. With options.html,
// the content of script, style, title and the like is not read as markup
// but given as text with raw set, and CDATA sections are not recognised.
exports.tokenize = function (data, handlers, options) {
  var html = !!(options && options.html);
  var length = data.length;
  var pos = 0;
  // Lower case copy, for finding the end of HTML text elements
  var lower = html ? data.toLowerCase() : null;

  while (pos < length) {
    var lt = data.indexOf('<', pos);
    if (lt === -1) {
      handlers.text(decode(data.substring(pos)));
      return;
    }
    if (lt > pos) {
      handlers.text(decode(data.substring(pos, lt)));
    }
    pos = lt;

    var end;
    if (data.startsWith('<!--', pos)) {
      end = data.indexOf('-->', pos + 4);
      if (end === -1) {
        return;
      }
      pos = end + 3;
      continue;
    }
    if (!html && data.startsWith('<![CDATA[', pos)) {
      end = data.indexOf(']]>', pos + 9);
      if (end === -1) {
        return;
      }
      handlers.text(data.substring(pos + 9, end));
      pos = end + 3;
      continue;
    }

    var next = data.charCodeAt(pos + 1);
    if (next === 33 || next === 63) { // <! or <?: declaration or instruction
      end = data.indexOf('>', pos + 2);
      if (end === -1) {
        return;
      }
      // A document type declaration may have declarations of its own
      // between [ and ], which is where it ends
      var subset = next === 33 ? data.indexOf('[', pos + 2) : -1;
      if (subset !== -1 && subset < end) {
        end = data.indexOf(']', subset + 1);
        end = end === -1 ? -1 : data.indexOf('>', end + 1);
        if (end === -1) {
          return;
        }
      }
      pos = end + 1;
      continue;
    }

    var closing = next === 47; // </
    var nameStart = pos + (closing ? 2 : 1);
    if (!isNameStart(data.charCodeAt(nameStart))) {
      // Not a tag: the < is text
      handlers.text('<');
      pos++;
      continue;
    }

    var i = nameStart + 1;
    var c;
    while (i < length && (c = data.charCodeAt(i), !isSpace(c) && c !== 62 && c !== 47)) {
      i++;
    }
    var name = data.substring(nameStart, i).toLowerCase();

    if (closing) {
      end = data.indexOf('>', i);
      if (end === -1) {
        return;
      }
      handlers.close(name);
      pos = end + 1;
      continue;
    }

    // Attributes
    var attributes = Object.create(null);
    var selfClosing = false;
    var closed = false;
    while (i < length) {
      c = data.charCodeAt(i);
      if (isSpace(c)) {
        i++;
        continue;
      }
      if (c === 62) { // >
        closed = true;
        i++;
        break;
      }
      if (c === 47) { // /
        selfClosing = data.charCodeAt(i + 1) === 62;
        i++;
        continue;
      }

      var attributeStart = i;
      i++; // An attribute name has at least one character, whatever it is
      while (i < length && (c = data.charCodeAt(i), !isSpace(c) && c !== 61 && c !== 62 && c !== 47)) {
        i++;
      }
      var attribute = data.substring(attributeStart, i).toLowerCase();
      while (i < length && isSpace(data.charCodeAt(i))) {
        i++;
      }

      var value = '';
      if (data.charCodeAt(i) === 61) { // =
        i++;
        while (i < length && isSpace(data.charCodeAt(i))) {
          i++;
        }
        c = data.charCodeAt(i);
        if (c === 34 || c === 39) { // " or '
          end = data.indexOf(c === 34 ? '"' : "'", i + 1);
          if (end === -1) {
            return;
          }
          value = data.substring(i + 1, end);
          i = end + 1;
        }
        else {
          var valueStart = i;
          while (i < length && (c = data.charCodeAt(i), !isSpace(c) && c !== 62)) {
            i++;
          }
          value = data.substring(valueStart, i);
        }
      }
      // The first of several attributes with the same name counts
      if (!(attribute in attributes)) {
        attributes[attribute] = decode(value);
      }
    }
    if (!closed) {
      return;
    }
    pos = i;

    handlers.open(name, attributes);
    if (selfClosing) {
      handlers.close(name);
    }
    else if (html && HTML_TEXT_ELEMENTS[name] === true) {
      if (name === 'plaintext') {
        return;
      }
      end = lower.indexOf('</' + name, pos);
      if (end === -1) {
        return;
      }
      handlers.text(data.substring(pos, end), true);
      pos = end;
    }
  }
}
