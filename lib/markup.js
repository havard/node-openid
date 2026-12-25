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

// Lower case for the letters A to Z only, so that the result has the same
// length as the input and no other letter becomes one of them
var lowerCase = function (text) {
  return text.replace(/[A-Z]+/g, function (letters) { return letters.toLowerCase(); });
}

var isSpace = function (c) {
  return c === 32 || c === 9 || c === 10 || c === 13 || c === 12;
}

var isNameStart = function (c) {
  return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c === 95 || c === 58 || c >= 128;
}

// HTML elements whose content is text, not markup
var HTML_TEXT_ELEMENTS = { script: true, style: true, title: true, textarea: true, noscript: true, xmp: true, iframe: true, noembed: true, noframes: true, plaintext: true };

// Whether the name of a tag ends at the position: at white space, / or >,
// or at the end of the document
var isNameEnd = function (data, position) {
  var c = data.charCodeAt(position);
  return position >= data.length || isSpace(c) || c === 47 || c === 62;
}

// Finds where the content of an HTML text element ends: at its end tag.
// Returns -1 if it does not end.
var findEndTag = function (lower, name, from) {
  var position = from;
  while (true) {
    position = lower.indexOf('</' + name, position);
    if (position === -1 || isNameEnd(lower, position + 2 + name.length)) {
      return position;
    }
    position += 2;
  }
}

// The same for a script, in which <!-- <script> ... </script> --> does not
// end the script: an end tag only counts outside of a script within a comment
var findScriptEnd = function (lower, from) {
  var length = lower.length;
  var inComment = false;
  var inScript = false;
  var i = from;
  while (i < length) {
    if (!inComment) {
      i = lower.indexOf('<', i);
      if (i === -1) {
        return -1;
      }
      if (lower.startsWith('<!--', i)) {
        inComment = true;
        i += 2; // so that <!--> ends the comment, as it does in a script
      }
      else if (lower.startsWith('</script', i) && isNameEnd(lower, i + 8)) {
        return i;
      }
      else {
        i++;
      }
      continue;
    }

    // Within a comment every character is looked at
    var c = lower.charCodeAt(i);
    if (c === 45 && lower.startsWith('-->', i)) { // -
      inComment = false;
      inScript = false;
      i += 3;
    }
    else if (c === 60 && lower.startsWith('</script', i) && isNameEnd(lower, i + 8)) { // <
      if (!inScript) {
        return i;
      }
      inScript = false;
      i += 8;
    }
    else if (c === 60 && lower.startsWith('<script', i) && isNameEnd(lower, i + 7)) {
      inScript = true;
      i += 7;
    }
    else {
      i++;
    }
  }
  return -1;
}

// Calls handlers.open(name, attributes), handlers.close(name) and
// handlers.text(text, raw) for the document. Names are in lower case. An element
// that closes itself (<a/>) gives open and then close. With options.html,
// the content of script, style, title and the like is not read as markup
// but given as text with raw set, and CDATA sections are not recognised.
// A handler can return false to stop: the rest of the document is not read.
exports.tokenize = function (data, handlers, options) {
  var html = !!(options && options.html);
  var length = data.length;
  var pos = 0;
  // Lower case copy, for finding the end of HTML text elements
  var lower = html ? lowerCase(data) : null;

  while (pos < length) {
    var lt = data.indexOf('<', pos);
    if (lt === -1) {
      handlers.text(decode(data.substring(pos)));
      return;
    }
    if (lt > pos && handlers.text(decode(data.substring(pos, lt))) === false) {
      return;
    }
    pos = lt;

    var end;
    if (data.startsWith('<!--', pos)) {
      if (html && (data.startsWith('>', pos + 4) || data.startsWith('->', pos + 4))) {
        // <!--> and <!---> are whole comments in HTML
        pos = data.indexOf('>', pos + 4) + 1;
        continue;
      }
      end = data.indexOf('--', pos + 4);
      // In HTML a comment also ends at --!>
      while (end !== -1 && !data.startsWith('>', end + 2) && !(html && data.startsWith('!>', end + 2))) {
        end = data.indexOf('--', end + 1);
      }
      if (end === -1) {
        return;
      }
      pos = data.indexOf('>', end) + 1;
      continue;
    }
    if (!html && data.startsWith('<![CDATA[', pos)) {
      end = data.indexOf(']]>', pos + 9);
      if (end === -1) {
        return;
      }
      if (handlers.text(data.substring(pos + 9, end)) === false) {
        return;
      }
      pos = end + 3;
      continue;
    }

    var next = data.charCodeAt(pos + 1);
    if (next === 33 || next === 63) { // <! or <?: declaration or instruction
      end = data.indexOf('>', pos + 2);
      if (end === -1) {
        return;
      }
      // An XML document type declaration may have declarations of its own
      // between [ and ], which is where it ends
      var subset = !html && data.startsWith('<!DOCTYPE', pos) ? data.substring(pos, end).indexOf('[') : -1;
      if (subset !== -1) {
        subset += pos;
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
      if (handlers.text('<') === false) {
        return;
      }
      pos++;
      continue;
    }

    var i = nameStart + 1;
    var c;
    while (i < length && (c = data.charCodeAt(i), !isSpace(c) && c !== 62 && c !== 47)) {
      i++;
    }
    var name = lowerCase(data.substring(nameStart, i));

    if (closing) {
      end = data.indexOf('>', i);
      if (end === -1) {
        return;
      }
      if (handlers.close(name) === false) {
        return;
      }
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
      var attribute = lowerCase(data.substring(attributeStart, i));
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

    if (handlers.open(name, attributes) === false) {
      return;
    }
    if (html && HTML_TEXT_ELEMENTS[name] === true) {
      // In HTML these do not close themselves with />
      if (name === 'plaintext') {
        return;
      }
      end = name === 'script' ? findScriptEnd(lower, pos) : findEndTag(lower, name, pos);
      if (end === -1) {
        return;
      }
      if (handlers.text(data.substring(pos, end), true) === false) {
        return;
      }
      pos = end;
    }
    else if (selfClosing && handlers.close(name) === false) {
      return;
    }
  }
}
