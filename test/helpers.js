// What the tests need from a test framework, on top of Node's own test
// runner (node:test) and assertions (node:assert): expect() with the few
// matchers in use, test.each, and tests that end by calling done().

const assert = require('assert');
const nodeTest = require('node:test');
const util = require('util');

const DEFAULT_TIMEOUT = 20000;

// Runs a test function that either returns (a promise) or takes done()
const run = (fn, args) => {
  if (fn.length <= args.length) {
    return fn(...args);
  }
  return new Promise((resolve, reject) => {
    let called = false;
    const done = error => {
      if (called) {
        // The test has already ended, so this can only be reported by
        // throwing, which the test runner counts as a failure of the file
        throw new Error('done() was called more than once');
      }
      called = true;
      return error ? reject(error) : resolve();
    };
    try {
      fn(...args, done);
    }
    catch (e) {
      if (called) {
        throw e; // After done(): too late to fail the test by rejecting
      }
      reject(e);
    }
  });
};

const test = (name, fn, timeout) => nodeTest.test(name, { timeout: timeout || DEFAULT_TIMEOUT }, () => run(fn, []));

// test.each([[a, b], ...])('name with %s and %p', (a, b) => { ... })
test.each = rows => (name, fn, timeout) => {
  for (const row of rows) {
    const args = Array.isArray(row) ? row : [row];
    let index = 0;
    const title = name.replace(/%[sp]/g, () => {
      const value = args[index++];
      return typeof value === 'string' ? value : util.inspect(value);
    });
    nodeTest.test(title, { timeout: timeout || DEFAULT_TIMEOUT }, () => run(fn, args));
  }
};

const hook = register => fn => register(() => run(fn, []), { timeout: DEFAULT_TIMEOUT });

// Plain data without properties that are undefined, for comparing with toEqual
const plain = value => {
  if (Array.isArray(value)) {
    return value.map(plain);
  }
  // Only plain objects: anything else (a Date, a Map, an Error) is compared
  // as it is
  if (value && typeof value === 'object' && [Object.prototype, null].indexOf(Object.getPrototypeOf(value)) !== -1) {
    const result = {};
    for (const key of Object.keys(value)) {
      if (value[key] !== undefined) {
        result[key] = plain(value[key]);
      }
    }
    return result;
  }
  return value;
};

const matchers = {
  toBe: (actual, expected) => Object.is(actual, expected),
  toEqual: (actual, expected) => util.isDeepStrictEqual(plain(actual), plain(expected)),
  toBeTruthy: actual => !!actual,
  toBeFalsy: actual => !actual,
  toBeNull: actual => actual === null,
  toMatch: (actual, expected) => typeof actual === 'string' && expected.test(actual),
  toBeLessThan: (actual, expected) => actual < expected,
  toBeLessThanOrEqual: (actual, expected) => actual <= expected,
  toBeGreaterThan: (actual, expected) => actual > expected
};

const expect = actual => {
  const build = negated => {
    const result = {};
    for (const name of Object.keys(matchers)) {
      result[name] = (...expected) => {
        // A string is needed to say whether it matches, also when negated
        if (name === 'toMatch' && typeof actual !== 'string') {
          assert.fail('expect(' + util.inspect(actual) + ').toMatch() needs a string');
        }
        if (matchers[name](actual, ...expected) === negated) {
          assert.fail('expect(' + util.inspect(actual, { depth: 6 }) + ')' + (negated ? '.not.' : '.') + name + '(' +
            expected.map(value => util.inspect(value, { depth: 6 })).join(', ') + ')');
        }
      };
    }
    return result;
  };
  const result = build(false);
  result.not = build(true);
  return result;
};

module.exports = {
  test,
  describe: nodeTest.describe,
  beforeAll: hook(nodeTest.before),
  afterAll: hook(nodeTest.after),
  beforeEach: hook(nodeTest.beforeEach),
  afterEach: hook(nodeTest.afterEach),
  expect
};
