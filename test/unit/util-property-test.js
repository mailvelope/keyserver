'use strict';

const fc = require('fast-check');
const util = require('../../src/lib/util');

describe('Util Property Tests', () => {
  // below the Mocha timeout, so that a slow machine fails with the fast-check report
  const TIME_LIMIT = {interruptAfterTimeLimit: 1500, markInterruptAsFailure: true};
  const localPart = fc.string({unit: 'grapheme', minLength: 1, maxLength: 20});
  // letters and digits of any script; domainToASCII refuses some capitals (Georgian), but not their lower case
  const label = fc.string({unit: fc.string({unit: 'grapheme', minLength: 1, maxLength: 1}).filter(char => /^[\p{L}\p{N}]+$/u.test(char) && char === char.toLowerCase()), minLength: 1, maxLength: 10});
  const domain = fc.oneof(fc.domain(), fc.array(label, {minLength: 2, maxLength: 3}).map(labels => labels.join('.')));
  const email = fc.tuple(localPart, domain).map(parts => parts.join('@'));

  it('should leave a normalized email address unchanged', () => {
    fc.assert(fc.property(email, address => {
      const normalized = util.normalizeEmail(address);
      expect(util.normalizeEmail(normalized)).to.equal(normalized);
    }), {numRuns: 1000, ...TIME_LIMIT});
  });

  it('should normalize an email address independent of its case', () => {
    fc.assert(fc.property(fc.emailAddress(), address => {
      expect(util.normalizeEmail(address.toUpperCase())).to.equal(util.normalizeEmail(address));
    }), TIME_LIMIT);
  });
});
