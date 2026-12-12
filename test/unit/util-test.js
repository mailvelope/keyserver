'use strict';

const util = require('../../src/lib/util');

describe('Util Unit Tests', () => {
  describe('isString', () => {
    it('should be true for string', () => {
      expect(util.isString('asdf')).to.be.true;
    });
    it('should be true for String object', () => {
      expect(util.isString(String('asdf'))).to.be.true;
    });
    it('should be true for empty String', () => {
      expect(util.isString('')).to.be.true;
    });
    it('should be false for undefined', () => {
      expect(util.isString(undefined)).to.be.false;
    });
    it('should be false for Object', () => {
      expect(util.isString({})).to.be.false;
    });
  });

  describe('isTrue', () => {
    it('should be true for "true"', () => {
      expect(util.isTrue('true')).to.be.true;
    });
    it('should be true for true', () => {
      expect(util.isTrue(true)).to.be.true;
    });
    it('should be false for "false"', () => {
      expect(util.isTrue('false')).to.be.false;
    });
    it('should be false for false', () => {
      expect(util.isTrue(false)).to.be.false;
    });
    it('should be true for a random string', () => {
      expect(util.isTrue('asdf')).to.be.false;
    });
    it('should be true for undefined', () => {
      expect(util.isTrue(undefined)).to.be.false;
    });
    it('should be true for null', () => {
      expect(util.isTrue(null)).to.be.false;
    });
  });

  describe('isKeyId', () => {
    it('should be true for 16 byte hex', () => {
      expect(util.isKeyId('0123456789ABCDEF')).to.be.true;
    });
    it('should be false for 16 byte non-hex', () => {
      expect(util.isKeyId('0123456789ABCDEZ')).to.be.false;
    });
    it('should be false for 15 byte hex', () => {
      expect(util.isKeyId('0123456789ABCDE')).to.be.false;
    });
    it('should be false for 17 byte hex', () => {
      expect(util.isKeyId('0123456789ABCDEF0')).to.be.false;
    });
    it('should be false for undefined', () => {
      expect(util.isKeyId(undefined)).to.be.false;
    });
    it('should be false for Object', () => {
      expect(util.isKeyId({})).to.be.false;
    });
  });

  describe('isFingerPrint', () => {
    it('should be true for 40 byte hex', () => {
      expect(util.isFingerPrint('0123456789ABCDEF0123456789ABCDEF01234567')).to.be.true;
    });
    it('should be false for 40 byte non-hex', () => {
      expect(util.isKeyId('0123456789ABCDEF0123456789ABCDEF0123456Z')).to.be.false;
    });
    it('should be false for 39 byte hex', () => {
      expect(util.isFingerPrint('0123456789ABCDEF0123456789ABCDEF0123456')).to.be.false;
    });
    it('should be false for 41 byte hex', () => {
      expect(util.isFingerPrint('0123456789ABCDEF0123456789ABCDEF012345678')).to.be.false;
    });
    it('should be false for undefined', () => {
      expect(util.isFingerPrint(undefined)).to.be.false;
    });
    it('should be false for Object', () => {
      expect(util.isFingerPrint({})).to.be.false;
    });
  });

  describe('isEmail', () => {
    it('should be true valid email', () => {
      expect(util.isEmail('a@b.co')).to.be.true;
    });
    it('should be false for too short TLD', () => {
      expect(util.isEmail('a@b.c')).to.be.false;
    });
    it('should be false for no .', () => {
      expect(util.isEmail('a@bco')).to.be.false;
    });
    it('should be false for no @', () => {
      expect(util.isEmail('ab.co')).to.be.false;
    });
    it('should be false invalid cahr', () => {
      expect(util.isEmail('a<@b.co')).to.be.false;
    });
    it('should be false for undefined', () => {
      expect(util.isEmail(undefined)).to.be.false;
    });
    it('should be false for Object', () => {
      expect(util.isEmail({})).to.be.false;
    });
  });

  describe('normalizeEmail', () => {
    it('should lowercase an ASCII address', () => {
      expect(util.normalizeEmail('Demo@Example.COM')).to.equal('demo@example.com');
    });
    it('should map a Unicode domain to its A-label', () => {
      expect(util.normalizeEmail('Demo@BÜCHER.de')).to.equal('demo@xn--bcher-kva.de');
    });
    it('should keep an A-label domain', () => {
      expect(util.normalizeEmail('demo@xn--bcher-kva.de')).to.equal('demo@xn--bcher-kva.de');
    });
    it('should keep the Unicode local part', () => {
      expect(util.normalizeEmail('Dömo@bücher.de')).to.equal('dömo@xn--bcher-kva.de');
    });
    it('should not cut the domain at a URL delimiter', () => {
      expect(util.normalizeEmail('demo@example.com/evil.example')).to.equal('demo@example.com/evil.example');
    });
    it('should not percent-decode the domain', () => {
      expect(util.normalizeEmail('demo@ex%41mple.com')).to.equal('demo@ex%41mple.com');
    });
    it('should only lowercase a domain the mapper rejects', () => {
      expect(util.normalizeEmail('Demo@XN--ZZ.com')).to.equal('demo@xn--zz.com');
    });
    it('should return undefined for undefined', () => {
      expect(util.normalizeEmail(undefined)).to.be.undefined;
    });
  });

  describe('random', () => {
    it('should generate random 32 char hex string', () => {
      expect(util.random().length).to.equal(32);
    });

    it('should generate random 16 char hex string', () => {
      expect(util.random(8).length).to.equal(16);
    });
  });

  describe('origin', () => {
    it('should work', () => {
      const origin = util.origin('https://keys.example.com');
      expect(origin).to.deep.equal({protocol: 'https', host: 'keys.example.com'});
    });

    it('should work with port', () => {
      const origin = util.origin('http://localhost:8888');
      expect(origin).to.deep.equal({protocol: 'http', host: 'localhost:8888'});
    });
  });

  describe('url', () => {
    it('should work with resource', () => {
      const url = util.url({host: 'localhost', protocol: 'http'}, '/foo');
      expect(url).to.equal('http://localhost/foo');
    });

    it('should work without resource', () => {
      const url = util.url({host: 'localhost', protocol: 'http'});
      expect(url).to.equal('http://localhost');
    });
  });
});
