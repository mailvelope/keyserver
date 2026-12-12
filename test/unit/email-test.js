'use strict';

const log = require('../../src/lib/log');
const Email = require('../../src/modules/email');
const nodemailer = require('nodemailer');
const util = require('../../src/lib/util');

describe('Email Unit Tests', () => {
  const sandbox = sinon.createSandbox();
  let email;
  let sendFnStub;

  const template = () => ({
    subject: 'foo',
    text: 'bar',
    html: '<strong>bar</strong>'
  });
  const sender = {
    name: 'Foo Bar',
    email: 'foo@bar.com'
  };
  const userId1 = {
    name: 'name1',
    email: 'email1',
    nonce: 'qwertzuioasdfghjkqwertzuio'
  };
  const keyId = '0123456789ABCDF0';
  const origin = {
    protocol: 'http',
    host: 'localhost:8888'
  };
  const mailOptions = {
    from: sender,
    to: sender,
    subject: 'Hello ✔', // Subject line
    text: 'Hello world 🐴', // plaintext body
    html: '<b>Hello world 🐴</b>' // html body
  };

  beforeEach(() => {
    sendFnStub = sandbox.stub();
    sandbox.stub(nodemailer, 'createTransport').returns({
      sendMail: sendFnStub
    });

    sandbox.stub(log);

    email = new Email(nodemailer);
    email.init({
      host: 'host',
      auth: {user: 'user', pass: 'pass'},
      sender
    });
    expect(email._sender).to.equal(sender);
  });

  afterEach(() => {
    sandbox.restore();
  });

  describe('send', () => {
    beforeEach(() => {
      sandbox.stub(email, '_sendHelper').returns(Promise.resolve({response: '250'}));
    });

    it('should work', async () => {
      const info = await email.send({template, userId: userId1, keyId, origin});

      expect(info.response).to.match(/^250/);
    });
  });

  describe('_sendHelper', () => {
    it('should work', async () => {
      sendFnStub.returns(Promise.resolve({response: '250'}));

      const info = await email._sendHelper(mailOptions);

      expect(info.response).to.match(/^250/);
    });

    it('should log warning for reponse error', async () => {
      sendFnStub.returns(Promise.resolve({response: '554'}));

      const info = await email._sendHelper(mailOptions);

      expect(info.response).to.match(/^554/);
      expect(log.warning.calledOnce).to.be.true;
    });

    it('should fail', async () => {
      sendFnStub.returns(Promise.reject(new Error('boom')));

      const e = await expect(email._sendHelper(mailOptions)).to.be.rejectedWith(/failed/);
      expect(log.error.calledOnce).to.be.true;
      expect(e.output.statusCode).to.equal(500);
    });
  });

  describe('send with real nodemailer', () => {
    const cases = [
      {name: 'Victim (x(y) <evil@evil.com>)', email: 'v@victim.com'},
      {name: 'G: (a; <evil@evil.com>)', email: 'v@victim.com'},
      {name: 'Evil\r\nBcc: x@evil.com', email: 'v@good.com'},
      {name: 'a, b <x@evil.com>', email: 'v@good.com'},
      {name: `${'Long display name '.repeat(5)}<x@evil.com>`, email: 'v@mail.good.com'}
    ];

    beforeEach(() => {
      const transporter = nodemailer.createTransport.wrappedMethod({streamTransport: true, buffer: true});
      // streamTransport reports no SMTP response, which the success path needs
      email._transporter = {sendMail: async options => ({...await transporter.sendMail(options), response: '250 OK'})};
    });

    for (const {name, email: address} of cases) {
      it(`should deliver only to the stored address for name ${JSON.stringify(name)}`, async () => {
        const info = await email.send({template, userId: {name, email: address, nonce: userId1.nonce}, keyId, origin});
        // unfold folded header lines
        const headers = info.message.toString().split('\r\n\r\n')[0].replace(/\r\n[ \t]+/g, ' ');
        const toLine = headers.split('\r\n').find(line => line.startsWith('To: '));

        expect(info.envelope.to).to.deep.equal([address]);
        expect(toLine).to.be.a('string').and.satisfy(line => line.endsWith(`<${address}>`));
        expect(headers).to.not.match(/^Bcc:/m);
        expect(log.warning.called).to.be.false;
      });
    }

    const userIdEmails = ['Demo@Example.COM', 'demo@BÜCHER.de', 'demo@xn--bcher-kva.de', 'demo@STRAẞE.de', 'demo@ｅｘａｍｐｌｅ.com',
      'demo@exam\u00ADple.com', 'demo@example.com/evil.example', 'demo@ex%41mple.com', 'demo@xn--zz.com'];
    for (const userIdEmail of userIdEmails) {
      it(`should deliver to the normalized address of ${JSON.stringify(userIdEmail)}`, async () => {
        const address = util.normalizeEmail(userIdEmail);
        const info = await email.send({template, userId: {name: 'Demo', email: address, nonce: userId1.nonce}, keyId, origin});

        expect(info.envelope.to).to.deep.equal([address]);
      });
    }

    it('should deliver to the Unicode form of the normalized domain for a Unicode local part', async () => {
      const address = util.normalizeEmail('dömo@BÜCHER.de');
      const info = await email.send({template, userId: {name: 'Demo', email: address, nonce: userId1.nonce}, keyId, origin});

      expect(address).to.equal('dömo@xn--bcher-kva.de');
      expect(info.envelope.to).to.deep.equal(['dömo@bücher.de']);
    });
  });
});
