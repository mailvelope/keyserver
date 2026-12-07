'use strict';

const config = require('../../config/config');
const fs = require('fs');
const log = require('../../src/lib/log');
const Mongo = require('../../src/modules/mongo');
const nodemailer = require('nodemailer');
const request = require('supertest');
const templates = require('../../src/lib/templates');

describe('Key Server Integration Tests', function() {
  this.timeout(20000);

  const sandbox = sinon.createSandbox();
  let app;
  let mongo;
  let sendEmailStub;
  let publicKeyArmored;
  let emailParams;

  const DB_TYPE_PUB_KEY = 'publickey';
  const primaryEmail = 'demo@mailvelope.com';
  const fingerprint = '90507FB229658F71F3DE96A84C03A47362C5B4CC';
  const conf = structuredClone(config);
  conf.server.baseUrl = conf.server.baseUrl || `http://localhost:${conf.server.port}`;

  before(async () => {
    sandbox.stub(log);
    publicKeyArmored = fs.readFileSync(`${__dirname}/../fixtures/key2.asc`, 'utf8');
    mongo = new Mongo();
    conf.mongo.uri = `${config.mongo.uri}-int`;
    await mongo.init(conf.mongo);
    const paramMatcher = sinon.match(params => {
      emailParams = params;
      return Boolean(params.nonce);
    });
    sandbox.spy(templates, 'verifyKey').withArgs(paramMatcher);
    sandbox.spy(templates, 'verifyRemove').withArgs(paramMatcher);
    sendEmailStub = sandbox.stub().returns(Promise.resolve({response: '250'}));
    sendEmailStub.withArgs(sinon.match(sendOptions => sendOptions.to.address === primaryEmail));
    sandbox.stub(nodemailer, 'createTransport').returns({
      sendMail: sendEmailStub
    });
    const init = require('../../src/server');
    app = await init(conf);
  });

  beforeEach(async () => {
    await mongo.clear(DB_TYPE_PUB_KEY);
    emailParams = null;
  });

  after(async () => {
    sandbox.restore();
    await mongo.clear(DB_TYPE_PUB_KEY);
    await mongo.disconnect();
    await app.stop();
  });

  describe('REST API', () => {
    describe('POST /api/v1/key', () => {
      it('should return 400 for an invalid pgp key', done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored: 'foo'})
        .expect(400)
        .end(done);
      });

      it('should return 200', done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored})
        .expect(201)
        .end(() => {
          expect(emailParams).to.exist;
          done();
        });
      });
    });

    describe('GET /api/v1/key?op=verify', () => {
      beforeEach(done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored})
        .expect(200)
        .end(done);
      });

      it('should return 200 for valid params', done => {
        request(app.info.uri)
        .get(`/api/v1/key?op=verify&keyId=${emailParams.keyId}&nonce=${emailParams.nonce}`)
        .expect(200)
        .end(done);
      });

      it('should return 400 for missing keyid and', done => {
        request(app.info.uri)
        .get(`/api/v1/key?op=verify&nonce=${emailParams.nonce}`)
        .expect(400)
        .end(done);
      });

      it('should return 400 for missing nonce', done => {
        request(app.info.uri)
        .get(`/api/v1/key?op=verify&keyId=${emailParams.keyId}`)
        .expect(400)
        .end(done);
      });
    });

    describe('GET /api/key', () => {
      beforeEach(done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored})
        .expect(200)
        .end(done);
      });

      describe('Not yet verified', () => {
        it('should return 404', done => {
          request(app.info.uri)
          .get(`/api/v1/key?keyId=${emailParams.keyId}`)
          .expect(404).end(done);
        });
      });

      describe('Verified', () => {
        beforeEach(done => {
          request(app.info.uri)
          .get(`/api/v1/key?op=verify&keyId=${emailParams.keyId}&nonce=${emailParams.nonce}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 and get key by id', done => {
          request(app.info.uri)
          .get(`/api/v1/key?keyId=${emailParams.keyId}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 and get key email address', done => {
          request(app.info.uri)
          .get(`/api/v1/key?email=${primaryEmail}`)
          .expect(200)
          .end(done);
        });

        it('should return 400 for missing params', done => {
          request(app.info.uri)
          .get('/api/v1/key')
          .expect(400)
          .end(done);
        });

        it('should return 400 for short key id', done => {
          request(app.info.uri)
          .get('/api/v1/key?keyId=01234567')
          .expect(400)
          .end(done);
        });

        it('should return 404 for wrong key id', done => {
          request(app.info.uri)
          .get('/api/v1/key?keyId=0123456789ABCDEF')
          .expect(404)
          .end(done);
        });
      });
    });

    describe('DELETE /api/v1/key', () => {
      beforeEach(done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored})
        .expect(200)
        .end(done);
      });

      it('should return 200 for key id', done => {
        request(app.info.uri)
        .del(`/api/v1/key?keyId=${emailParams.keyId}`)
        .expect(200)
        .end(done);
      });

      it('should return 200 for email address', done => {
        request(app.info.uri)
        .del(`/api/v1/key?email=${primaryEmail}`)
        .expect(200)
        .end(done);
      });

      it('should return 400 for invalid params', done => {
        request(app.info.uri)
        .del('/api/v1/key')
        .expect(400)
        .end(done);
      });

      it('should return 404 for unknown email address', done => {
        request(app.info.uri)
        .del('/api/v1/key?email=a@foo.com')
        .expect(404)
        .end(done);
      });
    });

    describe('POST /api/v1/key/lookup', () => {
      beforeEach(done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored})
        .expect(200)
        .end(done);
      });

      it('should return 404 for a not yet verified key', done => {
        request(app.info.uri)
        .post('/api/v1/key/lookup')
        .send({email: primaryEmail})
        .expect(404)
        .end(done);
      });

      describe('Verified', () => {
        beforeEach(done => {
          request(app.info.uri)
          .get(`/api/v1/key?op=verify&keyId=${emailParams.keyId}&nonce=${emailParams.nonce}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 and get key by email address', done => {
          request(app.info.uri)
          .post('/api/v1/key/lookup')
          .send({email: primaryEmail})
          .expect(200)
          .expect(res => {
            expect(res.body.fingerprint).to.equal(fingerprint.toLowerCase());
          })
          .end(done);
        });

        it('should return 200 and get key by fingerprint', done => {
          request(app.info.uri)
          .post('/api/v1/key/lookup')
          .send({fingerprint})
          .expect(200)
          .end(done);
        });

        it('should return 400 for missing params', done => {
          request(app.info.uri)
          .post('/api/v1/key/lookup')
          .expect(400)
          .end(done);
        });

        it('should return 400 for a non-string email', done => {
          request(app.info.uri)
          .post('/api/v1/key/lookup')
          .send({email: {$ne: null}})
          .expect(400)
          .end(done);
        });

        it('should return 404 for unknown email address', done => {
          request(app.info.uri)
          .post('/api/v1/key/lookup')
          .send({email: 'a@foo.com'})
          .expect(404)
          .end(done);
        });
      });
    });

    describe('POST /api/v1/key/remove', () => {
      beforeEach(done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored})
        .expect(200)
        .end(done);
      });

      it('should return 200 for email address', done => {
        request(app.info.uri)
        .post('/api/v1/key/remove')
        .send({email: primaryEmail})
        .expect(200)
        .end(done);
      });

      it('should return 400 for missing params', done => {
        request(app.info.uri)
        .post('/api/v1/key/remove')
        .expect(400)
        .end(done);
      });

      it('should return 400 for an invalid email next to a valid key id', done => {
        request(app.info.uri)
        .post('/api/v1/key/remove')
        .send({email: 'foo', keyId: emailParams.keyId})
        .expect(400)
        .end(done);
      });

      it('should return 400 for a non-string key id', done => {
        request(app.info.uri)
        .post('/api/v1/key/remove')
        .send({keyId: {$ne: null}})
        .expect(400)
        .end(done);
      });

      it('should return 404 for unknown email address', done => {
        request(app.info.uri)
        .post('/api/v1/key/remove')
        .send({email: 'a@foo.com'})
        .expect(404)
        .end(done);
      });
    });

    describe('GET /api/v1/key?op=verifyRemove', () => {
      beforeEach(done => {
        request(app.info.uri)
        .post('/api/v1/key')
        .send({publicKeyArmored})
        .expect(200)
        .end(() => {
          request(app.info.uri)
          .del(`/api/v1/key?keyId=${emailParams.keyId}`)
          .expect(200)
          .end(done);
        });
      });

      it('should return 200 for key id', done => {
        request(app.info.uri)
        .get(`/api/v1/key?op=verifyRemove&keyId=${emailParams.keyId}&nonce=${emailParams.nonce}`)
        .expect(200)
        .end(done);
      });

      it('should return 400 for invalid params', done => {
        request(app.info.uri)
        .get('/api/v1/key?op=verifyRemove')
        .expect(400)
        .end(done);
      });

      it('should return 404 for unknown key id', done => {
        request(app.info.uri)
        .get(`/api/v1/key?op=verifyRemove&keyId=0123456789ABCDEF&nonce=${emailParams.nonce}`)
        .expect(404)
        .end(done);
      });
    });
  });

  describe('HKP API', () => {
    describe('POST /pks/add', () => {
      it('should return 400 for an invalid body', done => {
        request(app.info.uri)
        .post('/pks/add')
        .type('form')
        .send('keytext=asdf')
        .expect(400)
        .end(done);
      });

      it('should return 200 for a valid PGP key', done => {
        request(app.info.uri)
        .post('/pks/add')
        .type('form')
        .send(`keytext=${encodeURIComponent(publicKeyArmored)}`)
        .expect(200)
        .end(done);
      });
    });

    describe('GET /pks/lookup', () => {
      beforeEach(done => {
        request(app.info.uri)
        .post('/pks/add')
        .type('form')
        .send(`keytext=${encodeURIComponent(publicKeyArmored)}`)
        .expect(200)
        .end(done);
      });

      describe('Not yet verified', () => {
        it('should return 404', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=0x${emailParams.keyId}`)
          .expect(404)
          .end(done);
        });
      });

      describe('Verified', () => {
        beforeEach(done => {
          request(app.info.uri)
          .get(`/api/v1/key?op=verify&keyId=${emailParams.keyId}&nonce=${emailParams.nonce}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for key id', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=0x${emailParams.keyId}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for key id without 0x prefix', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=${emailParams.keyId}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for fingerprint', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=0x${fingerprint}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for fingerprint without 0x prefix', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=${fingerprint}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for fingerprint with whitespaces', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=${fingerprint.match(/.{1,4}/g).join(' ')}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for correct email address', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=${primaryEmail}`)
          .expect(200)
          .end(done);
        });

        it('should support email address wrapped in angle-brackets', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&search=<${primaryEmail}>`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for "mr" option', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=get&options=mr&search=${primaryEmail}`)
          .expect('Content-Type', 'application/pgp-keys; charset=utf-8')
          .expect('Content-Disposition', 'attachment; filename=openpgp-key.asc')
          .expect(200)
          .end(done);
        });

        it('should return 200 for "vindex" op', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=vindex&search=0x${emailParams.keyId}`)
          .expect(200)
          .end(done);
        });

        it('should return 200 for "index" with "mr" option', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=index&options=mr&search=0x${emailParams.keyId}`)
          .expect('Content-Type', 'text/plain; charset=utf-8')
          .expect(200)
          .end(done);
        });

        it('should return 400 for invalid email', done => {
          request(app.info.uri)
          .get('/pks/lookup?op=get&search=a@bco')
          .expect(400)
          .end(done);
        });

        it('should return 400 for search with empty angle-brackets', done => {
          request(app.info.uri)
          .get('/pks/lookup?op=get&search=<>')
          .expect(400)
          .end(done);
        });

        it('should return 404 for unkown email', done => {
          request(app.info.uri)
          .get('/pks/lookup?op=get&search=a@b.co')
          .expect(404)
          .end(done);
        });

        it('should return 400 for missing params', done => {
          request(app.info.uri)
          .get('/pks/lookup?op=get')
          .expect(400)
          .end(done);
        });

        it('should return 404 for unkown key id', done => {
          request(app.info.uri)
          .get('/pks/lookup?op=get&search=0xDBC0B3D92A1B86E9')
          .expect(404)
          .end(done);
        });

        it('should return 400 for short key id', done => {
          request(app.info.uri)
          .get('/pks/lookup?op=get&search=0x2A1B86E9')
          .expect(400)
          .end(done);
        });

        it('should return 400 for a short key id without 0x prefix', done => {
          request(app.info.uri)
          .get('/pks/lookup?op=get&search=2a1b86e9')
          .expect(400)
          .end(done);
        });

        it('should return 501 (Not implemented) for "x-email" op', done => {
          request(app.info.uri)
          .get(`/pks/lookup?op=x-email&search=0x${emailParams.keyId}`)
          .expect(501)
          .end(done);
        });
      });
    });
  });
});
