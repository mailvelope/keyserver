'use strict';

const Boom = require('@hapi/boom');
const config = require('../../config/config');
const Mongo = require('../../src/modules/mongo');
const init = require('../../src/server');

describe('Key Server Unit Tests', () => {
  const serverSandbox = sinon.createSandbox();
  const sandbox = sinon.createSandbox();
  const keyId = '4c03a47362c5b4cc';
  const fingerprint = '90507fb229658f71f3de96a84c03a47362c5b4cc';
  const nonce = '0123456789abcdef0123456789abcdef';
  const origin = {protocol: 'http', host: 'keys.example.com'};
  const publicKeyArmored = '-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxjMEX\n-----END PGP PUBLIC KEY BLOCK-----';
  const storedKey = {
    keyId,
    fingerprint,
    userIds: [
      {name: 'Demo', email: 'demo@mailvelope.com', verified: true},
      {name: 'Pending', email: 'pending@mailvelope.com', verified: false}
    ],
    created: new Date('2020-02-03T10:00:00Z'),
    algorithm: 'eddsaLegacy',
    keySize: undefined,
    publicKeyArmored
  };
  let server;
  let publicKey;

  before(async () => {
    serverSandbox.stub(Mongo.prototype, 'init').resolves();
    serverSandbox.stub(Mongo.prototype, 'createIndexes').resolves();
    const conf = structuredClone(config);
    conf.server = {...conf.server, port: 0, host: 'localhost', baseUrl: 'http://keys.example.com', csp: true};
    server = await init(conf);
    ({publicKey} = server.app);
  });

  beforeEach(() => {
    sandbox.stub(publicKey, 'put').resolves();
    sandbox.stub(publicKey, 'get').resolves(structuredClone(storedKey));
    sandbox.stub(publicKey, 'verify').resolves({email: 'demo@mailvelope.com'});
    sandbox.stub(publicKey, 'requestRemove').resolves();
    sandbox.stub(publicKey, 'verifyRemove').resolves({email: 'demo@mailvelope.com'});
  });

  afterEach(() => {
    sandbox.restore();
  });

  after(async () => {
    await server.stop();
    serverSandbox.restore();
  });

  it('should refuse to start without a base URL', async () => {
    const conf = structuredClone(config);
    conf.server.baseUrl = undefined;
    await expect(init(conf)).to.eventually.be.rejectedWith('BASE_URL environment variable is required');
  });

  describe('REST API', () => {
    describe('POST /api/v1/key', () => {
      it('should pass the key and email addresses with the server origin to the upload', async () => {
        const res = await server.inject({method: 'POST', url: '/api/v1/key', payload: {emails: ['demo@mailvelope.com'], publicKeyArmored}});
        expect(res.statusCode).to.equal(200);
        expect(res.payload).to.equal('Upload successful. Check your inbox to verify your email address.');
        const [params] = publicKey.put.firstCall.args;
        expect(params).to.include({publicKeyArmored});
        expect(params.emails).to.deep.equal(['demo@mailvelope.com']);
        expect(params.origin).to.deep.equal(origin);
        expect(params.i18n.__).to.be.a('function');
      });

      it('should return 400 without a key', async () => {
        const res = await server.inject({method: 'POST', url: '/api/v1/key', payload: {emails: []}});
        expect(res.statusCode).to.equal(400);
        expect(res.payload).to.equal('No public armored key found');
        expect(publicKey.put.called).to.be.false;
      });

      it('should return the error of the upload as plain text', async () => {
        publicKey.put.rejects(Boom.badRequest('Invalid PGP key: no valid user IDs found'));
        const res = await server.inject({method: 'POST', url: '/api/v1/key', payload: {publicKeyArmored}});
        expect(res.statusCode).to.equal(400);
        expect(res.headers['content-type']).to.match(/^text\/plain/);
        expect(res.payload).to.equal('Invalid PGP key: no valid user IDs found');
      });
    });

    describe('GET /api/v1/key', () => {
      it('should return the key found by email address as JSON', async () => {
        const res = await server.inject('/api/v1/key?email=demo@mailvelope.com');
        expect(res.statusCode).to.equal(200);
        expect(res.result).to.deep.equal(storedKey);
        expect(publicKey.get.firstCall.args[0]).to.include({email: 'demo@mailvelope.com', keyId: undefined, fingerprint: undefined});
      });

      it('should look up by key ID and by fingerprint', async () => {
        await server.inject(`/api/v1/key?keyId=${keyId}`);
        await server.inject(`/api/v1/key?fingerprint=${fingerprint}`);
        expect(publicKey.get.firstCall.args[0]).to.include({keyId});
        expect(publicKey.get.secondCall.args[0]).to.include({fingerprint});
      });

      for (const query of ['', 'keyId=4c03a473', `fingerprint=${keyId}`, 'email=demo']) {
        it(`should return 400 for the query "${query}"`, async () => {
          const res = await server.inject(`/api/v1/key?${query}`);
          expect(res.statusCode).to.equal(400);
          expect(res.payload).to.equal('Missing parameter: keyId, fingerprint or email.');
          expect(publicKey.get.called).to.be.false;
        });
      }

      it('should return 404 when no verified key is found', async () => {
        publicKey.get.rejects(Boom.notFound('key_not_found'));
        const res = await server.inject(`/api/v1/key?keyId=${keyId}`);
        expect(res.statusCode).to.equal(404);
        expect(res.payload).to.equal('key_not_found');
      });
    });

    describe('GET /api/v1/key?op=verify', () => {
      it('should verify the user ID and show a link to the key', async () => {
        const res = await server.inject(`/api/v1/key?op=verify&keyId=${keyId}&nonce=${nonce}`);
        expect(res.statusCode).to.equal(200);
        expect(publicKey.verify.calledOnceWith({keyId, nonce})).to.be.true;
        expect(res.headers['content-type']).to.match(/^text\/html/);
        expect(res.payload).to.include('http://keys.example.com/pks/lookup?op=get&amp;search=demo@mailvelope.com');
      });

      it('should return 400 for an invalid nonce or key ID', async () => {
        const responses = await Promise.all([
          server.inject(`/api/v1/key?op=verify&keyId=${keyId}&nonce=0123`),
          server.inject(`/api/v1/key?op=verify&nonce=${nonce}`)
        ]);
        expect(responses.map(({statusCode}) => statusCode)).to.deep.equal([400, 400]);
        expect(responses[0].payload).to.equal('Invalid parameter keyId or nonce');
        expect(publicKey.verify.called).to.be.false;
      });

      it('should return 404 for an unknown nonce', async () => {
        publicKey.verify.rejects(Boom.notFound('User ID not found'));
        const res = await server.inject(`/api/v1/key?op=verify&keyId=${keyId}&nonce=${nonce}`);
        expect(res.statusCode).to.equal(404);
        expect(res.payload).to.equal('User ID not found');
      });
    });

    describe('GET /api/v1/key?op=verifyRemove', () => {
      it('should verify the removal and confirm it', async () => {
        const res = await server.inject(`/api/v1/key?op=verifyRemove&keyId=${keyId}&nonce=${nonce}`);
        expect(res.statusCode).to.equal(200);
        expect(publicKey.verifyRemove.calledOnceWith({keyId, nonce})).to.be.true;
        expect(res.payload).to.include('demo@mailvelope.com');
      });

      it('should return 400 for an invalid nonce', async () => {
        const res = await server.inject(`/api/v1/key?op=verifyRemove&keyId=${keyId}&nonce=0123`);
        expect(res.statusCode).to.equal(400);
        expect(publicKey.verifyRemove.called).to.be.false;
      });
    });

    describe('DELETE /api/v1/key', () => {
      it('should request the removal by email address', async () => {
        const res = await server.inject({method: 'DELETE', url: '/api/v1/key?email=demo@mailvelope.com'});
        expect(res.statusCode).to.equal(200);
        expect(res.payload).to.equal('Check your inbox to verify the removal of your email address.');
        const [params] = publicKey.requestRemove.firstCall.args;
        expect(params).to.include({email: 'demo@mailvelope.com'});
        expect(params.origin).to.deep.equal(origin);
      });

      it('should request the removal by key ID', async () => {
        await server.inject({method: 'DELETE', url: `/api/v1/key?keyId=${keyId}`});
        expect(publicKey.requestRemove.firstCall.args[0]).to.include({keyId});
      });

      it('should return 400 without a valid key ID or email address', async () => {
        const res = await server.inject({method: 'DELETE', url: '/api/v1/key?keyId=abc'});
        expect(res.statusCode).to.equal(400);
        expect(res.payload).to.equal('Invalid parameter keyId or email');
        expect(publicKey.requestRemove.called).to.be.false;
      });
    });
  });

  describe('HKP', () => {
    describe('POST /pks/add', () => {
      it('should upload the key from the form field keytext', async () => {
        const res = await server.inject({
          method: 'POST',
          url: '/pks/add',
          headers: {'content-type': 'application/x-www-form-urlencoded'},
          payload: `keytext=${encodeURIComponent(publicKeyArmored)}`
        });
        expect(res.statusCode).to.equal(200);
        const [params] = publicKey.put.firstCall.args;
        expect(params).to.include({publicKeyArmored});
        expect(params.emails).to.be.undefined;
        expect(params.origin).to.deep.equal(origin);
      });

      it('should return 400 without a key', async () => {
        const res = await server.inject({method: 'POST', url: '/pks/add', payload: {}});
        expect(res.statusCode).to.equal(400);
        expect(res.payload).to.equal('No key found');
        expect(publicKey.put.called).to.be.false;
      });
    });

    describe('GET /pks/lookup', () => {
      it('should return the armored key for machine readable output', async () => {
        const res = await server.inject(`/pks/lookup?op=get&options=mr&search=0x${keyId.toUpperCase()}`);
        expect(res.statusCode).to.equal(200);
        expect(res.payload).to.equal(publicKeyArmored);
        expect(res.headers['content-type']).to.equal('application/pgp-keys; charset=utf-8');
        expect(res.headers['content-disposition']).to.equal('attachment; filename=openpgp-key.asc');
        expect(publicKey.get.firstCall.args[0]).to.include({op: 'get', mr: true, keyId: keyId.toUpperCase(), fingerprint: undefined});
      });

      it('should show the armored key on a page', async () => {
        const res = await server.inject(`/pks/lookup?op=get&search=${fingerprint}`);
        expect(res.statusCode).to.equal(200);
        expect(res.headers['content-type']).to.match(/^text\/html/);
        expect(res.payload).to.include(`Fingerprint: ${fingerprint}`);
        expect(res.payload).to.include('-----BEGIN PGP PUBLIC KEY BLOCK-----');
        expect(publicKey.get.firstCall.args[0]).to.include({fingerprint, keyId: undefined});
      });

      it('should search by an email address in angle brackets', async () => {
        await server.inject(`/pks/lookup?op=get&search=${encodeURIComponent('<demo@mailvelope.com>')}`);
        expect(publicKey.get.firstCall.args[0]).to.include({email: 'demo@mailvelope.com'});
      });

      for (const op of ['index', 'vindex']) {
        it(`should list the key with its verified user IDs for op=${op}`, async () => {
          const res = await server.inject(`/pks/lookup?op=${op}&search=demo@mailvelope.com`);
          expect(res.statusCode).to.equal(200);
          expect(res.headers['content-type']).to.match(/^text\/plain/);
          expect(res.payload).to.equal(`info:1:1\npub:${fingerprint.toUpperCase()}:22::1580724000::\nuid:Demo%20%3Cdemo%40mailvelope.com%3E:::\n`);
        });
      }

      it('should return 501 for other operations', async () => {
        const res = await server.inject('/pks/lookup?op=stats&search=demo@mailvelope.com');
        expect(res.statusCode).to.equal(501);
        expect(res.payload).to.equal('Method not implemented');
      });

      for (const search of ['', 'search=demo', `search=0x${keyId.slice(0, 15)}`]) {
        it(`should return 400 for the search "${search}"`, async () => {
          const res = await server.inject(`/pks/lookup?op=get&${search}`);
          expect(res.statusCode).to.equal(400);
          expect(res.payload).to.equal('Invalid search parameter');
          expect(publicKey.get.called).to.be.false;
        });
      }

      it('should return 404 when no verified key is found', async () => {
        publicKey.get.rejects(Boom.notFound('key_not_found'));
        const res = await server.inject('/pks/lookup?op=get&search=demo@mailvelope.com');
        expect(res.statusCode).to.equal(404);
        expect(res.payload).to.equal('key_not_found');
      });
    });
  });

  describe('Web pages', () => {
    for (const url of ['/', '/manage.html']) {
      it(`should render ${url} with a content security policy`, async () => {
        const res = await server.inject(url);
        expect(res.statusCode).to.equal(200);
        expect(res.headers['content-type']).to.match(/^text\/html/);
        expect(res.headers['content-security-policy']).to.include("default-src 'self'");
      });
    }

    it('should redirect /index.html to /', async () => {
      const res = await server.inject('/index.html');
      expect(res.statusCode).to.equal(301);
      expect(res.headers.location).to.equal('/');
    });

    it('should translate pages by the Accept-Language header', async () => {
      const [en, de] = await Promise.all([
        server.inject({url: `/api/v1/key?op=verifyRemove&keyId=${keyId}&nonce=${nonce}`, headers: {'accept-language': 'en'}}),
        server.inject({url: `/api/v1/key?op=verifyRemove&keyId=${keyId}&nonce=${nonce}`, headers: {'accept-language': 'de'}})
      ]);
      expect(en.payload).to.not.equal(de.payload);
    });
  });
});
