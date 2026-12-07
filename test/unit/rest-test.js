'use strict';

const Hapi = require('@hapi/hapi');
const rest = require('../../src/route/rest');

describe('REST routes with parameters in the request body', () => {
  const keyId = '4c03a47362c5b4cc';
  const email = 'demo@mailvelope.com';
  let server;
  let publicKey;

  beforeEach(async () => {
    publicKey = {
      get: sinon.stub().resolves({keyId, userIds: [{email, verified: true}]}),
      requestRemove: sinon.stub().resolves()
    };
    server = Hapi.server();
    server.app.publicKey = publicKey;
    await server.register({plugin: rest, options: {server: {baseUrl: 'http://localhost:8888'}}});
  });

  describe('POST /api/v1/key/lookup', () => {
    it('should look up by email address without it in the URL', async () => {
      const res = await server.inject({method: 'POST', url: '/api/v1/key/lookup', payload: {email}});
      expect(res.statusCode).to.equal(200);
      expect(publicKey.get.calledOnce).to.be.true;
      expect(publicKey.get.firstCall.args[0]).to.include({email, keyId: undefined, fingerprint: undefined});
    });

    it('should return 400 without parameters', async () => {
      const res = await server.inject({method: 'POST', url: '/api/v1/key/lookup'});
      expect(res.statusCode).to.equal(400);
      expect(publicKey.get.called).to.be.false;
    });

    it('should return 400 for a non-string email', async () => {
      const res = await server.inject({method: 'POST', url: '/api/v1/key/lookup', payload: {email: {$ne: null}}});
      expect(res.statusCode).to.equal(400);
      expect(publicKey.get.called).to.be.false;
    });

    it('should return 400 for an array body', async () => {
      const res = await server.inject({method: 'POST', url: '/api/v1/key/lookup', payload: [email]});
      expect(res.statusCode).to.equal(400);
    });
  });

  describe('POST /api/v1/key/remove', () => {
    it('should request removal of one email address', async () => {
      const res = await server.inject({method: 'POST', url: '/api/v1/key/remove', payload: {email}});
      expect(res.statusCode).to.equal(200);
      expect(publicKey.requestRemove.firstCall.args[0]).to.include({email, keyId: undefined});
    });

    it('should return 400 for an invalid email next to a valid key id', async () => {
      const res = await server.inject({method: 'POST', url: '/api/v1/key/remove', payload: {email: 'foo', keyId}});
      expect(res.statusCode).to.equal(400);
      expect(publicKey.requestRemove.called).to.be.false;
    });

    it('should return 400 for a non-string key id', async () => {
      const res = await server.inject({method: 'POST', url: '/api/v1/key/remove', payload: {keyId: {$ne: null}}});
      expect(res.statusCode).to.equal(400);
      expect(publicKey.requestRemove.called).to.be.false;
    });
  });

  describe('DELETE /api/v1/key', () => {
    it('should still accept the email address in the query', async () => {
      const res = await server.inject({method: 'DELETE', url: `/api/v1/key?email=${encodeURIComponent(email)}`});
      expect(res.statusCode).to.equal(200);
      expect(publicKey.requestRemove.firstCall.args[0]).to.include({email});
    });

    it('should return 400 for an invalid email next to a valid key id', async () => {
      const res = await server.inject({method: 'DELETE', url: `/api/v1/key?email=foo&keyId=${keyId}`});
      expect(res.statusCode).to.equal(400);
      expect(publicKey.requestRemove.called).to.be.false;
    });
  });
});
