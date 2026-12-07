/**
 * Copyright (C) 2020 Mailvelope GmbH
 * Licensed under the GNU Affero General Public License version 3
 */

'use strict';

const Boom = require('@hapi/boom');
const util = require('../lib/util');

/**
 * The REST api to provide additional functionality on top of HKP
 */
class REST {
  /**
   * Create an instance of the REST server
   * @param  {Object} publicKey   An instance of the public key service
   * @param  {Object} userId      An instance of the user id service
   */
  constructor(publicKey, baseUrl) {
    this._publicKey = publicKey;
    this._baseUrl = baseUrl;
  }

  /**
   * Public key / user ID upload via http POST
   * @param {Object} request - hapi request object
   * @param {Object} h - hapi response toolkit
   */
  async create(request, h) {
    const {emails, publicKeyArmored} = request.payload;
    if (!publicKeyArmored) {
      return Boom.badRequest('No public armored key found');
    }
    const origin = util.origin(this._baseUrl);
    await this._publicKey.put({emails, publicKeyArmored, origin, i18n: request.i18n});
    return h.response('Upload successful. Check your inbox to verify your email address.').code(200);
  }

  /**
   * Public key query via http GET
   * @param {Object} request - hapi request object
   * @param {Object} h - hapi response toolkit
   */
  async query(request, h) {
    const {op} = request.query;
    if (op === 'verify') {
      return this.verify(request, h);
    } else if (op === 'verifyRemove') {
      return this.verifyRemove(request, h);
    }
    // do READ if no 'op' provided
    return this._read(request.query, request, h);
  }

  /**
   * Public key query via http POST with the parameters in the request body,
   * so that an email address does not appear in the URL
   * @param {Object} request - hapi request object
   * @param {Object} h - hapi response toolkit
   */
  async lookup(request, h) {
    return this._read(this._params(request.payload), request, h);
  }

  async _read({keyId, fingerprint, email}, request, h) {
    if (!keyId && !fingerprint && ! email ||
        keyId && !util.isKeyId(keyId) || fingerprint && !util.isFingerPrint(fingerprint) || email && !util.isEmail(email)) {
      return Boom.badRequest('Missing parameter: keyId, fingerprint or email.');
    }
    return h.response(await this._publicKey.get({keyId, fingerprint, email, i18n: request.i18n}));
  }

  /**
   * Request body as parameter object; anything other than a plain object yields no parameters
   * @param  {*} payload - parsed request body
   * @return {Object}
   */
  _params(payload) {
    return payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
  }

  /**
   * Verify a public key's user id via http GET
   * @param {Object} request - hapi request object
   * @param {Object} h - hapi response toolkit
   */
  async verify(request, h) {
    const {keyId, nonce} = request.query;
    if (!util.isKeyId(keyId) || !util.isNonce(nonce)) {
      throw Boom.badRequest('Invalid parameter keyId or nonce');
    }
    const {email} = await this._publicKey.verify({keyId, nonce});
    // create link for sharing
    const link = util.url(util.origin(this._baseUrl), `/pks/lookup?op=get&search=${email}`);
    return h.view('verify-success', {email, link});
  }

  /**
   * Request public key removal via http DELETE
   * @param {Object} request - hapi request object
   * @param {Object} h - hapi response toolkit
   */
  async remove(request, h) {
    return this._requestRemove(request.query, request, h);
  }

  /**
   * Request public key removal via http POST with the parameters in the request body,
   * so that an email address does not appear in the URL
   * @param {Object} request - hapi request object
   * @param {Object} h - hapi response toolkit
   */
  async removeByBody(request, h) {
    return this._requestRemove(this._params(request.payload), request, h);
  }

  async _requestRemove({keyId, email}, request, h) {
    // every given parameter must be valid: an invalid email must not fall back to keyId,
    // which would flag all user IDs of the key
    if (!keyId && !email || keyId && !util.isKeyId(keyId) || email && !util.isEmail(email)) {
      throw Boom.badRequest('Invalid parameter keyId or email');
    }
    const origin  = util.origin(this._baseUrl);
    await this._publicKey.requestRemove({keyId, email, origin, i18n: request.i18n});
    return h.response('Check your inbox to verify the removal of your email address.').code(200);
  }

  /**
   * Verify public key removal via http GET
   * @param {Object} request - hapi request object
   * @param {Object} h - hapi response toolkit
   */
  async verifyRemove(request, h) {
    const {keyId, nonce} = request.query;
    if (!util.isKeyId(keyId) || !util.isNonce(nonce)) {
      throw Boom.badRequest('Invalid parameter keyId or nonce');
    }
    const {email} = await this._publicKey.verifyRemove({keyId, nonce});
    return h.view('removal-success', {email});
  }
}

exports.plugin = {
  name: 'REST',
  async register(server, options) {
    const rest = new REST(server.app.publicKey, options.server.baseUrl);

    const routeOptions = {
      bind: rest,
      cors: options.server.cors,
      security: options.server.security,
      ext: {
        onPreResponse: {
          method({response}, h) {
            if (!response.isBoom) {
              return h.continue;
            }
            return h.response(response.message).code(response.output.statusCode).type('text/plain');
          }
        }
      }
    };

    server.route({
      method: 'POST',
      path: '/api/v1/key',
      handler: rest.create,
      options: routeOptions
    });

    server.route({
      method: 'GET',
      path: '/api/v1/key',
      handler: rest.query,
      options: routeOptions
    });

    server.route({
      method: 'DELETE',
      path: '/api/v1/key',
      handler: rest.remove,
      options: routeOptions
    });

    // same as GET and DELETE, with the parameters in the request body
    server.route({
      method: 'POST',
      path: '/api/v1/key/lookup',
      handler: rest.lookup,
      options: routeOptions
    });

    server.route({
      method: 'POST',
      path: '/api/v1/key/remove',
      handler: rest.removeByBody,
      options: routeOptions
    });
  }
};
