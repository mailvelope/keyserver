'use strict';

const fs = require('fs');
const config = require('../../config/config');
const log = require('../../src/lib/log');
const Email = require('../../src/modules/email');
const Mongo = require('../../src/modules/mongo');
const PGP = require('../../src/modules/pgp');
const PublicKey = require('../../src/modules/public-key');
const PurifyKey = require('../../src/modules/purify-key');
const templates = require('../../src/lib/templates');

describe('Public Key Unit Tests', function() {
  this.timeout(20000);

  const sandbox = sinon.createSandbox();
  const DB_TYPE = 'publickey';
  const origin = {host: 'localhost', protocol: 'http'};
  const i18n = {
    __: key => key,
    __mf: key => key
  };
  const key3Id = '4001a127a90de8e1';
  const key3Fingerprint = '04062c70b446e33016e219a74001a127a90de8e1';
  const nonce = '0123456789abcdef0123456789abcdef';
  let key3Armored;
  let key6Armored;
  let pgp;
  let mongo;
  let mailer;
  let publicKey;

  before(() => {
    key3Armored = fs.readFileSync(`${__dirname}/../fixtures/key3.asc`, 'utf8');
    key6Armored = fs.readFileSync(`${__dirname}/../fixtures/key6.asc`, 'utf8');
  });

  beforeEach(() => {
    sandbox.stub(log);
    pgp = new PGP(new PurifyKey(config.purify));
    mongo = sandbox.createStubInstance(Mongo);
    mongo.create.resolves({acknowledged: true});
    mongo.count.resolves(0);
    mongo.get.resolves(null);
    mailer = sandbox.createStubInstance(Email);
    mailer.send.resolves();
    publicKey = new PublicKey(pgp, mongo, mailer);
  });

  afterEach(() => {
    sandbox.restore();
  });

  const userIdsOf = (...emails) => emails.map(address => ({name: 'Test User', email: address}));
  const sentTo = () => mailer.send.getCalls().map(({args}) => args[0].userId.email);

  describe('init', () => {
    it('should create a TTL index that purges unverified keys', async () => {
      await publicKey.init();
      expect(mongo.createIndexes.calledOnceWith([{key: {verifyUntil: 1}, expireAfterSeconds: 1}], DB_TYPE)).to.be.true;
    });
  });

  describe('put', () => {
    it('should store a new key without armored key and send one verification email per user ID', async () => {
      await publicKey.put({publicKeyArmored: key3Armored, origin, i18n});
      expect(sentTo()).to.deep.equal(['test1@example.com', 'test2@example.com', 'test3@example.com', 'test4@example.com']);
      for (const {args: [params]} of mailer.send.getCalls()) {
        expect(params.template).to.equal(templates.verifyKey);
        expect(params.keyId).to.equal(key3Id);
        expect(params.origin).to.equal(origin);
        expect(params.publicKeyArmored).to.equal(params.userId.publicKeyArmored);
        expect(params.userId.nonce).to.match(/^[0-9a-f]{32}$/);
      }
      expect(mongo.remove.calledOnceWith({keyId: key3Id}, DB_TYPE)).to.be.true;
      expect(mongo.remove.calledBefore(mongo.create)).to.be.true;
      const [stored, type] = mongo.create.firstCall.args;
      expect(type).to.equal(DB_TYPE);
      expect(stored.keyId).to.equal(key3Id);
      expect(stored.fingerprint).to.equal(key3Fingerprint);
      expect(stored.publicKeyArmored).to.be.null;
      expect(stored.userIds).to.have.length(4);
      for (const userId of stored.userIds) {
        expect(userId).to.have.all.keys('name', 'email', 'verified', 'nonce', 'publicKeyArmored');
        expect(userId.verified).to.be.false;
      }
    });

    it('should give each stored user ID a key that holds only this user ID', async () => {
      await publicKey.put({publicKeyArmored: key3Armored, origin, i18n});
      const [{userIds: [userId]}] = mongo.create.firstCall.args;
      const key = await pgp.readKey(userId.publicKeyArmored);
      expect(key.users.map(({userID}) => userID.email)).to.deep.equal(['test1@example.com']);
    });

    it('should set the verification deadline to the purge time after the upload', async () => {
      await publicKey.put({publicKeyArmored: key3Armored, origin, i18n});
      const [{uploaded, verifyUntil}] = mongo.create.firstCall.args;
      const expected = new Date(uploaded);
      expected.setDate(uploaded.getDate() + config.publicKey.purgeTimeInDays);
      expect(verifyUntil).to.deep.equal(expected);
    });

    it('should keep only the user IDs of the given email addresses, compared case-insensitively', async () => {
      await publicKey.put({emails: ['TEST2@example.com'], publicKeyArmored: key3Armored, origin, i18n});
      expect(sentTo()).to.deep.equal(['test2@example.com']);
      expect(mongo.create.firstCall.args[0].userIds.map(({email}) => email)).to.deep.equal(['test2@example.com']);
    });

    it('should reject an email address that is no user ID of the key', async () => {
      await expect(publicKey.put({emails: ['other@example.com'], publicKeyArmored: key3Armored, origin, i18n})).to.eventually.be.rejectedWith('Provided email address does not match a valid user ID of the key');
      expect(mongo.create.called).to.be.false;
    });

    it('should reject a new key when the selected user IDs are not valid', async () => {
      await expect(publicKey.put({emails: ['revoked@mailvelope.com'], publicKeyArmored: key6Armored, origin, i18n})).to.eventually.be.rejectedWith('Invalid PGP key: no valid user IDs found');
      expect(mailer.send.called).to.be.false;
      expect(mongo.create.called).to.be.false;
    });

    it('should merge the upload into the verified key with the same key ID and notify only new user IDs', async () => {
      const verifiedArmored = await pgp.filterKeyByUserIds(userIdsOf('test1@example.com'), key3Armored);
      mongo.get.resolves({
        keyId: key3Id,
        publicKeyArmored: verifiedArmored,
        userIds: [{name: 'Test User', email: 'test1@example.com', verified: true}]
      });
      await publicKey.put({publicKeyArmored: key3Armored, origin, i18n});
      expect(sentTo()).to.deep.equal(['test2@example.com', 'test3@example.com', 'test4@example.com']);
      const [stored] = mongo.create.firstCall.args;
      expect(stored.userIds.map(({email, verified}) => [email, verified])).to.deep.equal([
        ['test2@example.com', false],
        ['test3@example.com', false],
        ['test4@example.com', false],
        ['test1@example.com', true]
      ]);
      expect(stored.verifyUntil).to.be.undefined;
      const storedKey = await pgp.readKey(stored.publicKeyArmored);
      expect(storedKey.users.map(({userID}) => userID.email)).to.deep.equal(['test1@example.com']);
    });

    it('should keep pending user IDs of the verified key that the upload leaves out', async () => {
      mongo.get.resolves({
        keyId: key3Id,
        publicKeyArmored: await pgp.filterKeyByUserIds(userIdsOf('test1@example.com'), key3Armored),
        userIds: [
          {name: 'Test User', email: 'test1@example.com', verified: true},
          {name: 'Test User', email: 'test3@example.com', verified: false, nonce}
        ]
      });
      await publicKey.put({emails: ['test2@example.com'], publicKeyArmored: key3Armored, origin, i18n});
      expect(sentTo()).to.deep.equal(['test2@example.com']);
      const [stored] = mongo.create.firstCall.args;
      expect(stored.userIds.map(({email}) => email)).to.deep.equal(['test2@example.com', 'test3@example.com', 'test1@example.com']);
      expect(stored.userIds[1].nonce).to.equal(nonce);
    });

    it('should look up the verified key by the key ID of the upload', async () => {
      await publicKey.put({publicKeyArmored: key3Armored, origin, i18n});
      expect(mongo.get.calledOnceWith({$or: [{keyId: key3Id, 'userIds.verified': true}]}, DB_TYPE)).to.be.true;
    });

    it('should fail when the database does not acknowledge the insert', async () => {
      mongo.create.resolves({acknowledged: false});
      await expect(publicKey.put({publicKeyArmored: key3Armored, origin, i18n})).to.eventually.be.rejectedWith('Failed to persist key');
    });

    it('should reject a key whose key ID collides with a stored key', async () => {
      mongo.count.resolves(1);
      await expect(publicKey.put({publicKeyArmored: key3Armored, origin, i18n})).to.eventually.be.rejectedWith('Key ID collision error');
      expect(mailer.send.called).to.be.false;
      expect(mongo.create.called).to.be.false;
    });
  });

  describe('checkCollision', () => {
    it('should search for other fingerprints with the same key ID and for the IDs of the subkeys', async () => {
      const key = await pgp.parseKey(key3Armored);
      const [subkey] = (await pgp.readKey(key3Armored)).subkeys;
      await publicKey.checkCollision(key);
      expect(mongo.count.calledOnceWith({$or: [
        {keyId: key3Id, fingerprint: {$ne: key3Fingerprint}},
        {fingerprint: subkey.getFingerprint()},
        {keyId: subkey.getKeyID().toHex()}
      ]}, DB_TYPE)).to.be.true;
    });
  });

  describe('enforceRateLimit', () => {
    const {uploadRateLimit} = config.publicKey;

    afterEach(() => {
      config.publicKey.uploadRateLimit = uploadRateLimit;
    });

    it('should not query the database without a rate limit', async () => {
      config.publicKey.uploadRateLimit = undefined;
      await publicKey.enforceRateLimit({userIds: userIdsOf('test1@example.com')});
      expect(mongo.count.called).to.be.false;
    });

    it('should accept keys up to the rate limit', async () => {
      config.publicKey.uploadRateLimit = 2;
      mongo.count.resolves(2);
      await publicKey.enforceRateLimit({userIds: userIdsOf('test1@example.com', 'test2@example.com')});
      expect(mongo.count.calledOnceWith({$or: [{'userIds.email': 'test1@example.com'}, {'userIds.email': 'test2@example.com'}]}, DB_TYPE)).to.be.true;
    });

    it('should reject more keys than the rate limit', async () => {
      config.publicKey.uploadRateLimit = 2;
      mongo.count.resolves(3);
      await expect(publicKey.enforceRateLimit({userIds: userIdsOf('test1@example.com')})).to.eventually.be.rejectedWith('Too many requests for this email address. Upload temporarily blocked.');
    });
  });

  describe('verify', () => {
    it('should throw 404 when no key holds the nonce', async () => {
      await expect(publicKey.verify({keyId: key3Id, nonce})).to.eventually.be.rejectedWith('User ID not found');
      expect(mongo.get.calledOnceWith({keyId: key3Id, 'userIds.nonce': nonce}, DB_TYPE)).to.be.true;
      expect(mongo.update.called).to.be.false;
    });

    it('should flag the user ID as verified and store its key', async () => {
      const userArmored = await pgp.filterKeyByUserIds(userIdsOf('test1@example.com'), key3Armored);
      mongo.get.resolves({keyId: key3Id, publicKeyArmored: null, userIds: [{email: 'test1@example.com', nonce, publicKeyArmored: userArmored, verified: false}]});
      expect(await publicKey.verify({keyId: key3Id, nonce})).to.deep.equal({email: 'test1@example.com'});
      expect(mongo.update.calledOnceWith({keyId: key3Id, 'userIds.nonce': nonce}, {
        publicKeyArmored: userArmored,
        'userIds.$.verified': true,
        'userIds.$.nonce': null,
        'userIds.$.publicKeyArmored': null,
        verifyUntil: null
      }, DB_TYPE)).to.be.true;
    });

    it('should remove other keys with the email address of the verified user ID', async () => {
      mongo.get.resolves({keyId: key3Id, publicKeyArmored: null, userIds: [{email: 'test1@example.com', nonce, verified: false}]});
      await publicKey.verify({keyId: key3Id, nonce});
      expect(mongo.remove.calledOnceWith({keyId: {$ne: key3Id}, 'userIds.email': 'test1@example.com'}, DB_TYPE)).to.be.true;
      expect(mongo.remove.calledBefore(mongo.update)).to.be.true;
    });

    it('should add the user ID to the already verified key', async () => {
      const [verifiedArmored, userArmored] = await Promise.all([
        pgp.filterKeyByUserIds(userIdsOf('test1@example.com'), key3Armored),
        pgp.filterKeyByUserIds(userIdsOf('test2@example.com'), key3Armored)
      ]);
      mongo.get.resolves({keyId: key3Id, publicKeyArmored: verifiedArmored, userIds: [
        {email: 'test1@example.com', verified: true},
        {email: 'test2@example.com', nonce, publicKeyArmored: userArmored, verified: false}
      ]});
      expect(await publicKey.verify({keyId: key3Id, nonce})).to.deep.equal({email: 'test2@example.com'});
      const [, {publicKeyArmored}] = mongo.update.firstCall.args;
      const key = await pgp.readKey(publicKeyArmored);
      expect(key.users.map(({userID}) => userID.email)).to.have.members(['test1@example.com', 'test2@example.com']);
    });
  });

  describe('getVerified', () => {
    it('should query verified keys by lower-case fingerprint, key ID and normalized email addresses', async () => {
      const stored = {keyId: key3Id};
      mongo.get.resolves(stored);
      const result = await publicKey.getVerified({
        fingerprint: key3Fingerprint.toUpperCase(),
        keyId: key3Id.toUpperCase(),
        userIds: userIdsOf('Test1@Example.com')
      });
      expect(result).to.equal(stored);
      expect(mongo.get.calledOnceWith({$or: [
        {fingerprint: key3Fingerprint, 'userIds.verified': true},
        {keyId: key3Id, 'userIds.verified': true},
        {userIds: {$elemMatch: {email: 'test1@example.com', verified: true}}}
      ]}, DB_TYPE)).to.be.true;
    });
  });

  describe('get', () => {
    it('should throw 404 with the translated message when no verified key is found', async () => {
      await expect(publicKey.get({email: 'test1@example.com', i18n})).to.eventually.be.rejectedWith('key_not_found');
    });

    it('should return the key without document ID, nonces and per user ID keys', async () => {
      mongo.get.resolves({
        _id: 'abc',
        keyId: key3Id,
        publicKeyArmored: 'armored',
        userIds: [
          {name: 'Test User', email: 'test1@example.com', verified: true, nonce: null, publicKeyArmored: null},
          {name: 'Test User', email: 'test2@example.com', verified: false, nonce, publicKeyArmored: 'pending'}
        ]
      });
      expect(await publicKey.get({keyId: key3Id, i18n})).to.deep.equal({
        keyId: key3Id,
        publicKeyArmored: 'armored',
        userIds: [
          {name: 'Test User', email: 'test1@example.com', verified: true},
          {name: 'Test User', email: 'test2@example.com', verified: false}
        ]
      });
    });
  });

  describe('requestRemove', () => {
    const storedKey = () => ({
      keyId: key3Id,
      userIds: [
        {name: 'Test User', email: 'test1@example.com', verified: true},
        {name: 'Test User', email: 'test2@example.com', verified: false}
      ]
    });

    it('should throw 404 when no key is found', async () => {
      await expect(publicKey.requestRemove({keyId: key3Id, origin, i18n})).to.eventually.be.rejectedWith('User ID not found');
      expect(mailer.send.called).to.be.false;
    });

    it('should set a new nonce on every user ID of the key ID and mail each of them', async () => {
      mongo.get.resolves(storedKey());
      await publicKey.requestRemove({keyId: key3Id, origin, i18n});
      expect(mongo.get.calledOnceWith({keyId: key3Id}, DB_TYPE)).to.be.true;
      expect(mongo.update.callCount).to.equal(2);
      for (const [index, address] of ['test1@example.com', 'test2@example.com'].entries()) {
        const [query, diff] = mongo.update.getCall(index).args;
        expect(query).to.deep.equal({'userIds.email': address});
        const {args: [params]} = mailer.send.getCall(index);
        expect(params.template).to.equal(templates.verifyRemove);
        expect(params.keyId).to.equal(key3Id);
        expect(params.userId.email).to.equal(address);
        expect(params.userId.nonce).to.match(/^[0-9a-f]{32}$/);
        expect(diff).to.deep.equal({'userIds.$.nonce': params.userId.nonce});
      }
    });

    it('should flag and mail only the user ID of a normalized email address', async () => {
      mongo.get.resolves(storedKey());
      await publicKey.requestRemove({email: 'TEST2@example.com', origin, i18n});
      expect(mongo.get.calledOnceWith({'userIds.email': 'test2@example.com'}, DB_TYPE)).to.be.true;
      expect(sentTo()).to.deep.equal(['test2@example.com']);
      const {args: [params]} = mailer.send.firstCall;
      expect(params.keyId).to.equal(key3Id);
      expect(mongo.update.calledOnceWith({'userIds.email': 'test2@example.com'}, {'userIds.$.nonce': params.userId.nonce}, DB_TYPE)).to.be.true;
    });
  });

  describe('verifyRemove', () => {
    it('should throw 404 when no key holds the nonce', async () => {
      await expect(publicKey.verifyRemove({keyId: key3Id, nonce})).to.eventually.be.rejectedWith('User ID not found');
      expect(mongo.remove.called).to.be.false;
      expect(mongo.update.called).to.be.false;
    });

    it('should delete the key when it has only this user ID', async () => {
      const userId = {email: 'test1@example.com', nonce, verified: true};
      mongo.get.resolves({keyId: key3Id, userIds: [userId]});
      expect(await publicKey.verifyRemove({keyId: key3Id, nonce})).to.equal(userId);
      expect(mongo.remove.calledOnceWith({keyId: key3Id}, DB_TYPE)).to.be.true;
      expect(mongo.update.called).to.be.false;
    });

    it('should drop an unverified user ID and keep the verified key', async () => {
      mongo.get.resolves({keyId: key3Id, publicKeyArmored: 'armored', userIds: [
        {email: 'test1@example.com', verified: true},
        {email: 'test2@example.com', nonce, verified: false}
      ]});
      expect((await publicKey.verifyRemove({keyId: key3Id, nonce})).email).to.equal('test2@example.com');
      const [query, updated] = mongo.update.firstCall.args;
      expect(query).to.deep.equal({keyId: key3Id});
      expect(updated.publicKeyArmored).to.equal('armored');
      expect(updated.userIds.map(({email}) => email)).to.deep.equal(['test1@example.com']);
    });

    it('should remove a verified user ID from the key while other verified user IDs remain', async () => {
      mongo.get.resolves({keyId: key3Id, publicKeyArmored: key3Armored, userIds: [
        {email: 'test1@example.com', verified: true},
        {email: 'test2@example.com', nonce, verified: true}
      ]});
      await publicKey.verifyRemove({keyId: key3Id, nonce});
      const [, updated] = mongo.update.firstCall.args;
      expect(updated.verifyUntil).to.be.undefined;
      const key = await pgp.readKey(updated.publicKeyArmored);
      expect(key.users.map(({userID}) => userID.email)).to.deep.equal(['test1@example.com', 'test3@example.com', 'test4@example.com']);
    });

    it('should clear the key and restart the verification deadline when the last verified user ID is removed', async () => {
      const uploaded = new Date('2026-01-10T12:00:00Z');
      mongo.get.resolves({keyId: key3Id, publicKeyArmored: key3Armored, uploaded, userIds: [
        {email: 'test1@example.com', nonce, verified: true},
        {email: 'test2@example.com', verified: false}
      ]});
      await publicKey.verifyRemove({keyId: key3Id, nonce});
      const [, updated] = mongo.update.firstCall.args;
      expect(updated.publicKeyArmored).to.be.null;
      const expected = new Date(uploaded);
      expected.setDate(uploaded.getDate() + config.publicKey.purgeTimeInDays);
      expect(updated.verifyUntil).to.deep.equal(expected);
      expect(updated.userIds.map(({email}) => email)).to.deep.equal(['test2@example.com']);
    });
  });
});
