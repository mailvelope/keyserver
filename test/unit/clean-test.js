'use strict';

const fs = require('fs');
const openpgp = require('openpgp');
const log = require('../../src/lib/log');
const Mongo = require('../../src/modules/mongo');
const clean = require('../../src/tools/clean');

describe('Clean Tool Unit Tests', () => {
  const sandbox = sinon.createSandbox();
  const DB_TYPE = 'publickey';
  const _id = 'document-id';
  const email = 'test2@example.com';
  let key3Armored;
  let storedKey;

  before(() => {
    key3Armored = fs.readFileSync(`${__dirname}/../fixtures/key3.asc`, 'utf8');
  });

  beforeEach(() => {
    storedKey = {_id, fingerprint: '04062c70b446e33016e219a74001a127a90de8e1', userIds: [{email, verified: true}], publicKeyArmored: key3Armored};
    sandbox.stub(log);
    sandbox.stub(console, 'log');
    sandbox.stub(Mongo.prototype, 'init').resolves();
    sandbox.stub(Mongo.prototype, 'disconnect').resolves();
    sandbox.stub(Mongo.prototype, 'aggregate').callsFake(async () => [{_id}]);
    sandbox.stub(Mongo.prototype, 'get').callsFake(async () => storedKey);
    sandbox.stub(Mongo.prototype, 'replace').resolves();
    sandbox.stub(Mongo.prototype, 'remove').resolves();
  });

  afterEach(() => {
    sandbox.restore();
  });

  it('should select the keys uploaded in the given year', async () => {
    await clean(2020);
    const [[{$match: {uploaded}}]] = Mongo.prototype.aggregate.firstCall.args;
    expect(uploaded).to.deep.equal({$gte: new Date(2020, 0, 1), $lt: new Date(2021, 0, 1)});
  });

  it('should replace a key with its purified version, reduced to the verified user IDs', async () => {
    storedKey.userIds.push({email: 'test3@example.com', verified: false});
    await clean(2020);
    const [filter, key, type] = Mongo.prototype.replace.firstCall.args;
    expect(filter).to.deep.equal({_id});
    expect(type).to.equal(DB_TYPE);
    expect(key.userIds).to.deep.equal([{email, verified: true}]);
    const {users} = await openpgp.readKey({armoredKey: key.publicKeyArmored});
    expect(users.map(({userID}) => userID.email)).to.deep.equal([email]);
    expect(Mongo.prototype.remove.called).to.be.false;
  });

  it('should skip a key without armored key', async () => {
    storedKey = {_id, userIds: []};
    await clean(2020);
    expect(Mongo.prototype.replace.called).to.be.false;
    expect(Mongo.prototype.remove.called).to.be.false;
  });

  it('should remove a key that cannot be parsed', async () => {
    storedKey.publicKeyArmored = 'invalid';
    await clean(2020);
    expect(Mongo.prototype.remove.calledOnceWith({_id}, DB_TYPE)).to.be.true;
    expect(Mongo.prototype.replace.called).to.be.false;
  });

  it('should remove a key without verified user ID', async () => {
    storedKey.userIds = [{email, verified: false}];
    await clean(2020);
    expect(Mongo.prototype.remove.calledOnceWith({_id}, DB_TYPE)).to.be.true;
  });

  it('should keep the key and stop when the database refuses the replacement', async () => {
    Mongo.prototype.aggregate.callsFake(async () => [{_id}, {_id}]);
    Mongo.prototype.replace.rejects(new Error('not primary'));
    await expect(clean(2020)).to.eventually.be.rejectedWith('not primary');
    expect(Mongo.prototype.replace.calledOnce).to.be.true;
    expect(Mongo.prototype.remove.called).to.be.false;
    expect(Mongo.prototype.disconnect.calledOnce).to.be.true;
  });
});
