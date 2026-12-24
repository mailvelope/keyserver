'use strict';

const fs = require('fs');
const fc = require('fast-check');
const {armor, enums, PacketList, readKey} = require('openpgp');
const config = require('../../config/config');
const log = require('../../src/lib/log');
const PGP = require('../../src/modules/pgp');
const PurifyKey = require('../../src/modules/purify-key');

describe('PGP Property Tests', function() {
  // above the time limit of the runs, so that a slow machine fails with the fast-check report
  this.timeout(40000);

  const TIME_LIMIT = {interruptAfterTimeLimit: 30000, markInterruptAsFailure: true};
  const sandbox = sinon.createSandbox();
  // small limits, so that the rearranged fixture keys reach them
  const limits = {...config.purify, purifyKey: true, maxNumUserEmail: 3, maxNumSubkey: 2, maxNumCert: 2};
  const allowedUnhashed = [enums.signatureSubpacket.issuer, enums.signatureSubpacket.issuerFingerprint, enums.signatureSubpacket.embeddedSignature];
  let pgp;
  let key3Armored;
  let packetLists;

  before(async () => {
    const armoredKeys = ['key2', 'key3', 'key5', 'key6'].map(name => fs.readFileSync(`${__dirname}/../fixtures/${name}.asc`, 'utf8'));
    key3Armored = armoredKeys[1];
    packetLists = await Promise.all(armoredKeys.map(async armoredKey => (await readKey({armoredKey})).toPacketList()));
  });

  beforeEach(() => {
    sandbox.stub(log);
    pgp = new PGP(new PurifyKey(limits));
  });

  afterEach(() => {
    sandbox.restore();
  });

  const toArmored = bytes => armor(enums.armor.publicKey, bytes);

  const buildKey = (primaryKey, packets) => {
    const list = new PacketList();
    list.push(primaryKey, ...packets);
    return toArmored(list.write());
  };

  // resolves to undefined for a key that is refused as a bad request
  const parseUpload = async armoredKey => {
    try {
      return await pgp.parseKey(armoredKey);
    } catch (e) {
      if (e.output?.statusCode !== 400) {
        throw e;
      }
    }
  };

  const edit = fc.record({
    type: fc.constantFrom('overwrite', 'insert', 'remove', 'repeat'),
    position: fc.nat(5000),
    bytes: fc.uint8Array({minLength: 1, maxLength: 300, size: 'max'})
  });

  const applyEdit = (data, {type, position, bytes}) => {
    const start = position % data.length;
    const end = start + bytes.length;
    const [head, tail] = {
      overwrite: [[data.subarray(0, start), bytes], end],
      insert: [[data.subarray(0, start), bytes], start],
      remove: [[data.subarray(0, start)], end],
      repeat: [[data.subarray(0, end)], start]
    }[type];
    return Buffer.concat([...head, data.subarray(tail)]);
  };

  it('should accept a corrupted key or refuse it as a bad request', async () => {
    await fc.assert(fc.asyncProperty(fc.nat(3), fc.array(edit, {minLength: 1, maxLength: 3}), async (index, edits) => {
      const data = edits.reduce(applyEdit, Buffer.from(packetLists[index].write()));
      await parseUpload(toArmored(data));
    }), {numRuns: 300, ...TIME_LIMIT});
  });

  // a fixture's primary key, followed by packets that may be missing, repeated, out of order or from another key
  const rearrangedKey = fc.record({
    index: fc.nat(3),
    picks: fc.array(fc.record({foreign: fc.integer({min: 0, max: 9}).map(n => n === 9), index: fc.nat(3), position: fc.nat(1000)}), {maxLength: 25, size: 'max'}),
    inOrder: fc.boolean()
  }).map(({index, picks, inOrder}) => {
    const packets = picks.map(pick => {
      const source = packetLists[pick.foreign ? pick.index : index];
      const position = 1 + pick.position % (source.length - 1);
      return {position, packet: source[position]};
    });
    if (inOrder) {
      packets.sort((a, b) => a.position - b.position);
    }
    return buildKey(packetLists[index][0], packets.map(({packet}) => packet));
  });

  it('should reduce a rearranged key to the limits, or refuse it as a bad request', async () => {
    // exceed each limit in every run: all packets once, the whole sequence and each packet three times
    const examples = packetLists.flatMap(([primaryKey, ...packets]) => [
      packets,
      [...packets, ...packets, ...packets],
      packets.flatMap(packet => [packet, packet, packet])
    ].map(sequence => [buildKey(primaryKey, sequence)]));
    let accepted = 0;
    await fc.assert(fc.asyncProperty(rearrangedKey, async armoredKey => {
      const parsed = await parseUpload(armoredKey);
      if (!parsed) {
        return;
      }
      accepted++;
      const key = await readKey({armoredKey: parsed.publicKeyArmored});
      expect(key.users.length).to.be.within(1, limits.maxNumUserEmail);
      expect(key.subkeys.length).to.be.at.most(limits.maxNumSubkey);
      expect(key.users.filter(user => !user.userID?.email || user.otherCertifications.length)).to.be.empty;
      const signatureLists = [
        key.revocationSignatures,
        key.directSignatures,
        ...key.users.flatMap(user => [user.selfCertifications, user.revocationSignatures]),
        ...key.subkeys.flatMap(subkey => [subkey.bindingSignatures, subkey.revocationSignatures])
      ];
      for (const signatures of signatureLists) {
        expect(signatures.length).to.be.at.most(limits.maxNumCert);
        expect(allowedUnhashed).to.include.members(signatures.flatMap(({unhashedSubpackets}) => unhashedSubpackets.map(([type]) => type & 0x7F)));
      }
      const {publicKeyArmored, userIds} = await pgp.parseKey(parsed.publicKeyArmored);
      expect(publicKeyArmored).to.equal(parsed.publicKeyArmored);
      expect(userIds).to.deep.equal(parsed.userIds);
    }), {numRuns: 100, examples, ...TIME_LIMIT});
    expect(accepted).to.be.above(0);
  });

  it('should merge two parts of a key to the user IDs of both', async () => {
    const emails = [1, 2, 3, 4].map(n => `test${n}@example.com`);
    const someEmails = fc.subarray(emails, {minLength: 1});
    const reduceTo = part => pgp.filterKeyByUserIds(part.map(email => ({email})), key3Armored);
    await fc.assert(fc.asyncProperty(someEmails, someEmails, async (stored, uploaded) => {
      const merged = await pgp.updateKey(await reduceTo(stored), await reduceTo(uploaded));
      const {users} = await readKey({armoredKey: merged});
      expect(users.map(({userID}) => userID.email)).to.have.members([...new Set([...stored, ...uploaded])]);
    }), {numRuns: 50, ...TIME_LIMIT});
  });
});
