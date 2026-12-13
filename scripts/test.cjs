"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const {PQC} = require("../src/pqc");
const M = require("../src/mlkem");
const DSA = require("../src/mldsa");
const packet = require("../src/packet");
const message = require("../src/message");
const Encapsulation = require("../src/messaging");
const Qcord = require("../qcord.plugin.js");
const config = require("../src/config");
const {parameters} = require("../src/parameters");
const Ajv = require("ajv/dist/2020");
const ajv = new Ajv({allErrors: true});
const fileSchema = ajv.compile(JSON.parse(fs.readFileSync("schemas/qcord.schema.json", "utf8")));
const configSchema = ajv.compile(JSON.parse(fs.readFileSync("schemas/config.schema.json", "utf8")));
const scheme = "ml-kem-768", signatureScheme = "ml-dsa-65", raw = key => Buffer.from(key.bytes).toString("base64");
let store = {}, channel = "100", staged = [];
let sent = [], unpatches = [];
const uploads = new Map();
const actions = {sendMessage: async (channelId, value) => {sent.push({channelId,value,uploads: uploads.get(channelId)});uploads.delete(channelId);return {shouldClear:true};},editMessage(){}};
global.document = {querySelectorAll: () => []};
global.BdApi = {
    Data: {load: (_, key) => structuredClone(store[key]), save: (_, key, value) => { store[key] = structuredClone(value); }, delete: (_, key) => { delete store[key]; }},
    Webpack: {getStore: name => ({ChannelStore: {getChannel: id => id === "300" ? {type: 3, recipients: ["2", "3"]} : {type: 1, recipients: ["2"]}}, UserStore: {getCurrentUser:()=>({id:"1"})}, SelectedChannelStore: {getChannelId: () => channel}, UploadAttachmentStore: {getUploads: id => uploads.get(id) || []}})[name],
        getByKeys: key => key === "sendMessage" ? actions :
            key === "clearAll" ? {remove: (id, uploadId) => uploads.set(id, (uploads.get(id) || []).filter(upload => upload.id !== uploadId))} :
            key === "addFiles" ? {addFiles: async value => {
                staged.push(value);
                uploads.set(value.channelId, [...(uploads.get(value.channelId) || []),
                    ...value.files.map(item => ({id: Symbol(), item}))]);
            }} : null},
    Patcher:{instead:(_,object,key,callback)=>{const original=object[key];object[key]=function(...args){return callback(this,args,original);};const undo=()=>{object[key]=original;};unpatches.push(undo);return undo;},unpatchAll:()=>{unpatches.splice(0).reverse().forEach(undo=>undo());}},
    UI: {showToast() {}}
};
function client(Type = Encapsulation) { return Object.assign(new Type(), {running: true, session: {}, keyPairs: new Map(), keyTasks: new Map(), resets: new Set(), modeListeners:new Set(),pendingSends:new Map(),outgoingEpoch:{},autoEncrypt:false,autoDecrypt:true,attachments:{clear(){},retry(){},scan(){}},scheme}); }
function reset() { BdApi.Patcher.unpatchAll();store = {}; channel = "100"; staged = [];sent=[];uploads.clear(); config.initialize(); }
async function pair(Type = Encapsulation) {
    reset(); const sender = client(Type), peer = await PQC.generateKeyPair(scheme);
    await sender.generateKeys();
    sender.saveRecipients("100", [{user_id: "2", public_encaps: raw(peer.publicKey)}]);
    const receiver = client(); receiver.keyPairs.set(scheme, peer);
    return {sender, receiver, peer};
}
const flip = value => { const b = Buffer.from(value, "base64"); b[0] ^= 1; return b.toString("base64"); };

test("NTT and multiplication match independent negacyclic ring arithmetic", () => {
    const a = Array.from({length: 256}, (_, i) => (i * 71 + 19) % 3329), b = Array.from({length: 256}, (_, i) => (i * 11 + 2) % 3329), expected = Array(256).fill(0);
    assert.deepEqual(M.ntt(M.ntt(a), true), a);
    for (let i = 0; i < 256; i++) for (let j = 0; j < 256; j++) expected[(i + j) % 256] = M.mod(expected[(i + j) % 256] + (i + j >= 256 ? -1 : 1) * a[i] * b[j]);
    assert.deepEqual(M.ntt(M.multiply(M.ntt(a), M.ntt(b)), true), expected);
    for (let x = 0; x < 3329; x++) for (const d of [1, 4, 10]) assert.equal(M.compress(x, d), Math.round(2 ** d * x / 3329) % 2 ** d);
});

test("all three security levels round-trip keys, traces, packets and signature identities", async () => {
    reset();
    const sender = client();
    for (const level of ["ml-kem-512", "ml-kem-768", "ml-kem-1024"]) {
        const keys = await sender.generateKeys(level), params = parameters(level);
        assert.equal(keys.publicKey.bytes.length, params.publicBytes);
        const signature = await sender.generateSignatureKeys();
        assert.equal(PQC.readSignatureKey(signature.public_signature).scheme, signatureScheme);
        for (const [key, type] of [[keys.publicKey, "spki"], [keys.privateKey, "pkcs8"]]) {
            const imported = type === "spki" ? PQC.createPublicKey(key.export({type, format: "base64"})) : PQC.createPrivateKey(key.export({type, format: "base64"}));
            assert.ok(imported.equals(key));
        }
        sender.saveRecipients("100", [{user_id: "2", public_encaps: raw(keys.publicKey), public_signature: signature.public_signature}], level);
        let draft = await sender.prepareEncapsulation("100", undefined, "Initial draft");
        draft = sender.updateDraftMessage(draft, "Every level works");
        assert.equal(draft.scheme, level);
        assert.equal(draft.packet.qcord_version, 3);
        assert.equal(draft.trace.u.length, params.k);
        assert.ok(fileSchema(draft.packet), JSON.stringify(fileSchema.errors));
        assert.equal((await sender.decapsulateFile(draft.wire)).text, "Every level works");
        await sender.saveDraft(draft);
        assert.equal((await sender.openFile(draft.wire, "100", draft.message_epoch)).text, "Every level works");
        assert.equal((await client().decapsulateFile(draft.wire)).text, "Every level works", "Identity survives reload");
    }
    assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
    await assert.rejects(PQC.generateKeyPair("unknown"), /Unsupported/);
    assert.throws(() => PQC.readSignatureKey("AAAA"), /length/);
});

test("sender saved K and recipient dk decrypt the same single-envelope message, including exact Unicode", async () => {
    const {sender, receiver, peer} = await pair();
    const params = parameters();
    for (const text of ["Hello 👋\nα + β", "\uFEFFHello", "\uFEFF\uFEFF", "\0\r\n\uFFFD", " "]) {
        const draft = await sender.prepareEncapsulation("100", scheme, text), t = draft.trace;
        const c = packet.toCiphertext(draft.packet);
        assert.deepEqual(c, Buffer.from(t.ciphertext)); assert.equal(c.length, 1088);
        assert.deepEqual(draft.packet.kem.u, t.u.map(p => p.map(x => M.compress(x, params.du))));
        assert.deepEqual(draft.packet.kem.v, t.v.map(x => M.compress(x, params.dv)));
        assert.equal(t.aHat.length, 3); assert.equal(t.tHat.length, 3);
        assert.deepEqual(M.decapsulationTrace(peer.privateKey.bytes, c).m, t.m);
        const k = message.keyFromM(t.m, peer.publicKey.bytes);
        assert.deepEqual(await PQC.decapsulate(peer.privateKey, c), Buffer.from(k));
        const incoming = await receiver.decapsulateFile("\uFEFF" + draft.wire);
        assert.equal(incoming.text, text); assert.equal(incoming.key, Buffer.from(k).toString("hex"));
        await sender.saveDraft(draft); await sender.saveDraft(draft);
        const outgoing = await client().openFile(draft.wire, "100");
        assert.equal(outgoing.text, text); assert.equal(outgoing.key, incoming.key); assert.equal(outgoing.source, "Saved sender K");
        assert.ok(fileSchema(draft.packet), JSON.stringify(fileSchema.errors)); assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
        assert.deepEqual(Object.keys(draft.packet).sort(), ["encrypted_message", "kem", "qcord_version", "signature_sigma"]);
        assert.ok(!draft.wire.includes(raw(peer.publicKey))); assert.ok(!draft.wire.includes(Buffer.from(t.m).toString("base64")));
        assert.equal(Buffer.from(draft.packet.encrypted_message.nonce_base64, "base64").length, 12);
        assert.equal(Buffer.from(draft.packet.encrypted_message.authentication_tag_base64, "base64").length, 16);
    }
    assert.equal(store.recipients[0].encapsulations.length, 5);
    await assert.rejects(sender.prepareEncapsulation("100", scheme, "bad\uD800"), /surrogate/);
});

test("editing text preserves u/v and m while refreshing the nonce; new encapsulations sample fresh m", async () => {
    const {sender, receiver} = await pair();
    const first = await sender.prepareEncapsulation("100", scheme, "First");
    const edited = sender.updateDraftMessage(first, "Edited");
    assert.deepEqual(edited.packet.kem.u, first.packet.kem.u); assert.deepEqual(edited.packet.kem.v, first.packet.kem.v); assert.deepEqual(edited.trace.m, first.trace.m);
    assert.notEqual(edited.packet.encrypted_message.nonce_base64, first.packet.encrypted_message.nonce_base64);
    assert.equal((await receiver.decapsulateFile(edited.wire)).text, "Edited");
    const second = await sender.prepareEncapsulation("100", scheme, "Edited");
    assert.notDeepEqual(second.trace.m, first.trace.m); assert.notDeepEqual(second.packet.kem.u, first.packet.kem.u);
    assert.equal(store.recipients[0].encapsulations.length, 0);
});

test("wrong keys and tampered u/v, nonce, ciphertext or tag fail message authentication", async () => {
    const {sender, receiver} = await pair();
    const draft = await sender.prepareEncapsulation("100", scheme, "Secret"); await sender.saveDraft(draft);
    for (const mutate of [p => p.kem.u[0][0] ^= 1, p => p.kem.v[0] ^= 1, p => p.encrypted_message.nonce_base64 = flip(p.encrypted_message.nonce_base64), p => p.encrypted_message.ciphertext_base64 = flip(p.encrypted_message.ciphertext_base64), p => p.encrypted_message.authentication_tag_base64 = flip(p.encrypted_message.authentication_tag_base64)]) {
        const changed = structuredClone(draft.packet); mutate(changed); const wire = JSON.stringify(changed);
        await assert.rejects(receiver.decapsulateFile(wire), /Could not decrypt/);
        if (JSON.stringify(changed.kem.u) === JSON.stringify(draft.packet.kem.u) && JSON.stringify(changed.kem.v) === JSON.stringify(draft.packet.kem.v)) await assert.rejects(sender.openFile(wire, "100"), /Could not decrypt/);
    }
    const wrong = client(); wrong.keyPairs.set(scheme, await PQC.generateKeyPair(scheme));
    await assert.rejects(wrong.decapsulateFile(draft.wire), /Could not decrypt/);
});

test("strict runtime parsing and JSON Schema agree on malformed files", () => {
    const valid = JSON.parse(fs.readFileSync("schemas/example.qcord", "utf8"));
    for (const mutate of [p => p.qcord_version = 4, p => p.parameter_set = "ml-kem-512", p => p.kem.u.splice(0, 2), p => p.kem.u[0].pop(), p => p.kem.v.pop(), p => p.kem.v[0] = 16, p => p.kem.u[0][0] = 1024, p => p.kem.v[0] = -1, p => p.kem.v[0] = 1.5, p => p.kem.v[0] = "1", p => p.m = "secret", p => delete p.encrypted_message, p => p.encrypted_message.nonce_base64 = "AA==", p => p.encrypted_message.authentication_tag_base64 = "AA==", p => p.encrypted_message.extra = 1, p => p.encrypted_message.ciphertext_base64 = "!bad"]) {
        const copy = structuredClone(valid); mutate(copy); assert.throws(() => packet.parse(JSON.stringify(copy))); assert.equal(fileSchema(copy), false);
    }
    assert.throws(() => packet.parse("x".repeat(1024 * 1024 + 1)), /too large/);
});

test("exact reviewed file is staged after K is saved; changed contacts, wrong DM and empty messages are blocked", async () => {
    const {sender} = await pair(Qcord);
    const draft = await sender.prepareEncapsulation("100", scheme, "Attach this");
    channel = "200"; await assert.rejects(sender.stageDraft(draft), /selected recipient/); channel = "100";
    await sender.stageDraft(draft); assert.equal(staged.length, 1);
    assert.deepEqual(Buffer.from(await staged[0].files[0].file.arrayBuffer()), draft.attachment);
    assert.deepEqual(store.recipients[0].encapsulations[0], {message_epoch: draft.message_epoch, k: Buffer.from(message.keyFromM(draft.trace.m, PQC.createPublicKey(draft.public_encaps).bytes)).toString("base64")});
    assert.equal(staged[0].files[0].file.name, `${draft.message_epoch}.qcord`);
    const peer = await PQC.generateKeyPair(scheme); sender.saveRecipients("100", [{user_id: "2", public_encaps: raw(peer.publicKey)}]);
    assert.equal(store.recipients[0].encapsulations.length, 1);
    await assert.rejects(sender.stageDraft(draft), /key changed/);
    await assert.rejects(sender.prepareEncapsulation("300"), /one-to-one/);
    await assert.rejects(sender.saveDraft(await sender.prepareEncapsulation("100")), /Write a message/);
    const otherScheme = "ml-kem-1024", otherPeer = await PQC.generateKeyPair(otherScheme);
    sender.saveRecipients("100", [{user_id: "2", public_encaps: raw(otherPeer.publicKey)}], otherScheme);
    assert.equal((await sender.openFile(draft.attachment, "100", draft.message_epoch)).text, "Attach this");
    sender.removePartner("100", otherScheme);
    assert.deepEqual(store.recipients, []);
    await assert.rejects(sender.openFile(draft.attachment, "100", draft.message_epoch), /Could not decrypt/);
});

test("manual ML-KEM rekeying preserves sent receipts and moves incoming messages to the replacement key", async () => {
    const {sender} = await pair();
    const oldIncomingKey = store.kem_set[scheme].public_encaps;
    const sent = await sender.prepareEncapsulation("100", scheme, "Sent before rekeying");
    await sender.saveDraft(sent);
    const configBefore = structuredClone(store);

    reset();
    const contact = client(), contactStore = store;
    contact.saveRecipients("100", [{user_id: "2", public_encaps: oldIncomingKey}]);
    const earlier = await contact.prepareEncapsulation("100", scheme, "Received before rekeying");
    store = configBefore;
    assert.equal((await sender.decapsulateFile(earlier.attachment)).text, "Received before rekeying");
    const oldPrivate = sender.keyPairs.get(scheme).privateKey.bytes;
    const before = structuredClone(store);
    const replacement = await sender.rekeyKem(scheme);
    assert.notEqual(raw(replacement.publicKey), oldIncomingKey);
    assert.ok(oldPrivate.every(byte => byte === 0));
    assert.deepEqual({...store, kem_set: {...store.kem_set, [scheme]: before.kem_set[scheme]}}, before);
    assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
    assert.equal((await sender.openFile(sent.attachment, "100", sent.message_epoch)).text, "Sent before rekeying");
    await assert.rejects(sender.decapsulateFile(earlier.attachment), /Could not decrypt/);

    store = contactStore;
    contact.saveRecipients("100", [{user_id: "2", public_encaps: raw(replacement.publicKey)}]);
    const later = await contact.prepareEncapsulation("100", scheme, "Received after rekeying");
    store = configBefore;
    assert.ok(fileSchema(later.packet), JSON.stringify(fileSchema.errors));
    assert.equal((await client().decapsulateFile(later.attachment)).text, "Received after rekeying");
});

test("binary attachments round-trip media through Discord staging and both key paths", async () => {
    const {sender, receiver} = await pair(Qcord);
    const media = [{name: "demo.png", bytes: Uint8Array.of(137, 80, 78, 71, 0, 255)},
        {name: "clip.mp4", bytes: new Uint8Array(20_000_001).fill(67)}];
    const draft = await sender.prepareEncapsulation("100", scheme, "", {media});
    await sender.stageDraft(draft);
    const file = staged[0].files[0].file;
    assert.equal(file.type, "application/octet-stream");
    const bytes = Buffer.from(await file.arrayBuffer());
    assert.equal(bytes.subarray(0, 4).toString(), "QCRD");
    assert.equal(packet.binarySize(draft.packet, signatureScheme), bytes.length);
    assert.ok(bytes.length > 20_000_000 && bytes.length < 20_010_000);
    const incoming = await receiver.openFile(bytes, "100");
    assert.equal(incoming.text, "");
    assert.deepEqual(incoming.media, media);
    assert.deepEqual((await sender.openFile(bytes, "100", draft.message_epoch)).media, media);
    bytes[bytes.length - 1] ^= 1;
    await assert.rejects(receiver.openFile(bytes, "100"), /Could not decrypt/);
});

test("migration cleans a version-2 config with stale prefixed fields and retains only the current 768 identity", async () => {
    const current = await PQC.generateKeyPair(scheme), stale = await PQC.generateKeyPair(scheme);
    store = {config_version: 2, key_pairs: {[scheme]: {public_encaps: raw(current.publicKey), private_decaps: raw(current.privateKey)}, "ml-kem-512": {obsolete: true}},
        learning_config_version: 1, learning_key_pairs: {[scheme]: {public_key_spki_base64: stale.publicKey.export({type: "spki", format: "base64"}), private_key_pkcs8_base64: stale.privateKey.export({type: "pkcs8", format: "base64"})}},
        learning_parameter_set: "ml-kem-1024", learning_quantum_conversations: true, learning_dm_partners: [], dm_partners: [], recipients: [{channel_id: "100", user_id: "2", public_encaps: raw(stale.publicKey), encapsulations: []}], parameter_set: "ml-kem-768", encrypt_outgoing_messages: false, decrypt_incoming_messages: false};
    config.initialize();
    assert.deepEqual(Object.keys(store).sort(), ["active_dsa", "active_kem", "auto_decrypt", "auto_encrypt", "auto_verify", "dsa_set", "kem_set", "qcord_version", "recipients", "save_receipts"]);
    assert.equal(store.kem_set[scheme].public_encaps, raw(current.publicKey)); assert.equal(store.kem_set[scheme].private_decaps, raw(current.privateKey)); assert.equal(store.recipients.length, 1);
    assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
    store.learning_key_pairs = {obsolete: true}; config.initialize(); assert.equal(store.learning_key_pairs, undefined);
});

test("clear config rotates the public/private pair, deletes contacts and m, invalidates pending work and survives reload", async () => {
    const {sender} = await pair(); const oldPublic = store.kem_set[scheme].public_encaps, oldPrivate = sender.keyPairs.get(scheme).privateKey.bytes;
    const draft = await sender.prepareEncapsulation("100", scheme, "Old text"); await sender.saveDraft(draft);
    const pending = sender.prepareEncapsulation("100", scheme, "Pending");
    const rejected = assert.rejects(pending, /stopped/);
    const resetting = sender.clearConfig();
    await assert.rejects(sender.prepareEncapsulation("100"), /stopped/);
    const fresh = await resetting; await rejected;
    assert.notEqual(store.kem_set[scheme].public_encaps, oldPublic); assert.equal(store.kem_set[scheme].public_encaps, raw(fresh.publicKey));
    assert.ok(oldPrivate.every(x => x === 0)); assert.deepEqual(store.recipients, []);
    assert.ok(PQC.createPublicKey(PQC.createPrivateKey(store.kem_set[scheme].private_decaps)).equals(PQC.createPublicKey(store.kem_set[scheme].public_encaps)));
    assert.equal(raw((await client().generateKeys()).publicKey), store.kem_set[scheme].public_encaps);
    await assert.rejects(sender.saveDraft(draft), /key changed/);
    assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
});

test("both published example configs decrypt the complete example message", async () => {
    const sender = JSON.parse(fs.readFileSync("schemas/example.qcord.config.json", "utf8")), receiver = JSON.parse(fs.readFileSync("schemas/example.recipient.config.json", "utf8"));
    const wire = fs.readFileSync("schemas/example.qcord", "utf8");
    assert.ok(configSchema(sender), JSON.stringify(configSchema.errors)); assert.ok(configSchema(receiver), JSON.stringify(configSchema.errors));
    assert.ok(fileSchema(JSON.parse(wire)), JSON.stringify(fileSchema.errors));
    store = sender; const outgoing = await client().openFile(wire, "100");
    store = receiver; const incoming = await client().openFile(wire, "100");
    assert.equal(outgoing.text, "Hello from Qcord."); assert.equal(incoming.text, outgoing.text); assert.equal(incoming.key, outgoing.key);
});

test("vector rows round-trip without changing the ciphertext or authenticated message", () => {
    const file = JSON.parse(fs.readFileSync("schemas/example.qcord", "utf8"));
    const wire = packet.stringify(file), lines = wire.trimEnd().split("\n");
    const rows = wire.split('"encrypted_message"')[0].split("\n").filter(line => /^      \[/.test(line));
    assert.equal(rows.length, 3);
    rows.forEach(line => assert.equal(JSON.parse(line.trim().replace(/,$/, "")).length, 256));
    const v = lines.find(line => line.startsWith('    "v": ['));
    assert.equal(JSON.parse(v.trim().slice(5).replace(/,$/, "")).length, 256);
    assert.deepEqual(packet.parse(wire).packet, file);
    assert.deepEqual(packet.aad(JSON.parse(wire)), packet.aad(file));
    assert.equal(wire, fs.readFileSync("schemas/example.qcord", "utf8"));
});

test("automatic encryption stages text without sending plaintext, while encryption and decryption toggle independently", async () => {
    const {sender}=await pair(Qcord);sender.installSendHook();
    sender.setAutomatic("decrypt",false);assert.equal(sender.autoDecrypt,false);assert.equal(sender.autoEncrypt,false);
    await actions.sendMessage("100",{content:"Normal text"});assert.equal(sent.length,1);assert.equal(staged.length,0);
    sender.setAutomatic("encrypt",true);assert.equal(sender.autoDecrypt,false);
    const result=await actions.sendMessage("100",{content:"Encrypted text"});assert.equal(result.shouldClear,true);assert.equal(sent.length,1);assert.equal(staged.length,1);
    const wire=Buffer.from(await staged[0].files[0].file.arrayBuffer());assert.equal((await sender.openFile(wire,"100")).text,"Encrypted text");
    assert.ok(!wire.includes("Encrypted text"));
    await actions.sendMessage("100",{content:""});assert.equal(sent.length,2,"A second send submits the reviewed attachment");
    const failed=await actions.sendMessage("200",{content:"Keep this draft"});assert.equal(failed.shouldClear,false);assert.equal(sent.length,2);assert.equal(staged.length,1);
    sender.setAutomatic("decrypt",true);assert.equal(sender.autoEncrypt,true);
    assert.equal(store.auto_encrypt,true);assert.equal(store.auto_decrypt,true);
});

test("toggling encryption cancels pending sends, and decryption changes do not cancel outgoing encryption", async () => {
    const {sender}=await pair(Qcord);sender.installSendHook();sender.setAutomatic("encrypt",true);
    const pending=actions.sendMessage("100",{content:"Cancelled"});
    const duplicate=await actions.sendMessage("100",{content:"Cancelled"});assert.equal(duplicate.shouldClear,false);
    sender.setAutomatic("encrypt",false);sender.setAutomatic("encrypt",true);
    assert.equal((await pending).shouldClear,false);assert.equal(staged.length,0);assert.equal(sent.length,0);
    const next=actions.sendMessage("100",{content:"Keep encrypting"});sender.setAutomatic("decrypt",false);
    assert.equal((await next).shouldClear,true);assert.equal(staged.length,1);assert.equal(sent.length,0);
    assert.equal(sender.autoDecrypt,false);
});

test("Auto encrypt replaces composer attachments only after packing them", async () => {
    const {sender, receiver} = await pair(Qcord);
    sender.installSendHook();
    sender.setAutomatic("encrypt", true);
    const file = new File([Uint8Array.of(0, 255, 13)], "image.png", {type: "image/png"});
    const raw = {id: "plain", item: {file}};
    uploads.set("100", [raw]);
    const unreadable = {id: "unreadable", item: {}};
    uploads.set("100", [raw, unreadable]);
    assert.equal((await actions.sendMessage("100", {content: ""})).shouldClear, false);
    assert.deepEqual(uploads.get("100"), [raw, unreadable]);
    assert.equal(sent.length, 0);
    uploads.set("100", [raw]);
    assert.equal((await actions.sendMessage("100", {content: ""})).shouldClear, true);
    const [encrypted] = uploads.get("100");
    assert.equal(uploads.get("100").length, 1);
    assert.notEqual(encrypted.id, raw.id);
    const opened = await receiver.decapsulateFile(await encrypted.item.file.arrayBuffer());
    assert.equal(opened.text, "");
    assert.deepEqual(opened.media, [{name: "image.png", bytes: Uint8Array.of(0, 255, 13)}]);
    assert.equal(sent.length, 0);
    await actions.sendMessage("100", {content: ""});
    assert.deepEqual(sent[0].uploads, [encrypted]);
});

test("an unavailable send hook cannot enable automatic encryption", async () => {
    const {sender}=await pair(Qcord);
    const patch=BdApi.Patcher.instead;
    try {
        BdApi.Patcher.instead=()=>{throw new Error("Unavailable API");};
        BdApi.Logger={warn(){}};
        sender.autoEncrypt=true;sender.installSendHook();
        assert.equal(sender.sendHookReady,false);assert.equal(sender.autoEncrypt,false);assert.equal(sender.autoDecrypt,true);
        assert.throws(()=>sender.setAutomatic("encrypt",true),/unavailable/);
    } finally {BdApi.Patcher.instead=patch;}
});


test("receipt preference skips new keys, preserves old receipts, and survives reload/reset", async () => {
    const {sender, receiver} = await pair(Qcord);
    const first = await sender.prepareEncapsulation("100", scheme, "Saved");
    await sender.stageDraft(first);
    sender.setSaveReceipts(false);
    const second = await sender.prepareEncapsulation("100", scheme, "Unsaved");
    await sender.stageDraft(second);
    assert.equal(store.save_receipts, false);
    assert.equal(store.recipients[0].encapsulations.length, 1);
    assert.equal((await sender.openFile(first.wire, "100", first.message_epoch)).text, "Saved");
    await assert.rejects(sender.openFile(second.wire, "100", second.message_epoch), /Could not decrypt/);
    assert.equal((await receiver.decapsulateFile(second.wire)).text, "Unsaved");
    config.initialize(); assert.equal(config.load("save_receipts"), false);
    assert.deepEqual(Object.keys(store), ["active_kem", "active_dsa", "auto_encrypt", "auto_decrypt", "auto_verify", "save_receipts", "qcord_version", "kem_set", "dsa_set", "recipients"]);
    sender.setSaveReceipts(true); await sender.stageDraft(second);
    assert.equal(store.recipients[0].encapsulations.length, 2);
    await sender.clearConfig(); assert.equal(sender.saveReceipts, true); assert.equal(store.save_receipts, true);
});

test("version-3 receipts migrate m to K without losing old messages or config order", async () => {
    const {sender} = await pair();
    const draft = await sender.prepareEncapsulation("100", scheme, "Legacy");
    delete store.qcord_version;
    store.config_version = 3;
    store.recipients[0].encapsulations = [{m: Buffer.from(draft.trace.m).toString("base64")}];
    config.initialize();
    assert.equal(store.qcord_version, 3);
    assert.equal(store.recipients[0].encapsulations[0].message_epoch, null);
    assert.equal(store.recipients[0].encapsulations[0].m, undefined);
    assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
    assert.equal((await client().openFile(draft.wire, "100", 123)).text, "Legacy");
    assert.equal(Object.keys(store).at(-1), "recipients");
});

test("epoch receipt lookup caches its index and reopens directly without ML-KEM replay", async () => {
    const {sender} = await pair();
    const first = await sender.prepareEncapsulation("100", scheme, "First");
    await sender.saveDraft(first);
    const originalRestore = PQC.restoreEncapsulation;
    const originalGet = sender.getRecipients.bind(sender);
    let reads = 0;
    sender.getRecipients = (...args) => { reads++; return originalGet(...args); };
    PQC.restoreEncapsulation = () => { throw new Error("Sender replay must not re-encapsulate"); };
    try {
        for (let i = 0; i < 3; i++) assert.equal((await sender.openFile(first.wire, "100", first.message_epoch)).text, "First");
        assert.equal(reads, 1);
        await assert.rejects(sender.openFile(first.wire, "100", first.message_epoch + 1), /Could not decrypt/);
        sender.removePartner("100");
        await assert.rejects(sender.openFile(first.wire, "100", first.message_epoch), /Could not decrypt/);
        assert.equal(reads, 2);
    } finally { PQC.restoreEncapsulation = originalRestore; }
});


test("ML-DSA signs all levels, reproduces lecture verification values, and rejects tampering", async () => {
    reset(); const sender = client();
    for (const [level, dsa] of [["ml-kem-512", "ml-dsa-65"], ["ml-kem-768", "ml-dsa-87"], ["ml-kem-1024", "ml-dsa-44"]]) {
        const [, signature] = await sender.applyKeyModes(scheme, dsa);
        const keys = await sender.generateKeys(level);
        sender.saveRecipients("100", [{user_id:"2", public_encaps:raw(keys.publicKey), public_signature:signature.public_signature}], level);
        const draft = await sender.prepareEncapsulation("100", level, "Signed contents");
        const result = {scheme:level, file:draft.packet, channelId:"100", source:"Recipient dk"};
        const verified = sender.verifyFileSignature(result, true, true);
        assert.equal(verified.status, "verified");
        assert.equal(verified.trace.computed, verified.trace.expected);
        assert.ok(verified.trace.zNorm < verified.trace.zBound);
        assert.equal(verified.trace.c.filter(x => x !== 0).length, verified.trace.tau);
        assert.deepEqual(DSA.decodeSignature(DSA.encodeSignature(draft.packet.signature_sigma, dsa), dsa), draft.packet.signature_sigma);
        assert.ok(fileSchema(draft.packet), JSON.stringify(fileSchema.errors));
        const edited = sender.updateDraftMessage(draft, "Changed text");
        assert.equal(sender.verifyFileSignature({...result, file:edited.packet}).status, "verified");
        for (const mutate of [f => {const bytes=Buffer.from(f.signature_sigma.c_tilde,"base64"); bytes[0]^=1; f.signature_sigma.c_tilde=bytes.toString("base64");}, f=>f.signature_sigma.z[0][0]++, f=>f.kem.u[0][0]^=1, f=>f.encrypted_message.nonce_base64=flip(f.encrypted_message.nonce_base64), f=>f.encrypted_message.ciphertext_base64=flip(f.encrypted_message.ciphertext_base64), f=>f.encrypted_message.authentication_tag_base64=flip(f.encrypted_message.authentication_tag_base64)]) {
            const changed = structuredClone(draft.packet); mutate(changed);
            assert.equal(sender.verifyFileSignature({...result, file:changed}, true, true).status,"failed");
        }
        const highNorm=structuredClone(draft.packet); highNorm.signature_sigma.z[0][0]=DSA.parameters(dsa).gamma1;
        assert.equal(sender.verifyFileSignature({...result,file:highNorm},true,true).status,"failed");
        const malformed = structuredClone(draft.packet); malformed.signature_sigma.h[0]=[4,4];
        assert.throws(()=>packet.parse(JSON.stringify(malformed)),/hint/);
        const other = await PQC.generateSignatureKeys(dsa);
        sender.saveRecipients("100",[{user_id:"2",public_encaps:raw(keys.publicKey),public_signature:Buffer.from(other.publicKey).toString("base64")}],level);
        assert.equal(sender.verifyFileSignature(result,true,true).status,"failed", "Never trusts a signature against an unrelated saved key");
        assert.equal(sender.verifyFileSignature({...result, source:"Saved sender K", authorId:"2", requireAuthor:true}).status,"failed", "A contact replaying your signed file is checked against the contact key, even if you have a receipt");
        assert.equal(sender.verifyFileSignature({...result, source:"Saved sender K", authorId:"1", requireAuthor:true}).status,"verified");
        assert.equal(sender.verifyFileSignature({...result, requireAuthor:true}).status,"missing-author");
        sender.saveRecipients("100",[{user_id:"2",public_encaps:raw(keys.publicKey)}],level);
        assert.equal(sender.verifyFileSignature(result).status,"missing-key");
        assert.equal(sender.verifyFileSignature(result,false).status,"unchecked");
        const unsigned = structuredClone(draft.packet); delete unsigned.signature_sigma;
        assert.equal(sender.verifyFileSignature({...result,file:unsigned}).status,"unsigned");
        unsigned.signature_sigma={c_tilde:"",z:[],h:[]};
        assert.ok(fileSchema(unsigned)); assert.equal(sender.verifyFileSignature({...result,file:unsigned}).status,"unsigned");
        await sender.saveDraft(draft);
        sender.autoVerify=true;
        assert.equal((await sender.openFile(draft.wire,"100",draft.message_epoch)).signatureStatus,"verified", "Sent receipts verify against the local signing key");
        const altered = structuredClone(draft.packet); altered.signature_sigma.z[0][0]++;
        await assert.rejects(sender.saveDraft({...draft, attachment:packet.packBinary(altered)}),/signature/);
    }
});

test("all nine combinations use the recipient KEM mode and the sender's applied signature mode", async () => {
    reset();
    const sender = client(), receiver = client();
    receiver.autoVerify = true;
    for (const dsa of DSA.schemes) {
        const [local, signature] = await sender.applyKeyModes("ml-kem-512", dsa);
        config.initialize();
        assert.equal(store.active_kem, "ml-kem-512");
        assert.equal(store.active_dsa, dsa);
        for (const kem of ["ml-kem-512", "ml-kem-768", "ml-kem-1024"]) {
            const recipient = await sender.generateKeys(kem);
            sender.saveRecipients("100", [{user_id: "2", public_encaps: raw(recipient.publicKey)}], kem);
            const draft = await sender.prepareEncapsulation("100", undefined, "Independent modes");
            assert.equal(packet.schemeOf(draft.packet), kem);
            assert.equal(DSA.schemeOf(draft.packet.signature_sigma), dsa);
            assert.ok(fileSchema(draft.packet), JSON.stringify(fileSchema.errors));

            receiver.saveRecipients("100", [{user_id: "2", public_encaps: raw(local.publicKey), public_signature: signature.public_signature}], local.scheme);
            const opened = await receiver.openFile(draft.wire, "100", null, {authorId: "2", requireAuthor: true});
            assert.equal(opened.text, "Independent modes");
            assert.equal(opened.signatureStatus, "verified");
            assert.equal(opened.verification.scheme, dsa);
        }
    }
});


test("version-4 migration groups every level without changing identities, toggles or receipts", async () => {
    const {sender} = await pair();
    for (const level of ["ml-kem-512", "ml-kem-1024"]) await sender.generateKeys(level);
    for (const level of DSA.schemes) await sender.generateSignatureKeys(level);
    const draft = await sender.prepareEncapsulation("100", scheme, "Retained receipt");
    await sender.saveDraft(draft);
    const before = structuredClone(store), kem = before.kem_set;
    const signatures = Object.fromEntries(Object.keys(kem).map(level => [level, before.dsa_set[parameters(level).signature.toLowerCase()]]));
    const sets = Object.fromEntries(Object.keys(kem).map(level => [level, {...kem[level], ...signatures[level]}]));
    store = {config_version: 4, auto_encrypt: true, auto_decrypt: false, auto_verify: true, save_receipts: false,
        public_encaps: sets[scheme].public_encaps, private_decaps: sets[scheme].private_decaps, public_signature: "", private_signature: "",
        security_keys: Object.fromEntries(["ml-kem-512", "ml-kem-1024"].map(level => [level, {public_encaps: sets[level].public_encaps, private_decaps: sets[level].private_decaps}])),
        signature_keys: signatures, recipients: before.recipients};
    config.initialize();
    assert.equal(store.qcord_version, 3);
    assert.deepEqual(store.kem_set, before.kem_set);
    assert.deepEqual(store.dsa_set, before.dsa_set);
    assert.deepEqual(Object.keys(store).slice(0, 4), ["active_kem", "active_dsa", "auto_encrypt", "auto_decrypt"]);
    assert.deepEqual([store.auto_encrypt, store.auto_decrypt, store.auto_verify, store.save_receipts], [true, false, true, false]);
    assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
    const snapshot = structuredClone(store); config.initialize(); assert.deepEqual(store, snapshot);
    for (const marker of [{config_version: 5}, {qcord_version: 3}]) {
        store = {...snapshot, key_sets: sets, ...marker};
        delete store.active_kem; delete store.active_dsa;
        delete store.kem_set; delete store.dsa_set;
        if (marker.config_version) delete store.qcord_version;
        config.initialize();
        assert.deepEqual(store, snapshot);
    }
    const migrated = {...snapshot, active_kem: "ml-kem-1024", active_dsa: "ml-dsa-44"};
    for (const selectionAtTop of [false, true]) {
        const {active_kem, active_dsa, kem_set, dsa_set, ...rest} = migrated;
        store = selectionAtTop ? {...rest, active_kem, active_dsa, kem_keys: kem_set, dsa_keys: dsa_set}
            : {...rest, kem_keys: {active: active_kem, ...kem_set}, dsa_keys: {active: active_dsa, ...dsa_set}};
        config.initialize();
        assert.deepEqual(store, migrated);
        assert.deepEqual(Object.keys(store), Object.keys(migrated));
        assert.ok(configSchema(store), JSON.stringify(configSchema.errors));
    }
    assert.equal((await client().openFile(draft.wire, "100", draft.message_epoch)).text, "Retained receipt");
    const oldSignature = store.dsa_set[signatureScheme].public_signature;
    await sender.clearConfig(); assert.notEqual(store.dsa_set[signatureScheme].public_signature, oldSignature);
});

test("legacy versions 5 and 6 preserve their authenticated structures and signatures", async () => {
    const {sender, receiver} = await pair();
    const draft = await sender.prepareEncapsulation("100", scheme, "Original file");
    const legacy = {qcord_version: 5, u: draft.packet.kem.u, v: draft.packet.kem.v};
    const key = message.keyFromM(draft.trace.m, PQC.createPublicKey(draft.public_encaps).bytes);
    try {
        legacy.encrypted_message = message.seal("Original file", key, legacy);
        assert.ok(fileSchema(legacy), JSON.stringify(fileSchema.errors));
        assert.equal((await receiver.decapsulateFile(packet.stringify(legacy))).text, "Original file");
        const moved = {qcord_version: 3, kem: {u: legacy.u, v: legacy.v}, encrypted_message: legacy.encrypted_message};
        await assert.rejects(receiver.decapsulateFile(packet.stringify(moved)), /Could not decrypt/, "Changing authenticated envelope without resealing fails");
        const mixed = {...draft.packet, u: legacy.u};
        assert.throws(() => packet.parse(JSON.stringify(mixed)), /Unexpected/);
        assert.equal(fileSchema(mixed), false);
        const signed = {...draft.packet, qcord_version: 6};
        signed.encrypted_message = message.seal("Original file", key, signed);
        const keys = await sender.generateSignatureKeys();
        const signature = PQC.sign(packet.signaturePayload(signed), keys.private_signature, signatureScheme);
        signed.signature_sigma = DSA.decodeSignature(signature, signatureScheme);
        assert.ok(fileSchema(signed), JSON.stringify(fileSchema.errors));
        const read = await receiver.decapsulateFile(packet.stringify(signed));
        assert.equal(read.text, "Original file");
        assert.equal(sender.verifyFileSignature({file: signed, scheme, source: "Saved sender K"}, true).status, "verified");
        await assert.rejects(receiver.decapsulateFile(packet.stringify({...signed, qcord_version: 3})), /Could not decrypt/);
    } finally { key.fill(0); }
});
