"use strict";

// Fixed, PUBLIC example secrets. Never use these keys or m for a real exchange.
const {mkdirSync, writeFileSync} = require("node:fs");
const {ml_kem768} = require("@noble/post-quantum/ml-kem.js");
const {fromCiphertext, aad, stringify, signaturePayload} = require("../src/packet");
const {ACTIVE_SCHEME, DEFAULT_SIGNATURE_SCHEME, QCORD_VERSION} = require("../src/constants");
const {PARAMETER_SETS} = require("../src/parameters");
const DSA = require("../src/mldsa");
const {ml_dsa65} = require("@noble/post-quantum/ml-dsa.js");
const {decodeSignature} = require("../src/mldsa");
const {gcm} = require("@noble/ciphers/aes.js");
const raw = bytes => Buffer.from(bytes).toString("base64");
const recipient = ml_kem768.keygen(Uint8Array.from({length: 64}, (_, i) => i));
const sender = ml_kem768.keygen(Uint8Array.from({length: 64}, (_, i) => 64 + i));
const m = Uint8Array.from({length: 32}, (_, i) => 128 + i);
const encapsulated = ml_kem768.encapsulate(recipient.publicKey, m);
mkdirSync("schemas", {recursive: true});
const write = (path, data) => writeFileSync(path, JSON.stringify(data, null, 2) + "\n");
const file = fromCiphertext(encapsulated.cipherText);
const nonce = Uint8Array.from({length: 12}, (_, i) => 200 + i); // PUBLIC example only.
const sealed = gcm(encapsulated.sharedSecret, nonce, Uint8Array.from(aad(file))).encrypt(new TextEncoder().encode("Hello from Qcord."));
file.encrypted_message = {nonce_base64: raw(nonce), ciphertext_base64: raw(sealed.slice(0, -16)), authentication_tag_base64: raw(sealed.slice(-16))};
const senderSignature = ml_dsa65.keygen(new Uint8Array(32).fill(1));
file.signature_sigma = decodeSignature(ml_dsa65.sign(signaturePayload(file), senderSignature.secretKey, {extraEntropy: false}), DEFAULT_SIGNATURE_SCHEME);
writeFileSync("schemas/example.qcord", stringify(file));
const config = (identity, seed, recipients) => {
    const signature = ml_dsa65.keygen(new Uint8Array(32).fill(seed));
    const kem_set = {}, dsa_set = {};
    for (const level of Object.keys(PARAMETER_SETS)) kem_set[level] = {
        public_encaps: level === ACTIVE_SCHEME ? raw(identity.publicKey) : "",
        private_decaps: level === ACTIVE_SCHEME ? raw(identity.secretKey) : ""};
    for (const level of DSA.schemes) dsa_set[level] = {
        public_signature: level === DEFAULT_SIGNATURE_SCHEME ? raw(signature.publicKey) : "",
        private_signature: level === DEFAULT_SIGNATURE_SCHEME ? raw(signature.secretKey) : ""};
    return {active_kem: ACTIVE_SCHEME, active_dsa: DEFAULT_SIGNATURE_SCHEME, auto_encrypt: false, auto_decrypt: true,
        auto_verify: false, save_receipts: true, qcord_version: QCORD_VERSION, kem_set, dsa_set, recipients};
};
write("schemas/example.qcord.config.json", config(sender, 1, [{channel_id: "100", user_id: "2", public_encaps: raw(recipient.publicKey), encapsulations: [{message_epoch: 1794690000000, k: raw(encapsulated.sharedSecret)}]}]));
write("schemas/example.recipient.config.json", config(recipient, 2, []));
