"use strict";

const {KEY_STORE, ACTIVE_SCHEME, DEFAULT_SIGNATURE_SCHEME, QCORD_VERSION} = require("./constants");
const {PARAMETER_SETS, parameters} = require("./parameters");
const DSA = require("./mldsa");
const load = name => BdApi.Data.load(KEY_STORE, name);
let receiptsRevision = 0;
function save(name, value) {
    if (name === "recipients") receiptsRevision++;
    BdApi.Data.save(KEY_STORE, name, value);
    if (name !== "recipients") {
        const recipients = load("recipients");
        if (recipients !== undefined) {
            BdApi.Data.delete(KEY_STORE, "recipients");
            BdApi.Data.save(KEY_STORE, "recipients", recipients);
        }
    }
}
const obsolete = ["config_version", "key_sets", "kem_keys", "dsa_keys", "learning_key_pairs", "learning_dm_partners", "learning_parameter_set", "learning_config_version",
    "learning_quantum_conversations", "key_pairs", "dm_partners", "parameter_set", "quantum_conversations",
    "encrypt_outgoing_messages", "decrypt_incoming_messages", "public_encaps", "private_decaps", "public_signature", "private_signature",
    "security_keys", "signature_keys"];
function clean() { for (const name of obsolete) BdApi.Data.delete(KEY_STORE, name); }

function initialize() {
    const pending = load("config_migration");
    if (pending) saveMigratedConfig(pending);
    const version = load("config_version");
    if (load("qcord_version") === QCORD_VERSION) {
        if (version != null || load("key_sets") || !load("kem_set") || !load("dsa_set") || !load("active_kem") || !load("active_dsa")) finalize();
        clean(); return;
    }
    if ([3, 4, 5].includes(version)) { finalize(); clean(); return; }
    if (version != null && ![1, 2].includes(version)) throw new Error("Unsupported Qcord configuration.");
    const {PQC} = require("./pqc");
    const raw = key => Buffer.from(key.bytes).toString("base64");
    // Prefer the current identity over stale prefixed copies. Only 768 is retained.
    const pair = load("key_pairs")?.[ACTIVE_SCHEME] || load("learning_key_pairs")?.[ACTIVE_SCHEME];
    let publicKey, privateKey;
    if (pair) {
        publicKey = PQC.createPublicKey(pair.public_encaps || pair.public_key_spki_base64);
        privateKey = PQC.createPrivateKey(pair.private_decaps || pair.private_key_pkcs8_base64);
        if (!PQC.createPublicKey(privateKey).equals(publicKey)) throw new Error("Saved public and private keys do not match.");
    }
    const rows = [...(load("recipients") || []), ...(load("learning_dm_partners") || []), ...(load("dm_partners") || [])];
    const recipients = [];
    for (const row of rows) {
        if (row.key_algorithm && row.key_algorithm !== ACTIVE_SCHEME) continue;
        if (recipients.some(r => r.channel_id === row.channel_id)) continue;
        let key;
        try { key = PQC.createPublicKey(row.public_encaps || row.public_key_spki_base64); }
        catch { continue; } // Discard contacts from unsupported parameter sets.
        recipients.push({channel_id: row.channel_id, user_id: row.user_id, public_encaps: raw(key), encapsulations: row.encapsulations || []});
    }
    if (publicKey) { save("public_encaps", raw(publicKey)); save("private_decaps", raw(privateKey)); }
    save("recipients", recipients);
    finalize();
    // Always clean, including configs already migrated by the previous release.
    clean();
}

// Older receipts have no recorded filename epoch. Preserve their derived keys.
function finalize() {
    const {PQC} = require("./pqc");
    const {keyFromM} = require("./message");
    const recipients = (load("recipients") || []).map(row => ({...row,
        encapsulations: (row.encapsulations || []).map(record => {
            if (!record.m) return record;
            const m = require("./packet").decodeBase64(record.m, 32);
            let key;
            try {
                key = keyFromM(m, PQC.createPublicKey(row.public_encaps).bytes);
                return {message_epoch: null, k: Buffer.from(key).toString("base64")};
            } finally { m.fill(0); key?.fill(0); }
        })}));
    const existing = load("key_sets") || {}, encryption = load("security_keys") || {}, signatures = load("signature_keys") || {};
    const savedKem = load("kem_set") || load("kem_keys"), savedDsa = load("dsa_set") || load("dsa_keys");
    const kemSet = {}, dsaSet = {};
    for (const scheme of Object.keys(PARAMETER_SETS)) {
        const signatureScheme = parameters(scheme).signature.toLowerCase();
        const enc = savedKem?.[scheme] || existing[scheme] || encryption[scheme] || (scheme === ACTIVE_SCHEME ? {public_encaps: load("public_encaps"), private_decaps: load("private_decaps")} : {});
        const sig = savedDsa?.[signatureScheme] || existing[scheme] || signatures[scheme] || (signatureScheme === DEFAULT_SIGNATURE_SCHEME ? {public_signature: load("public_signature"), private_signature: load("private_signature")} : {});
        kemSet[scheme] = {public_encaps: enc.public_encaps || "", private_decaps: enc.private_decaps || ""};
        dsaSet[signatureScheme] = {public_signature: sig.public_signature || "", private_signature: sig.private_signature || ""};
    }
    saveMigratedConfig({active_kem: load("active_kem") || savedKem?.active || ACTIVE_SCHEME,
        active_dsa: load("active_dsa") || savedDsa?.active || DEFAULT_SIGNATURE_SCHEME,
        auto_encrypt: load("auto_encrypt") === true, auto_decrypt: load("auto_decrypt") !== false,
        auto_verify: load("auto_verify") === true, save_receipts: load("save_receipts") !== false,
        qcord_version: QCORD_VERSION, kem_set: kemSet, dsa_set: dsaSet, recipients});
}

function saveMigratedConfig(fields) {
    // Keep a recoverable copy while per-key writes rebuild the JSON field order.
    BdApi.Data.save(KEY_STORE, "config_migration", fields);
    for (const name of Object.keys(fields)) BdApi.Data.delete(KEY_STORE, name);
    for (const [name, value] of Object.entries(fields)) save(name, value);
    BdApi.Data.delete(KEY_STORE, "config_migration");
}

function saveKeyPair(group, scheme, pair) {
    save(group, {...load(group), [scheme]: pair});
}

function applyKeyModes(kemScheme, signatureScheme) {
    parameters(kemScheme);
    DSA.parameters(signatureScheme);
    if (load("active_kem") !== kemScheme) save("active_kem", kemScheme);
    if (load("active_dsa") !== signatureScheme) save("active_dsa", signatureScheme);
}

function reset(keys) {
    clean();
    const kemSet = {}, dsaSet = {};
    for (const scheme of Object.keys(PARAMETER_SETS)) {
        kemSet[scheme] = {public_encaps: scheme === ACTIVE_SCHEME ? Buffer.from(keys.publicKey.bytes).toString("base64") : "",
            private_decaps: scheme === ACTIVE_SCHEME ? Buffer.from(keys.privateKey.bytes).toString("base64") : ""};
    }
    for (const scheme of DSA.schemes) dsaSet[scheme] = {public_signature: "", private_signature: ""};
    const fields = {active_kem: ACTIVE_SCHEME, active_dsa: DEFAULT_SIGNATURE_SCHEME, auto_encrypt: false, auto_decrypt: true,
        auto_verify: false, save_receipts: true, qcord_version: QCORD_VERSION, kem_set: kemSet, dsa_set: dsaSet, recipients: []};
    for (const [name, value] of Object.entries(fields)) save(name, value);
}
module.exports = {load, save, saveKeyPair, applyKeyModes, initialize, reset, get receiptsRevision() { return receiptsRevision; }};
