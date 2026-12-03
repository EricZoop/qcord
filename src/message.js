"use strict";

const {gcm} = require("@noble/ciphers/aes.js");
const {sha3_256, sha3_512} = require("@noble/hashes/sha3.js");
const {randomBytes} = require("./pqc");
const {decodeBase64, aad} = require("./packet");
const {PARAMETER_SETS} = require("./parameters");
const {MAX_PACKED_FILE_SIZE} = require("./constants");
const utf8 = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true});

function keyFromM(m, ek) {
    if (m.length !== 32 || !Object.values(PARAMETER_SETS).some(p => p.publicBytes === ek.length)) throw new Error("Expected 32-byte m and a supported ML-KEM public key.");
    const kr = sha3_512(Uint8Array.from([...m, ...sha3_256(ek)]));
    try { return kr.slice(0, 32); } finally { kr.fill(0); }
}

function seal(text, key, file, media = []) {
    if (typeof text !== "string") throw new Error("Enter a text message.");
    const textBytes = Buffer.from(text, "utf8");
    if (utf8.decode(textBytes) !== text) throw new Error("Your text contains an unpaired Unicode surrogate.");
    const manifest = media.length ? Buffer.from(JSON.stringify({text, files: media.map(({name, bytes}) => ({name, size: bytes.length}))})) : null;
    const header = Buffer.alloc(5);
    header[0] = 255; // This byte cannot start a UTF-8 text-only message.
    if (manifest) header.writeUInt32BE(manifest.length, 1);
    const size = manifest ? header.length + manifest.length + media.reduce((sum, file) => sum + file.bytes.length, 0) : textBytes.length;
    if (size > MAX_PACKED_FILE_SIZE) throw new Error("Message and media exceed 20 MB.");
    const input = manifest ? Buffer.concat([header, manifest, ...media.map(file => file.bytes)], size) : textBytes;
    const nonce = randomBytes(12);
    try {
        const sealed = Buffer.from(gcm(Uint8Array.from(key), nonce, Uint8Array.from(aad(file))).encrypt(input));
        return {nonce_base64: Buffer.from(nonce).toString("base64"), ciphertext_base64: sealed.subarray(0, -16).toString("base64"), authentication_tag_base64: sealed.subarray(-16).toString("base64")};
    } finally { input.fill(0); }
}

function openPayload(file, key) {
    const sealed = file.encrypted_message;
    const nonce = decodeBase64(sealed.nonce_base64, 12);
    const ciphertext = Buffer.concat([decodeBase64(sealed.ciphertext_base64, undefined, 4 * Math.ceil(MAX_PACKED_FILE_SIZE / 3)),
        decodeBase64(sealed.authentication_tag_base64, 16)]);
    let plaintext;
    try {
        plaintext = gcm(Uint8Array.from(key), Uint8Array.from(nonce), Uint8Array.from(aad(file))).decrypt(Uint8Array.from(ciphertext));
        if (plaintext[0] !== 255) return {text: utf8.decode(plaintext), media: []};
        const bytes = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
        let offset = 5 + bytes.readUInt32BE(1);
        if (offset > bytes.length) throw new Error("Invalid media manifest length.");
        const {text, files} = JSON.parse(utf8.decode(bytes.subarray(5, offset)));
        if (typeof text !== "string" || !Array.isArray(files) || !files.length) throw new Error("Invalid media manifest.");
        const media = files.map(({name, size}) => {
            if (typeof name !== "string" || !name || !Number.isSafeInteger(size) || size < 0 || size > bytes.length - offset)
                throw new Error("Invalid media entry.");
            const content = Uint8Array.from(bytes.subarray(offset, offset + size));
            offset += size;
            return {name, bytes: content};
        });
        if (offset !== bytes.length) throw new Error("Invalid media data length.");
        return {text, media};
    } catch { throw new Error("Could not decrypt this message: wrong key or modified file."); }
    finally { plaintext?.fill(0); }
}
const open = (file, key) => openPayload(file, key).text;
module.exports = {keyFromM, seal, open, openPayload};
