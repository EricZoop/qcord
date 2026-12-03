"use strict";

const {ml_kem512, ml_kem768, ml_kem1024} = require("@noble/post-quantum/ml-kem.js");
const {ml_dsa44, ml_dsa65, ml_dsa87} = require("@noble/post-quantum/ml-dsa.js");
const {equalBytes} = require("@noble/post-quantum/utils.js");
const {gcm} = require("@noble/ciphers/aes.js");
const {randomBytes} = require("../src/pqc");
const {aad, fromCiphertext, signaturePayload, stringify, packBinary} = require("../src/packet");
const {seal} = require("../src/message");
const kemTrace = require("../src/mlkem");
const dsaTrace = require("../src/mldsa");
const {parameters} = require("../src/parameters");

const kem = {"ml-kem-512": ml_kem512, "ml-kem-768": ml_kem768, "ml-kem-1024": ml_kem1024};
const dsa = {"ml-dsa-44": ml_dsa44, "ml-dsa-65": ml_dsa65, "ml-dsa-87": ml_dsa87};
const cases = Object.create(null);
const fixture = (length, offset) => Uint8Array.from({length}, (_, i) => (i + offset) & 255);
const check = (condition, message) => { if (!condition) throw new Error(message); };

function register(scheme, operation, iterations, sizes, prepare) {
    const id = `${scheme}.${operation}`;
    cases[id] = {meta: {case: id, scheme, operation, iterations, ...sizes}, prepare};
}

for (const [scheme, impl] of Object.entries(kem)) {
    const params = parameters(scheme);
    const sizes = {nist_category: params.category, public_key_bytes: impl.lengths.publicKey, ciphertext_bytes: params.ciphertextBytes};
    function inputs() {
        const {publicKey, secretKey} = impl.keygen(fixture(impl.lengths.seed, 9));
        const m = fixture(impl.lengths.msgRand, 23);
        const {cipherText, sharedSecret} = impl.encapsulate(publicKey, m);
        check(equalBytes(impl.decapsulate(cipherText, secretKey), sharedSecret), `${scheme} failed the setup round trip`);
        return {publicKey, secretKey, m, cipherText, sharedSecret};
    }
    register(scheme, "keygen", 20, sizes, () => () => impl.keygen());
    register(scheme, "encapsulate", 20, sizes, () => {
        const {publicKey} = inputs();
        return () => impl.encapsulate(publicKey);
    });
    register(scheme, "decapsulate", 20, sizes, () => {
        const {secretKey, cipherText} = inputs();
        return () => impl.decapsulate(cipherText, secretKey);
    });
    register(scheme, "encapsulation_trace", 5, sizes, () => {
        const {publicKey, m, cipherText} = inputs();
        return () => kemTrace.encapsulationTrace(publicKey, m, cipherText, scheme);
    });
}

const signatureMessage = fixture(1024, 19);
for (const [scheme, impl] of Object.entries(dsa)) {
    const msg = signatureMessage;
    const signatureBytes = impl.lengths.signature;
    const sizes = {nist_category: dsaTrace.parameters(scheme).category, public_key_bytes: impl.lengths.publicKey, signature_bytes: signatureBytes,
        public_key_plus_signature_bytes: impl.lengths.publicKey + signatureBytes};
    function inputs() {
        const {publicKey, secretKey} = impl.keygen(fixture(impl.lengths.seed, 13));
        const signature = impl.sign(msg, secretKey, {extraEntropy: false});
        check(impl.verify(signature, msg, publicKey), `${scheme} failed the setup signature check`);
        return {publicKey, secretKey, signature};
    }
    register(scheme, "keygen", 20, sizes, () => () => impl.keygen());
    register(scheme, "sign", 20, sizes, () => {
        const {secretKey} = inputs();
        return () => impl.sign(msg, secretKey);
    });
    register(scheme, "verify", 20, sizes, () => {
        const {publicKey, signature} = inputs();
        return () => impl.verify(signature, msg, publicKey);
    });
    register(scheme, "verification_trace", 5, sizes, () => {
        const {publicKey, signature} = inputs();
        const sigma = dsaTrace.decodeSignature(signature, scheme);
        const run = () => dsaTrace.verificationTrace(publicKey, msg, sigma, scheme);
        const reconstructed = run();
        check(reconstructed.computed === reconstructed.expected, `${scheme} failed the Qcord trace check`);
        return run;
    });
}

const aesSizes = {message_bytes: 5 * 1024, nonce_bytes: 12, tag_bytes: 16};
function aesInputs() {
    const plaintext = fixture(aesSizes.message_bytes, 19);
    const key = randomBytes(32);
    const associatedData = aad(fromCiphertext(fixture(parameters().ciphertextBytes, 23)));
    return {plaintext, key, associatedData};
}

register("aes-256-gcm", "encrypt", 200, aesSizes, () => {
    const {plaintext, key, associatedData} = aesInputs();
    return () => gcm(key, randomBytes(aesSizes.nonce_bytes), associatedData).encrypt(plaintext);
});
function aesDecryptionInputs() {
    const {plaintext, key, associatedData} = aesInputs();
    const nonce = randomBytes(aesSizes.nonce_bytes);
    const sealed = gcm(key, nonce, associatedData).encrypt(plaintext);
    return {plaintext, key, associatedData, nonce, sealed};
}

register("aes-256-gcm", "decrypt", 200, aesSizes, () => {
    const {plaintext, key, associatedData, nonce, sealed} = aesDecryptionInputs();
    const decrypt = () => gcm(key, nonce, associatedData).decrypt(sealed);
    check(equalBytes(decrypt(), plaintext), "AES-256-GCM failed the setup round trip");
    return decrypt;
});

async function prepareWebCryptoAes(subtle, operation) {
    const {plaintext, key, associatedData, nonce, sealed} = aesDecryptionInputs();
    const algorithm = {name: "AES-GCM", iv: nonce, additionalData: associatedData, tagLength: 128};
    const importedKey = await subtle.importKey("raw", key, "AES-GCM", false, ["encrypt", "decrypt"]);
    if (operation === "encrypt") {
        return () => subtle.encrypt({...algorithm, iv: randomBytes(aesSizes.nonce_bytes)}, importedKey, plaintext);
    }
    const decrypt = () => subtle.decrypt(algorithm, importedKey, sealed);
    check(equalBytes(new Uint8Array(await decrypt()), plaintext), "Web Crypto AES-GCM failed the setup round trip");
    return decrypt;
}

async function prepareWebCrypto(id) {
    const {scheme, operation} = cases[id].meta;
    const subtle = globalThis.crypto.subtle;
    if (scheme === "aes-256-gcm") return prepareWebCryptoAes(subtle, operation);

    const algorithm = scheme.toUpperCase();
    const signature = scheme in dsa;
    const usages = signature ? ["sign", "verify"] : ["encapsulateBits", "decapsulateBits"];
    const keygen = () => subtle.generateKey(algorithm, false, usages);
    const {publicKey, privateKey} = await keygen();
    if (operation === "keygen") return keygen;

    if (signature) {
        const sign = () => subtle.sign(algorithm, privateKey, signatureMessage);
        const signed = await sign();
        const verify = () => subtle.verify(algorithm, publicKey, signed, signatureMessage);
        check(await verify(), `${scheme} Web Crypto failed the setup signature check`);
        return operation === "sign" ? sign : verify;
    }

    const encapsulate = () => subtle.encapsulateBits(algorithm, publicKey);
    const {ciphertext, sharedKey} = await encapsulate();
    const decapsulate = () => subtle.decapsulateBits(algorithm, privateKey, ciphertext);
    check(equalBytes(new Uint8Array(await decapsulate()), new Uint8Array(sharedKey)),
          `${scheme} Web Crypto failed the setup round trip`);
    return operation === "encapsulate" ? encapsulate : decapsulate;
}

for (const [scheme, arithmetic] of [["ml-kem", kemTrace], ["ml-dsa", dsaTrace]]) {
    function polynomials() {
        const input = Array.from({length: 256}, (_, i) => (i * 917 + 11) % arithmetic.Q);
        const transformed = arithmetic.ntt(input);
        check(arithmetic.ntt(transformed, true).every((value, i) => value === input[i]), `${scheme} failed the NTT round trip`);
        return {input, transformed};
    }
    register(scheme, "ntt", 100, {}, () => {
        const {input} = polynomials();
        return () => arithmetic.ntt(input);
    });
    register(scheme, "inverse_ntt", 100, {}, () => {
        const {transformed} = polynomials();
        return () => arithmetic.ntt(transformed, true);
    });
}

function envelopeSizes() {
    const plaintext = "a".repeat(aesSizes.message_bytes);
    const rows = [];
    for (const [kemScheme, kemImpl] of Object.entries(kem)) {
        const {publicKey} = kemImpl.keygen(fixture(kemImpl.lengths.seed, 9));
        const {cipherText, sharedSecret} = kemImpl.encapsulate(publicKey, fixture(kemImpl.lengths.msgRand, 23));
        const file = fromCiphertext(cipherText, kemScheme);
        file.encrypted_message = seal(plaintext, sharedSecret, file);
        for (const [signatureScheme, impl] of Object.entries(dsa)) {
            const {secretKey} = impl.keygen(fixture(impl.lengths.seed, 13));
            const signature = impl.sign(signaturePayload(file), secretKey, {extraEntropy: false});
            file.signature_sigma = dsaTrace.decodeSignature(signature, signatureScheme);
            const base64 = bytes => Buffer.from(bytes).toString("base64");
            const packed = {qcord_version: file.qcord_version, kem_base64: base64(cipherText),
                encrypted_message: file.encrypted_message, signature_base64: base64(signature)};
            const aesBytes = plaintext.length + 12 + 16;
            rows.push({kem: kemScheme, signature: signatureScheme, plaintext_bytes: plaintext.length,
                json_bytes: Buffer.byteLength(stringify(file)), packed_json_bytes: Buffer.byteLength(JSON.stringify(packed)),
                binary_payload_bytes: cipherText.length + signature.length + aesBytes,
                binary_upload_bytes: packBinary(file).length,
                aes_bytes: aesBytes, kem_bytes: cipherText.length, signature_bytes: signature.length});
        }
    }
    return rows;
}

module.exports = {cases, envelopeSizes, prepareWebCrypto};
