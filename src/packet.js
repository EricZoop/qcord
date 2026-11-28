"use strict";

const {parameters, PARAMETER_SETS} = require("./parameters");
const {encode, decode} = require("./mlkem");
const DSA = require("./mldsa");
const {MAX_DECODED_FILE_SIZE, QCORD_VERSION} = require("./constants");
const usesNestedKem = version => version === QCORD_VERSION || version === 6;
const coefficients = file => usesNestedKem(file?.qcord_version) ? file.kem : file;
const schemeOf = file => Object.keys(PARAMETER_SETS).find(name => parameters(name).k === coefficients(file)?.u?.length);

function fromCiphertext(ciphertext, scheme = "ml-kem-768") {
    const {k, du, dv, ciphertextBytes} = parameters(scheme);
    if (ciphertext.length !== ciphertextBytes) throw new Error("Invalid ML-KEM ciphertext length.");
    const width = 32 * du;
    return {qcord_version: QCORD_VERSION, kem: {
        u: Array.from({length: k}, (_, i) => decode(ciphertext.slice(i * width, (i + 1) * width), du)),
        v: decode(ciphertext.slice(k * width), dv)}, signature_sigma: {c_tilde: "", z: [], h: []}};
}

function toCiphertext(file) {
    if (!file || typeof file !== "object" || Array.isArray(file) || (!usesNestedKem(file.qcord_version) && file.qcord_version !== 5)) throw new Error("Expected a Qcord file with version 3, 5, or 6.");
    const scheme = schemeOf(file);
    if (!scheme) throw new Error("Invalid compressed u or v coefficients.");
    const {k, du, dv} = parameters(scheme);
    const kem = coefficients(file);
    if (usesNestedKem(file.qcord_version) && (!kem || Array.isArray(kem) || Object.keys(kem).sort().join() !== "u,v")) throw new Error("Invalid kem fields.");
    const valid = (p, d) => Array.isArray(p) && p.length === 256 && p.every(x => Number.isInteger(x) && x >= 0 && x < 2 ** d);
    if (!Array.isArray(kem.u) || kem.u.length !== k || !kem.u.every(p => valid(p, du)) || !valid(kem.v, dv)) throw new Error("Invalid compressed u or v coefficients.");
    return Buffer.concat([...kem.u.map(p => Buffer.from(encode(p, du))), Buffer.from(encode(kem.v, dv))]);
}

function decodeBase64(value, size) {
    if (typeof value !== "string" || value.length > MAX_DECODED_FILE_SIZE || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new Error("Invalid encrypted message field.");
    const bytes = Buffer.from(value, "base64");
    if (bytes.toString("base64") !== value || (size !== undefined && bytes.length !== size)) throw new Error("Invalid encrypted message field length or Base64.");
    return bytes;
}

function parse(text) {
    if (typeof text !== "string" || Buffer.byteLength(text) > MAX_DECODED_FILE_SIZE) throw new Error("Qcord file is too large or invalid.");
    const packet = JSON.parse(text.replace(/^\uFEFF/, ""));
    const ciphertext = toCiphertext(packet);
    const expected = usesNestedKem(packet.qcord_version) ? "encrypted_message,kem,qcord_version" : "encrypted_message,qcord_version,u,v";
    if (Object.keys(packet).filter(key => key !== "signature_sigma").sort().join() !== expected) throw new Error("Unexpected Qcord file fields.");
    if (packet.signature_sigma !== undefined) validateSignature(packet.signature_sigma, packet.qcord_version);
    const sealed = packet.encrypted_message;
    if (!sealed || typeof sealed !== "object" || Array.isArray(sealed) || Object.keys(sealed).sort().join() !== "authentication_tag_base64,ciphertext_base64,nonce_base64") throw new Error("Invalid encrypted_message fields.");
    decodeBase64(sealed.nonce_base64, 12);
    decodeBase64(sealed.authentication_tag_base64, 16);
    decodeBase64(sealed.ciphertext_base64);
    return {packet, ciphertext};
}
// Blank/missing signatures keep legacy files readable; populated components
// identify ML-DSA from its own response shape and validate the whole signature.
function validateSignature(sigma, version) {
    if (!sigma || typeof sigma !== "object" || Array.isArray(sigma) || Object.keys(sigma).sort().join() !== "c_tilde,h,z") throw new Error("Invalid signature_sigma fields.");
    if (DSA.blank(sigma)) return;
    if (!usesNestedKem(version)) throw new Error("Version-5 files must have blank signature_sigma fields.");
    DSA.encodeSignature(sigma, DSA.schemeOf(sigma));
}

// Sign the canonical encrypted envelope, including nonce and authentication tag.
// Public verification keys are pinned in local contacts, never trusted from a file.
function signaturePayload(file) {
    const sealed = file.encrypted_message;
    return Buffer.from("Qcord signed envelope v1\n" + JSON.stringify({
        qcord_version: file.qcord_version, kem: {u: coefficients(file).u, v: coefficients(file).v},
        encrypted_message: {nonce_base64: sealed.nonce_base64, ciphertext_base64: sealed.ciphertext_base64, authentication_tag_base64: sealed.authentication_tag_base64}
    }));
}

// Authenticate the canonical ciphertext structure, independent of JSON formatting.
const aad = file => Buffer.from(JSON.stringify(usesNestedKem(file.qcord_version)
    ? {qcord_version: file.qcord_version, kem: {u: file.kem.u, v: file.kem.v}}
    : {qcord_version: file.qcord_version, u: file.u, v: file.v}));

function stringify(file) {
    toCiphertext(file);
    // Keep each polynomial on one line; whitespace does not change authenticated data.
    const kem = coefficients(file), nested = usesNestedKem(file.qcord_version);
    const indent = nested ? "      " : "    ";
    const rows = kem.u.map(poly => indent + "[" + poly.join(", ") + "]").join(",\n");
    const vectors = nested ? `  "kem": {\n    "u": [\n${rows}\n    ],\n    "v": [${kem.v.join(", ")}]\n  }` : `  "u": [\n${rows}\n  ],\n  "v": [${kem.v.join(", ")}]`;
    const sealed = JSON.stringify(file.encrypted_message, null, 2).replace(/\n/g, "\n  ");
    const sigma = file.signature_sigma;
    if (sigma !== undefined) validateSignature(sigma, file.qcord_version);
    const signature = sigma === undefined ? "" : `,\n  "signature_sigma": {\n    "c_tilde": ${JSON.stringify(sigma.c_tilde)},\n    "z": [${sigma.z.length ? "\n" + sigma.z.map(poly => "      [" + poly.join(", ") + "]").join(",\n") + "\n    " : ""}],\n    "h": [${sigma.h.length ? "\n" + sigma.h.map(indices => "      [" + indices.join(", ") + "]").join(",\n") + "\n    " : ""}]\n  }`;
    return `{\n  "qcord_version": ${file.qcord_version},\n${vectors},\n  "encrypted_message": ${sealed}${signature}\n}\n`;
}
module.exports = {signaturePayload, schemeOf, fromCiphertext, toCiphertext, parse, decodeBase64, aad, stringify};
