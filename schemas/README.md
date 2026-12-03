# Qcord file formats

Qcord supports any combination of ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 and ML-DSA-44 / ML-DSA-65 / ML-DSA-87. The number of `kem.u` polynomials identifies the ML-KEM mode. The number of response polynomials in `signature_sigma.z` identifies the ML-DSA mode. Each is validated against its own parameter set.

[qcord.schema.json](qcord.schema.json) covers version-3 attachments and legacy versions 5 and 6. [config.schema.json](config.schema.json) describes the version-3 local config. Both use JSON Schema 2020-12.

## Message attachment

New uploads start with `QCRD` (four ASCII bytes), then one byte each for the binary format revision (1), ML-KEM mode (0/1/2 for 512/768/1024), and ML-DSA mode (0/1/2 for 44/65/87). Next are the standard packed ML-KEM ciphertext and ML-DSA signature, the 12-byte nonce, the 16-byte GCM tag, and the remaining bytes of AES-GCM ciphertext. The mode bytes determine the packed KEM and signature lengths.

The authenticated plaintext is UTF-8 text or a media bundle. A bundle starts with byte `0xff`, a four-byte big-endian manifest length, a UTF-8 JSON manifest with `text` and `files` entries (each with `name` and byte `size`), then raw file bytes in manifest order. The binary reader reconstructs the same canonical version-3 representation for AAD and signature verification. The JSON below remains readable as a legacy attachment and is used for the draft visualization.

```json
{
  "qcord_version": 3,
  "kem": {
    "u": ["2, 3, or 4 arrays, each with 256 compressed coefficients"],
    "v": ["256 compressed coefficients"]
  },
  "encrypted_message": {
    "nonce_base64": "12 random bytes in Base64",
    "ciphertext_base64": "encrypted UTF-8 text in Base64",
    "authentication_tag_base64": "16-byte GCM tag in Base64"
  },
  "signature_sigma": {"c_tilde": "Base64 challenge seed", "z": ["signed response polynomials"], "h": ["sorted nonzero hint positions"]}
}
```

`kem` means key encapsulation mechanism. Its `u` vector and `v` polynomial together encode the ML-KEM ciphertext. Two, three, or four u polynomials identify ML-KEM-512, 768, or 1024. The first two use 10-bit u and 4-bit v coefficients; 1024 uses 11 and 5 bits. Pack each polynomial with ByteEncode, least-significant bit first, and concatenate u then v to reconstruct the ciphertext. Files keep each polynomial on one row for inspection.

AES-256-GCM encrypts the UTF-8 message directly with K and a fresh random nonce. Versions 3 and 6 authenticate UTF-8 `JSON.stringify({qcord_version: file.qcord_version, kem: {u: file.kem.u, v: file.kem.v}})` in that order. Version 5 authenticates `JSON.stringify({qcord_version: 5, u: file.u, v: file.v})`. Changing the file version requires resealing and signing again.

The sender derives `(K, r) = SHA3-512(m || SHA3-256(ek))`, with K in the first 32 bytes. The recipient recovers the same K through ML-KEM.Decaps. Sender receipts store K for direct reopening. Authentication detects wrong keys and modified ciphertext; it does not establish sender identity.

`signature_sigma` stores actual ML-DSA signatures. The challenge seed `c_tilde` is canonical Base64 (32 / 48 / 64 decoded bytes). The response `z` has 4 / 5 / 7 polynomials of 256 signed coefficients. The sparse hint vector `h` has 4 / 6 / 8 lists of strictly increasing coefficient indices, with at most 80 / 55 / 75 nonzero hints in total. Runtime validation reconstructs and validates the standard signature encoding; cryptographic verification also enforces the response norm bound.

Pure ML-DSA with empty context signs a domain-separated canonical payload: `Qcord signed envelope v1\n` followed by JSON for `{qcord_version, kem: {u, v}, encrypted_message: {nonce_base64, ciphertext_base64, authentication_tag_base64}}`, preserving that field order. Signature fields themselves are excluded. This covers all encrypted envelope contents. Each message edit gets a fresh nonce. In the walkthrough, signing takes place in **Sign & attach**.

Verification uses locally pinned public signature keys and, for Discord attachments, the actual message author. Files do not carry trusted identity keys. The lecture walkthrough reconstructs the full challenge and checks its decision against noble's public ML-DSA.verify API. Blank/missing signatures on older files remain readable as unsigned. Changing or removing a signature never produces a verified status.


## Local config

The config starts with `active_kem` and `active_dsa`, followed by `auto_encrypt`, `auto_decrypt`, `auto_verify`, `save_receipts`, `qcord_version: 3`, `kem_set`, `dsa_set`, and `recipients`.

- `kem_set` stores three entries keyed by `ml-kem-512`, `ml-kem-768`, and `ml-kem-1024`. Each entry has `public_encaps` and `private_decaps`.
- `dsa_set` stores three entries keyed by `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87`. Each entry has `public_signature` and `private_signature`.

All keys are raw Base64. Unused levels have blank strings and generate keys when first used. Existing configs migrate their saved identities and receipts to version 3.

Recipients store channel/user IDs, their public encapsulation key, an optional public signature key, and an `encapsulations` list of `{ "message_epoch": 1794690000000, "k": "32-byte shared key in Base64" }`. The epoch matches the attachment filename; older receipts without one use null. Turning off Save receipts stops new receipts and preserves existing ones. Older receipts containing m are migrated to K.

The complete [example attachment](example.qcord), [sender config](example.qcord.config.json), and [recipient config](example.recipient.config.json) use public, deterministic example secrets. Never use them for real exchanges.

Clear config removes all identities and receipts and generates a new default identity. Runtime checks verify key coefficients, matching encryption key pairs, ciphertext bounds, and AES-GCM authentication in addition to the schema checks.
