"use strict";

module.exports = {
    NAME: "Qcord",
    QCORD_VERSION: 3,
    // One cache name for settings and keys: Windows filenames ignore case.
    KEY_STORE: "qcord",
    ACTIVE_SCHEME: "ml-kem-768",
    DEFAULT_SIGNATURE_SCHEME: "ml-dsa-65",
    BUTTON_SELECTOR: ".qcord-button",
    MAX_DECODED_FILE_SIZE: 1024 * 1024,
    MAX_PACKED_FILE_SIZE: 20_000_000
};
