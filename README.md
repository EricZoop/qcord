<h1 style="display: flex; align-items: center; gap: 10px;">
  <img src="demo/qcord-icon.svg" alt="" height="32">
  Qcord v3.0.0
</h1>

Bring Post-Quantum Cryptography to Discord with Qcord! A [BetterDiscord](https://betterdiscord.app/) extension  for encrypted one-to-one messages. Built on NIST post-quantum standards, Qcord uses ML-KEM to establish shared secrets, AES-256-GCM to encrypt message text, and ML-DSA to sign the encrypted envelope. Qcord makes ongoing chats seamless and saves contacts and key pairings locally.

<p align="center">
  <img src="demo/Qcord%20Sequence%20Diagram%20v3_horizontal.drawio.png" alt="Horizontal Qcord sequence diagram for key exchange, encryption, signing, delivery, and verification">
</p>

## Setup

Install Node.js 20.19.0 or later, Python 3.10 or later, and a current version of Microsoft Edge or Google Chrome. Run these setup commands in PowerShell.

```powershell
git clone https://github.com/EricZoop/qcord.git
cd qcord

node --version
npm ci --ignore-scripts
py --version
py -m venv .tools/benchmark-venv
.\.tools\benchmark-venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Build, preview, and test

```powershell
npm run build
npm test
npm run test:ui
npm run test:signatures:ui
```

Install the generated `qcord.plugin.js` in BetterDiscord’s Plugins folder and enable Qcord.

To manually rekey, open **Your keys**, select the ML-KEM level you want to rotate, and choose **Rekey ML-KEM**. Share the new public key with your contacts and compare fingerprints over a trusted channel before they use it. Older incoming messages encrypted to the retired key require the old private key. Saved receipts still open sent messages after either side changes its ML-KEM key. Deleting a contact removes that contact’s receipts.

Run `npm run preview:ui` and open the printed URL to try Qcord with disposable keys in a local browser. Press Ctrl+C to stop the preview.

## Reproduce the paper results

Run the benchmark from the repository root to regenerate the HTML report and both figures. The harness searches for installed browsers, starting with Microsoft Edge on Windows. To choose a specific browser, set `QCORD_BROWSER` to its executable path. Use a browser that supports ML-DSA key generation through Web Crypto to reproduce those comparison points.

```powershell
git rev-parse HEAD
.\.tools\benchmark-venv\Scripts\python.exe run_benchmark.py --browser-timing --plots
```

Open `benchmark/results.html` to see the comparison tables and host information. The command also writes `benchmark/results-post-quantum-timings.png` and `benchmark/results-attachment-sizes.png`.

- **Attachment sizes.** The harness encrypts and signs 5,120 lowercase `a` characters (5 KiB of UTF-8) for all nine ML-KEM and ML-DSA combinations. The packed payload should range from 8,336 to 11,343 bytes. The default ML-KEM-768 and ML-DSA-65 combination should produce a 9,552-byte upload including the seven-byte header.
- **Timings.** The harness warms up each workload, times 12 batches by default, divides each batch time by its call count, and reports the median time per operation. ML-DSA signing and verification use a fixed 1 KiB message. AES-256-GCM encryption and decryption use a fixed 5 KiB message. The report compares Qcord’s Node.js measurements with the checked-in PQShield Zoo snapshot and Chromium Web Crypto where available. To check a reported ratio, divide the Qcord median by the paired reference median using the same units. The paper’s Qcord timings were measured on Windows with an Intel Core Ultra 7 265HX. Expect timings to vary with hardware, runtime versions, and system load.

[Benchmark guide](benchmark/README.md)

## AI acknowledgment

OpenAI Codex, primarily using GPT-6.2 Astra and GPT-6.2 Sol, assisted with Qcord’s implementation.

## Attachment format

Uses packed binary with the ML-KEM ciphertext, ML-DSA signature, and AES-256-GCM nonce, tag, and ciphertext. Encrypt attachments together with the text. The draft estimates the packed upload size. 

The draft visualizer shows a JSON representation like the example below.

```jsonc
{
  "qcord_version": 3,
  "kem": { // ML-KEM ciphertext
    "u": [[0]],
    "v": [0]
  },
  "encrypted_message": { // AES-GCM encrypted payload
    "nonce_base64": "...",
    "ciphertext_base64": "...",
    "authentication_tag_base64": "..."
  },
  "signature_sigma": { // ML-DSA envelope signature
    "c_tilde": "...",
    "z": [[0]],
    "h": [[]]
  }
}
```

[File format and schemas](schemas/README.md) · [Example attachment](schemas/example.qcord)

## Local config format

`qcord.config.json` holds the active modes, settings, local key pairs, and saved contacts. This abbreviated example shows one key pair per algorithm with placeholder values.

```jsonc
{
  "qcord_version": 3,
  "active_kem": "ml-kem-768",
  "active_dsa": "ml-dsa-65",
  "auto_encrypt": false,
  "auto_decrypt": true,
  "auto_verify": false,
  "save_receipts": true, // Save keys to reopen sent messages
  "kem_set": { // Local ML-KEM key pairs
    "ml-kem-768": {
      "public_encaps": "...",
      "private_decaps": "..."
    }
  },
  "dsa_set": { // Local ML-DSA key pairs
    "ml-dsa-65": {
      "public_signature": "...",
      "private_signature": "..."
    }
  },
  "recipients": [] // Saved contacts and their public keys
}
```

[Example sender config](schemas/example.qcord.config.json) · [Example recipient config](schemas/example.recipient.config.json)

## Parameter sets

### ML-KEM **[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)**

| Parameter set | NIST security category | Matrix dimension `k` | Polynomial length `n` | Modulus `q` | Compression bits `d_u` / `d_v` |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 | 1 | 2 | 256 | 3,329 | 10 / 4 |
| ML-KEM-768 (default) | 3 | 3 | 256 | 3,329 | 10 / 4 |
| ML-KEM-1024 | 5 | 4 | 256 | 3,329 | 11 / 5 |

`k` is the number of rows and columns in the public matrix and the number of polynomials in ciphertext vector `u`. `d_u` and `d_v` are the compressed bits per coefficient in `u` and `v`.

### ML-DSA **[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)**

| Parameter set | NIST security category | Matrix rows `k` | Matrix columns `ℓ` | Polynomial length `n` | Modulus `q` |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 2 | 4 | 4 | 256 | 8,380,417 |
| ML-DSA-65 (default) | 3 | 6 | 5 | 256 | 8,380,417 |
| ML-DSA-87 | 5 | 8 | 7 | 256 | 8,380,417 |

`ℓ` is also the number of response polynomials in signature field `z`. The sender selects an ML-DSA mode independently of the recipient’s ML-KEM mode.s