# Qcord

Bring Post-Quantum Cryptography to Discord with Qcord! A [BetterDiscord](https://betterdiscord.app/) extension  for encrypted one-to-one messages. Built on NIST post-quantum standards, Qcord uses ML-KEM to establish shared secrets, AES-256-GCM to encrypt message text, and ML-DSA to sign the encrypted envelope. Qcord makes ongoing chats seamless and saves contacts and key pairings locally.

<p align="center">
  <img src="demo/Qcord_Sequence_h.svg" alt="Horizontal Qcord sequence diagram for key exchange, encryption, signing, delivery, and verification">
</p>

## Setup

Node.js 20.19.0+
Python 3.10+

```powershell
git clone https://github.com/EricZoop/qcord
cd qcord

node --version
npm ci --ignore-scripts
```

```powershell
py --version
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Build, preview, and test

```powershell
npm run build
npm run preview:ui
npm test
npm run test:ui
npm run test:signatures:ui
```

Install the generated `qcord.plugin.js` in BetterDiscord’s Plugins folder and enable Qcord.

Open the URL printed by `npm run preview:ui` to demo with disposable keys in a local browser.

For benchmark tests use Playwright Chromium. `npx playwright install chromium`

## Benchmark

```powershell
python run_benchmark.py
python run_benchmark.py --browser-timing
```

Open `benchmark/results.html` for the generated report. Use `--browser-timing` for Chromium AES-GCM timings and `--plots` for Matplotlib PNGs of timings and attachment sizes.

[Benchmark guide](benchmark/README.md)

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

`ℓ` is also the number of response polynomials in signature field `z`. The sender selects an ML-DSA mode independently of the recipient’s ML-KEM mode.

## Attachment format

Use packed binary with the ML-KEM ciphertext, ML-DSA signature, and AES-256-GCM nonce, tag, and ciphertext. In **4. Write message**, use **Add files** to encrypt attachments together with the text. The draft estimates the packed upload size. After decryption, click an inline image to enlarge it, use the player for MP4 or WebM, or click the filename to download a file without a preview. Discord applies your account's upload limit to the packed file, including its cryptographic overhead. Nitro accounts can upload larger files.

With **Auto encrypt** enabled, the first send in a one-to-one DM packs the composer text and staged files into an encrypted attachment for review. Press Send again to upload it.

The draft visualizer shows a JSON representation like the example below. Qcord still opens legacy JSON attachments. Both participants need a build that supports binary attachments for new sends.

```json
{
  "qcord_version": 3,
  "kem": {
    "u": [[0]],
    "v": [0]
  },
  "encrypted_message": {
    "nonce_base64": "...",
    "ciphertext_base64": "...",
    "authentication_tag_base64": "..."
  },
  "signature_sigma": {
    "c_tilde": "...",
    "z": [[0]],
    "h": [[]]
  }
}
```

[File format and schemas](schemas/README.md) · [Example attachment](schemas/example.qcord)

## Local config format

`qcord.config.json` holds the active modes, settings, local key pairs, and saved contacts. This abbreviated example shows one key pair per algorithm with placeholder values.

```json
{
  "qcord_version": 3,
  "active_kem": "ml-kem-768",
  "active_dsa": "ml-dsa-65",
  "auto_encrypt": false,
  "auto_decrypt": true,
  "auto_verify": false,
  "save_receipts": true,
  "kem_set": {
    "ml-kem-768": {
      "public_encaps": "...",
      "private_decaps": "..."
    }
  },
  "dsa_set": {
    "ml-dsa-65": {
      "public_signature": "...",
      "private_signature": "..."
    }
  },
  "recipients": []
}
```

[Example sender config](schemas/example.qcord.config.json) · [Example recipient config](schemas/example.recipient.config.json)
