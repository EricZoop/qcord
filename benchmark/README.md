# Qcord benchmark comparison

Run from the repository root with Python 3.10+ and Qcord’s supported Node.js version.

```powershell
npm ci
py run_benchmark.py
```

Open [results.html](results.html) for the two published comparisons. The report shows the local OS, architecture, CPU, Node version, and RAM. On Windows, RAM capacity, type, and configured speed come from the system firmware when available. The optional spreadsheet export is `py run_benchmark.py --output benchmark/results.csv`.

## How to read the report

Generate simple PNG timing and attachment-size charts beside the report:

```powershell
python -m pip install -r requirements.txt
python run_benchmark.py --browser-timing --plots
```

The size table compares actual signed JSON with hypothetical packed Base64 JSON and a binary payload estimate, using 5 KiB of text for every parameter-set combination. CSV output writes the size table to a companion `*-envelope-sizes.csv` file.

The report includes three PNGs. `results-post-quantum-timings.png` compares ML-KEM and ML-DSA on a logarithmic time axis. ML-DSA key generation uses BoringSSL’s medians from 15 runs on an Intel Xeon Skylake-SP at 2.0 GHz. The other reference points use the Zoo. `results-aes-gcm-timings.png` compares encryption and decryption on a linear axis, with Chromium results when requested. `results-attachment-sizes.png` shows the packed binary payload. [BoringSSL benchmark results](https://boringssl.googlesource.com/boringssl/+/b6981118a3f91da409956ea191dd020ead45d6e2)

- **ML-DSA** reports key generation, signing and verification in milliseconds, public-key and signature bytes, and their sum. **ML-KEM** reports key generation, encapsulation and decapsulation in milliseconds, plus public-key and ciphertext bytes. The Zoo’s ML-DSA table provides timings for signing and verification. [Signature Zoo](https://pqshield.github.io/nist-sigs-zoo/signatures/) · [KEM comparison](https://pqshield.github.io/nist-sigs-zoo/kems/)
- **Qcord** times the noble JavaScript backend bundled in the plugin, on this machine in standalone Node. **Zoo** uses the published median for the same parameter set and operation. The numbers in [zoo_reference.json](zoo_reference.json) are a snapshot of the Zoo’s November 12, 2026 run. PQShield benchmarked native C with AVX2 on a Xeon 6975P-C under Ubuntu. NIST standardizes the algorithms. These timings are measurements from PQShield’s test host. [Zoo ML-DSA data](https://pqshield.github.io/nist-sigs-zoo/schemes/ml-dsa/) · [Zoo ML-KEM data](https://pqshield.github.io/nist-sigs-zoo/schemes/ml-kem/)
- Signing and verification use a fixed 1 KiB message. A batch is several calls timed together. For example, `--batch-size 20` times 20 calls and divides elapsed time by 20. `--samples` sets the number of batches. The report uses the median per-call time after warmup. The timing starts at the cryptographic call and ends when it returns. Published wall-time ratios combine differences in hardware, runtime, and implementations. [NIST performance analysis](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Submission-Requirements/Algo-Specs-%28PQC%29)

Python runs the benchmark harness and generates the report. Node runs the timed calls on byte arrays in memory after setup and warmup. The CPU does the work using its caches and RAM, and there is no file or network I/O in the timed workload.

With `--browser-timing`, the AES chart also shows Chromium’s built-in Web Crypto decryption. The benchmark imports the key outside the timed loop and awaits each decrypt call, including the API’s asynchronous overhead.

## Optional diagnostics

Use `--list` to see every case. Select cases by name or glob with `--case`. Forward and inverse NTT and Qcord walkthrough traces are available on request. For example:

```powershell
py run_benchmark.py --case 'ml-kem.*ntt' --case 'ml-dsa.*ntt' --diagnostics
py run_benchmark.py --case 'ml-dsa-65.*' --pmu --browser-memory ml-dsa-65.sign
```

`--diagnostics` writes an additional CSV with CPU milliseconds per operation, Windows process cycles where available, and median heap, ArrayBuffer, and RSS changes in bytes. Memory changes are before/after snapshots. `--browser-memory CASE` adds browser page-memory change for the selected case through Playwright on a cross-origin-isolated loopback page. It requires Edge, Chrome, or Playwright Chromium. `QCORD_BROWSER` selects a browser executable. [Node memory metrics](https://nodejs.org/download/release/v24.22.3/docs/api/process.html#processmemoryusage) · [MDN browser memory API](https://developer.mozilla.org/en-US/docs/Web/API/Performance/measureUserAgentSpecificMemory)

`--pmu` adds hardware events where available. On Linux it records user-mode hardware counters on the Node worker’s main thread. On Windows, an elevated WPR session records a sampled system-wide ETL beside the report. Filter it in Windows Performance Analyzer by the worker PID and counter time window in the diagnostics CSV. [Linux perf event API](https://www.kernel.org/pub/linux/docs/man-pages/book/man-pages-6.10.pdf) · [Microsoft PMU recording](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/recording-pmu-events)
