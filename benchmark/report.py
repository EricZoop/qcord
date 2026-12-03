"""Small benchmark tables with one host header and explicit units."""

import csv
from html import escape
from urllib.parse import quote


SIGNATURES = ("keygen", "sign", "verify")
KEMS = ("keygen", "encapsulate", "decapsulate")
COMPARE = {*SIGNATURES, *KEMS}
LABEL = {"keygen": "Key generation", "sign": "Sign", "verify": "Verify",
         "encapsulate": "Encapsulate", "decapsulate": "Decapsulate"}


def display(value):
    if value is None:
        return "—"
    return f"{value:,.4f}" if isinstance(value, float) else f"{value:,}" if isinstance(value, int) else escape(value)


def write_csv(destination, rows, environment):
    fields = ("case", "nist_category", "public_key_bytes", "signature_bytes", "public_key_plus_signature_bytes",
              "ciphertext_bytes", "message_bytes", "nonce_bytes", "tag_bytes",
              "qcord_ms", "browser_ms", "webcrypto_ms", "browser_version", "zoo_ms", "boringssl_ms", "os", "arch", "cpu", "ram")
    with destination.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({**environment, **row, **{name: round(row[name], 6) for name in ("qcord_ms", "zoo_ms", "boringssl_ms") if row.get(name) is not None}})


def group_cases(rows, operations):
    grouped = {}
    for row in rows:
        if row["operation"] in operations:
            grouped.setdefault(row["scheme"], {})[row["operation"]] = row
    return grouped


def comparison_table(grouped, title, operations, sizes):
    if not grouped:
        return ""
    groups = "".join(f'<th colspan="2" scope="colgroup">{LABEL[op]} (ms)</th>' for op in operations)
    headers = "".join(f'<th rowspan="2" scope="col">{label}</th>' for _, label in sizes)
    subheaders = '<th scope="col">Qcord</th><th scope="col">Zoo</th>' * len(operations)
    body = []
    for case, cases in grouped.items():
        common = next(iter(cases.values()))
        values = [common.get(field) for field, _ in sizes]
        values.extend(cases.get(op, {}).get(metric) for op in operations for metric in ("qcord_ms", "zoo_ms"))
        cells = "".join(f"<td>{display(value)}</td>" for value in values)
        body.append(f'<tr><th scope="row">{escape(case.upper())}</th>{cells}</tr>')
    return (f'<section><h2>{title}</h2><div class="table"><table><thead>'
            f'<tr><th rowspan="2" scope="col">Case</th>{headers}{groups}</tr><tr>{subheaders}</tr></thead>'
            f'<tbody>{"".join(body)}</tbody></table></div></section>')


def ratio_table(grouped):
    if not grouped:
        return ""
    operations = [operation for operation in LABEL if any(operation in cases for cases in grouped.values())]
    headers = "".join(f'<th scope="col">{LABEL[operation]}</th>' for operation in operations)
    body = []
    for case, cases in grouped.items():
        cells = []
        for operation in operations:
            measured = cases.get(operation, {})
            local, zoo = measured.get("qcord_ms"), measured.get("zoo_ms")
            ratio = f"{local / zoo:.1f}×" if local is not None and zoo else display(None)
            cells.append(f"<td>{ratio}</td>")
        body.append(f'<tr><th scope="row">{escape(case.upper())}</th>{"".join(cells)}</tr>')
    return ('<section><h2>Timing ratios · Qcord / Zoo</h2><div class="table"><table><thead>'
            f'<tr><th scope="col">Case</th>{headers}</tr></thead><tbody>{"".join(body)}</tbody></table></div></section>')


def aes_table(rows):
    if not rows:
        return ""
    entries = "".join(
        f'<tr><th scope="row">{escape(row["operation"].capitalize())}</th>'
        f'<td>{display(row["message_bytes"])}</td><td>{display(row["nonce_bytes"])}</td>'
        f'<td>{display(row["tag_bytes"])}</td><td>{display(row.get("qcord_ms"))}</td>'
        f'<td>{display(row.get("browser_ms"))}</td><td>{display(row.get("webcrypto_ms"))}</td></tr>'
        for row in rows
    )
    browser_times = [row["browser_ms"] for row in rows if "browser_ms" in row]
    browser_version = next((row["browser_version"] for row in rows if "browser_version" in row), None)
    browser_note = next((row["browser_note"] for row in rows if "browser_note" in row), None)
    if browser_version:
        context = f'Chromium {escape(browser_version)} ran the same warmed-up workload on this host. '
        if max(browser_times) < 1:
            context += ('The measured AES medians are under 1 ms per 5 KiB message, '
                        'so AES is unlikely to be a bottleneck for interactive text on this machine. ')
        context += 'These figures cover the cipher calls. Draft serialization, rendering, network time, and slower devices can affect perceived latency.'
    else:
        context = ('The Node timings show the cost of AES on this host. '
                   'Use <code>--browser-timing</code> to measure the same workload in Chromium.')
    if browser_note:
        context += f' Browser measurement detail. {escape(browser_note)}'
    webcrypto_note = next((row["webcrypto_note"] for row in rows if "webcrypto_note" in row), None)
    if webcrypto_note:
        context += f' Web Crypto measurement detail. {escape(webcrypto_note)}'
    return ('<section><h2>AES-256-GCM · Node.js and Chromium</h2><div class="table"><table><thead>'
            '<tr><th scope="col">Operation</th><th scope="col">Message (bytes)</th>'
            '<th scope="col">Nonce (bytes)</th><th scope="col">Tag (bytes)</th>'
            '<th scope="col">Noble in Node.js (ms)</th><th scope="col">Noble in Chromium (ms)</th>'
            '<th scope="col">Chromium Web Crypto (ms)</th></tr></thead>'
            f'<tbody>{entries}</tbody></table></div>'
            '<p class="note">Noble AES-GCM with prebuilt ML-KEM-768 envelope metadata as associated data. '
            'Encryption includes drawing a fresh nonce and generating the tag. Decryption includes tag verification. '
            'Inputs are prepared in memory before timing.</p>'
            '<p class="note">The Web Crypto decryption baseline uses Chromium’s built-in AES-GCM with the same payload '
            'and associated data. The AES key is imported before timing. Each timed call is awaited separately, '
            'so the measurement includes asynchronous API overhead.</p>'
            f'<h3>Browser interpretation</h3><p class="note">{context}</p>'
            '<p class="note">For external context, the Noble maintainers’ AES-GCM benchmark on Apple M4 '
            'reports about 95 MiB/s in pure JavaScript and 5.67 GiB/s with Web Crypto for 1 MiB inputs. '
            'Those figures describe bulk throughput on different hardware. The local tables measure latency '
            'for individual chat-sized payloads with envelope metadata. '
            '<a href="https://github.com/paulmillr/noble-ciphers/blob/2.4.0/README.md#speed">Noble Ciphers 2.4.0 benchmarks</a>.</p></section>')


def write_size_csv(destination, rows):
    with destination.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def size_table(rows):
    entries = "".join(
        f'<tr><th scope="row">{escape(row["kem"].upper())} / {escape(row["signature"].upper())}</th>'
        f'<td>{display(row["json_bytes"])}</td><td>{display(row["packed_json_bytes"])}</td>'
        f'<td>{display(row["binary_payload_bytes"])}</td>'
        f'<td>{display(row["binary_upload_bytes"])}</td>'
        f'<td>{1 - row["packed_json_bytes"] / row["json_bytes"]:.1%}</td></tr>'
        for row in rows
    )
    return ('<section><h2>Attachment size and encoding overhead</h2><div class="table"><table><thead><tr>'
            '<th scope="col">Parameter sets</th><th scope="col">Legacy JSON (bytes)</th>'
            '<th scope="col">Packed + Base64 JSON (bytes)</th><th scope="col">Binary payload (bytes)</th>'
            '<th scope="col">Binary upload (bytes)</th>'
            '<th scope="col">Packed JSON reduction</th></tr></thead>'
            f'<tbody>{entries}</tbody></table></div>'
            '<p class="note">Each row measures one signed .qcord attachment for 5 KiB of UTF-8 text. '
            'Legacy JSON spells out compressed KEM coefficients u and v, signature responses z, and hint indices h as decimal arrays. '
            'Packed JSON is a hypothetical format with the standard packed ML-KEM ciphertext and ML-DSA signature as two Base64 strings, '
            'similar to the public-key fields. It keeps the existing Base64 AES-GCM fields. Base64 adds about one third to binary size. '
            'The exact legacy JSON size varies with coefficient values and hint counts.</p>'
            '<p class="note">AES-GCM preserves the plaintext byte count in its ciphertext. For 5,120 bytes of text, '
            'the raw AES envelope is 5,148 bytes with the nonce and tag, an increase of about 0.55%. Encoding those three '
            'fields separately in Base64 takes 6,868 bytes before JSON field names and punctuation. '
            'Any compression savings would come from compressing the plaintext first and depend on the input. '
            'Qcord currently encrypts the text directly.</p>'
            '<p class="note">The binary payload estimate adds the packed KEM ciphertext, packed signature, AES ciphertext '
            'at the plaintext byte length, 12-byte nonce, and 16-byte tag. '
            'The new binary upload adds seven bytes of framing and algorithm identifiers. '
            'When sending media, Qcord also encrypts a manifest containing the text, filenames, and lengths.</p>'
            '<p class="note">Discord lists a 20 MB attachment limit for non-Nitro accounts and checks the file before its own compression. '
            'Discord applies the sender’s upload limit to the packed attachment. Nitro accounts have higher limits. '
            'Qcord keeps a separate 1 MiB parsing limit for legacy JSON files. '
            '<a href="https://support.discord.com/hc/en-us/articles/25444343291031-File-Attachments-FAQ">Discord File Attachments FAQ</a>.</p></section>')


def write_html(destination, rows, environment, reference, sizes, plots):
    category_and_key = [("nist_category", "NIST category"), ("public_key_bytes", "Public key (bytes)")]
    signature_rows = [row for row in rows if row["scheme"].startswith("ml-dsa-")]
    kem_rows = [row for row in rows if row["scheme"].startswith("ml-kem-")]
    signature_sizes = [*category_and_key, ("signature_bytes", "Signature (bytes)"),
                       ("public_key_plus_signature_bytes", "Public key + signature (bytes)")]
    kem_sizes = [*category_and_key, ("ciphertext_bytes", "Ciphertext (bytes)")]
    signature_cases = group_cases(signature_rows, SIGNATURES)
    kem_cases = group_cases(kem_rows, KEMS)
    signatures = comparison_table(signature_cases, "ML-DSA · published comparison", SIGNATURES, signature_sizes)
    kems = comparison_table(kem_cases, "ML-KEM · published comparison", KEMS, kem_sizes)
    aes = aes_table([row for row in rows if row["scheme"] == "aes-256-gcm"])
    charts = "".join(f'<p><img src="{quote(name)}" alt="{escape(name, quote=True)}" style="max-width:100%"></p>' for name in plots)
    ratios = ratio_table({**signature_cases, **kem_cases})
    zoo_note = ('<p class="note">Each ratio divides the Qcord time by the Zoo time for the same operation. '
                'The Zoo’s signature harness times key generation, but its published ML-DSA dataset lists only signing and verification. '
                'ML-DSA and ML-KEM have different key generation algorithms, so the ML-DSA baseline requires its own measurement.</p>'
                if signatures or kems else "")
    keygen_reference = reference["mldsa_keygen_reference"]
    if any(row.get("boringssl_ms") is not None for row in signature_rows):
        zoo_note += ('<p class="note">The combined chart uses published BoringSSL medians for ML-DSA key generation. '
                     'The BoringSSL team reports the median of 15 runs on an Intel Xeon Skylake-SP at 2.0 GHz. '
                     f'<a href="{escape(keygen_reference["url"], quote=True)}">BoringSSL benchmark results</a>.</p>')
    extra = [row for row in rows if row["operation"] not in COMPARE and row["scheme"] != "aes-256-gcm"]
    supplemental = ""
    if extra:
        entries = "".join(f'<tr><th scope="row">{escape(row["case"])}</th><td>{display(row.get("qcord_ms"))}</td>'
                          f'<td>{display(row.get("zoo_ms"))}</td></tr>' for row in extra)
        supplemental = (f'<section><h2>Qcord workloads</h2><table><thead><tr><th scope="col">Case</th>'
                        f'<th scope="col">Qcord (ms)</th><th scope="col">Zoo (ms)</th></tr></thead><tbody>{entries}</tbody></table></section>')
    failed = [row for row in rows if row.get("error")]
    errors = "".join(f'<li>{escape(row["case"])} · {escape(row["error"])}</li>' for row in failed)
    errors = f'<section><h2>Cases with errors</h2><ul>{errors}</ul></section>' if errors else ""
    host = " · ".join(escape(str(environment[name])) for name in ("os", "arch", "cpu", "ram"))
    backend = f'Qcord · noble {escape(environment["noble_version"])} on Node {escape(environment["node_version"])}'
    zoo_host = escape(reference["environment"])
    links = " · ".join(f'<a href="{escape(url, quote=True)}">Zoo {escape(name)} timings</a>' for name, url in reference["sources"].items())
    files = " · ".join(f'<a href="{escape(url, quote=True)}">{escape(name)}</a>' for name, url in reference["data_files"].items())
    destination.write_text(f'''<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Qcord performance comparison</title>
<style>
body {{ margin: 0; background: #f4f6f8; color: #182636; font: 16px/1.5 system-ui, sans-serif; }}
main {{ max-width: 1160px; margin: auto; padding: 40px 24px; }}
h1, h2 {{ line-height: 1.16; }} h1 {{ margin: 0 0 10px; }} h2 {{ margin: 30px 0 10px; font-size: 1.2rem; }}
header p, footer {{ color: #465b70; }} header p {{ margin: 6px 0; }}
.note {{ max-width: 86ch; color: #465b70; font-size: .9rem; }}
.table {{ overflow-x: auto; }} table {{ border-collapse: collapse; width: 100%; background: white; font-variant-numeric: tabular-nums; }}
th, td {{ padding: 10px 12px; border: 1px solid #d9e0e8; text-align: right; }}
thead th {{ background: #e9eef4; font-size: .83rem; }} thead th[colspan] {{ text-align: center; }}
th[scope=row], thead tr:first-child th:first-child {{ text-align: left; white-space: nowrap; }}
footer {{ margin-top: 30px; max-width: 80ch; font-size: .9rem; }} a {{ color: #085b75; }}
</style><main>
<header><h1>Qcord performance comparison</h1><p><strong>Local</strong> · {host}</p><p>{backend}</p>
<p><strong>Zoo</strong> · {zoo_host} · {escape(reference['run'])}</p></header>
{signatures}{kems}{aes}{size_table(sizes)}{charts}{ratios}{zoo_note}{supplemental}{errors}
<footer><p>Times are median milliseconds per operation. Python starts the Node worker, which loads the code and warms up before timing.
The timed calls operate on in-memory byte arrays, including a 1 KiB message for signatures. The timed workload performs no file or network I/O.
The CPU performs the cryptographic computations and accesses data through its caches and RAM. Local RAM describes the host hardware.
The Zoo uses native AVX2 implementations on a separate host, so the measurements reflect differences in hardware and software.
Measuring BetterDiscord overhead would require timing the plugin inside Discord.</p>
<p>{links} · {escape(reference['source'])} · <a href="{escape(reference['license_url'], quote=True)}">{escape(reference['license'])}</a> · microseconds converted to milliseconds.</p>
<p>{files}</p></footer>
</main></html>
''', encoding="utf-8")
