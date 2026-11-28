"""Small benchmark tables with one host header and explicit units."""

import csv
from html import escape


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
              "ciphertext_bytes", "qcord_ms", "zoo_ms", "os", "arch", "cpu", "ram")
    with destination.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({**environment, **row, **{name: round(row[name], 6) for name in ("qcord_ms", "zoo_ms") if row.get(name) is not None}})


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


def write_html(destination, rows, environment, reference):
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
    ratios = ratio_table({**signature_cases, **kem_cases})
    zoo_note = ('<p class="note">Each ratio divides the Qcord time by the Zoo time for the same operation. '
                'The Zoo’s signature harness times key generation, but its published ML-DSA dataset lists only signing and verification. '
                'ML-DSA and ML-KEM have different key generation algorithms, so the ML-DSA baseline requires its own measurement.</p>'
                if signatures or kems else "")
    extra = [row for row in rows if row["operation"] not in COMPARE]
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
{signatures}{kems}{ratios}{zoo_note}{supplemental}{errors}
<footer><p>Times are median milliseconds per operation. Python starts the Node worker, which loads the code and warms up before timing.
The timed calls operate on in-memory byte arrays, including a 1 KiB message for signatures. The timed workload performs no file or network I/O.
The CPU performs the cryptographic computations and accesses data through its caches and RAM. Local RAM describes the host hardware.
The Zoo uses native AVX2 implementations on a separate host, so the measurements reflect differences in hardware and software.
Measuring BetterDiscord overhead would require timing the plugin inside Discord.</p>
<p>{links} · {escape(reference['source'])} · <a href="{escape(reference['license_url'], quote=True)}">{escape(reference['license'])}</a> · microseconds converted to milliseconds.</p>
<p>{files}</p></footer>
</main></html>
''', encoding="utf-8")
