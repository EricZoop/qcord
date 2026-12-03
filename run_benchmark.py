"""Compare local Qcord timings with PQShield's published benchmarks."""

import argparse
import csv
import fnmatch
import json
import math
import queue
import shutil
import statistics
import subprocess
import sys
import threading
from pathlib import Path

from benchmark.counters import EVENTS, LinuxPmu, WindowsCycles, WindowsPmu
from benchmark.host import memory_description
from benchmark.report import COMPARE, write_csv, write_html, write_size_csv


ROOT = Path(__file__).resolve().parent
BENCHMARK = ROOT / "benchmark"
WORKER = BENCHMARK / "worker.cjs"
MEMORY = {"rss": "rss_delta_bytes", "heapUsed": "heap_delta_bytes", "arrayBuffers": "buffer_delta_bytes"}


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="List available benchmark cases")
    parser.add_argument("--case", action="append", default=[], help="Select by case name or glob, repeatable")
    parser.add_argument("--samples", type=positive, default=12, help="Number of measurement batches (default: 12)")
    parser.add_argument("--batch-size", "--iterations", dest="batch_size", type=positive, help="Number of calls averaged in one timing sample")
    parser.add_argument("--warmup", type=positive, help="Override warmup operations per case")
    parser.add_argument("--pmu", action="store_true", help="Collect optional hardware events when available")
    parser.add_argument("--diagnostics", action="store_true", help="Write a separate CPU and process-memory CSV")
    parser.add_argument("--browser-memory", metavar="CASE", action="append", default=[], help="Add MDN browser memory samples for an exact case, repeatable")
    parser.add_argument("--browser-timing", action="store_true", help="Measure selected ML-KEM, ML-DSA and AES-GCM cases in Chromium")
    parser.add_argument("--plots", action="store_true", help="Save Matplotlib PNG charts beside the report")
    parser.add_argument("--output", type=Path, default=BENCHMARK / "results.html", help="Report destination (.html or .csv)")
    return parser.parse_args()


def median(values):
    return round(statistics.median(values), 3)


def summarize(records, iterations):
    result = {"qcord_ms": statistics.median(sample["wall_ns"] / iterations / 1_000_000 for sample in records)}
    if "before" not in records[0]:
        return result
    for key, name in MEMORY.items():
        result[name] = median([sample["after"][key] - sample["before"][key] for sample in records])
    return result


def read_worker(lines):
    try:
        line = lines.get(timeout=120)
    except queue.Empty as error:
        raise RuntimeError("Node worker timed out") from error
    if not line:
        raise RuntimeError("Node worker exited before sending results")
    return json.loads(line)


def run_node(node, case, samples, iterations, warmup, diagnostics, pmu_requested, wpr):
    command = [node, "--expose-gc", str(WORKER), case, str(samples), str(iterations), str(warmup)]
    if not diagnostics:
        output = subprocess.check_output(command, cwd=ROOT, encoding="utf-8", timeout=120)
        return summarize(json.loads(output)["measurements"], iterations)
    command.append("diagnostics")
    with subprocess.Popen(command, cwd=ROOT, text=True, encoding="utf-8", stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        lines = queue.Queue()

        def drain():
            for line in child.stdout:
                lines.put(line)
            lines.put(None)

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        cycles = pmu = None
        try:
            result = {"worker_pid": child.pid, **summarize(read_worker(lines)["measurements"], iterations),
                      "pmu_status": "unavailable" if pmu_requested else "disabled"}
            if sys.platform == "win32":
                try:
                    cycles = WindowsCycles(child.pid)
                except OSError as error:
                    result["os_cycles_note"] = str(error)
            if pmu_requested and sys.platform.startswith("linux"):
                try:
                    pmu = LinuxPmu(child.pid)
                    pmu.start()
                except OSError as error:
                    result["pmu_note"] = str(error)
                    if pmu:
                        pmu.close()
                        pmu = None
            if pmu_requested and not (wpr or sys.platform.startswith("linux")):
                result["pmu_note"] = "Hardware PMU collection is implemented for Windows and Linux"

            start_cycles = None
            if cycles:
                try:
                    start_cycles = cycles.read()
                except OSError as error:
                    result["os_cycles_note"] = str(error)
            # Windows CPU accounting can lag short bursts of work.
            target_ns = 500_000_000 if sys.platform == "win32" else 150_000_000
            count_operations = max(samples * iterations, math.ceil(target_ns / (result["qcord_ms"] * 1_000_000)))
            child.stdin.write(f"{count_operations}\n")
            child.stdin.flush()
            times = read_worker(lines)
            if start_cycles is not None:
                try:
                    count = cycles.read() - start_cycles
                    result["os_process_cycles_per_op"] = round(count / count_operations, 3)
                except OSError as error:
                    result["os_cycles_note"] = str(error)
            if pmu:
                try:
                    counts = pmu.stop()
                    result.update(counts, pmu_status=("partial" if pmu.errors else "ok") if counts else "unavailable", pmu_note=pmu.note)
                    if "pmu_cycles" in counts:
                        result["pmu_cycles_per_op"] = round(counts["pmu_cycles"] / count_operations, 3)
                except OSError as error:
                    result["pmu_note"] = str(error)
            user_ns, system_ns = (1000 * times["cpu"][key] for key in ("user", "system"))
            total_cpu_ns = user_ns + system_ns
            result.update(cpu_ms_per_op=round(total_cpu_ns / count_operations / 1_000_000, 6) if total_cpu_ns else None)
            if wpr and wpr.started:
                result.update(counter_start_utc=times["start_utc"], counter_end_utc=times["end_utc"])
            child.stdin.close()
            if child.wait(timeout=10):
                raise RuntimeError("Node worker failed")
            return result
        finally:
            if pmu:
                pmu.close()
            if cycles:
                cycles.close()
            if child.poll() is None:
                child.kill()
                child.wait()
            reader.join()


def browser_report(node, case, iterations, samples, warmup=None):
    command = [node, str(BENCHMARK / "browser.mjs"), case, str(iterations), str(samples)]
    if warmup is not None:
        command.append(str(warmup))
    try:
        process = subprocess.run(command, cwd=ROOT,
                                 capture_output=True, text=True, encoding="utf-8", check=True, timeout=120)
        return json.loads(process.stdout.splitlines()[-1])
    except (subprocess.SubprocessError, IndexError, ValueError) as error:
        return {"status": "unavailable", "note": str(error)}


def run_browser(node, case, iterations):
    report = browser_report(node, case, iterations, 3)
    result = {"status": report["status"], "notes": report.get("note"), "browser_version": report.get("browser_version")}
    if report["status"] == "ok":
        samples = report["samples"]
        result["browser_memory_delta_bytes"] = median([s["after"] - s["before"] for s in samples])
    return result


def write_diagnostics(destination, rows):
    columns = list(dict.fromkeys(field for row in rows for field in row))
    if any(row.get("pmu_status") not in (None, "disabled") for row in rows):
        for event in EVENTS:
            for column in (f"pmu_{event}", f"pmu_{event}_running_pct"):
                if column not in columns:
                    columns.append(column)
    with destination.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def main():
    args = parse_args()
    node = shutil.which("node")
    if not node:
        raise SystemExit("Node.js is required. Install Qcord's npm dependencies before running the benchmark.")
    try:
        manifest = json.loads(subprocess.check_output([node, str(WORKER), "--list"], cwd=ROOT, encoding="utf-8", timeout=30))
    except (subprocess.SubprocessError, ValueError) as error:
        raise SystemExit(f"Could not load the Qcord workloads. Run npm ci from the repo root. {error}") from error
    cases = {item["case"]: item for item in manifest["cases"]}
    if args.list:
        print("\n".join(cases))
        return 0
    selected = [item for case, item in cases.items() if
                (any(fnmatch.fnmatchcase(case, pattern) for pattern in args.case)
                 if args.case else item["operation"] in COMPARE or item["scheme"] == "aes-256-gcm")]
    if not selected or any(case not in cases for case in args.browser_memory):
        raise SystemExit("Unknown case selection. Use --list to see the available workloads.")
    destination = args.output.resolve()
    if destination.suffix.lower() not in (".html", ".csv"):
        raise SystemExit("Use .html or .csv as the report extension.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    reference = json.loads((BENCHMARK / "zoo_reference.json").read_text(encoding="utf-8"))
    wpr = WindowsPmu(destination.with_suffix(".etl")) if args.pmu and sys.platform == "win32" else None
    environment = manifest["environment"]
    environment["ram"] = memory_description(environment["ram_bytes"])
    rows, diagnostics_rows = [], []
    diagnostics = args.diagnostics or args.pmu
    try:
        if wpr:
            try:
                wpr.start()
            except (OSError, subprocess.SubprocessError) as error:
                wpr.note = str(error)
        for item in selected:
            case = item["case"]
            iterations = args.batch_size or item["iterations"]
            warmup = args.warmup or max(50, iterations)
            row = dict(item)
            if case in reference["timings_us"]:
                row["zoo_ms"] = reference["timings_us"][case] / 1000
            native_keygen = reference["mldsa_keygen_reference"]["timings_us"].get(case)
            if native_keygen is not None:
                row["boringssl_ms"] = native_keygen / 1000
            try:
                measured = run_node(node, case, args.samples, iterations, warmup, diagnostics, args.pmu, wpr)
                row["qcord_ms"] = measured["qcord_ms"]
                if diagnostics:
                    diagnostics_rows.append({"case": case, **measured})
                baseline = f"   Zoo {row['zoo_ms']:8.4f} ms" if "zoo_ms" in row else ""
                print(f"{case:36} Qcord {row['qcord_ms']:8.4f} ms{baseline}", flush=True)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                row["error"] = str(error)
                print(f"{case}: {error}", file=sys.stderr)
            rows.append(row)
    finally:
        if wpr:
            try:
                wpr.stop()
            except (OSError, subprocess.SubprocessError) as error:
                wpr.status, wpr.note = "unavailable", str(error)
            for row in diagnostics_rows:
                row.update(pmu_status=wpr.status, pmu_note=wpr.note, pmu_events=",".join(wpr.events),
                           pmu_trace=wpr.path.name if wpr.status == "sampled_etl" else None)
            print(f"Windows PMU: {wpr.status}. {wpr.note}", flush=True)
    for case in dict.fromkeys(args.browser_memory):
        item = cases[case]
        report = run_browser(node, case, args.batch_size or item["iterations"])
        diagnostics_rows.append({"case": case, **report})
        print(f"Browser memory {case}: {report['status']}. {report.get('notes') or ''}", flush=True)
    if args.browser_timing:
        for row in rows:
            if row["operation"] in COMPARE or row["scheme"] == "aes-256-gcm":
                iterations = args.batch_size or row["iterations"]
                report = browser_report(node, row["case"], iterations, args.samples, args.warmup or max(50, iterations))
                if report["status"] == "ok":
                    row["browser_version"] = report["browser_version"]
                    if report.get("samples"):
                        row["browser_ms"] = statistics.median(report["samples"])
                        print(f"{row['case']:36} Chromium {row['browser_ms']:8.4f} ms", flush=True)
                    if report.get("webcrypto_samples"):
                        row["webcrypto_ms"] = statistics.median(report["webcrypto_samples"])
                        print(f"{row['case']:36} Web Crypto {row['webcrypto_ms']:8.4f} ms", flush=True)
                    elif report.get("webcrypto_note"):
                        row["webcrypto_note"] = report["webcrypto_note"]
                        print(f"{row['case']:36} Web Crypto unavailable: {row['webcrypto_note']}", flush=True)
                else:
                    row["browser_note"] = report.get("note") or "Browser timing unavailable"
    sizes = json.loads(subprocess.check_output([node, str(WORKER), "--envelope-sizes"], cwd=ROOT,
                                               encoding="utf-8", timeout=30))
    plots = []
    if args.plots:
        try:
            from benchmark.plots import write_plots
        except ModuleNotFoundError as error:
            raise SystemExit("Install plotting dependencies with python -m pip install -r requirements.txt.") from error
        plots = write_plots(destination, rows, sizes)
    if destination.suffix.lower() == ".csv":
        write_csv(destination, rows, environment)
        write_size_csv(destination.with_name(f"{destination.stem}-envelope-sizes.csv"), sizes)
    else:
        write_html(destination, rows, environment, reference, sizes, plots)
    print(f"Report: {destination}")
    if diagnostics_rows:
        path = destination.with_name(f"{destination.stem}-diagnostics.csv")
        write_diagnostics(path, diagnostics_rows)
        print(f"Diagnostics: {path}")
    return int(any(row.get("error") for row in rows))


if __name__ == "__main__":
    sys.exit(main())
