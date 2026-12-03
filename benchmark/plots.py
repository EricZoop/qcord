"""Save simple static charts without opening a GUI."""

from hashlib import sha256
from math import sqrt
from pathlib import Path
from tempfile import NamedTemporaryFile

import matplotlib
from fontTools.ttLib import TTFont

matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.text import Text
from matplotlib.ticker import FuncFormatter


COMPARISON_SOURCES = [("qcord_ms", "Qcord · Node.js", "#21658c", "o"),
                      ("zoo_ms", "PQShield · NIST Zoo", "#b45622", "s"),
                      ("boringssl_ms", "Google’s BoringSSL", "#388061", "D")]
OPERATION_LABELS = {"keygen": "Key generation", "encapsulate": "Encapsulation", "decapsulate": "Decapsulation",
                    "sign": "Signing", "verify": "Verification"}


def comparison_axis(ax, rows, labels):
    ax.set(xscale="log", yticks=range(len(rows)), yticklabels=labels)
    ax.invert_yaxis()
    ax.margins(x=0.18, y=0.045)
    for i, row in enumerate(rows):
        values = [row[field] * 1000 for field, _, _, _ in COMPARISON_SOURCES if row.get(field)]
        if len(values) == 2:
            ax.hlines(i, min(values), max(values), color="#bccbd7", linewidth=2.5, zorder=2)
            local, reference = values
            ax.annotate(f"{local / reference:.1f}×", (sqrt(local * reference), i),
                        xytext=(0, 5), textcoords="offset points", ha="center", color="#516274", fontsize=9)
    for field, label, color, marker in COMPARISON_SOURCES:
        points = [(i, row[field] * 1000) for i, row in enumerate(rows) if row.get(field)]
        if not points:
            continue
        ax.scatter([value for _, value in points], [i for i, _ in points], color=color, marker=marker,
                   s=75, label=label, zorder=3)
        for i, value in points:
            ax.annotate(f"{value:,.1f} µs", (value, i), xytext=(0, 11), textcoords="offset points",
                        ha="center", color=color, fontsize=10)
    ax.set_axisbelow(True)
    ax.grid(axis="x", which="major", color="#dce5ec", linewidth=0.8)
    ax.grid(axis="x", which="minor", color="#edf2f5", linewidth=0.5)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color("#bccbd7")
    ax.tick_params(axis="both", which="both", length=0, pad=6, colors="#243447")


def pq_comparison_chart(path, timings):
    rows = [row for operation in OPERATION_LABELS for row in timings
            if row["operation"] == operation and row["scheme"].startswith(("ml-kem-", "ml-dsa-"))
            and any(row.get(field) for field, _, _, _ in COMPARISON_SOURCES)]
    if not rows:
        return False

    fig, ax = plt.subplots(figsize=(10, 1.9 + 0.47 * len(rows)), layout="constrained", facecolor="#ffffff")
    labels = [f'{row["scheme"].upper()} · {OPERATION_LABELS[row["operation"]]}' for row in rows]
    comparison_axis(ax, rows, labels)
    ax.set_xlabel("Median time per operation (µs, log scale)")
    handles, labels = ax.get_legend_handles_labels()
    by_label = dict(zip(labels, handles))
    legend_order = [COMPARISON_SOURCES[index][1] for index in (1, 2, 0)]
    ax.legend([by_label[label] for label in legend_order if label in by_label],
              [label for label in legend_order if label in by_label],
              loc="upper center", bbox_to_anchor=(0.5, -0.075), ncols=3, frameon=False, fontsize=10)
    fig.suptitle("ML-KEM and ML-DSA Timings", fontsize=17)
    fig.supxlabel("Multipliers are Qcord time ÷ the paired reference time.\n"
                  "Zoo and BoringSSL are native benchmarks from different hosts.",
                  fontsize=9, color="#516274")
    save_inter_chart(fig, path)
    return True


def envelope_chart(path, sizes):
    fig, (ax, limit_ax) = plt.subplots(1, 2, figsize=(9, 5), width_ratios=(5, 1),
                                       sharey=True, layout="constrained", facecolor="#ffffff")
    def short_bytes(value, _=None):
        return f"{value / 1000:.3g}k" if value >= 1000 else f"{value:g}"

    offsets = [0] * len(sizes)
    for field, label, color in (("aes_bytes", "AES-256-GCM (5 KiB sample)", "#e69547"),
                                 ("kem_bytes", "ML-KEM ciphertext", "#478bb5"),
                                 ("signature_bytes", "ML-DSA signature", "#a4d9ab")):
        values = [row[field] for row in sizes]
        bars = ax.barh(range(len(sizes)), values, left=offsets, label=label, color=color)
        ax.bar_label(bars, labels=[f"{value:,}" for value in values], label_type="center",
                     color="white", fontsize=9)
        offsets = [start + value for start, value in zip(offsets, values)]
    ax.bar_label(bars, labels=[short_bytes(value) for value in offsets], padding=6, color="#243447")
    ax.margins(x=0.15)
    ax.set(yticks=range(len(sizes)),
           yticklabels=[f'{row["kem"].upper()} / {row["signature"].upper()}' for row in sizes],
           xlabel="Ciphertext (bytes)")
    fig.suptitle(".qcord File Size", x=0.5, ha="center", fontsize=16)
    ax.xaxis.set_major_formatter(FuncFormatter(short_bytes))
    ax.invert_yaxis()
    ax.set_axisbelow(True)
    ax.grid(axis="x", color="#dce5ec", linewidth=0.8)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color("#bccbd7")
    ax.tick_params(axis="both", length=0, pad=6, colors="#243447")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncols=3, fontsize=9, frameon=False)
    limit_ax.set(xlim=(19_000_000, 21_000_000), xticks=[20_000_000], xticklabels=["20 MB"])
    limit_ax.set_title("Discord free limit", color="#7b3fac", fontsize=9)
    limit_ax.axvline(20_000_000, color="#7b3fac", linestyle=":", linewidth=2)
    limit_ax.tick_params(axis="both", length=0, labelleft=False)
    limit_ax.spines[["top", "right", "left", "bottom"]].set_visible(False)
    ax.plot(1, 0, marker=(2, 0, 55), markersize=9, color="#718194", transform=ax.transAxes, clip_on=False)
    limit_ax.plot(0, 0, marker=(2, 0, 55), markersize=9, color="#718194",
                  transform=limit_ax.transAxes, clip_on=False)
    save_inter_chart(fig, path)


def save_inter_chart(fig, path):
    font_path = inter_font_path()
    fig.canvas.draw()
    for label in fig.findobj(Text):
        properties = label.get_fontproperties().copy()
        properties.set_file(font_path)
        label.set_fontproperties(properties)
    fig.savefig(path, dpi=300)
    plt.close(fig)


def inter_font_path():
    source = Path(__file__).resolve().parents[1] / "src" / "fonts" / "InterVariable.woff2"
    digest = sha256(source.read_bytes()).hexdigest()[:16]
    cached = Path(__file__).with_name("__pycache__") / f"InterVariable-{digest}.ttf"
    cached.parent.mkdir(exist_ok=True)
    if not cached.is_file():
        with NamedTemporaryFile(dir=cached.parent, delete=False) as temporary:
            pending = Path(temporary.name)
            try:
                with TTFont(source) as font:
                    font.flavor = None
                    font.save(temporary)
            except Exception:
                temporary.close()
                pending.unlink(missing_ok=True)
                raise
        try:
            pending.rename(cached)
        except FileExistsError:
            pending.unlink()
    return cached


def aes_timing_chart(path, timings):
    rows = [row for row in timings if row["scheme"] == "aes-256-gcm"
            and (row.get("qcord_ms") or row.get("browser_ms"))]
    if not rows:
        return False

    fig, ax = plt.subplots(figsize=(9, 4), layout="constrained", facecolor="#fff")
    sources = [("qcord_ms", "Noble in Node.js", "#21658c"), ("browser_ms", "Noble in Chromium", "#388061"),
               ("webcrypto_ms", "Chromium Web Crypto", "#b45622")]
    sources = [source for source in sources if any(row.get(source[0]) for row in rows)]
    height = 0.56 / len(sources)
    for j, (field, label, color) in enumerate(sources):
        points = [(i + (j - (len(sources) - 1) / 2) * height, row[field] * 1000)
                  for i, row in enumerate(rows) if row.get(field)]
        bars = ax.barh([y for y, _ in points], [x for _, x in points],
                       height=height, color=color, label=label)
        ax.bar_label(bars, labels=[f"{value:,.1f} µs" for _, value in points],
                     padding=6, color=color, fontsize=10)
    ax.set(yticks=range(len(rows)), yticklabels=[row["operation"].capitalize() for row in rows],
           xlabel="Median time per operation (µs)")
    ax.invert_yaxis()
    ax.set_xlim(0, 1.17 * 1000 * max(row.get(field) or 0 for row in rows for field, _, _ in sources))
    ax.margins(y=0.22)
    ax.set_axisbelow(True)
    ax.grid(axis="x", color="#dce5ec", linewidth=0.8)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color("#bccbd7")
    ax.tick_params(axis="both", length=0, pad=6, colors="#243447")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.19), ncols=3, frameon=False)
    fig.suptitle("AES-256-GCM Timings", fontsize=16)
    fig.supxlabel(f'{rows[0]["message_bytes"] / 1024:g} KiB payload',
                  fontsize=9, color="#516274")
    save_inter_chart(fig, path)
    return True


def write_plots(destination, timings, sizes):
    plots = []
    path = destination.with_name(f"{destination.stem}-post-quantum-timings.png")
    if pq_comparison_chart(path, timings):
        plots.append(path.name)
    path = destination.with_name(f"{destination.stem}-aes-gcm-timings.png")
    if aes_timing_chart(path, timings):
        plots.append(path.name)
    path = destination.with_name(f"{destination.stem}-attachment-sizes.png")
    envelope_chart(path, sizes)
    plots.append(path.name)
    return plots
