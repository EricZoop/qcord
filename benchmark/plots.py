"""Save simple static charts without opening a GUI."""

from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

import matplotlib
from fontTools.ttLib import TTFont

matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.text import Text
from matplotlib.ticker import FuncFormatter


def timing_scatter(path, timings, family, operation, label):
    schemes = {}
    for row in timings:
        if row["scheme"].startswith(f"{family}-"):
            schemes.setdefault(row["scheme"], {})[row["operation"]] = row

    backends = [("qcord_ms", "Node.js", "o"), ("zoo_ms", "Published Zoo", "s")]
    palette = ("#21658c", "#b45622", "#388061")
    points = []
    for (scheme, timings_by_op), color in zip(sorted(schemes.items()), palette):
        for metric, backend, marker in backends:
            x = timings_by_op.get("keygen", {}).get(metric)
            y = timings_by_op.get(operation, {}).get(metric)
            if x and y:
                points.append((scheme, color, backend, marker, x * 1000, y * 1000))
    if not points:
        return False

    fig, ax = plt.subplots(figsize=(8, 4.6), layout="constrained")
    for _, color, _, marker, x, y in points:
        ax.scatter(x, y, marker=marker, color=color, s=64)
    scheme_keys = {scheme: color for scheme, color, *_ in points}
    backend_keys = {backend: marker for _, _, backend, marker, *_ in points}
    handles = [Line2D([], [], color=color, marker="o", linestyle="none", label=scheme.upper())
               for scheme, color in scheme_keys.items()]
    handles.extend(Line2D([], [], color="#454545", marker=marker, linestyle="none", label=backend)
                   for backend, marker in backend_keys.items())
    ax.set(xscale="log", yscale="log", xlabel="Key generation (µs)", ylabel=f"{label} (µs)",
           title=f"{family.upper()} · Key generation vs. {label.lower()}")
    ax.set_axisbelow(True)
    ax.grid(which="both", alpha=0.2)
    ax.legend(handles=handles, loc="best", fontsize=8)
    fig.savefig(path, dpi=150)
    plt.close(fig)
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


def write_plots(destination, timings, sizes):
    plots = []
    for family, operation, label in (("ml-kem", "encapsulate", "Encapsulation"),
                                     ("ml-kem", "decapsulate", "Decapsulation"),
                                     ("ml-dsa", "sign", "Signing"),
                                     ("ml-dsa", "verify", "Verification")):
        path = destination.with_name(f"{destination.stem}-{family}-{operation}.png")
        if timing_scatter(path, timings, family, operation, label):
            plots.append(path.name)
    path = destination.with_name(f"{destination.stem}-envelope-sizes.png")
    envelope_chart(path, sizes)
    plots.append(path.name)
    return plots
