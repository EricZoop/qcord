"""Render the messaging feature comparison with the benchmark chart styling."""

import argparse
from pathlib import Path
from xml.etree import ElementTree

from fontTools.pens.recordingPen import RecordingPen
from fontTools.svgLib.path import parse_path
from matplotlib.patches import FancyBboxPatch, PathPatch
from matplotlib.path import Path as PlotPath
from matplotlib.transforms import Affine2D

if __package__:
    from .plots import plt, save_benchmark_chart
else:
    from plots import plt, save_benchmark_chart


# Primary sources for the documented modes and capabilities in the matrix.
# Qcord: README.md and schemas/README.md in this repository.
# iMessage: https://security.apple.com/blog/imessage-pq3/
#           https://support.apple.com/en-ie/118246
# Signal: https://signal.org/docs/specifications/pqxdh/
#         https://signal.org/blog/spqr/
#         https://signal.org/docs/specifications/doubleratchet/
#         https://support.signal.org/hc/en-us/articles/360007060632
#         https://support.signal.org/hc/en-us/articles/10223569377562-Automatic-Key-Verification
# WhatsApp: https://www.whatsapp.com/security/WhatsApp-Security-Whitepaper.pdf
#           https://codigocero.com/wp-content/uploads/2016/04/WhatsApp-Security-Whitepaper-64b.pdf
#           https://blog.whatsapp.com/end-to-end-encryption
#           https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/
# Android development reports (not counted as released):
#           https://wabetainfo.com/whatsapp-is-testing-post-quantum-encryption-on-android/
#           https://wisevoter.com/world/2026/12/10/whatsapp-tests-post-quantum-encryption-android
# Telegram: https://core.telegram.org/techfaq
#           https://core.telegram.org/api/end-to-end
#           https://core.telegram.org/api/end-to-end/pfs
#           https://telegram.org/faq#q-what-is-this-encryption-key-thing
# Discord: https://discord.com/blog/every-voice-and-video-call-on-discord-is-now-end-to-end-encrypted
# Teams: https://learn.microsoft.com/en-us/MicrosoftTeams/teams-encryption
# Slack: https://slack.com/trust/security
#        https://app.slack.com/trust/data-requests
SERVICES = ("Qcord", "iMessage", "Signal", "WhatsApp", "Telegram", "Teams", "Slack", "Discord")
PQ_KEY_AGREEMENT = "PQ key\nagreement"
PQ_REKEYING = "PQ rekeying"
PQ_SIGNATURES = "PQ message\nsignatures"

# Each cell records whether it meets the row criterion and the detail to display.
FEATURES = (
    ("E2EE DMs", (
        (True, ".qcord attachment"), (True, "Apple devices"), (True, "Always on"),
        (True, "Personal chats"), (True, "Secret Chats only"),
        (False, "Transit / at rest"), (False, "Transit / at rest"), (False, ""),
    )),
    (PQ_KEY_AGREEMENT, (
        (True, "ML-KEM"), (True, "PQ3"), (True, "PQXDH"),
        (False, "Curve25519"), (False, "2048-bit DH"), (False, ""), (False, ""), (False, ""),
    )),
    (PQ_SIGNATURES, (
        (True, "ML-DSA"), (False, "P-256 ECDSA"), (False, ""),
        (False, ""), (False, ""), (False, ""), (False, ""), (False, ""),
    )),
    (PQ_REKEYING, (
        (True, "On-demand rotation"), (True, "PQ3 Ratchet"), (True, "SPQR"),
        (False, "ECDH ratchet"), (False, "Periodic DH"), (False, ""), (False, ""), (False, ""),
    )),
    ("Manual key\nverification", (
        (True, "Fingerprints"), (True, "Verification codes"), (True, "Safety numbers"),
        (True, "Security codes"), (True, "Key visualization"), (False, ""), (False, ""), (False, ""),
    )),
    ("Interactive\nwalkthrough", (
        (True, "Composer Dashboard"), (False, ""), (False, ""), (False, ""),
        (False, ""), (False, ""), (False, ""), (False, ""),
    )),
)

COMPACT_LABELS = {
    ".qcord attachment": ".qcord\nattachment",
    "Apple devices": "Apple\ndevices",
    "Personal chats": "Personal\nchats",
    "Secret Chats only": "Secret Chats\nonly",
    "Transit / at rest": "Transit /\nat rest",
    "P-256 ECDSA": "P-256\nECDSA",
    "Verification codes": "Verification\ncodes",
    "Safety numbers": "Safety\nnumbers",
    "Security codes": "Security\ncodes",
    "Key visualization": "Key\nvisualization",
    "On-demand rotation": "On-demand\nrotation",
    "Composer Dashboard": "Composer\nDashboard",
}


def draw_qcord_logo(ax, left, center, width, color):
    source = Path(__file__).resolve().parents[1] / "demo" / "qcord-icon.svg"
    svg = ElementTree.parse(source).getroot()
    x, y, svg_width, svg_height = map(float, svg.attrib["viewBox"].split())
    scale = width / svg_width
    pen = RecordingPen()
    parse_path(svg.find("{*}path").attrib["d"], pen)
    commands = {"moveTo": PlotPath.MOVETO, "lineTo": PlotPath.LINETO, "curveTo": PlotPath.CURVE4}
    vertices, codes = [], []
    for command, points in pen.value:
        if command == "closePath":
            vertices.append(vertices[-1])
            codes.append(PlotPath.CLOSEPOLY)
        else:
            vertices.extend(points)
            codes.extend([commands[command]] * len(points))

    transform = (Affine2D().translate(-x, -y - svg_height).scale(scale, -scale)
                 .translate(left, center - svg_height * scale / 2))
    ax.add_patch(PathPatch(PlotPath(vertices, codes), transform=transform + ax.transData,
                           facecolor=color, edgecolor="none", zorder=4))


def write_comparison(destination, *, transpose=False):
    if transpose:
        left, name_width, name_padding = 0.12, 1.27, 0.13
        table_top, column_width, row_height = 3.55, 0.82, 0.61
        bottom_padding, title_space, title_offset = 0.08, 1.34, 0.48
        headers = SERVICES
        rows = FEATURES
    else:
        left, name_width, name_padding = 0.08, 1.20, 0.06
        table_top, column_width, row_height = 4.56, 1.20, 0.38
        bottom_padding, title_space, title_offset = 0.10, 1.06, 0.20
        headers = tuple(heading for heading, _ in FEATURES)
        rows = tuple(zip(SERVICES, zip(*(cells for _, cells in FEATURES), strict=True), strict=True))

    width = 2 * left + name_width + column_width * len(headers)
    table_bottom = table_top - len(rows) * row_height
    bottom, top = table_bottom - bottom_padding, table_top + title_space
    fig = plt.figure(figsize=(width, top - bottom), facecolor="#ffffff")
    ax = fig.add_axes((0, 0, 1, 1), xlim=(0, width), ylim=(bottom, top))
    ax.set_axis_off()
    ink = "#1f1f1f"
    highlight_ink = "#10351f"
    qcord_blue, highlight_green = "#5865f2", "#35ed7fba"
    qcord_background = "#f9f9ff"
    right = width - left
    name_left = left + name_padding
    columns = tuple(left + name_width + (index + 0.5) * column_width for index in range(len(headers)))
    header_y = table_top + 0.28
    pill_height, cell_fontsize = (0.36, 7.7) if transpose else (0.30, 8.1)

    title_y = top - title_offset
    ax.text(width / 2, title_y, "Post-Quantum Adoption in Messaging Apps", ha="center", va="center",
            fontsize=18, fontweight="semibold", color=ink)
    ax.text(width / 2, title_y - 0.23, "As of December 2026", ha="center", va="center",
            fontsize=9, color=ink)

    for column, heading in zip(columns, headers, strict=True):
        ours = heading == "Qcord"
        if ours:
            draw_qcord_logo(ax, column + 0.14, header_y, 0.18, qcord_blue)
        ax.text(column - (0.12 if ours else 0), header_y, heading,
                ha="center", va="center",
                multialignment="center", fontsize=9.2, fontweight="semibold",
                color=qcord_blue if ours else ink, linespacing=1.16)

    corner_radius = 3 / 96  # Convert 3 design pixels to the chart's inch units.
    rounded = f"round,pad=0,rounding_size={corner_radius}"
    if transpose:
        highlight = (left + name_width, table_bottom), column_width, header_y + 0.21 - table_bottom
        ax.add_patch(FancyBboxPatch(*highlight, boxstyle=rounded, facecolor=qcord_background,
                                    edgecolor="none", zorder=1))
        ax.add_patch(FancyBboxPatch(*highlight, boxstyle=rounded, facecolor="none",
                                    edgecolor=qcord_blue, linewidth=1.1, zorder=5))
    else:
        ax.add_patch(FancyBboxPatch((left, table_top - row_height), right - left, row_height, boxstyle=rounded,
                                    facecolor=qcord_background, edgecolor=qcord_blue, linewidth=1.1, zorder=1))
    ax.hlines([table_top - index * row_height for index in range(0 if transpose else 2, len(rows))],
              left + 0.08, right - 0.08, color="#dce5ec", linewidth=0.6, zorder=2)

    for row, (label, cells) in enumerate(rows):
        center = table_top - (row + 0.5) * row_height
        ours = label == "Qcord"
        if ours:
            draw_qcord_logo(ax, name_left + 0.51, center, 0.2, qcord_blue)
        ax.text(name_left, center, label, va="center", fontsize=10.2,
                fontweight="semibold", color=qcord_blue if ours else ink)
        for index, (column, (supported, detail)) in enumerate(zip(columns, cells, strict=True)):
            if supported:
                gutter = 0.16 if transpose and index == 0 else 0.14
                pill_width = column_width - gutter
                ax.add_patch(FancyBboxPatch((column - pill_width / 2, center - pill_height / 2),
                                            pill_width, pill_height, boxstyle=rounded,
                                            facecolor=highlight_green, edgecolor="none", zorder=3))
            if transpose or detail in ("On-demand rotation", "Composer Dashboard"):
                detail = COMPACT_LABELS.get(detail, detail)
            ax.text(column, center, detail or "—", ha="center", va="center", fontsize=cell_fontsize,
                    linespacing=1.1 if transpose else None, fontweight="medium",
                    color=highlight_ink if supported else ink, zorder=4)

    # Set bottom to 0 to include these notes in the figure again.
    # ax.text(left, 1.11, "Green = meets the stated capability criterion.\n"
    #         "Dashes mark absent or undocumented capabilities. The comparison covers one-to-one text messaging.\n"
    #         "E2EE = end-to-end encryption. PQ = post-quantum.", va="top", fontsize=7.5, color=ink)
    # ax.text(left, 0.81, "Qcord users manually rotate and exchange ML-KEM keys.\n"
    #         "A stolen Qcord recipient key can expose messages encrypted to it.", va="top", fontsize=7.5, color=ink)
    # ax.text(left, 0.45, "Sources · Qcord README and schemas · Apple PQ3 and Contact Key Verification · Signal PQXDH, SPQR and Safety Numbers\n"
    #         "WhatsApp Encryption Overview and key transparency · Telegram MTProto and Secret Chats · Discord’s May 2026 E2EE update\n"
    #         "Microsoft Teams encryption · Slack security and data requests", va="top", fontsize=6.8, color=ink)

    destination.parent.mkdir(parents=True, exist_ok=True)
    save_benchmark_chart(fig, destination, dpi=600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Output PNG path")
    parser.add_argument("--transpose", action="store_true", help="Put services in columns and capabilities in rows")
    args = parser.parse_args()
    filename = "messaging-comparison-transposed.png" if args.transpose else "messaging-comparison.png"
    destination = args.output or Path(__file__).resolve().with_name(filename)
    write_comparison(destination, transpose=args.transpose)
    print(destination.resolve())


if __name__ == "__main__":
    main()
