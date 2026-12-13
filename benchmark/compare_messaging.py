"""Render the messaging feature comparison with the benchmark chart styling."""

import argparse
from pathlib import Path

from matplotlib.patches import FancyBboxPatch

from .plots import plt, save_inter_chart


# Primary sources for the documented modes and capabilities in the matrix.
# Qcord: README.md and schemas/README.md in this repository.
# iMessage: https://security.apple.com/blog/imessage-pq3/
#           https://support.apple.com/en-us/118246
# Signal: https://signal.org/docs/specifications/pqxdh/
#         https://signal.org/blog/spqr/
#         https://support.signal.org/hc/en-us/articles/360007060632
# WhatsApp: https://www.whatsapp.com/security/WhatsApp-Security-Whitepaper.pdf
#           https://blog.whatsapp.com/end-to-end-encryption
#           https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/
# Telegram: https://core.telegram.org/techfaq
#           https://core.telegram.org/api/end-to-end
#           https://core.telegram.org/api/end-to-end/pfs
# Discord: https://discord.com/blog/every-voice-and-video-call-on-discord-is-now-end-to-end-encrypted
# Teams: https://learn.microsoft.com/en-us/MicrosoftTeams/teams-encryption
# Slack: https://slack.com/trust/security
#        https://app.slack.com/trust/data-requests
SERVICES = ("Qcord", "iMessage", "Signal", "WhatsApp", "Telegram", "Discord", "Teams", "Slack")

# Each cell records whether the feature is documented in the stated mode.
FEATURES = (
    ("End-to-end encrypted DMs", (
        (True, ".qcord attachments"), (True, "Default"), (True, "Default"),
        (True, "Default"), (True, "Secret Chats only"), (False, ""),
        (False, "Transit / at rest"), (False, "Transit / at rest"),
    )),
    ("Post-quantum key agreement", (
        (True, "ML-KEM"), (True, "PQ3"), (True, "PQXDH"),
        (False, "Curve25519"), (False, "Classical DH"), (False, ""), (False, ""), (False, ""),
    )),
    ("Post-quantum message signatures", (
        (True, "ML-DSA"), (False, "P-256 ECDSA"), (False, ""),
        (False, ""), (False, ""), (False, ""), (False, ""), (False, ""),
    )),
    ("Manual key verification", (
        (True, "Public fingerprints"), (True, "Verification codes"), (True, "Safety numbers"),
        (True, "Security codes"), (True, "Secret Chats only"), (False, ""), (False, ""), (False, ""),
    )),
    ("Interactive crypto walkthroughs", (
        (True, "Encrypt, sign, verify"), (False, ""), (False, ""), (False, ""),
        (False, ""), (False, ""), (False, ""), (False, ""),
    )),
)


def write_comparison(destination):
    fig = plt.figure(figsize=(12.25, 7.25), facecolor="#ffffff")
    ax = fig.add_axes((0, 0, 1, 1), xlim=(0, 1), ylim=(0, 1))
    ax.set_axis_off()
    ink, muted = "#243447", "#516274"
    blue, green = "#21658c", "#388061"
    left, right = 0.034, 0.966
    services_left, qcord_width = 0.244, 0.102
    column_width = (right - services_left - qcord_width) / (len(SERVICES) - 1)
    columns = (services_left + qcord_width / 2, *(
        services_left + qcord_width + column_width * (index + 0.5) for index in range(len(SERVICES) - 1)
    ))
    table_top, row_height = 0.752, 0.096
    table_bottom = table_top - len(FEATURES) * row_height

    ax.text(0.5, 0.924, "Direct Message Encryption", ha="center", va="center", fontsize=20, color=ink)
    ax.text(0.5, 0.865, "Selected capabilities in one-to-one text chats",
            ha="center", va="center", fontsize=10, color=muted)

    highlight = FancyBboxPatch((services_left, table_bottom), qcord_width, 0.821 - table_bottom,
                               boxstyle="round,pad=0,rounding_size=0.012",
                               facecolor="#f1f7fb", edgecolor=blue, linewidth=1.5, zorder=3)
    ax.add_patch(highlight)
    ax.text(left + 0.008, 0.789, "Capability", va="center", fontsize=10, color=muted)
    for column, service in zip(columns, SERVICES):
        ax.text(column, 0.789, service, ha="center", va="center", fontsize=12,
                color=blue if service == "Qcord" else ink)
    ax.hlines([table_top - index * row_height for index in range(len(FEATURES))],
              left, right, color="#dce5ec", linewidth=0.8, zorder=4)

    for index, (feature, cells) in enumerate(FEATURES):
        center = table_top - (index + 0.5) * row_height
        ax.text(left + 0.008, center, feature, va="center", fontsize=10, color=ink)
        for column, (supported, detail) in zip(columns, cells, strict=True):
            mark_y = center + 0.015 if detail else center
            if supported:
                ax.plot((column - 0.006, column - 0.002, column + 0.007),
                        (mark_y, mark_y - 0.0055, mark_y + 0.009),
                        color=green, linewidth=2, solid_capstyle="round", solid_joinstyle="round", zorder=4)
            else:
                ax.hlines(mark_y, column - 0.005, column + 0.005, color="#718194", linewidth=1.3, zorder=4)
            if detail:
                ax.text(column, center - 0.021, detail, ha="center", va="center", fontsize=8, color=muted)

    ax.text(left + 0.008, 0.219, "Check = available in the stated mode. Dash = absent or undocumented in the cited sources.",
            fontsize=8, color=muted)
    ax.text(left + 0.008, 0.178,
            "Forward secrecy: iMessage PQ3, Signal, WhatsApp and Telegram Secret Chats rekey. "
            "A stolen Qcord recipient key can expose earlier messages.", fontsize=8, color=muted)
    ax.text(left + 0.008, 0.129,
            "Sources · Qcord README and schemas · Apple PQ3 and Contact Key Verification · Signal PQXDH, SPQR and Safety Numbers",
            fontsize=8, color=muted)
    ax.text(left + 0.008, 0.1,
            "WhatsApp Encryption Overview and key transparency · Telegram MTProto and Secret Chats · Discord’s May 2026 E2EE update",
            fontsize=8, color=muted)
    ax.text(left + 0.008, 0.071, "Microsoft Teams encryption · Slack security and data requests",
            fontsize=8, color=muted)

    destination.parent.mkdir(parents=True, exist_ok=True)
    save_inter_chart(fig, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=Path(__file__).resolve().parents[1] / "report" / "messaging-comparison.png",
                        help="Output PNG path")
    args = parser.parse_args()
    write_comparison(args.output)
    print(args.output.resolve())


if __name__ == "__main__":
    main()
