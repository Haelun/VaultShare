"""Generate publication-quality architecture diagram and benchmark performance charts."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parent.parent


def draw_box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    text: str,
    facecolor: str = "#F8FAFC",
    edgecolor: str = "#1E3A5F",
    text_color: str = "#0F172A",
    fontsize: float = 8.5,
    bold_title: str | None = None,
    linewidth: float = 1.3,
) -> None:
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.0,rounding_size=0.015",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=linewidth,
        zorder=3,
    )
    ax.add_patch(box)
    if bold_title:
        ax.text(
            x + w / 2,
            y + h * 0.67,
            bold_title,
            ha="center",
            va="center",
            fontsize=fontsize + 0.3,
            fontweight="bold",
            color=text_color,
            family="DejaVu Sans",
            zorder=4,
        )
        ax.text(
            x + w / 2,
            y + h * 0.31,
            text,
            ha="center",
            va="center",
            fontsize=fontsize - 0.5,
            color="#334155",
            family="DejaVu Sans",
            zorder=4,
        )
    else:
        ax.text(
            x + w / 2,
            y + h / 2,
            text,
            ha="center",
            va="center",
            fontsize=fontsize,
            color=text_color,
            family="DejaVu Sans",
            zorder=4,
        )


def draw_arrow(ax, x1: float, y1: float, x2: float, y2: float, color: str = "#334155", lw: float = 1.4) -> None:
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>,head_length=0.55,head_width=0.3", color=color, lw=lw),
        zorder=5,
    )


def generate_architecture_diagram() -> Path:
    """Create a crisp two-stage Encrypt-then-Sign / Verify-then-Decrypt diagram."""
    fig, ax = plt.subplots(figsize=(10.5, 5.2), dpi=300)
    ax.set_xlim(0, 1.0)
    ax.set_ylim(0, 1.0)
    ax.axis("off")

    # Background stage containers
    sender_bg = FancyBboxPatch(
        (0.015, 0.54),
        0.97,
        0.42,
        boxstyle="round,pad=0.01,rounding_size=0.018",
        facecolor="#EFF6FF",
        edgecolor="#2563EB",
        linewidth=1.5,
        linestyle="-",
        zorder=1,
    )
    ax.add_patch(sender_bg)
    ax.text(
        0.03,
        0.935,
        "SENDER PIPELINE (Alice) — Encrypt-then-Sign",
        fontsize=9.5,
        fontweight="bold",
        color="#1D4ED8",
        va="center",
        family="DejaVu Sans",
    )

    recv_bg = FancyBboxPatch(
        (0.015, 0.03),
        0.97,
        0.37,
        boxstyle="round,pad=0.01,rounding_size=0.018",
        facecolor="#F0FDF4",
        edgecolor="#15803D",
        linewidth=1.5,
        linestyle="-",
        zorder=1,
    )
    ax.add_patch(recv_bg)
    ax.text(
        0.16,
        0.378,
        "RECIPIENT PIPELINE (Bob) — Verify-then-Decrypt",
        fontsize=9.5,
        fontweight="bold",
        color="#166534",
        va="center",
        family="DejaVu Sans",
    )

    # Sender boxes (Top row & middle row inside sender container)
    draw_box(
        ax, 0.035, 0.72, 0.17, 0.16,
        "Raw File F +\nSHA-256(F)",
        facecolor="#FFFFFF", edgecolor="#1E40AF", bold_title="1. Envelope",
    )
    draw_box(
        ax, 0.035, 0.565, 0.17, 0.125,
        "256-bit FEK +\n96-bit Nonce",
        facecolor="#DBEAFE", edgecolor="#1E40AF", bold_title="CSPRNG", fontsize=8.0,
    )
    draw_box(
        ax, 0.255, 0.72, 0.22, 0.16,
        "Encrypt Envelope with FEK\nAAD = Canonical Header",
        facecolor="#FFFFFF", edgecolor="#1E40AF", bold_title="2. AES-256-GCM",
    )
    draw_box(
        ax, 0.255, 0.565, 0.22, 0.125,
        "Wrap FEK using\nBob RSA Public Key",
        facecolor="#FFFFFF", edgecolor="#1E40AF", bold_title="3. RSA-OAEP (SHA-256)", fontsize=8.0,
    )
    draw_box(
        ax, 0.53, 0.615, 0.215, 0.23,
        "Sign domain-separated\ndigest of Header, EncKey,\nNonce, Ciphertext, Tag\n(Alice RSA Private Key)",
        facecolor="#FFFFFF", edgecolor="#1E40AF", bold_title="4. RSA-PSS (SHA-256)", fontsize=8.0,
    )
    draw_box(
        ax, 0.79, 0.615, 0.175, 0.23,
        "Header (UUID, TTL,\nKey FPs, Algos)\nEncKey | Nonce\nCiphertext | Tag | Sig",
        facecolor="#FEF3C7", edgecolor="#B45309", bold_title="5. Secure Package", fontsize=7.9,
    )

    # Sender arrows
    draw_arrow(ax, 0.207, 0.80, 0.253, 0.80, "#1E40AF")
    draw_arrow(ax, 0.207, 0.655, 0.253, 0.755, "#1E40AF")
    draw_arrow(ax, 0.207, 0.625, 0.253, 0.625, "#1E40AF")
    draw_arrow(ax, 0.477, 0.79, 0.528, 0.755, "#1E40AF")
    draw_arrow(ax, 0.477, 0.635, 0.528, 0.695, "#1E40AF")
    draw_arrow(ax, 0.747, 0.73, 0.788, 0.73, "#B45309")

    # Channel transfer banner in middle
    draw_box(
        ax, 0.30, 0.435, 0.40, 0.07,
        "Untrusted Network / Cloud Storage (.sfs.json Package)",
        facecolor="#FEF2F2", edgecolor="#DC2626", text_color="#991B1B", fontsize=8.5, linewidth=1.3,
    )
    # Arrows connecting Sender -> Channel -> Receiver
    ax.plot([0.878, 0.878], [0.615, 0.47], color="#B45309", lw=1.5, zorder=4)
    draw_arrow(ax, 0.878, 0.47, 0.703, 0.47, "#B45309")
    ax.plot([0.30, 0.105], [0.47, 0.47], color="#DC2626", lw=1.5, zorder=4)
    draw_arrow(ax, 0.105, 0.47, 0.105, 0.338, "#15803D")

    # Receiver boxes (single clean horizontal pipeline with generous gaps)
    draw_box(
        ax, 0.03, 0.115, 0.158, 0.22,
        "Version, Algos,\nKey Fingerprints &\nRSA-PSS Verify\n(Alice PubKey)",
        facecolor="#FFFFFF", edgecolor="#15803D", bold_title="1. Authenticate", fontsize=7.8,
    )
    draw_box(
        ax, 0.223, 0.115, 0.158, 0.22,
        "Check UTC Expiry\n& ReplayGuard\nCache (package_id)",
        facecolor="#FFFFFF", edgecolor="#15803D", bold_title="2. Freshness", fontsize=7.8,
    )
    draw_box(
        ax, 0.416, 0.115, 0.158, 0.22,
        "Unwrap 256-bit\nFEK with Bob\nRSA Private Key",
        facecolor="#FFFFFF", edgecolor="#15803D", bold_title="3. RSA-OAEP", fontsize=7.8,
    )
    draw_box(
        ax, 0.609, 0.115, 0.163, 0.22,
        "Decrypt & Verify\n128-bit GCM Tag\n+ Header AAD",
        facecolor="#FFFFFF", edgecolor="#15803D", bold_title="4. AES-256-GCM", fontsize=7.8,
    )
    draw_box(
        ax, 0.807, 0.115, 0.16, 0.22,
        "SHA-256 Check,\nSanitize Name,\nRecord ID & Save",
        facecolor="#DCFCE7", edgecolor="#15803D", bold_title="5. Plaintext F", fontsize=7.8,
    )

    # Receiver arrows
    draw_arrow(ax, 0.19, 0.225, 0.221, 0.225, "#15803D")
    draw_arrow(ax, 0.383, 0.225, 0.414, 0.225, "#15803D")
    draw_arrow(ax, 0.576, 0.225, 0.607, 0.225, "#15803D")
    draw_arrow(ax, 0.774, 0.225, 0.805, 0.225, "#15803D")

    # Reject note under receiver pipeline
    ax.text(
        0.50,
        0.06,
        "Fail-Closed Guarantee: Any fingerprint mismatch, invalid signature, expired timestamp, replay ID, bad tag, or hash mismatch aborts immediately.",
        ha="center",
        va="center",
        fontsize=7.8,
        style="italic",
        color="#7F1D1D",
        family="DejaVu Sans",
    )

    out_path = ROOT / "docs" / "architecture.png"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    plt.subplots_adjust(left=0.01, right=0.99, top=0.99, bottom=0.01)
    fig.savefig(out_path, dpi=300, facecolor="white")
    plt.close(fig)
    return out_path


def generate_performance_chart() -> Path:
    """Create a 2-panel latency and throughput chart directly from results/benchmark_results.json."""
    bench_path = ROOT / "results" / "benchmark_results.json"
    data = json.loads(bench_path.read_text(encoding="utf-8"))
    rows = data["benchmarks"]

    r2048 = [r for r in rows if r["rsa_bits"] == 2048]
    r3072 = [r for r in rows if r["rsa_bits"] == 3072]

    labels = [r["size_label"] for r in r2048]
    x = list(range(len(labels)))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 3.6), dpi=300)
    plt.rcParams["font.family"] = "DejaVu Sans"

    # Panel A: Latency (log scale)
    ax1.errorbar(
        x,
        [r["send_mean_ms"] for r in r2048],
        yerr=[r["send_std_ms"] for r in r2048],
        marker="o",
        linewidth=1.8,
        capsize=3,
        color="#1D4ED8",
        label="RSA-2048 Send",
    )
    ax1.errorbar(
        x,
        [r["recv_mean_ms"] for r in r2048],
        yerr=[r["recv_std_ms"] for r in r2048],
        marker="s",
        linestyle="--",
        linewidth=1.6,
        capsize=3,
        color="#60A5FA",
        label="RSA-2048 Receive",
    )
    ax1.errorbar(
        x,
        [r["send_mean_ms"] for r in r3072],
        yerr=[r["send_std_ms"] for r in r3072],
        marker="^",
        linewidth=1.8,
        capsize=3,
        color="#B91C1C",
        label="RSA-3072 Send",
    )
    ax1.errorbar(
        x,
        [r["recv_mean_ms"] for r in r3072],
        yerr=[r["recv_std_ms"] for r in r3072],
        marker="v",
        linestyle="--",
        linewidth=1.6,
        capsize=3,
        color="#F87171",
        label="RSA-3072 Receive",
    )
    ax1.set_yscale("log")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=8.5)
    ax1.set_xlabel("Payload Size", fontsize=9, fontweight="bold")
    ax1.set_ylabel("Processing Time (ms, log scale)", fontsize=9, fontweight="bold")
    ax1.set_title("(a) Mean Processing Latency (n = 10)", fontsize=9.5, fontweight="bold")
    ax1.grid(True, which="both", linestyle=":", alpha=0.5)
    ax1.legend(fontsize=7.5, loc="upper left", frameon=True)

    # Panel B: Effective Throughput (MB/s)
    ax2.plot(
        x,
        [r["send_throughput_mb_s"] for r in r2048],
        marker="o",
        linewidth=1.8,
        color="#1D4ED8",
        label="RSA-2048 Send",
    )
    ax2.plot(
        x,
        [r["recv_throughput_mb_s"] for r in r2048],
        marker="s",
        linestyle="--",
        linewidth=1.6,
        color="#60A5FA",
        label="RSA-2048 Receive",
    )
    ax2.plot(
        x,
        [r["send_throughput_mb_s"] for r in r3072],
        marker="^",
        linewidth=1.8,
        color="#B91C1C",
        label="RSA-3072 Send",
    )
    ax2.plot(
        x,
        [r["recv_throughput_mb_s"] for r in r3072],
        marker="v",
        linestyle="--",
        linewidth=1.6,
        color="#F87171",
        label="RSA-3072 Receive",
    )
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=8.5)
    ax2.set_xlabel("Payload Size", fontsize=9, fontweight="bold")
    ax2.set_ylabel("Throughput (MB/s)", fontsize=9, fontweight="bold")
    ax2.set_title("(b) Effective Throughput (AES-256-GCM + RSA)", fontsize=9.5, fontweight="bold")
    ax2.set_ylim(0, 210)
    ax2.grid(True, linestyle=":", alpha=0.5)
    ax2.legend(fontsize=7.5, loc="upper left", frameon=True)

    plt.tight_layout(pad=1.2)
    out_path = ROOT / "results" / "performance_chart.png"
    fig.savefig(out_path, dpi=300, facecolor="white")
    plt.close(fig)
    return out_path


def main() -> None:
    arch = generate_architecture_diagram()
    perf = generate_performance_chart()
    print(f"Generated architecture diagram : {arch}")
    print(f"Generated performance chart    : {perf}")


if __name__ == "__main__":
    main()
