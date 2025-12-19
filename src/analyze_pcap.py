import json
from pathlib import Path

import pandas as pd


INPUT_TSV = Path("output/packets.tsv")  # você gerou packets.tsv (tab-separated)
OUT_DIR = Path("output")
OUT_JSON = OUT_DIR / "report.json"
OUT_CSV = OUT_DIR / "report.csv"


def safe_int(x):
    try:
        return int(x)
    except Exception:
        return None


def main():
    if not INPUT_TSV.exists():
        raise FileNotFoundError(f"Missing {INPUT_TSV}. Generate it with tshark first.")

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # Read tshark TSV
    df = pd.read_csv(INPUT_TSV, sep="\t", dtype=str).fillna("")

    # Normalize types
    df["frame.time_epoch"] = pd.to_numeric(df["frame.time_epoch"], errors="coerce")
    df["frame.len"] = pd.to_numeric(df["frame.len"], errors="coerce").fillna(0).astype(int)

    # ports: prefer tcp src/dst; fallback to udp
    df["src_port"] = df["tcp.srcport"].where(df["tcp.srcport"] != "", df["udp.srcport"])
    df["dst_port"] = df["tcp.dstport"].where(df["tcp.dstport"] != "", df["udp.dstport"])
    df["src_port"] = pd.to_numeric(df["src_port"], errors="coerce")
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce")

    # Protocol label from ip.proto
    proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP"}
    df["proto"] = df["ip.proto"].map(proto_map).fillna("OTHER")

    total_packets = int(len(df))
    total_bytes = int(df["frame.len"].sum())

    # Time window + throughput per second
    df = df.dropna(subset=["frame.time_epoch"])
    if len(df) > 0:
        start = float(df["frame.time_epoch"].min())
        end = float(df["frame.time_epoch"].max())
        duration_s = max(0.001, end - start)

        df["second"] = (df["frame.time_epoch"].astype(int))
        throughput = (
            df.groupby("second")["frame.len"]
            .sum()
            .reset_index()
            .rename(columns={"frame.len": "bytes"})
        )
        throughput["kbps"] = (throughput["bytes"] * 8) / 1000.0
    else:
        start = end = 0.0
        duration_s = 0.0
        throughput = pd.DataFrame(columns=["second", "bytes", "kbps"])

    # Top talkers (bytes)
    top_src_bytes = (
        df.groupby("ip.src")["frame.len"].sum().sort_values(ascending=False).head(10)
    )
    top_dst_bytes = (
        df.groupby("ip.dst")["frame.len"].sum().sort_values(ascending=False).head(10)
    )

    # Top talkers (packets)
    top_src_pkts = df["ip.src"].value_counts().head(10)
    top_dst_pkts = df["ip.dst"].value_counts().head(10)

    # Protocol breakdown
    proto_breakdown = df["proto"].value_counts()

    # Top destination ports (most frequent)
    top_dst_ports = df["dst_port"].dropna().astype(int).value_counts().head(10)

    # Write a flat CSV report (summary rows)
    summary_rows = [
        {"metric": "total_packets", "value": total_packets},
        {"metric": "total_bytes", "value": total_bytes},
        {"metric": "duration_seconds", "value": round(duration_s, 3)},
        {"metric": "avg_throughput_kbps", "value": round((total_bytes * 8) / 1000.0 / max(duration_s, 0.001), 3)},
    ]
    pd.DataFrame(summary_rows).to_csv(OUT_CSV, index=False)

    # JSON report (for portfolio + later dashboard)
    report = {
        "input_file": str(INPUT_TSV),
        "time": {"start_epoch": start, "end_epoch": end, "duration_seconds": duration_s},
        "totals": {"packets": total_packets, "bytes": total_bytes},
        "avg_throughput_kbps": (total_bytes * 8) / 1000.0 / max(duration_s, 0.001),
        "protocols": proto_breakdown.to_dict(),
        "top_src_by_bytes": top_src_bytes.to_dict(),
        "top_dst_by_bytes": top_dst_bytes.to_dict(),
        "top_src_by_packets": top_src_pkts.to_dict(),
        "top_dst_by_packets": top_dst_pkts.to_dict(),
        "top_dst_ports": top_dst_ports.to_dict(),
        "throughput_per_second": throughput.to_dict(orient="records"),
    }

    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("Report generated:")
    print(f"- {OUT_JSON}")
    print(f"- {OUT_CSV}")
    print()
    print("Quick summary:")
    print(f"- packets: {total_packets}")
    print(f"- bytes: {total_bytes}")
    print(f"- duration (s): {duration_s:.3f}")
    print(f"- avg kbps: {report['avg_throughput_kbps']:.3f}")
    print(f"- protocols: {report['protocols']}")


if __name__ == "__main__":
    main()