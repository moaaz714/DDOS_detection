"""
baseline.py
===========

Part 1: Baseline & Monitoring — Production Grade.

Establishes a statistical baseline of normal (BENIGN) network traffic for
the detector in `detection.py` to compare against. Corrected and optimized:

  • Real Shannon entropy is computed at Stage 1 (source-IP and destination-port
    entropy) — the detector references these directly instead of falling back
    to concentration-ratio proxies.
  • Robust timestamp parsing handles CICIDS native format, ISO 8601, and
    Unix epochs of any unit (s/ms/us).
  • Vectorized aggregation with pre-computed protocol indicator columns.
  • Baseline JSON contains a schema_version, creation timestamp, the original
    config, and a degeneracy report (features with std=0 are flagged so the
    detector can warn at load time).

Modes:
  csv   : analyze a CICIDS-format CSV → produce baseline_metrics.json + windows
  sniff : live capture via Scapy → write flow CSV → build baseline from capture

Usage
-----
  python baseline.py csv --csv data/benign.csv
  sudo python baseline.py sniff --iface eth0 --duration 60
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import os
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

# Scapy is optional (only needed for sniff mode)
try:
    from scapy.all import IP, TCP, UDP, sniff as scapy_sniff, conf as scapy_conf  # type: ignore
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


# ════════════════════════════════════════════════════════════════════════════
# LOGGING & CONFIG
# ════════════════════════════════════════════════════════════════════════════

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)-7s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("baseline")


@dataclass(frozen=True)
class BaselineConfig:
    window_size:   str = "1min"
    rolling_size:  str = "1min"
    rolling_step:  str = "30s"
    flow_timeout:  int = 120  # seconds before idle flow is flushed in sniff
    sniff_flush_threshold: int = 500


CFG = BaselineConfig()


REQUIRED_COLUMNS: Tuple[str, ...] = (
    "Flow ID", "Source IP", "Source Port", "Destination IP",
    "Destination Port", "Protocol", "Timestamp", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s", "Packet Length Mean",
    "SYN Flag Count", "ACK Flag Count", "FIN Flag Count",
    "RST Flag Count", "PSH Flag Count", "URG Flag Count", "Label",
)


# Features the detector consumes from baseline_metrics.json. We compute mean,
# std, median, p95, p99, min, max for each.
BASELINE_FEATURES: Tuple[str, ...] = (
    # Counts
    "flow_count", "tcp_flow_count", "udp_flow_count", "icmp_flow_count",
    # Rate features
    "avg_flow_bytes_per_sec", "max_flow_bytes_per_sec", "total_flow_bytes_per_sec",
    "avg_flow_packets_per_sec", "max_flow_packets_per_sec", "total_flow_packets_per_sec",
    # Volumes
    "total_fwd_packets", "total_bwd_packets",
    "total_fwd_bytes", "total_bwd_bytes",
    "avg_packet_length", "avg_flow_duration",
    # Flags
    "total_syn_flags", "total_ack_flags", "total_fin_flags",
    "total_rst_flags", "total_psh_flags", "total_urg_flags",
    # Cardinalities
    "unique_source_ips", "unique_destination_ips", "unique_destination_ports",
    # Concentration ratios (used directly + as entropy proxy fallback)
    "top_source_ip_ratio", "top_destination_ip_ratio", "top_destination_port_ratio",
    # Protocol ratios
    "udp_ratio", "tcp_ratio", "icmp_ratio",
    # Entropy and inverse-entropy signals (NEW — detector requires these)
    "proto_entropy", "proto_entropy_inverse",
    "source_ip_entropy", "destination_port_entropy",
    "ip_entropy_inverse", "port_entropy_inverse",
    # Asymmetry
    "fwd_bwd_asymmetry",
)


SNIFFER_COLUMNS: Tuple[str, ...] = (
    "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port",
    "Protocol", "Timestamp", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s", "Packet Length Mean",
    "SYN Flag Count", "ACK Flag Count", "FIN Flag Count",
    "RST Flag Count", "PSH Flag Count", "URG Flag Count",
    "Label",
)


# ════════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ════════════════════════════════════════════════════════════════════════════

def parse_timestamp_series(series: pd.Series) -> pd.Series:
    """Robust timestamp parser — see detection.py for full rationale.

    Duplicated here so baseline.py has no import dependency on detection.py
    (Docker compose may install them in separate containers).
    """
    if pd.api.types.is_datetime64_any_dtype(series):
        return series

    parsed = pd.to_datetime(series, format="%d/%m/%Y %I:%M:%S %p", errors="coerce")

    missing = parsed.isna()
    if missing.any():
        retry = pd.to_datetime(series[missing], errors="coerce", dayfirst=True)
        parsed.loc[missing] = retry

    missing = parsed.isna()
    if missing.any():
        numeric = pd.to_numeric(series[missing], errors="coerce")
        valid = numeric.dropna()
        if not valid.empty:
            median = float(valid.median())
            unit = "us" if median > 1e14 else ("ms" if median > 1e11 else "s")
            retry = pd.to_datetime(numeric, unit=unit, errors="coerce")
            parsed.loc[missing] = retry

    n_failed = int(parsed.isna().sum())
    if n_failed > 0:
        log.warning("Failed to parse %d/%d timestamps", n_failed, len(series))
    return parsed


def shannon_entropy(counts: np.ndarray) -> float:
    """Shannon entropy H = -Σ p_i log2(p_i)."""
    if counts.size == 0:
        return 0.0
    total = counts.sum()
    if total <= 0:
        return 0.0
    p = counts / total
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def safe_div(num: pd.Series, denom: pd.Series, default: float = 0.0) -> pd.Series:
    """Vectorized safe division."""
    with np.errstate(divide="ignore", invalid="ignore"):
        out = num / denom
    return out.replace([np.inf, -np.inf], np.nan).fillna(default)


# ════════════════════════════════════════════════════════════════════════════
# LIVE SNIFFER
# ════════════════════════════════════════════════════════════════════════════

class FlowRecord:
    """Per-flow packet accumulator (sniff mode)."""

    __slots__ = (
        "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
        "first_ts", "last_ts", "start_dt",
        "fwd_lengths", "bwd_lengths",
        "syn", "ack", "fin", "rst", "psh", "urg",
    )

    def __init__(self, flow_id: str, src_ip: str, src_port: int,
                 dst_ip: str, dst_port: int, proto: int, first_ts: float):
        self.flow_id  = flow_id
        self.src_ip   = src_ip
        self.src_port = src_port
        self.dst_ip   = dst_ip
        self.dst_port = dst_port
        self.protocol = proto
        self.first_ts = first_ts
        self.last_ts  = first_ts
        self.start_dt = datetime.fromtimestamp(first_ts)
        self.fwd_lengths: List[int] = []
        self.bwd_lengths: List[int] = []
        self.syn = self.ack = self.fin = 0
        self.rst = self.psh = self.urg = 0

    def add_packet(self, pkt_len: int, is_forward: bool, flags: int, ts: float) -> None:
        self.last_ts = ts
        if is_forward:
            self.fwd_lengths.append(pkt_len)
        else:
            self.bwd_lengths.append(pkt_len)
        if flags & 0x02: self.syn += 1
        if flags & 0x10: self.ack += 1
        if flags & 0x01: self.fin += 1
        if flags & 0x04: self.rst += 1
        if flags & 0x08: self.psh += 1
        if flags & 0x20: self.urg += 1

    def to_row(self, label: str = "LIVE") -> Dict[str, Any]:
        dur_us = (self.last_ts - self.first_ts) * 1_000_000
        dur_s  = max(dur_us / 1_000_000, 1e-9)
        all_len = self.fwd_lengths + self.bwd_lengths
        total_b = sum(all_len)
        total_p = len(all_len)
        return {
            "Flow ID": self.flow_id, "Source IP": self.src_ip,
            "Source Port": self.src_port, "Destination IP": self.dst_ip,
            "Destination Port": self.dst_port, "Protocol": self.protocol,
            "Timestamp": self.start_dt.strftime("%d/%m/%Y %I:%M:%S %p"),
            "Flow Duration": dur_us,
            "Total Fwd Packets": len(self.fwd_lengths),
            "Total Backward Packets": len(self.bwd_lengths),
            "Total Length of Fwd Packets": sum(self.fwd_lengths),
            "Total Length of Bwd Packets": sum(self.bwd_lengths),
            "Flow Bytes/s": total_b / dur_s,
            "Flow Packets/s": total_p / dur_s,
            "Packet Length Mean": float(np.mean(all_len)) if all_len else 0.0,
            "SYN Flag Count": self.syn, "ACK Flag Count": self.ack,
            "FIN Flag Count": self.fin, "RST Flag Count": self.rst,
            "PSH Flag Count": self.psh, "URG Flag Count": self.urg,
            "Label": label,
        }


def run_sniffer(
    iface: Optional[str], duration: float, out_csv: str,
    baseline_path: Optional[str], bpf_filter: str = "ip",
    output_dir: str = "baseline_outputs",
) -> None:
    if not SCAPY_AVAILABLE:
        log.error("Scapy is not installed. Run: pip install scapy")
        sys.exit(1)

    active_flows: Dict[Tuple[Any, ...], FlowRecord] = {}
    completed_rows: List[Dict[str, Any]] = []
    stop_flag = [False]
    start_time = time.time()

    baseline_for_live: Dict[str, Any] = {}
    if baseline_path and os.path.isfile(baseline_path):
        with open(baseline_path) as f:
            baseline_for_live = json.load(f)
        log.info("Loaded baseline for live z-score warnings: %s", baseline_path)

    def _flow_key(si: str, sp: int, di: str, dp: int, pr: int) -> Tuple[Any, ...]:
        a, b = (si, sp), (di, dp)
        return (*(a if a <= b else b), *(b if a <= b else a), pr)

    def _flush_csv(rows: List[Dict[str, Any]]) -> None:
        if not rows:
            return
        exists = os.path.isfile(out_csv)
        with open(out_csv, "a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(SNIFFER_COLUMNS))
            if not exists:
                w.writeheader()
            w.writerows(rows)
        log.info("Flushed %d flows → %s", len(rows), out_csv)

    def _live_anomaly_check(rows: List[Dict[str, Any]]) -> None:
        if not baseline_for_live:
            return
        metrics = baseline_for_live.get("metrics", {})
        bw = [r["Flow Bytes/s"] for r in rows if r["Flow Bytes/s"] >= 0]
        if not bw:
            return
        avg_bw = float(np.mean(bw))
        stat = metrics.get("avg_flow_bytes_per_sec")
        if stat and stat["std"] > 0:
            z = (avg_bw - stat["mean"]) / stat["std"]
            if z > 3:
                log.warning("LIVE ANOMALY: avg Flow Bytes/s=%.0f  z=%.1f", avg_bw, z)

    def pkt_cb(pkt: Any) -> None:
        if stop_flag[0] or not pkt.haslayer(IP):
            return
        ts = float(pkt.time)
        if duration > 0 and (ts - start_time) >= duration:
            stop_flag[0] = True
            return

        ip = pkt[IP]
        proto = ip.proto
        pkt_len = len(pkt)
        flags = 0
        sp = dp = 0
        if pkt.haslayer(TCP):
            sp, dp = int(pkt[TCP].sport), int(pkt[TCP].dport)
            flags  = int(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            sp, dp = int(pkt[UDP].sport), int(pkt[UDP].dport)

        key = _flow_key(ip.src, sp, ip.dst, dp, proto)
        forward = (ip.src, sp) == (key[0], key[1])

        # Flush idle flows
        now = ts
        for k in [k for k, f in active_flows.items() if now - f.last_ts > CFG.flow_timeout]:
            completed_rows.append(active_flows.pop(k).to_row())

        if key not in active_flows:
            fid = f"{key[0]}:{key[1]}-{key[2]}:{key[3]}-{key[4]}"
            active_flows[key] = FlowRecord(fid, key[0], key[1], key[2], key[3], key[4], ts)
        active_flows[key].add_packet(pkt_len, forward, flags, ts)

        if len(completed_rows) >= CFG.sniff_flush_threshold:
            _live_anomaly_check(completed_rows)
            _flush_csv(completed_rows)
            completed_rows.clear()

    def _shutdown(*_args: Any) -> None:
        log.info("Stopping sniffer ...")
        stop_flag[0] = True

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    if os.path.isfile(out_csv):
        os.remove(out_csv)

    iface_str = iface or scapy_conf.iface
    log.info("Interface: %s | Duration: %s | Filter: %s | Output: %s",
              iface_str, f"{duration}s" if duration > 0 else "∞",
              bpf_filter, out_csv)

    try:
        scapy_sniff(iface=iface, filter=bpf_filter, prn=pkt_cb,
                    store=False, stop_filter=lambda _: stop_flag[0])
    finally:
        for flow in active_flows.values():
            completed_rows.append(flow.to_row())
        active_flows.clear()
        _flush_csv(completed_rows)
        log.info("Capture saved → %s", out_csv)

    log.info("Running baseline pipeline on captured traffic...")
    run_csv_pipeline(out_csv, output_dir=output_dir)


# ════════════════════════════════════════════════════════════════════════════
# CSV PIPELINE
# ════════════════════════════════════════════════════════════════════════════

def load_dataset(csv_path: str) -> pd.DataFrame:
    log.info("Loading dataset: %s", csv_path)
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"CSV not found: {csv_path}")

    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()

    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    log.info("Rows: %d  Columns: %d", len(df), len(df.columns))
    return df


def clean_dataset(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Cleaning dataset...")
    df = df.copy()

    df["Label"] = df["Label"].astype(str).str.strip()
    df["Timestamp"] = parse_timestamp_series(df["Timestamp"])

    num_cols = (
        "Source Port", "Destination Port", "Protocol", "Flow Duration",
        "Total Fwd Packets", "Total Backward Packets",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets",
        "Flow Bytes/s", "Flow Packets/s", "Packet Length Mean",
        "SYN Flag Count", "ACK Flag Count", "FIN Flag Count",
        "RST Flag Count", "PSH Flag Count", "URG Flag Count",
    )
    for col in num_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=["Timestamp", "Label"])

    # Clip physically-impossible negatives (CICIDS has these from division edge cases)
    for col in ("Flow Bytes/s", "Flow Packets/s", "Flow Duration",
                "Total Fwd Packets", "Total Backward Packets"):
        df[col] = df[col].clip(lower=0)

    for col in num_cols:
        df[col] = df[col].fillna(0)

    log.info("Rows after cleaning: %d", len(df))
    log.info("Label distribution:")
    for lbl, cnt in df["Label"].value_counts().items():
        log.info("  %-30s %d", lbl, cnt)
    return df


def add_tumbling_window(df: pd.DataFrame, size: str = CFG.window_size) -> pd.DataFrame:
    df = df.copy()
    df["time_window"] = df["Timestamp"].dt.floor(size)
    return df


def _aggregate_windows(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate flow rows into per-time-window statistics.

    Vectorized with pre-computed protocol indicator columns. Entropy is
    computed per-window using groupby+size+apply — the only loop is internal
    to groupby and runs at C speed.
    """
    if df.empty:
        return pd.DataFrame()

    df = df.copy()

    # Pre-compute protocol indicators (vectorized)
    proto = df["Protocol"].fillna(0).astype(int)
    df["is_tcp"]  = (proto == 6).astype(np.int32)
    df["is_udp"]  = (proto == 17).astype(np.int32)
    df["is_icmp"] = (proto == 1).astype(np.int32)

    # ─── Standard numeric aggregations ─────────────────────────────────────
    base = df.groupby("time_window").agg(
        flow_count=("Flow ID", "count"),
        tcp_flow_count=("is_tcp", "sum"),
        udp_flow_count=("is_udp", "sum"),
        icmp_flow_count=("is_icmp", "sum"),

        avg_flow_bytes_per_sec=("Flow Bytes/s", "mean"),
        max_flow_bytes_per_sec=("Flow Bytes/s", "max"),
        total_flow_bytes_per_sec=("Flow Bytes/s", "sum"),

        avg_flow_packets_per_sec=("Flow Packets/s", "mean"),
        max_flow_packets_per_sec=("Flow Packets/s", "max"),
        total_flow_packets_per_sec=("Flow Packets/s", "sum"),

        total_fwd_packets=("Total Fwd Packets", "sum"),
        total_bwd_packets=("Total Backward Packets", "sum"),
        total_fwd_bytes=("Total Length of Fwd Packets", "sum"),
        total_bwd_bytes=("Total Length of Bwd Packets", "sum"),

        avg_packet_length=("Packet Length Mean", "mean"),
        avg_flow_duration=("Flow Duration", "mean"),

        total_syn_flags=("SYN Flag Count", "sum"),
        total_ack_flags=("ACK Flag Count", "sum"),
        total_fin_flags=("FIN Flag Count", "sum"),
        total_rst_flags=("RST Flag Count", "sum"),
        total_psh_flags=("PSH Flag Count", "sum"),
        total_urg_flags=("URG Flag Count", "sum"),

        unique_source_ips=("Source IP", "nunique"),
        unique_destination_ips=("Destination IP", "nunique"),
        unique_destination_ports=("Destination Port", "nunique"),
    ).reset_index()

    # ─── IP and port concentration + entropy (one groupby per dimension) ───
    # Source IP
    src_g = df.groupby(["time_window", "Source IP"]).size()
    src_top = src_g.groupby(level=0).agg(["max", "sum", "idxmax"])
    src_top["top_source_ip_ratio"] = src_top["max"] / src_top["sum"]
    src_top["top_source_ip"] = src_top["idxmax"].apply(lambda x: x[1] if isinstance(x, tuple) else "")
    src_entropy = src_g.groupby(level=0).apply(
        lambda s: shannon_entropy(s.to_numpy(dtype=float))
    ).rename("source_ip_entropy")

    # Destination IP
    dst_g = df.groupby(["time_window", "Destination IP"]).size()
    dst_top = dst_g.groupby(level=0).agg(["max", "sum", "idxmax"])
    dst_top["top_destination_ip_ratio"] = dst_top["max"] / dst_top["sum"]
    dst_top["top_destination_ip"] = dst_top["idxmax"].apply(lambda x: x[1] if isinstance(x, tuple) else "")

    # Destination port
    port_g = df.groupby(["time_window", "Destination Port"]).size()
    port_top = port_g.groupby(level=0).agg(["max", "sum", "idxmax"])
    port_top["top_destination_port_ratio"] = port_top["max"] / port_top["sum"]
    port_top["top_destination_port"] = port_top["idxmax"].apply(lambda x: x[1] if isinstance(x, tuple) else 0)
    port_entropy = port_g.groupby(level=0).apply(
        lambda s: shannon_entropy(s.to_numpy(dtype=float))
    ).rename("destination_port_entropy")

    # ─── Merge everything ─────────────────────────────────────────────────
    out = base.set_index("time_window")
    out["top_source_ip_ratio"]        = src_top["top_source_ip_ratio"]
    out["top_source_ip"]              = src_top["top_source_ip"]
    out["source_ip_entropy"]          = src_entropy
    out["top_destination_ip_ratio"]   = dst_top["top_destination_ip_ratio"]
    out["top_destination_ip"]         = dst_top["top_destination_ip"]
    out["top_destination_port_ratio"] = port_top["top_destination_port_ratio"]
    out["top_destination_port"]       = port_top["top_destination_port"]
    out["destination_port_entropy"]   = port_entropy

    out = out.reset_index()

    # ─── Derived features (vectorized) ─────────────────────────────────────
    total_flows = out["flow_count"].replace(0, np.nan)
    out["udp_ratio"]  = safe_div(out["udp_flow_count"],  total_flows)
    out["tcp_ratio"]  = safe_div(out["tcp_flow_count"],  total_flows)
    out["icmp_ratio"] = safe_div(out["icmp_flow_count"], total_flows)

    # Protocol entropy (vectorized over 3 columns)
    proto_counts = out[["tcp_flow_count", "udp_flow_count", "icmp_flow_count"]].to_numpy(dtype=float)
    totals = proto_counts.sum(axis=1, keepdims=True)
    totals[totals == 0] = 1.0
    probs = proto_counts / totals
    with np.errstate(divide="ignore", invalid="ignore"):
        log_probs = np.where(probs > 0, np.log2(probs), 0.0)
    out["proto_entropy"] = -(probs * log_probs).sum(axis=1)
    out["proto_entropy_inverse"] = (math.log2(3) - out["proto_entropy"]).clip(lower=0)

    # IP / port entropy inverse (against per-window max entropy)
    max_ip_ent = np.log2(out["unique_source_ips"].clip(lower=2))
    out["ip_entropy_inverse"] = (max_ip_ent - out["source_ip_entropy"]).clip(lower=0)

    max_port_ent = np.log2(out["unique_destination_ports"].clip(lower=2))
    out["port_entropy_inverse"] = (max_port_ent - out["destination_port_entropy"]).clip(lower=0)

    # Forward/backward asymmetry (bounded in [0,1])
    total_pkts = (out["total_fwd_packets"] + out["total_bwd_packets"]).replace(0, np.nan)
    out["fwd_bwd_asymmetry"] = safe_div(
        (out["total_fwd_packets"] - out["total_bwd_packets"]).abs(),
        total_pkts,
    )

    return out


def build_rolling_windows(
    df: pd.DataFrame,
    window: str = CFG.rolling_size,
    step: str = CFG.rolling_step,
) -> pd.DataFrame:
    """Rolling/sliding window aggregation.

    Performance note: we don't slice with overlapping selections (which would
    duplicate data 2×). Instead we generate window boundaries, mark each flow's
    membership in each window via merge-asof-like logic, and aggregate.

    For this project's data sizes, the simple loop over window starts is
    adequate; for huge datasets the right approach is to use pandas' new
    `rolling(window, step)` API (1.5+) directly.
    """
    if df.empty:
        return pd.DataFrame()

    log.info("Building rolling windows (width=%s, step=%s)", window, step)
    df_idx = df.set_index("Timestamp").sort_index()
    w_td = pd.Timedelta(window)
    s_td = pd.Timedelta(step)

    t_start = df_idx.index.min().floor(step)
    t_end = df_idx.index.max()

    results: List[pd.DataFrame] = []
    current = t_start
    while current <= t_end:
        sl = df_idx[current : current + w_td - pd.Timedelta("1s")]
        if not sl.empty:
            sl = sl.reset_index().copy()
            sl["time_window"] = current
            results.append(sl)
        current += s_td

    if not results:
        return pd.DataFrame()

    combined = pd.concat(results, ignore_index=True)
    rolled = _aggregate_windows(combined)
    log.info("Rolling windows produced: %d", len(rolled))
    return rolled


def build_baseline(benign_windows: pd.DataFrame) -> dict:
    """Compute mean, std, median, p95, p99, min, max for each baseline feature."""
    log.info("Building baseline from BENIGN windows...")

    baseline: Dict[str, Any] = {
        "baseline_version":    datetime.now().strftime("baseline-%Y%m%d-%H%M%S"),
        "schema_version":      "baseline-metrics-v2",
        "created_at":          datetime.now().isoformat(),
        "model_type":          "statistical_baseline",
        "window_size":         CFG.window_size,
        "rolling_window_size": CFG.rolling_size,
        "rolling_step":        CFG.rolling_step,
        "n_benign_windows":    int(len(benign_windows)),
        "description": (
            "Baseline built from BENIGN-only traffic windows. Stores mean, "
            "std, median, p95, p99, min, max per feature. Includes entropy "
            "and inverse-entropy features for the hybrid detector."
        ),
        "metrics": {},
    }

    for feat in BASELINE_FEATURES:
        if feat not in benign_windows.columns:
            log.debug("Baseline feature missing from windows: %s", feat)
            continue
        vals = (
            pd.to_numeric(benign_windows[feat], errors="coerce")
              .replace([np.inf, -np.inf], np.nan)
              .dropna()
        )
        if vals.empty:
            continue
        baseline["metrics"][feat] = {
            "mean":   float(vals.mean()),
            "std":    float(vals.std(ddof=0)),
            "median": float(vals.median()),
            "p95":    float(vals.quantile(0.95)),
            "p99":    float(vals.quantile(0.99)),
            "min":    float(vals.min()),
            "max":    float(vals.max()),
        }

    # Quality report — flag degenerate features for the detector
    metrics = baseline["metrics"]
    degenerate = [k for k, v in metrics.items()
                  if v["std"] == 0 and v["p99"] == 0]
    baseline["quality_report"] = {
        "n_features":  len(metrics),
        "n_degenerate": len(degenerate),
        "degenerate_features": degenerate,
    }

    log.info("Baseline features stored: %d (degenerate: %d)",
              len(metrics), len(degenerate))
    if degenerate:
        log.warning("Degenerate features (std=0, p99=0): %s", degenerate[:5])
    return baseline


def print_baseline_summary(baseline: dict) -> None:
    highlight = (
        "flow_count", "avg_flow_packets_per_sec", "avg_flow_bytes_per_sec",
        "total_syn_flags", "unique_source_ips", "unique_destination_ports",
        "top_source_ip_ratio", "top_destination_port_ratio",
        "source_ip_entropy", "destination_port_entropy",
        "ip_entropy_inverse", "port_entropy_inverse",
    )
    print("\n" + "═" * 65)
    print("  BASELINE SUMMARY  (BENIGN windows only)")
    print("═" * 65)
    for feat in highlight:
        s = baseline["metrics"].get(feat)
        if not s:
            continue
        print(f"\n  {feat}")
        print(f"    mean   = {s['mean']:.4f}")
        print(f"    std    = {s['std']:.4f}")
        print(f"    median = {s['median']:.4f}")
        print(f"    p95    = {s['p95']:.4f}")
        print(f"    p99    = {s['p99']:.4f}")
    print("═" * 65)


def save_outputs(
    baseline: dict,
    all_windows: pd.DataFrame,
    benign_windows: pd.DataFrame,
    rolling_all: pd.DataFrame,
    rolling_benign: pd.DataFrame,
    output_dir: str,
) -> None:
    log.info("Saving outputs → %s/", output_dir)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    files: Dict[str, Any] = {
        "baseline_metrics.json":       baseline,
        "all_monitoring_windows.csv":  all_windows,
        "benign_baseline_windows.csv": benign_windows,
        "rolling_windows_all.csv":     rolling_all,
        "rolling_windows_benign.csv":  rolling_benign,
    }
    for name, data in files.items():
        path = out / name
        if isinstance(data, dict):
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4, default=str)
            log.info("  ✓ %s", path)
        elif isinstance(data, pd.DataFrame) and not data.empty:
            data.to_csv(path, index=False)
            log.info("  ✓ %s", path)


def run_csv_pipeline(csv_path: str, output_dir: str = "baseline_outputs") -> dict:
    print("\n" + "═" * 65)
    print("  PART 1 — BASELINE & MONITORING PIPELINE")
    print("═" * 65)

    df = load_dataset(csv_path)
    df = clean_dataset(df)

    log.info("Creating %s tumbling windows...", CFG.window_size)
    df = add_tumbling_window(df)
    log.info("First timestamp: %s", df["Timestamp"].min())
    log.info("Last timestamp:  %s", df["Timestamp"].max())
    log.info("Unique windows:  %d", df["time_window"].nunique())

    all_windows = _aggregate_windows(df)
    log.info("Tumbling windows (all): %d", len(all_windows))

    benign_df = df[df["Label"] == "BENIGN"].copy()
    benign_windows = _aggregate_windows(benign_df)
    log.info("Tumbling windows (BENIGN): %d", len(benign_windows))

    rolling_all    = build_rolling_windows(df)
    rolling_benign = build_rolling_windows(benign_df)

    baseline = build_baseline(benign_windows)
    print_baseline_summary(baseline)

    save_outputs(baseline, all_windows, benign_windows,
                 rolling_all, rolling_benign, output_dir)
    print("\n✅  Part 1 complete.\n")
    return baseline


# ════════════════════════════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Part 1 — Baseline & Monitoring (production grade)"
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    p_csv = sub.add_parser("csv", help="Analyse a CICIDS-format CSV dataset")
    p_csv.add_argument("--csv",    required=True)
    p_csv.add_argument("--output", default="baseline_outputs")

    p_sniff = sub.add_parser("sniff", help="Live packet capture via Scapy")
    p_sniff.add_argument("--iface",    default=None)
    p_sniff.add_argument("--duration", type=float, default=0)
    p_sniff.add_argument("--out",      default="live_capture.csv")
    p_sniff.add_argument("--baseline", default=None,
                          help="Pre-existing baseline_metrics.json for live anomaly hints")
    p_sniff.add_argument("--filter",   default="ip")
    p_sniff.add_argument("--output",   default="baseline_outputs")

    args = parser.parse_args()

    if args.mode == "csv":
        run_csv_pipeline(args.csv, args.output)
    elif args.mode == "sniff":
        run_sniffer(
            iface=args.iface, duration=args.duration, out_csv=args.out,
            baseline_path=args.baseline, bpf_filter=args.filter,
            output_dir=args.output,
        )


if __name__ == "__main__":
    main()