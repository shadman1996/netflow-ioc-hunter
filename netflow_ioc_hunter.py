#!/usr/bin/env python3
"""Zero-dependency SOC threat-hunting analyzer for NetFlow/Zeek/firewall CSV logs."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import statistics
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class HuntAlert:
    rule_id: str
    severity: str
    tactic: str
    src_ip: str
    target: str
    evidence: str


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def parse_ts(val: str) -> dt.datetime:
    v = val.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(v)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


def load_iocs(path: Optional[Path]) -> Set[str]:
    if not path or not path.exists():
        return set()
    iocs: Set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.split("#", 1)[0].strip().lower()
        if s:
            iocs.add(s)
    return iocs


def analyze_csv(
    csv_path: Path,
    iocs: Optional[Set[str]] = None,
    port_scan_threshold: int = 10,
    beacon_min_hits: int = 4,
    beacon_max_cv: float = 0.25,
    dns_entropy_threshold: float = 3.8,
) -> List[HuntAlert]:
    iocs = iocs or set()
    alerts: List[HuntAlert] = []
    seen_ioc_keys: Set[Tuple[str, str]] = set()
    seen_dns_keys: Set[Tuple[str, str]] = set()

    pair_times: Dict[Tuple[str, str], List[dt.datetime]] = defaultdict(list)
    pair_ports: Dict[Tuple[str, str], Set[str]] = defaultdict(set)

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            src = (row.get("src_ip") or row.get("id.orig_h") or "").strip()
            dst = (row.get("dst_ip") or row.get("id.resp_h") or "").strip()
            dport = (row.get("dst_port") or row.get("id.resp_p") or "").strip()
            query = (row.get("query") or row.get("dns_query") or "").strip().lower()
            ts_raw = (row.get("timestamp") or row.get("ts") or "").strip()

            if src and dst and ts_raw:
                pair_times[(src, dst)].append(parse_ts(ts_raw))
            if src and dst and dport:
                pair_ports[(src, dst)].add(dport)

            # IOC matches (IP or domain)
            for indicator in (dst.lower(), query):
                if indicator and indicator in iocs and (src, indicator) not in seen_ioc_keys:
                    seen_ioc_keys.add((src, indicator))
                    alerts.append(
                        HuntAlert(
                            rule_id="NET-IOC-001",
                            severity="CRITICAL",
                            tactic="Command and Control",
                            src_ip=src,
                            target=indicator,
                            evidence=f"Observed traffic matching known IOC '{indicator}'.",
                        )
                    )

            # High-entropy DNS query label (potential DNS tunneling / exfiltration)
            if query:
                left_label = query.split(".", 1)[0]
                if len(left_label) >= 20:
                    ent = shannon_entropy(left_label)
                    if ent >= dns_entropy_threshold and (src, query) not in seen_dns_keys:
                        seen_dns_keys.add((src, query))
                        alerts.append(
                            HuntAlert(
                                rule_id="NET-DNS-001",
                                severity="HIGH",
                                tactic="Exfiltration",
                                src_ip=src,
                                target=query,
                                evidence=f"High-entropy DNS label (len={len(left_label)}, H={ent:.2f} bits/char).",
                            )
                        )

    # Port scan detection
    for (src, dst), ports in sorted(pair_ports.items()):
        if len(ports) >= port_scan_threshold:
            alerts.append(
                HuntAlert(
                    rule_id="NET-SCAN-001",
                    severity="HIGH",
                    tactic="Discovery",
                    src_ip=src,
                    target=dst,
                    evidence=f"Contacted {len(ports)} distinct destination ports.",
                )
            )

    # Beaconing interval detection (low coefficient of variation across inter-arrival deltas)
    for (src, dst), times in sorted(pair_times.items()):
        if len(times) < beacon_min_hits:
            continue
        times.sort()
        deltas = [(times[i] - times[i - 1]).total_seconds() for i in range(1, len(times))]
        deltas = [d for d in deltas if d > 0]
        if len(deltas) < beacon_min_hits - 1:
            continue
        mean_d = statistics.mean(deltas)
        if mean_d <= 0:
            continue
        cv = statistics.pstdev(deltas) / mean_d
        if cv <= beacon_max_cv:
            alerts.append(
                HuntAlert(
                    rule_id="NET-BCN-001",
                    severity="HIGH",
                    tactic="Command and Control",
                    src_ip=src,
                    target=dst,
                    evidence=f"Periodic callback pattern ({len(times)} hits, mean={mean_d:.1f}s, CV={cv:.2f}).",
                )
            )

    return alerts


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt NetFlow/Zeek/firewall CSV logs for beaconing, port scans, DNS entropy, and IOCs.")
    parser.add_argument("csv_log", type=Path, help="Input CSV log file.")
    parser.add_argument("--iocs", type=Path, help="Optional newline-delimited IOC file (IPs/domains).")
    parser.add_argument("--port-scan-threshold", type=int, default=10)
    parser.add_argument("--beacon-min-hits", type=int, default=4)
    parser.add_argument("--dns-entropy", type=float, default=3.8)
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    alerts = analyze_csv(
        args.csv_log,
        iocs=load_iocs(args.iocs),
        port_scan_threshold=args.port_scan_threshold,
        beacon_min_hits=args.beacon_min_hits,
        dns_entropy_threshold=args.dns_entropy,
    )
    if args.json:
        print(json.dumps({"alert_count": len(alerts), "alerts": [asdict(a) for a in alerts]}, indent=2))
    else:
        print(f"Alerts detected: {len(alerts)}")
        for a in alerts:
            print(f"  [{a.severity}] {a.rule_id} ({a.tactic}) {a.src_ip} -> {a.target}: {a.evidence}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
