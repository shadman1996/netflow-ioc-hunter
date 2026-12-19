import tempfile
import unittest
from pathlib import Path

from netflow_ioc_hunter import analyze_csv


class TestNetflowIOCHunter(unittest.TestCase):
    def test_detects_beacon_port_scan_dns_entropy_and_ioc(self) -> None:
        rows = [
            "timestamp,src_ip,dst_ip,dst_port,query",
            # Beaconing + IOC
            "2026-12-19T10:00:00Z,10.0.0.2,198.51.100.99,443,",
            "2026-12-19T10:01:00Z,10.0.0.2,198.51.100.99,443,",
            "2026-12-19T10:02:01Z,10.0.0.2,198.51.100.99,443,",
            "2026-12-19T10:03:00Z,10.0.0.2,198.51.100.99,443,",
            # High-entropy DNS
            "2026-12-19T10:04:00Z,10.0.0.3,8.8.8.8,53,a9f8k2m7q4z1x6p0w3v5n8b2c4.example.test",
        ]
        # Port scan (10 distinct ports)
        for p in range(20, 30):
            rows.append(f"2026-12-19T10:05:00Z,10.0.0.4,10.0.0.50,{p},")

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "flows.csv"
            csv_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
            alerts = analyze_csv(csv_path, iocs={"198.51.100.99"}, port_scan_threshold=10)

        ids = {a.rule_id for a in alerts}
        self.assertEqual(ids, {"NET-IOC-001", "NET-BCN-001", "NET-DNS-001", "NET-SCAN-001"})


if __name__ == "__main__":
    unittest.main()
