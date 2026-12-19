# netflow-ioc-hunter

![CI](https://github.com/shadman1996/netflow-ioc-hunter/actions/workflows/ci.yml/badge.svg)

Zero-dependency **SOC threat-hunting** CLI that analyzes Zeek/NetFlow/firewall CSV logs for **C2 beaconing intervals**, **port scans**, **high-entropy DNS queries**, and **IOC matches** mapped to high-level **MITRE ATT&CK** tactics.

## Quickstart

```bash
python netflow_ioc_hunter.py samples/flows.csv --iocs samples/iocs.txt
python netflow_ioc_hunter.py samples/flows.csv --iocs samples/iocs.txt --json
```

## Run Tests

```bash
python -m unittest discover -v
```

## License

MIT
