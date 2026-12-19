# Firewall Rule Simulator

Apply ordered allow and deny rules to simulated inbound IPv4 or IPv6 traffic.

## Quick start

Use Python 3.12 or later. This project uses only the Python standard library. These examples use the Windows Python launcher. On Linux and macOS, replace `py` with `python3`.

```powershell
git clone https://github.com/yaswantpandey/firewall-rule-simulator.git
cd firewall-rule-simulator
py main.py --source 192.0.2.5 --protocol tcp --port 443
py main.py --source 192.0.2.6 --protocol tcp --port 443
```

The first packet matches the explicit deny rule. The second reaches the subnet allow rule. Unmatched traffic is denied. Edit a copy of [rules.json](rules.json) and pass `--rules FILE` to compare decisions.

## Working with the results

Rules have `source` in CIDR notation, `protocol` as `tcp`, `udp` or `*`, `port` as an integer or `*`, and `action` as `allow` or `deny`. The first match wins. No system firewall setting changes.

## Tests

Run the tests from the repository root.

```powershell
py -B -m unittest discover -v
```
