"""Apply ordered rules to a simulated inbound packet. Default action is deny."""
import argparse
import ipaddress
import json
from pathlib import Path


def decide(rules, source, protocol, port):
    ip = ipaddress.ip_address(source)
    if protocol not in ("tcp", "udp") or not 1 <= port <= 65535:
        raise ValueError("Expected tcp/udp and a port from 1 to 65535.")
    if not isinstance(rules, list):
        raise ValueError("Provide a JSON array of rules.")
    result = None
    for index, rule in enumerate(rules, 1):
        if not isinstance(rule, dict) or set(rule) != {"source", "protocol", "port", "action"}:
            raise ValueError(f"Invalid fields on rule {index}.")
        if not isinstance(rule["source"], str):
            raise ValueError(f"Expected a CIDR string on rule {index}.")
        net = ipaddress.ip_network(rule["source"])
        service = rule["port"]
        if (rule["action"] not in ("allow", "deny") or rule["protocol"] not in ("tcp", "udp", "*")
                or service != "*" and (type(service) is not int or not 1 <= service <= 65535)):
            raise ValueError(f"Invalid value on rule {index}.")
        if result is None and ip in net and rule["protocol"] in ("*", protocol) and service in ("*", port):
            result = dict(action=rule["action"], rule=index)
    return result or dict(action="deny", rule="default")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, default=Path(__file__).with_name("rules.json"))
    parser.add_argument("--source", default="192.0.2.12")
    parser.add_argument("--protocol", default="tcp", choices=["tcp", "udp"])
    parser.add_argument("--port", default=443, type=int)
    args = parser.parse_args()
    rules = json.loads(args.rules.read_text(encoding="utf-8-sig"))
    print(json.dumps(decide(rules, args.source, args.protocol, args.port)))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(f"Error: {error}") from None
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Cancelled.") from None
