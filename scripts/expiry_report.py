"""Read-only reminder report from the last committed synthetic register.
Not a signature validator and never used to authorize a licence.
"""
import argparse
import datetime as dt
import json
from pathlib import Path

PRODUCTS = {1: "BusinessLite-DEMO", 2: "SecondProduct-DEMO"}

def render(rows, now):
    if not isinstance(rows, list):
        raise ValueError("Expected a register list")
    alerts = []
    seen = set()
    for row in rows:
        cid, pid, lid, rev = (row[k] for k in ("customerId", "productId", "licenseId", "revision"))
        if (type(cid) is not int or not 1 <= cid <= 1000000
                or type(pid) is not int or PRODUCTS.get(pid) != row.get("productCode")
                or row.get("customer") != f"Demo Customer {cid}"
                or not isinstance(lid, str) or not lid.isascii() or not lid.isdecimal()
                or not 0 < int(lid) <= 2**63 - 1 or str(int(lid)) != lid
                or lid in seen or type(rev) is not int or rev < 1):
            raise ValueError("Invalid or non-demo register row")
        seen.add(lid)
        status = row["status"]
        if status not in ("Active", "Due soon", "Expired", "Revoked"):
            raise ValueError("Unknown register status")
        expiry = dt.datetime.fromisoformat(row["expiresAtUtc"])
        if expiry.utcoffset() != dt.timedelta(0):
            raise ValueError("Expected UTC expiry")
        if status == "Revoked":
            continue
        remaining = expiry - now
        band = next((label for days, label in [(0, "Expired"), (1, "Within 1 day"), (7, "Within 7 days"), (15, "Within 15 days"), (30, "Within 30 days")] if remaining <= dt.timedelta(days=days)), None)
        if band:
            alerts.append((expiry, cid, pid, lid, rev, band))
    lines = ["# Synthetic licence renewal reminders", "", "DEMO ONLY. Informational snapshot; not licence validation.", "", f"Licences needing attention: {len(alerts)}", "", "| Customer ID | Product | Licence ID | Revision | Expiry UTC | Reminder |", "|---:|---|---|---:|---|---|"]
    for expiry, cid, pid, lid, rev, band in sorted(alerts):
        lines.append(f"| {cid} | {PRODUCTS[pid]} | {lid} | {rev} | {expiry.isoformat()} | {band} |")
    if not alerts:
        lines += ["", "No synthetic licences need renewal."]
    return "\n".join(lines) + "\n", len(alerts)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("register", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not args.register.exists():
        # A missing register with an existing ledger is an error, not an empty customer list.
        if (args.register.parent / "ledger").exists():
            raise ValueError("Missing register snapshot; refresh it before monitoring")
        rows = []
    else:
        rows = json.loads(args.register.read_text(encoding="utf-8"))
    report, _ = render(rows, dt.datetime.now(dt.timezone.utc))
    args.output.write_text(report, encoding="utf-8")

if __name__ == "__main__":
    main()
