#!/usr/bin/env python3
"""Fail only on a High or Critical Go module CVE that already has a fix.

Everything else in the Grype report is printed. Unfixed findings in the
pinned base image stay in the report; changing the base digest is a
separate decision, not a green build.
"""

import json
import sys

def main() -> None:
    path = sys.argv[1] if len(sys.argv) > 1 else "dist/grype.json"
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    matches = doc.get("matches") or []
    upgradeable = []
    recorded = []
    for m in matches:
        vuln = m.get("vulnerability") or {}
        sev = vuln.get("severity") or ""
        if sev not in ("High", "Critical"):
            continue
        art = m.get("artifact") or {}
        fix = vuln.get("fix") or {}
        versions = fix.get("versions") or []
        state = fix.get("state") or ""
        line = f"{sev}\t{vuln.get('id')}\t{art.get('type')}\t{art.get('name')}@{art.get('version')}\tfix={state or 'unknown'}"
        if art.get("type") == "go-module" and state == "fixed" and versions:
            upgradeable.append(line + " -> " + ", ".join(versions))
        else:
            recorded.append(line)
    print(f"high/critical recorded (not failed): {len(recorded)}")
    for line in recorded:
        print(line)
    if upgradeable:
        print(f"high/critical in a Go module with a fixed release: {len(upgradeable)}", file=sys.stderr)
        for line in upgradeable:
            print(line, file=sys.stderr)
        sys.exit(1)
    print("no upgradeable Go-module High or Critical")

if __name__ == "__main__":
    main()
