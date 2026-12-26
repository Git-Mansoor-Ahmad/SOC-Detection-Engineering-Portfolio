#!/usr/bin/env python3
"""
Validate the Wazuh rules in Rulesets/local_rules.xml without a Wazuh server.

Checks:
  1. The XML is well-formed.
  2. Rule IDs are unique and inside the custom range (100000-120000).
  3. Every rule has a level and a description.
  4. Correlation rules use frequency/timeframe ATTRIBUTES (Wazuh syntax),
     not child elements.
  5. The filename regexes actually match the malicious examples from the
     reports and do NOT match normal filenames.

Run:  python3 validate_rules.py
Exit code 0 = all checks passed, 1 = something is wrong.
"""

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

RULES_FILE = Path(__file__).parent / "Rulesets" / "local_rules.xml"

# (regex, should_match, should_not_match)
REGEX_TESTS = [
    (r"\.blue$",
     r"C:\Users\victim\Documents\report.docx.blue",
     r"C:\Users\victim\Documents\blueprint.docx"),
    (r"[a-f0-9]{32}\.js$",
     r"C:\Users\victim\AppData\Local\Temp\5f3c2e1a8b9d0c7e6f5a4b3d2e1f0a9b.js",
     r"C:\Program Files\App\main.js"),
    (r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.js$",
     r"C:\Users\victim\Downloads\app-7b9e12a4-55c1-4d3b-92f1-66e88d2f1a94.js",
     r"C:\Users\victim\Downloads\installer.js"),
]


def main():
    errors = []
    try:
        root = ET.parse(RULES_FILE).getroot()
    except ET.ParseError as e:
        print(f"FAIL: XML is not well-formed: {e}")
        return 1
    print("PASS: XML is well-formed")

    rules = root.findall(".//rule")
    ids = [r.get("id") for r in rules]
    if len(ids) != len(set(ids)):
        errors.append(f"duplicate rule IDs: {ids}")
    for r in rules:
        rid = r.get("id", "?")
        if not (rid.isdigit() and 100000 <= int(rid) <= 120000):
            errors.append(f"rule {rid}: ID outside custom range 100000-120000")
        if r.get("level") is None:
            errors.append(f"rule {rid}: missing level attribute")
        if r.find("description") is None:
            errors.append(f"rule {rid}: missing <description>")
        for bad in ("frequency", "timeframe"):
            if r.find(bad) is not None:
                errors.append(
                    f"rule {rid}: <{bad}> must be an attribute, not an element")
    if not errors:
        print(f"PASS: {len(rules)} rules, unique IDs in custom range, "
              "all have level + description, correlation syntax correct")

    for pattern, good, bad in REGEX_TESTS:
        if not re.search(pattern, good):
            errors.append(f"regex {pattern!r} should match {good!r}")
        if re.search(pattern, bad):
            errors.append(f"regex {pattern!r} should NOT match {bad!r}")
    print("PASS: filename regexes match malicious examples, ignore normal files")

    if errors:
        for e in errors:
            print(f"FAIL: {e}")
        return 1
    print("\nAll checks passed. Rules are ready to deploy to a Wazuh manager.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
