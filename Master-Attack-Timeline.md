# 🗺️ Master Attack Timeline: The Unified Correlation View

**Objective:** Correlating multi-stage attack telemetry into a unified
incident response narrative.

## 1. Detection coverage across the lifecycle

| Attack phase | Scenario | Detection logic | Rule | Level |
|---|---|---|---|---|
| Defense evasion | Randomized JS payload | 32-char hex filename regex | 100005 | 10 |
| Defense evasion | Inferno Drainer | UUID filename regex | 100006 | 10 |
| Execution | Suspicious Node.js | `node.exe` → headless `conhost.exe` | 100007 | 10 |
| Impact | Blue Locker ransomware | Mass `.blue` file creation correlation | 100003–100004 | 5 / 12 |

## 2. Evidence

Lab screenshots (Wazuh GUI, rules editor, regex test, alert severity chart)
are in [`Evidence/Evidence/`](Evidence/Evidence/).

## 3. Validation

- `python3 validate_rules.py` verifies rule structure, unique IDs,
  correlation syntax, and regex behaviour against malicious and normal
  filename examples.
- Detections were validated in a lab against simulated events and test
  strings. This portfolio does not claim detection rates against live
  malware; thresholds need tuning per environment.
