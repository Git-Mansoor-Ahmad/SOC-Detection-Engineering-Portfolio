# 🛡️ SOC Detection Engineering Portfolio

Custom **Wazuh detection rules** for Windows endpoints, built and validated
in a home SOC lab by **Mansoor Ahmad** (BS Computer Science, Abdul Wali Khan
University Mardan — learning cybersecurity / SOC).

The rules detect behaviour, not signatures: ransomware-style mass file
creation, randomized JavaScript payload filenames, and suspicious Node.js
execution.

## Detection rules

All rules live in [`Rulesets/local_rules.xml`](Rulesets/local_rules.xml):

| Rule ID | Level | Detection | MITRE |
|---|---|---|---|
| 100003 | 5 | File created with ransomware-style `.blue` extension | T1486 |
| 100004 | 12 | 50+ `.blue` files in 60 seconds — possible ransomware encryption | T1486 |
| 100005 | 10 | Randomized 32-character hex `.js` payload filename | T1027 |
| 100006 | 10 | UUID-named `.js` file (Inferno Drainer style) | T1027 |
| 100007 | 10 | `node.exe` spawning headless `conhost.exe` | T1059.007 |

## Reports

1. [Randomized JavaScript Payload Detection](SideWinder-Report.md) — regex
   detection of 32-character hex payload filenames (rule 100005)
2. [Blue Locker Ransomware Simulation](BlueLocker-Report.md) — frequency
   correlation on Sysmon FileCreate events (rules 100003–100004)
3. [Inferno Drainer Crypto Fraud](Inferno-Drainer-Report.md) — UUID filename
   pattern and suspicious Node.js execution (rules 100006–100007)
4. [Master Attack Timeline](Master-Attack-Timeline.md) — how the detections
   map across the attack lifecycle

Screenshots from the lab (Wazuh GUI, rules editor, alert charts) are in
[`Evidence/Evidence/`](Evidence/Evidence/).

## Validate the rules (no Wazuh server needed)

```bash
python3 validate_rules.py
```

Checks XML structure, unique rule IDs, correct Wazuh correlation syntax
(`frequency`/`timeframe` are attributes), and that the filename regexes
match the malicious examples but ignore normal filenames.

## Deploy to Wazuh

Prerequisites: Windows agents forwarding the Sysmon Operational channel
(`Microsoft-Windows-Sysmon/Operational`, `log_format` `eventchannel`) with
Sysmon FileCreate (Event ID 11) and ProcessCreate (Event ID 1) enabled.

1. Copy the rules from `Rulesets/local_rules.xml` into
   `/var/ossec/etc/rules/local_rules.xml` on the Wazuh manager
   (keep your existing rules).
2. Restart the manager: `systemctl restart wazuh-manager`
3. Test with the Wazuh ruleset test tool or a simulated file creation,
   e.g. creating `test.docx.blue` on a monitored endpoint.

## Honest scope

This is a learning/lab portfolio. Detections were validated against
simulated events and test strings in the lab, not against live malware.
Thresholds (e.g. 50 files / 60 seconds) should be tuned to each
environment before production use.

## Skills

Wazuh SIEM · Sysmon · Windows event telemetry · regex detection engineering ·
MITRE ATT&CK mapping · Python
