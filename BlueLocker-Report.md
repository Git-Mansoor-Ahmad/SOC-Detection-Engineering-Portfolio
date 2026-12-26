# Blue Locker Ransomware Detection Report

## 1. Threat profile

This lab simulation focuses on a high-speed encryption event where the
adversary locks user files using the `.blue` extension. Impact: rapid loss
of data availability across the target workstation. Objective: move beyond
static signature detection and identify the behavioural pattern of mass
file creation.

## 2. Detection strategy — frequency-based correlation

- **Telemetry source:** Windows Sysmon Event ID 11 (FileCreate), forwarded
  to Wazuh by the agent.
- **Logic:** A single file creation is normal. Ransomware, however, must
  create/modify a massive number of files in a short window.
- **Rule 100003 (level 5)** fires on each file created with the `.blue`
  extension.
- **Rule 100004 (level 12)** is a correlation rule: it fires only when
  rule 100003 matches **50 times within 60 seconds**.

## 3. Severity and response

Level 12 ensures the alert stands out from lower-priority noise and reaches
the SOC analyst immediately. In a production SOC this alert would trigger
host isolation before encryption completes; in this lab it is alert-only.

## 4. Technical logic (Wazuh XML)

Deployed in [`Rulesets/local_rules.xml`](Rulesets/local_rules.xml).
Note: in Wazuh, `frequency` and `timeframe` are **attributes** of the
`<rule>` element, not child elements.

```xml
<rule id="100003" level="5">
  <if_group>sysmon_event11</if_group>
  <field name="win.eventdata.targetFilename">\.blue$</field>
  <description>File created with ransomware-style .blue extension</description>
  <mitre><id>T1486</id></mitre>
</rule>

<rule id="100004" level="12" frequency="50" timeframe="60">
  <if_matched_sid>100003</if_matched_sid>
  <description>Mass file creation with .blue extension - possible ransomware encryption</description>
  <mitre><id>T1486</id></mitre>
</rule>
```

**MITRE ATT&CK:** T1486 — Data Encrypted for Impact.

## 5. Evidence and validation

- Rule structure and regex behaviour are checked by
  [`validate_rules.py`](validate_rules.py) (no Wazuh server needed).
- Lab screenshots: see [`Evidence/Evidence/`](Evidence/Evidence/), including
  the Wazuh GUI verification of correlation rule 100004.
- Scope note: validated with simulated events in a lab, not live malware.
  Tune the 50/60 threshold to your environment before production use.
