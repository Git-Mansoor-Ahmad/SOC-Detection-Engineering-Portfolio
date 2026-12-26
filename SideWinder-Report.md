# Detection Engineering Report: Randomized JavaScript Payload Filenames

## 1. Threat profile

Some malware families drop JavaScript payloads with randomized filenames —
for example 32-character hexadecimal strings (MD5-style) — to bypass basic
signature-based filters that look for known filenames. This report covers
detecting that naming pattern. (The lab scenario was inspired by reporting
on APT-style payload delivery; the detection itself is pattern-based and
not tied to one actor.)

## 2. Detection strategy

Instead of looking for a specific filename, the SIEM monitors the
**pattern** of the filename on Sysmon FileCreate events (Event ID 11).
Newly generated payloads that follow the same naming convention are caught
even if their exact name has never been seen before.

## 3. Technical logic — Rule 100005

Deployed in [`Rulesets/local_rules.xml`](Rulesets/local_rules.xml):

```xml
<rule id="100005" level="10">
  <if_group>sysmon_event11</if_group>
  <field name="win.eventdata.targetFilename">[a-f0-9]{32}\.js$</field>
  <description>Randomized 32-character hex JavaScript file created</description>
  <mitre><id>T1027</id></mitre>
</rule>
```

**Regex breakdown:**

- `[a-f0-9]` — any hexadecimal character (0–9, a–f)
- `{32}` — exactly 32 of them
- `\.js$` — ending in `.js`

## 4. MITRE ATT&CK mapping

- **Tactic:** Defense Evasion (TA0005)
- **Technique:** Obfuscated Files or Information (T1027)

## 5. Validation

- Test string `5f3c2e1a8b9d0c7e6f5a4b3d2e1f0a9b.js` matches the regex;
  normal names such as `main.js` do not. This is checked automatically by
  [`validate_rules.py`](validate_rules.py).
- Lab screenshots of the regex rule deployment and test are in
  [`Evidence/Evidence/`](Evidence/Evidence/).
- Possible false positives: legitimate build tools that emit hashed `.js`
  filenames. Allowlist known build paths in production.
