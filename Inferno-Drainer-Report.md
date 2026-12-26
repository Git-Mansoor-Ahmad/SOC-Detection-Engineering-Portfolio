# 🕵️ Project Report: Inferno Drainer Crypto Fraud Detection

## 1. Threat overview

Inferno Drainer is a "Scam-as-a-Service" kit used in phishing campaigns
that trick victims into approving malicious wallet transactions
(e.g. via spoofed Seaport/WalletConnect flows).

- **Attack vector:** Social engineering (Discord/X) → phishing site →
  wallet approval.
- **Detection challenge:** The JavaScript payloads use randomized,
  high-entropy filenames, so signature detection on exact names fails.

## 2. Technical analysis: the entropy problem

Example obfuscated filename:

```text
app-7b9e12a4-55c1-4d3b-92f1-66e88d2f1a94.js
```

The middle part is a UUID — random for every victim, but always the same
shape: 8-4-4-4-12 hexadecimal characters. That shape is what we detect.

## 3. Detection logic

Both rules are deployed in
[`Rulesets/local_rules.xml`](Rulesets/local_rules.xml).

### Rule 100006 — UUID-named JavaScript file

```xml
<rule id="100006" level="10">
  <if_group>sysmon_event11</if_group>
  <field name="win.eventdata.targetFilename">[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.js$</field>
  <description>UUID-named JavaScript file created</description>
  <mitre><id>T1027</id></mitre>
</rule>
```

### Rule 100007 — Suspicious Node.js execution

`node.exe` spawning `conhost.exe --headless` (Sysmon Event ID 1,
ProcessCreate) — a pattern associated with script-based payloads running
without a visible console.

```xml
<rule id="100007" level="10">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.parentImage">node\.exe$</field>
  <field name="win.eventdata.commandLine">conhost\.exe.*--headless</field>
  <description>Node.js spawned headless conhost.exe - suspicious script execution</description>
  <mitre><id>T1059.007</id></mitre>
</rule>
```

**MITRE ATT&CK:** T1027 (Obfuscated Files or Information),
T1059.007 (Command and Scripting Interpreter: JavaScript).

## 4. Validation

Regex behaviour is checked by [`validate_rules.py`](validate_rules.py):
the example UUID filename matches, normal filenames do not. Lab
screenshots are in [`Evidence/Evidence/`](Evidence/Evidence/).
Possible false positives: legitimate web build outputs with hashed names —
allowlist known application paths in production.
