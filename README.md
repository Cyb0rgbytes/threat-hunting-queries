<p align="center">
  <img src="./assets/banner.svg" width="100%" alt="Threat Hunting Queries: 21 hunts mapped to MITRE ATT&CK, with IBM QRadar AQL and Elastic KQL, EQL and ES|QL queries.">
</p>

<p align="center">
  <a href="https://github.com/Cyb0rgbytes/threat-hunting-queries/actions/workflows/validate.yml"><img src="https://github.com/Cyb0rgbytes/threat-hunting-queries/actions/workflows/validate.yml/badge.svg" alt="validate"></a>
  <img src="https://img.shields.io/badge/hunts-21-7c3aed" alt="21 hunts">
  <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-37%20techniques-c0392b" alt="37 ATT&CK techniques">
  <img src="https://img.shields.io/badge/QRadar-AQL-1f70c1" alt="QRadar AQL">
  <img src="https://img.shields.io/badge/Elastic-KQL%20%7C%20EQL%20%7C%20ES%7CQL-00bfb3" alt="Elastic KQL, EQL, ES|QL">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

A library of hypothesis-driven threat hunts for **IBM QRadar** and **Elastic Security**, mapped to **MITRE ATT&CK**.

Every hunt has:

- the attacker behaviour being hunted (the hypothesis)
- the telemetry it needs
- a **QRadar AQL** query and an **Elastic KQL** query, plus **EQL** for sequences or **ES|QL** for stacking where it helps
- triage steps and known false positives

The hunts are written as YAML (`hunts/`). The docs and copy-paste query files are generated from it, and every Elastic query is syntax-checked with Elastic's own parsers.

> ⭐ If these hunts save you time, **star the repo** so you hear about new ones. Missing a technique you need? [Request a hunt](https://github.com/Cyb0rgbytes/threat-hunting-queries/issues/new?template=hunt-request.yml). I write about threat hunting on [Medium](https://cyb0rgbytes.medium.com).

## Hunt index

<!-- HUNT-INDEX:START -->
**21 hunts** · **37 ATT&CK techniques** · **9 tactics** · 62 queries

| ID | Hunt | Tactic | ATT&CK | Severity | QRadar | Elastic |
| --- | --- | --- | --- | --- | :---: | --- |
| TH-001 | [Encoded or obfuscated PowerShell](docs/hunts/TH-001-encoded-or-obfuscated-powershell.md) | Execution | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027](https://attack.mitre.org/techniques/T1027/) | 🟡 medium | AQL | KQL · ES\|QL |
| TH-002 | [Office application spawning a shell or script host](docs/hunts/TH-002-office-application-spawning-a-shell-or-script-host.md) | Execution | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | 🟠 high | AQL | KQL · EQL |
| TH-005 | [New Windows service installed](docs/hunts/TH-005-new-windows-service-installed.md) | Persistence | [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | 🟡 medium | AQL | KQL · ES\|QL |
| TH-006 | [Scheduled task created](docs/hunts/TH-006-scheduled-task-created.md) | Persistence | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | 🟡 medium | AQL | KQL · EQL |
| TH-007 | [Registry Run key persistence](docs/hunts/TH-007-registry-run-key-persistence.md) | Persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | 🟡 medium | AQL | KQL · EQL |
| TH-008 | [User added to a privileged group](docs/hunts/TH-008-user-added-to-a-privileged-group.md) | Persistence | [T1098](https://attack.mitre.org/techniques/T1098/) | 🟠 high | AQL | KQL |
| TH-003 | [Signed binary proxy execution with remote content](docs/hunts/TH-003-signed-binary-proxy-execution-with-remote-content.md) | Defense Evasion | [T1218.005](https://attack.mitre.org/techniques/T1218/005/), [T1218.010](https://attack.mitre.org/techniques/T1218/010/), [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | 🟠 high | AQL | KQL · EQL |
| TH-016 | [Security or system event log cleared](docs/hunts/TH-016-security-or-system-event-log-cleared.md) | Defense Evasion | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | 🟠 high | AQL | KQL · EQL |
| TH-017 | [Microsoft Defender tampering](docs/hunts/TH-017-microsoft-defender-tampering.md) | Defense Evasion | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | 🟠 high | AQL | KQL · EQL |
| TH-009 | [Suspicious access to LSASS memory](docs/hunts/TH-009-suspicious-access-to-lsass-memory.md) | Credential Access | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | 🟠 high | AQL | KQL · EQL |
| TH-010 | [Password spraying from a single source](docs/hunts/TH-010-password-spraying-from-a-single-source.md) | Credential Access | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | 🟠 high | AQL | KQL · ES\|QL |
| TH-011 | [Kerberoasting (RC4 service ticket requests)](docs/hunts/TH-011-kerberoasting-rc4-service-ticket-requests.md) | Credential Access | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | 🟠 high | AQL | KQL · ES\|QL |
| TH-012 | [Brute force followed by a successful logon](docs/hunts/TH-012-brute-force-followed-by-a-successful-logon.md) | Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/) | 🟠 high | AQL | KQL · EQL |
| TH-013 | [Burst of discovery commands](docs/hunts/TH-013-burst-of-discovery-commands.md) | Discovery | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1016](https://attack.mitre.org/techniques/T1016/), [T1033](https://attack.mitre.org/techniques/T1033/) | 🟡 medium | AQL | KQL · ES\|QL |
| TH-014 | [Remote execution with PsExec-style services](docs/hunts/TH-014-remote-execution-with-psexec-style-services.md) | Lateral Movement | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | 🟠 high | AQL | KQL · EQL |
| TH-015 | [RDP logons from unusual sources](docs/hunts/TH-015-rdp-logons-from-unusual-sources.md) | Lateral Movement | [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1078](https://attack.mitre.org/techniques/T1078/) | 🟡 medium | AQL | KQL · ES\|QL |
| TH-004 | [Certutil or BITSAdmin used to download or decode files](docs/hunts/TH-004-certutil-or-bitsadmin-used-to-download-or-decode-files.md) | Command and Control | [T1105](https://attack.mitre.org/techniques/T1105/), [T1140](https://attack.mitre.org/techniques/T1140/), [T1197](https://attack.mitre.org/techniques/T1197/) | 🟡 medium | AQL | KQL · EQL |
| TH-018 | [Beaconing to rare external destinations](docs/hunts/TH-018-beaconing-to-rare-external-destinations.md) | Command and Control | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1573](https://attack.mitre.org/techniques/T1573/) | 🟡 medium | AQL | KQL · ES\|QL |
| TH-019 | [Suspicious DNS (long or high-volume subdomains)](docs/hunts/TH-019-suspicious-dns-long-or-high-volume-subdomains.md) | Command and Control | [T1071.004](https://attack.mitre.org/techniques/T1071/004/), [T1048.003](https://attack.mitre.org/techniques/T1048/003/), [T1568.002](https://attack.mitre.org/techniques/T1568/002/) | 🟡 medium | AQL | KQL · ES\|QL |
| TH-020 | [Unusually large outbound data transfer](docs/hunts/TH-020-unusually-large-outbound-data-transfer.md) | Exfiltration | [T1048](https://attack.mitre.org/techniques/T1048/), [T1567](https://attack.mitre.org/techniques/T1567/) | 🟡 medium | AQL | KQL · ES\|QL |
| TH-021 | [Shadow copy and backup deletion](docs/hunts/TH-021-shadow-copy-and-backup-deletion.md) | Impact | [T1490](https://attack.mitre.org/techniques/T1490/) | 🟠 high | AQL | KQL · EQL |
<!-- HUNT-INDEX:END -->

## Using the queries

**QRadar.** Paste the AQL into *Log Activity → Search → Advanced Search* (use *Network Activity* for `FROM flows`).

- Property names in double quotes, such as `"Process CommandLine"`, are custom event properties. Their exact names depend on your DSMs and content packs, so check [QRadar custom properties](docs/qradar-custom-properties.md) and adjust them to match your environment.
- Change the `LAST n HOURS/DAYS` window to suit your retention and how noisy the environment is.

**Elastic.**

- **KQL** goes in the search bar in *Discover* or *Timeline*, with a data view that covers your Windows, endpoint or network indices.
- **EQL** runs in *Timeline → Correlation* or through the `_eql/search` API.
- **ES|QL** runs in *Discover* (switch to ES|QL). Change `FROM logs-*` to your index pattern.

Field names follow the [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html), with `winlog.*` for raw Windows event data.

> Note: KQL matches on `keyword` fields are case-sensitive, which is why some queries list case variants (for example `powershell.exe or PowerShell.EXE`). EQL's `:` operator and ES|QL `TO_LOWER()` are case-insensitive.

## From hunt to detection

Hunting is a loop. When a hunt keeps returning only true positives, or only a few well-understood false positives, promote it:

1. Tune out the known false positives found during triage.
2. Turn it into a QRadar rule (an AQL-based custom rule or building block) or an Elastic detection rule. The EQL and KQL here drop straight into Elastic's rule types.
3. Record the outcome (findings, gaps in telemetry, new hypotheses) so that the next hunt starts further ahead.

## Repository layout

```text
hunts/<tactic>/TH-xxx-*.yml   source of truth: one hunt per file
docs/hunts/                   generated, readable hunt pages
queries/qradar/*.aql          generated, copy-paste AQL
queries/elastic/*.{kql,eql,esql}
scripts/validate.py           schema + KQL/EQL parsing + ECS field check + AQL/ES|QL lint
scripts/build.py              regenerates docs, queries and the index above
```

## Contributing / development

```bash
pip install -r requirements-dev.txt
python scripts/validate.py      # must pass
python scripts/build.py         # regenerate docs/ and queries/
```

To add a hunt, copy [`templates/hunt.yml`](templates/hunt.yml) into the right `hunts/<tactic>/` folder, give it the next `TH-` number, then validate and build. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

These queries are a starting point for hunting, not finished detections. Test them against your own data, check the field mappings and tune the thresholds before you rely on them. Use them only on systems and data that you're authorised to monitor.

## License

[MIT](LICENSE)
