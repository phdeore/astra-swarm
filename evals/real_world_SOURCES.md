# Real-world eval set: sources, licences and how it was built

`evals/real_world_set.json` contains alerts produced by running open detection rules over
public attack-simulation logs. Only the derived alerts and labels are committed. The raw
logs and PCAPs are never committed; rebuild them with the commands below.

## Inputs (pinned)

| Input | Version | Licence | Used for |
|---|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` (2023-09-20) | MIT | Windows host logs (`datasets/atomic/windows/*/host`, plus the Windows host logs of `compound/Log4Shell`, `compound/LSASS_campaign_*` and `compound/apt29`), network captures (`atomic/windows/*/network`, `compound/Log4Shell`, `compound/LSASS_campaign_*`, `compound/apt29/day*/pcaps`) and ATT&CK mappings (`_metadata/*.yaml`) |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | v4.4.0; the set was built with `hayabusa-4.4.0-mac-aarch64.zip` (sha256 `f14ba124…`). Per-platform checksums are in `scripts/real_world/pins.sh` | AGPL-3.0 (tool only, run locally; nothing from it is committed) | Sigma/Hayabusa detections over the host logs |
| [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) | commit `58f8f145c65ed0bc0dcf888efde4ca9ca87ba846` (2026-11-10) | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) | Rules (Sigma and Hayabusa-native) |
| [Suricata](https://suricata.io) | 8.0.x (the set was built with 8.0.8 from Homebrew) | GPL-2.0 (tool only, run locally) | IDS alerts over the captures |
| [ET Open](https://rules.emergingthreats.net) | fetched with `suricata-update` on 2026-11-27 | BSD for SIDs 2000000–2099999 ([ET FAQ](https://community.emergingthreats.net/t/frequently-asked-questions/56), [licensing](https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396)) | Only alerts from that SID range are kept |

**Excluded on licence grounds:** phishing corpora such as phishing_pot (CC BY-NC 4.0,
non-commercial) and SpamAssassin (no licence), so v1 has **no phishing rows**;
EVTX-ATTACK-SAMPLES (GPL-3.0); Suricata's own decoder/app-layer rules (SID 22xxxxx) and
ET rules outside the BSD range; malware-traffic-analysis.net (terms not found).

**Attribution.** DRL 1.1 requires that messages based on rule matches retain the rule
author, so every Hayabusa alert carries `rule_author` and `rule_id`, and each row's
`source` names the rule, its licence and the OTRF archive and dataset ID it came from.
OTRF data © Open Threat Research Forge, MIT licence.

## Rebuild

Runs on macOS or Linux (arm64 or x86-64); on Windows use WSL. Everything runs in a
scratch folder outside the repo, never in CI, because the inputs are downloaded attack data.

1. Install Suricata 8.0.x yourself. macOS: `brew install suricata`. Ubuntu/Debian:
   `sudo add-apt-repository ppa:oisf/suricata-stable && sudo apt install suricata` (check
   `suricata -V` shows 8.0.x). Other systems: <https://docs.suricata.io/en/latest/install.html>.
2. Run the scripts:

```sh
W=~/astra-real-world
scripts/real_world/setup.sh $W                                      # downloads + verifies the pins
scripts/real_world/collect.sh $W                                    # ~20 min, resumable
python -I scripts/build_real_world_set.py propose --workdir $W      # candidates + auth fixture
python -I scripts/build_real_world_set.py review                    # human review (below); resumable
python -I scripts/build_real_world_set.py finalize                  # evals/real_world_set.json
```

All pins live in `scripts/real_world/pins.sh`. `setup.sh` clones OTRF and hayabusa-rules at
their commits, downloads the Hayabusa build for your platform (`mac-aarch64`, `mac-x64`,
`lin-x64-musl` or `lin-aarch64-musl`; the static musl builds run on any Linux distribution)
and checks it against the SHA-256 GitHub publishes for that release asset, then fetches ET
Open with `suricata-update`. It installs nothing system-wide. `collect.sh` writes the tool
versions it actually used, plus a hash of the ET Open rules file, to `out/tool_versions.txt`.

`collect.sh` checks every pin, extracts each archive into its own empty folder, runs the
tool and deletes the extraction. `condense.py` (run with `python -I`) keeps one record per
dataset and rule, with the three earliest samples; timestamps are normalised to UTC.

**What a rebuild reproduces.** Host detections and logon events are reproducible: a Linux
(arm64 and x86-64) rebuild matched the macOS one record for record. Network alerts are
close but not exact, for two reasons: ET Open is not pinned by version (ET publishes
daily), and Suricata's offline mode is not fully deterministic for some signatures,
mostly SMB file-transfer and PsExec ones. Repeated runs with the same rules file, even
single-threaded and with large memcaps, gave 17–20 hits for one PsExec signature on an APT29
capture and 1–2 for an SMB signature on a small Covenant capture. Comparing a macOS and a
Linux rebuild, 354 of 360 network groups matched exactly; the other 6 differed in `count`
or sample. Rebuilt rows that differ need re-recording.

## How labels are proposed, then reviewed

`evals/label_mapping.json` holds every rule. In short:

- **Routing** follows the router's class definitions. Kerberos/NTLM/logon/account events
  and identity ATT&CK techniques → `identity_auth`. Data collection/exfiltration,
  web-application exploits (Log4Shell) and untagged operational events → `other`. ET
  MALWARE/TROJAN/CNC signatures → `malware`. Other IDS alerts → `network`. Other host
  detections → `malware`.
- **Verdict:** a detection whose ATT&CK technique (or tactic, for medium+ rules) matches
  the technique the OTRF dataset simulates is `malicious`. A low or informational rule
  unrelated to the simulation is `benign` background. An unrelated medium+ rule is
  ambiguous and is not proposed.
- **Severity** comes from the rule level or IDS priority (benign → `low`). **Escalation**
  is `true` exactly for high/critical, matching the graph's deterministic rule.
- **Workers:** always `enrichment`; `itdr_specialist` for `identity_auth`; `soc_analyst`
  for malicious rows whose tactics include lateral movement, C2, exfiltration or impact
  (the supervisor's rule).
- **Selection:** 18 candidates per class (24 for `malware`, which has by far the largest
  pool), about 40% benign, at most one row per rule title and two per dataset, scarcest
  class first. Hayabusa `informational` hits are event telemetry, not alerts, and are skipped. Alerts over 2000 characters, or ones that trip the input guardrails,
  are dropped.

**Review.** `python -I scripts/build_real_world_set.py review` shows each unreviewed
candidate (the alert, its OTRF dataset and the proposed labels) and asks you to accept the
labels, edit them, reject the row or skip it. Every kept or rejected row needs your own
notes. Escalation always follows severity. Progress is saved after each row, so you can
quit with `q` and re-run to resume. You can also edit `evals/real_world_candidates.json` by
hand: fix the labels, replace `label_notes` and set `label_origin` to `"human"` (keep) or
`"rejected"` (drop). `finalize` keeps only `human` rows and refuses rows whose escalation
disagrees with severity, whose routing or workers are invalid, or whose notes still start
with `PROPOSED`.

## Caveats

- **Lab data, not production.** Hosts, users and IPs are OTRF lab assets (e.g.
  `pandalab.com`, `theshire.local`, private addresses). Background noise is far lower
  than in a real SOC, and "benign" rows are lab background activity.
- **Timestamps are re-based.** Each dataset is shifted by a whole-second offset so its
  last event lands on `reference_time` (2026-09-28T12:00:00Z), keeping ITDR's 336-hour
  lookback meaningful across datasets recorded in 2019–2023. The offset is stored in
  `source.time_offset_seconds`; intervals within a dataset are unchanged.
- **Auth-log fixture** (`evals/real_world_auth_logs.json`): real 4624/4625/4648/4768/4769/
  4771/4776 events from the same datasets, only for users named in the chosen alerts
  (newest 50 per user, machine and service accounts dropped). Geo is unknown for lab
  data (`internal (lab network)`), and MFA is not recorded, so MFA-fatigue and
  impossible-travel patterns cannot be shown.
- **The class mix is limited by the data:** OTRF has no email telemetry and few
  data-loss events. Only 12 distinct rules qualify as `other` (mostly Log4Shell IDS
  alerts), so `other` has about 9 candidates against a target of 15, and network has only
  3 benign candidates. Results for those cells have wide intervals.
- **APT29** has no OTRF metadata file; its techniques come from `dataset_overrides` in
  the mapping, taken from the published emulation plan.
