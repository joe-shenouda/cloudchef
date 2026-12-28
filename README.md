# ▣ CloudChef — Cloud Security Log Parser

**Windows desktop app:** download the desktop build from the [latest release](https://github.com/joe-shenouda/cloudchef/releases/latest) (CloudChef-Setup-5.0.0.exe installer, plus a portable CloudChef.exe). It wraps the same app in a native Tauri window using WebView2. Builds are unsigned while code-signing certificate secrets are not configured, so Windows SmartScreen may show an "Unknown publisher" warning; verify the SHA-256 against SHA256SUMS-desktop.txt.

Project page: [www.shenouda.nl/cloudchef](https://www.shenouda.nl/cloudchef/).

[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-cloudchef.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/cloudchef)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/cloudchef/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/joe-shenouda/cloudchef/actions/workflows/ci.yml)
[![Live demo](https://img.shields.io/badge/Live%20demo-online-2ea44f?style=flat-square)](https://www.shenouda.nl/cloudchef/)

**Threat Hunting Workbench additions:** Interactive **Entity Attack Graph** (Actor → Source IP → Action SVG with click-to-pivot filtering), **MITRE ATT&CK Tactic Heatmap + ATT&CK Navigator v4.5 JSON export**, **1-Click Sigma YAML & Microsoft Sentinel KQL rule generator** from any finding, and a **Bulk IOC Extractor & Defanger** (external IPs, IAM principals, ARNs, domains) — alongside AWS CloudTrail/GuardDuty/VPC Flow, Azure Activity, Entra ID Sign-In, M365 Unified Audit Log, GCP Audit, and Okta System Log support.

> A zero-dependency, 100% client-side cloud threat-hunting and log analysis workbench.

[**Live Application Demo**](https://www.shenouda.nl/cloudchef/)

![CloudChef Threat Hunting Workbench: interactive actor to IP to action attack graph and a MITRE ATT&CK tactic heatmap over the built-in attack scenario](screenshot.png)

![CloudChef demo: load the AWS credential compromise scenario, open the Threat Hunting Workbench and pivot the attack graph](demo.gif)

---

## 🚨 The Problem

Every security analyst knows the exact feeling: a SOC alert flags at 23:47 with a message like *"Can you look at this CloudTrail dump?"* and you're forwarded a raw 60MB JSON file. 

* **Editor Lag:** Standard text editors like Notepad freeze or crash entirely trying to open it.
* **Data Leakage Risks:** You **cannot** paste or upload the file into a generic online SaaS web tool—the data is too sensitive and contains corporate identities, private IP spaces, and infrastructure credentials.
* **Tooling Overkill:** Accessing a heavy enterprise SIEM like Splunk or spinning up local database engines for a quick, one-off triage call is complete overkill.

The result? You end up wrestling with complex `jq` scripts in a terminal window until your eyes bleed.

---

## 🛡️ The Solution: Privacy by Architecture

**CloudChef** is a lightning-fast, standalone single-page web workbench that lets you ingest, parse, and thread large cloud dumps entirely inside your local browser memory space. 

* **100% Client-Side Processing:** Your logs never leave your computer. There is no backend application server, no tracking pixels, no analytics collection, and zero telemetry tracking.
* **Zero Dependencies:** Written purely in vanilla HTML5, CSS3, and modern JavaScript. No frameworks, no third-party node packages, no build steps, and no remote dependencies.
* **Instant Containment:** Because data resides strictly in temporary browser RAM, everything completely vanishes the moment you refresh or close the tab. It is ideal for highly regulated compliance environments and sensitive corporate forensic discovery.

---

## 🚀 Key Features

* **Massive File Capacity:** Fluidly reads logs up to **100MB** (roughly 50,000 to 100,000 JSON lines) without choking.
* **Web Worker Performance Pipeline:** Data parsing, vendor format sniffing, sorting, and indexing loops are shifted out of the main thread and into a background `parser.worker.js` script to keep your browser completely responsive.
* **Automated Provider Sniffing:** Drop a log file in and the engine dynamically detects the schema signature, normalizes the event records, and creates a unified chronological story feed.
* **Interactive Activity Histogram:** Paints a high-performance, lightweight HTML5 canvas timeline mapping log event volume density. Click a specific spike column to instantly zoom and crop the main timeline feed to that precise timestamp window.
* **Lucene-Lite Structured Queries:** Filter thousands of nested rows instantly using targeted token syntax match key-value pairs (e.g., `actor:alice ip:185.220.101.7 action:Delete`).
* **Interactive Deep Inspector Panel:** Click any timeline record to open an elegant, color-coded, nested JSON syntax text view with integrated secure context clipboard tools.
* **One-Click Forensics Export:** Filter an attack sequence down to the matching lines and instantly download a snapshot in clean **JSON (Pretty)**, **NDJSON (Streamable)**, or **CSV (Spreadsheet)** formats for official incident reporting.

---

## 🛠️ Architecture & Log Normalization Matrix

CloudChef evaluates incoming data structures against specific verification keys to index metadata dynamically without standard data stores:

| Cloud Target Profile | Ingestion Signature Key | Normalized Time Property | Normalized Actor Identity |
| :--- | :--- | :--- | :--- |
| **AWS CloudTrail** | `eventSource` \| `userIdentity` | `eventTime` | `userIdentity.userName` \| `.arn` \| `.type` |
| **Okta System Log** | `published` \| `eventType` | `published` | `actor.displayName` \| `actor.alternateId` |
| **Azure Activity** | `operationName` \| `callerIpAddress` | `time` \| `eventTimestamp` | `caller` \| `identity.claims.name` |
| **Generic JSON** | *Automatic Fallback* | `timestamp` \| `time` \| `@timestamp` | `user` \| `actor` \| `username` |

---

## 🔍 Lucene-Lite Query Syntax

Quickly filter out background noise on-the-fly. The custom parsing engine separates field-specific constraints from free text and references a fast, pre-computed search string cache:

* **Field Constraints:** Match specific parameters using `key:value` syntax (e.g., `actor:alice` or `ip:198.51.100.22`).
* **Multi-Token Filtering:** Chain parameters cleanly across arrays (e.g., `action:Delete ip:185.220.101.7`).
* **Quoted Value Boundaries:** Handle structured entries carrying empty space text blocks (e.g., `actor:"Alice Admin"`).
* **Fuzzy Free Text Lookups:** Type any plain word string (e.g., `"console login"` or `Failure`) to execute a global fuzzy cross-reference search scan across the record.

---

## 🛡️ Detection findings (v3.0)

After a log is loaded, CloudChef runs a built-in detection engine over the normalised events (100% locally) and shows a **Detection Findings** panel in the sidebar with a **risk score (0-100)** and severity chips.

What it looks for:

- **Root console login** - the root identity signed in (critical).
- **Audit trail tampered with** - StopLogging / DeleteTrail / diagnostic or detector changes (critical).
- **MFA disabled or reset** - factors removed or reset for an identity.
- **New credentials created** - access keys, login profiles, API tokens, app passwords.
- **Privilege or policy change** - attached or inline policies, role assignments, group membership.
- **Public exposure change** - bucket policies/ACLs or public access settings changed.
- **Brute force** - 3+ failed sign-ins from the same source IP.
- **Access denied burst** - 5+ failed API calls from one source (permission probing).
- **Bulk data access** - 8+ read/download operations by one identity (collection / exfiltration signal).
- **Destructive operations** - deletes and terminations.
- **Sensitive changes during off-hours** - privileged/destructive actions between 00:00 and 05:00 UTC.

Click any finding to instantly filter the timeline and histogram to the matching events. The score grows with severity and event count (40/25/12/5 points for critical/high/medium/low, scaled by log2 of the event count, capped at 100); levels: Elevated, High, Critical.

## 📄 Case report (HTML)

Open the **Export** menu and choose **Case report (HTML)**. CloudChef builds a self-contained, print-friendly incident report and downloads it as a single HTML file containing:

- header with generation time, source provider and risk score;
- summary stats (events, actors, source IPs, high-risk operations, detections);
- every finding with severity, description, event count and evidence;
- top source IPs, top actors and high-risk operations;
- the timeline (first 300 events);
- a footer confirming the report was generated locally.

Press **Print / Save as PDF** in the browser to archive it as PDF. Treat the report as sensitive: it contains identities, IP addresses and event details.

## ▶ Demo attack scenario

No log file at hand? Click **Demo attack scenario** in the *Try Example Logs* card. It loads 25 synthetic AWS CloudTrail events (stolen root credentials, backdoor key, public bucket policy, disabled trail, bulk S3 reads, brute force, permission probing) so you can see the full pipeline - findings, risk score and case report - in one click. Nothing is fetched from the network; the events are generated in the browser.

## 📦 Getting Started & Local Hosting

Because this layout utilizes standard frontend files, it features zero hosting overhead. The utility runs perfectly directly out of a single flat local folder.

### File Tree Structure

```text
cloudchef/
├── index.html          # Main interface shell, panels and metrics
├── style.css           # Dark theme layout and status styles
├── app.js              # Timeline, filters, inspector and export logic
├── parser.worker.js    # Background parser that normalises and indexes log records
├── findings.js         # Detection rules, risk score, case report and demo scenario
├── examples/           # Sample exports to try the console right away
│   ├── aws-cloudtrail-sample.json
│   ├── okta-system-log-sample.json
│   └── azure-activity-sample.json
└── LICENSE             # MIT
```

### Run Options

1. **Local Mode:** Clone or download this repository folder to your machine. Double-click `index.html` to open it locally inside any modern secure web browser. It runs completely offline after initialization.
2. **Static Web Server:** Upload the four folder files onto any file server layer, static corporate edge directory path, **GitHub Pages** distribution root path, Vercel, or Netlify workspace node.

3. **Try the bundled samples:** open the page and drop any file from `examples/` onto it to see AWS CloudTrail, Okta System Log and Azure Activity data parsed instantly.

---

## Roadmap

- **More providers:** add Microsoft 365 Unified Audit Log and GitHub Audit Log profiles to the normalization matrix.
- **Deeper detections:** extend the findings set with persistence and privilege-escalation techniques mapped to MITRE ATT&CK.
- **Case handoff:** import and export saved cases as portable bundles for analyst collaboration.
- **Query polish:** saved Lucene-Lite queries and shareable URL-encoded filtered views.

## 👨‍💻 Author & License

* Created and engineered with passion by **[Joe Shenouda](https://www.shenouda.nl)**.
* Distributed openly under the **MIT License**. Free to run, adapt, fork, copy, and scale across active security teams, blue team squads, and digital forensics response units globally.

## Tests and CI

```bash
npm run lint   # node --check on app.js, findings.js and parser.worker.js
npm test       # node --test tests/*.test.mjs
```

The suite (`tests/cloudchef.test.mjs`, Node's built-in test runner, no dependencies) loads the real `findings.js` and `parser.worker.js` into a Node VM with a tiny DOM stub and checks:

- the Demo button normalises its 25 synthetic events through the worker and renders the findings (Root console login, risk score);
- benign records produce no findings, and `reset()` clears them;
- `buildCaseReport()` returns a self-contained HTML report with findings, provider and timeline rows;
- the parser worker detects and normalises the AWS CloudTrail, Okta System Log and Azure Activity sample files in `examples/`, unwraps `Records`/`records` envelopes and NDJSON lines, and reports an error for invalid input.

`.github/workflows/ci.yml` runs `npm run lint` and `npm test` on Node 24 for every push and pull request.
