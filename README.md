# Cloud Identity BEC Investigation & Post-Incident GRC Review
**One Incident, Two Hats — Blue Team (SOC & Detection) + GRC (NIST CSF 2.0 & AI Vendor Risk)**

> **Author:** Angelo J. Ramirez — B.S. Cybersecurity & Information Assurance (WGU) | CompTIA CySA+, PenTest+, Security+, Network+, A+ | ITIL 4 Foundation

## Project Overview
This original, end-to-end portfolio case study connects **Security Operations (Blue Team)** and **Governance, Risk & Compliance (GRC)** through a single realistic cloud incident at a fictional 420-person Las Vegas hospitality company (*SilverMesa Hospitality Group*).

Rather than treating SOC triage and GRC governance as disconnected silos, this project walks through the full defensive lifecycle:

### Part 1 — Blue Team / SOC Investigation & Detection Engineering
* **Report:** [`docs/part1_soc_investigation_report.md`](docs/part1_soc_investigation_report.md)
* **Hands-On CLI Log Triage (`jq`):** Analyzed 106 raw JSONL telemetry events across **Microsoft Entra Sign-In Logs**, **Entra Audit Logs**, and **Exchange Online Audit Logs**, filtering out normal baseline traffic, verifying a benign traveling-executive red herring (`managed=true`), and isolating unsuccessful external password-spray noise.
* **Full Kill Chain Reconstruction (MITRE ATT&CK):** Traced an Adversary-in-the-Middle (AitM) session token hijack (`T1539`) → rogue MFA authenticator registration (`T1098.005`) → illicit OAuth consent (`Mail.ReadWrite` + `offline_access`, `T1528`) → hidden `"."` Outlook inbox rule (`T1564.008`) → **\$84,500** vendor wire-fraud attempt (`T1657`) and Sent Items `HardDelete` (`T1070`).
* **Detection Engineering:** Authored **Microsoft Sentinel KQL** hunting/detection queries ([`detections/m365_bec_hunting.kql`](detections/m365_bec_hunting.kql)) and a vendor-neutral **Sigma** rule ([`detections/m365_bec_rules.yml`](detections/m365_bec_rules.yml)).

### Part 2 — Post-Incident GRC & Third-Party AI Risk Review
* **Report:** [`docs/part2_grc_assessment_report.md`](docs/part2_grc_assessment_report.md)
* **NIST CSF 2.0 Control Gap Assessment:** Audited legacy access and procurement policies (`POL-AC-01`, `POL-TPRM-02`) against `PR.AA-03`, `PR.AA-05`, `DE.CM-03`, and `GV.SC-04`.
* **Corporate Risk Register (NIST SP 800-30):** Scored inherent likelihood, impact, recommended risk treatments, and risk ownership across identity, OAuth, and third-party AI risks.
* **Executive Risk Memo (`MailSpark AI`):** Delivered a business-enabling risk evaluation for an urgent VP of Sales request to onboard an unvetted seed-stage AI email assistant (bypassing a \$25k cost threshold, lacking SOC 2/pen test, requesting `Mail.ReadWrite` + `offline_access`, and including default AI training clauses) with structured executive options including formal Risk Acceptance sign-off.

---

## Repository Structure
```text
m365-bec-incident-and-grc-review/
├── README.md
├── scripts/
│   └── generate_telemetry.py              # Reproducible JSONL telemetry generator
├── data/
│   ├── entra_signin_logs.jsonl            # 94 Entra ID sign-in events (baseline + noise + BEC)
│   ├── entra_audit_logs.jsonl             # Directory & persistence audit logs
│   └── exchange_audit_logs.jsonl          # Mailbox rules, access, and wire fraud telemetry
├── company_docs/
│   ├── 01_company_profile_and_policies.md # Fictional company context & legacy policies
│   └── 02_vendor_ai_request_email.md      # Incoming VP of Sales AI vendor request
├── detections/
│   ├── m365_bec_hunting.kql               # Microsoft Sentinel KQL detection queries
│   └── m365_bec_rules.yml                 # Sigma YAML detection rule
└── docs/
    ├── part1_soc_investigation_report.md  # Completed SOC investigation & containment report
    └── part2_grc_assessment_report.md     # Completed NIST CSF 2.0, Risk Register & AI Memo
```
