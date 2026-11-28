# Cloud Identity BEC Investigation & Post-Incident GRC Review

**Author:** Angelo J. Ramirez  
**Credentials:** B.S. Cybersecurity & Information Assurance (WGU) | CompTIA CySA+, PenTest+, Security+, Network+, A+ | ITIL 4 Foundation | LPI Linux Essentials

## Overview
This project is an end-to-end case study simulating a Microsoft 365 Business Email Compromise (BEC) incident at a fictional 420-person Las Vegas hospitality company (SilverMesa Hospitality Group), followed by the post-incident GRC and vendor risk review.

I built this to practice both sides of a real security incident: investigating raw cloud logs from the command line as a SOC analyst, and then switching to a GRC mindset to fix the policy gaps and evaluate a risky third-party AI tool request from leadership.

## Part 1: SOC Investigation & Detection
* **Report:** [`docs/part1_soc_investigation_report.md`](docs/part1_soc_investigation_report.md)
* **Log Triage:** Filtered 106 JSONL events across Microsoft Entra Sign-In Logs, Entra Audit Logs, and Exchange Online Audit Logs using `jq`. Separated baseline corporate traffic, a benign traveling-executive login (`isManagedDevice=true`), and failed external password-spray traffic from the actual compromise.
* **Attack Chain (MITRE ATT&CK):** Traced an AitM session token hijack (`T1539`) to a rogue Microsoft Authenticator registration (`T1098.005`), illicit OAuth app consent with `Mail.ReadWrite` and `offline_access` (`T1528`), a hidden `"."` Outlook inbox rule (`T1564.008`), an attempted $84,500 vendor wire diversion (`T1657`), and a Sent Items hard delete (`T1070`).
* **Detection Logic:** Mapped the observed indicators into Microsoft Sentinel KQL queries ([`detections/m365_bec_hunting.kql`](detections/m365_bec_hunting.kql)) and a Sigma rule ([`detections/m365_bec_rules.yml`](detections/m365_bec_rules.yml)).

## Part 2: GRC & Third-Party AI Vendor Review
* **Report:** [`docs/part2_grc_assessment_report.md`](docs/part2_grc_assessment_report.md)
* **Control Gap Assessment:** Reviewed SilverMesa's legacy access control and procurement policies (`POL-AC-01`, `POL-TPRM-02`) against NIST CSF 2.0 subcategories (`PR.AA-03`, `PR.AA-05`, `DE.CM-03`, `GV.SC-04`).
* **Risk Register:** Documented and rated inherent risk, recommended treatments, and risk ownership using NIST SP 800-30 qualitative scoring.
* **Executive Risk Memo:** Evaluated an urgent VP of Sales request to deploy an unvetted startup AI email assistant (`MailSpark AI`) with tenant-wide mailbox read/write access, no SOC 2 or penetration test, and default AI model-training clauses. Outlined practical executive options including scoped piloting, contractual risk transfer, and formal Risk Acceptance sign-off.

## Repository Structure
```text
m365-bec-incident-and-grc-review/
├── README.md
├── scripts/
│   └── generate_telemetry.py              # Script to reproduce the JSONL dataset
├── data/
│   ├── entra_signin_logs.jsonl            # 94 Entra ID sign-in events (baseline, noise, BEC)
│   ├── entra_audit_logs.jsonl             # Directory and persistence audit events
│   └── exchange_audit_logs.jsonl          # Mailbox rules, reads, sent wire email, deletion
├── company_docs/
│   ├── 01_company_profile_and_policies.md # Fictional company context and legacy policies
│   └── 02_vendor_ai_request_email.md      # VP of Sales AI tool request email
├── detections/
│   ├── m365_bec_hunting.kql               # Microsoft Sentinel KQL queries
│   └── m365_bec_rules.yml                 # Sigma detection rule
└── docs/
    ├── part1_soc_investigation_report.md  # SOC investigation and containment report
    └── part2_grc_assessment_report.md     # NIST CSF 2.0 gap analysis, risk register, and AI memo
```

## Methodology & AI-Assisted Workflow
Given the rise of AI in the technical space and day-to-day security work, I made the decision to intentionally build this project using an AI-assisted workflow, making sure that the analysis and verification processes stayed centered on human reasoning (me). To practice against realistic cloud telemetry without access to a live enterprise environment, I used AI to generate the fictional company profile, legacy policies, and the Python script that produced the noisy M365 logs, as well as to assist with query syntax lookup and report structuring. All log triage, signal-vs-noise filtering, attack chain diagnosis, containment planning, and GRC/vendor risk decisions were performed and thought through by me directly. The goal of this project was to practice realistic investigative and risk-management thinking, build hands-on muscle memory, and show my willingness to learn and adapt to modern security workflows.
