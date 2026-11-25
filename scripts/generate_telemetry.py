#!/usr/bin/env python3
"""
Generates a realistic simulated Microsoft 365 / Entra ID + Exchange Online telemetry dataset
for the SilverMesa Hospitality Group BEC Incident & GRC Case Study.

Includes normal baseline corporate activity, a benign VPN red herring, low-level password spray
noise, and a multi-stage Business Email Compromise (BEC) attack chain.
"""

import json
import os
import random
from datetime import datetime, timedelta, timezone

random.seed(42)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

# Base date: 2026-11-17 (Tuesday), PST is UTC-8
BASE_UTC = datetime(2026, 11, 17, 15, 0, 0, tzinfo=timezone.utc)  # 07:00 AM PST

EMPLOYEES = [
    ("m.chen@silvermesagroup.com", "Finance Manager", "Las Vegas, NV", "72.193.44.18", "SM-FIN-LT04", "Windows 11", "Edge"),
    ("d.ortega@silvermesagroup.com", "VP of Sales", "Las Vegas, NV", "72.193.44.18", "SM-SLS-LT01", "Windows 11", "Chrome"),
    ("r.patel@silvermesagroup.com", "IT Manager", "Las Vegas, NV", "72.193.44.18", "SM-IT-LT02", "Windows 11", "Edge"),
    ("j.brooks@silvermesagroup.com", "Accounts Payable Specialist", "Henderson, NV", "72.193.44.18", "SM-FIN-LT09", "Windows 11", "Edge"),
    ("t.nguyen@silvermesagroup.com", "Systems Administrator", "North Las Vegas, NV", "72.193.44.18", "SM-IT-LT05", "Windows 11", "Edge"),
    ("s.kowalski@silvermesagroup.com", "HR Director", "Las Vegas, NV", "72.193.44.18", "SM-HR-LT01", "macOS 15", "Chrome"),
    ("a.foster@silvermesagroup.com", "Revenue Operations Analyst", "Las Vegas, NV", "72.193.44.18", "SM-SLS-LT11", "Windows 11", "Chrome"),
    ("k.morales@silvermesagroup.com", "Guest Services Manager", "Las Vegas, NV", "72.193.44.18", "SM-OPS-LT03", "Windows 11", "Edge"),
    ("l.bennett@silvermesagroup.com", "Marketing Coordinator", "Phoenix, AZ", "68.104.22.91", "SM-MKT-MB02", "macOS 15", "Safari"),
    ("c.rivera@silvermesagroup.com", "Procurement Lead", "Las Vegas, NV", "72.193.44.18", "SM-FIN-LT12", "Windows 11", "Edge"),
]

APPS = ["Microsoft 365", "Microsoft Teams", "Outlook Online", "SharePoint Online", "OneDrive"]


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_signin_logs():
    events = []

    # 1. Normal corporate background sign-ins (07:00 AM - 10:30 AM PST => 15:00Z - 18:30Z)
    for _ in range(85):
        user, role, loc, ip, device, os_name, browser = random.choice(EMPLOYEES)
        offset_sec = random.randint(0, 12600)
        ts = BASE_UTC + timedelta(seconds=offset_sec)
        events.append({
            "timestamp_utc": iso(ts),
            "category": "SignInLogs",
            "userPrincipalName": user,
            "appDisplayName": random.choice(APPS),
            "ipAddress": ip,
            "location": loc,
            "asnOrg": "Cox Communications Enterprise",
            "deviceName": device,
            "isManagedDevice": True,
            "os": os_name,
            "browser": browser,
            "status": "Success",
            "errorCode": 0,
            "mfaResult": "MFA satisfied by claim in token",
            "conditionalAccessStatus": "success",
            "riskLevel": "none",
        })

    # 2. Benign red herring: d.ortega (VP of Sales) legitimately traveling in Dallas, TX on hotel Wi-Fi + corporate laptop
    events.append({
        "timestamp_utc": "2026-11-17T16:40:12Z",  # 08:40 AM PST
        "category": "SignInLogs",
        "userPrincipalName": "d.ortega@silvermesagroup.com",
        "appDisplayName": "Microsoft Teams",
        "ipAddress": "104.12.88.203",
        "location": "Dallas, TX",
        "asnOrg": "AT&T Business Wi-Fi",
        "deviceName": "SM-SLS-LT01",
        "isManagedDevice": True,
        "os": "Windows 11",
        "browser": "Chrome",
        "status": "Success",
        "errorCode": 0,
        "mfaResult": "MFA completed via Authenticator App",
        "conditionalAccessStatus": "success",
        "riskLevel": "low",
    })

    # 3. Low-level external password spray noise (08:05 AM - 08:07 AM PST => 16:05Z - 16:07Z) - ALL FAILED
    spray_targets = [
        "j.brooks@silvermesagroup.com",
        "k.morales@silvermesagroup.com",
        "a.foster@silvermesagroup.com",
        "c.rivera@silvermesagroup.com",
    ]
    for idx, target in enumerate(spray_targets):
        ts = datetime(2026, 11, 17, 16, 5, 10, tzinfo=timezone.utc) + timedelta(seconds=idx * 17)
        events.append({
            "timestamp_utc": iso(ts),
            "category": "SignInLogs",
            "userPrincipalName": target,
            "appDisplayName": "Office 365 Exchange Online",
            "ipAddress": "185.220.101.44",
            "location": "Amsterdam, NL",
            "asnOrg": "Tor Exit Node / Research Network",
            "deviceName": "",
            "isManagedDevice": False,
            "os": "Linux",
            "browser": "Python-Requests",
            "status": "Failure",
            "errorCode": 50126,
            "failureReason": "Invalid username or password",
            "mfaResult": "Not triggered",
            "conditionalAccessStatus": "notApplied",
            "riskLevel": "medium",
        })

    # 4. ATTACK CHAIN: m.chen legitimate login at 09:11 AM PST (17:11:04Z)
    events.append({
        "timestamp_utc": "2026-11-17T17:11:04Z",
        "category": "SignInLogs",
        "userPrincipalName": "m.chen@silvermesagroup.com",
        "appDisplayName": "Outlook Online",
        "ipAddress": "72.193.44.18",
        "location": "Las Vegas, NV",
        "asnOrg": "Cox Communications Enterprise",
        "deviceName": "SM-FIN-LT04",
        "isManagedDevice": True,
        "os": "Windows 11",
        "browser": "Edge",
        "status": "Success",
        "errorCode": 0,
        "mfaResult": "MFA completed via Authenticator App",
        "conditionalAccessStatus": "success",
        "riskLevel": "none",
    })

    # 5. ATTACK CHAIN: Malicious sign-in from Frankfurt VPS 12 mins later (09:23:41 AM PST => 17:23:41Z)
    events.append({
        "timestamp_utc": "2026-11-17T17:23:41Z",
        "category": "SignInLogs",
        "userPrincipalName": "m.chen@silvermesagroup.com",
        "appDisplayName": "Office 365 Shell WCSS-Client",
        "ipAddress": "91.214.124.88",
        "location": "Frankfurt, DE",
        "asnOrg": "CloudHost VPS GmbH (AS206092)",
        "deviceName": "",
        "isManagedDevice": False,
        "os": "Linux",
        "browser": "Firefox 131.0",
        "status": "Success",
        "errorCode": 0,
        "mfaResult": "MFA satisfied by imported session claim (AitM suspected)",
        "conditionalAccessStatus": "success",
        "riskLevel": "high",
    })

    # 6. Follow-up sign-in to My Security Info portal to register attacker's MFA device
    events.append({
        "timestamp_utc": "2026-11-17T17:24:55Z",
        "category": "SignInLogs",
        "userPrincipalName": "m.chen@silvermesagroup.com",
        "appDisplayName": "My Signins / Security Info",
        "ipAddress": "91.214.124.88",
        "location": "Frankfurt, DE",
        "asnOrg": "CloudHost VPS GmbH (AS206092)",
        "deviceName": "",
        "isManagedDevice": False,
        "os": "Linux",
        "browser": "Firefox 131.0",
        "status": "Success",
        "errorCode": 0,
        "mfaResult": "MFA satisfied by claim in token",
        "conditionalAccessStatus": "success",
        "riskLevel": "high",
    })

    # 7. Sign-in to Exchange Online / OWA from Frankfurt VPS
    events.append({
        "timestamp_utc": "2026-11-17T17:27:14Z",
        "category": "SignInLogs",
        "userPrincipalName": "m.chen@silvermesagroup.com",
        "appDisplayName": "Outlook Online",
        "ipAddress": "91.214.124.88",
        "location": "Frankfurt, DE",
        "asnOrg": "CloudHost VPS GmbH (AS206092)",
        "deviceName": "",
        "isManagedDevice": False,
        "os": "Linux",
        "browser": "Firefox 131.0",
        "status": "Success",
        "errorCode": 0,
        "mfaResult": "MFA satisfied by newly registered authenticator",
        "conditionalAccessStatus": "success",
        "riskLevel": "high",
    })

    events.sort(key=lambda x: x["timestamp_utc"])
    out_path = os.path.join(DATA_DIR, "entra_signin_logs.jsonl")
    with open(out_path, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    return len(events)


def generate_audit_logs():
    events = [
        # Normal IT directory events
        {
            "timestamp_utc": "2026-11-17T15:32:10Z",
            "category": "AuditLogs",
            "operationName": "Reset user password",
            "initiatedBy": "t.nguyen@silvermesagroup.com",
            "targetResource": "k.morales@silvermesagroup.com",
            "ipAddress": "72.193.44.18",
            "result": "success",
            "details": "Standard Helpdesk Ticket #4102 password reset",
        },
        {
            "timestamp_utc": "2026-11-17T16:15:44Z",
            "category": "AuditLogs",
            "operationName": "Add member to group",
            "initiatedBy": "r.patel@silvermesagroup.com",
            "targetResource": "GRP-Marketing-SharePoint",
            "ipAddress": "72.193.44.18",
            "result": "success",
            "details": "Added l.bennett@silvermesagroup.com per onboarding request",
        },
        {
            "timestamp_utc": "2026-11-17T16:50:02Z",
            "category": "AuditLogs",
            "operationName": "Update user",
            "initiatedBy": "s.kowalski@silvermesagroup.com",
            "targetResource": "a.foster@silvermesagroup.com",
            "ipAddress": "72.193.44.18",
            "result": "success",
            "details": "Updated job title field in directory",
        },
        # ATTACK CHAIN — Persistence #1: Attacker registers rogue MFA Authenticator App
        {
            "timestamp_utc": "2026-11-17T17:25:19Z",
            "category": "AuditLogs",
            "operationName": "User registered security info",
            "initiatedBy": "m.chen@silvermesagroup.com",
            "targetResource": "m.chen@silvermesagroup.com",
            "ipAddress": "91.214.124.88",
            "result": "success",
            "details": "Registered new MFA method: Microsoft Authenticator App (Device: Pixel-Emulator-09)",
        },
        # ATTACK CHAIN — Persistence #2: Attacker grants OAuth consent to rogue app
        {
            "timestamp_utc": "2026-11-17T17:26:52Z",
            "category": "AuditLogs",
            "operationName": "Consent to application",
            "initiatedBy": "m.chen@silvermesagroup.com",
            "targetResource": "Office365 Document Sync",
            "appId": "9f4e2c11-7b31-4a90-81c2-5e8d1a004f22",
            "ipAddress": "91.214.124.88",
            "result": "success",
            "details": "Delegated permissions granted: Mail.ReadWrite, MailboxSettings.ReadWrite, offline_access (Unverified Publisher)",
        },
    ]

    events.sort(key=lambda x: x["timestamp_utc"])
    out_path = os.path.join(DATA_DIR, "entra_audit_logs.jsonl")
    with open(out_path, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    return len(events)


def generate_exchange_logs():
    events = [
        # Normal mailbox operations
        {
            "timestamp_utc": "2026-11-17T15:45:00Z",
            "category": "ExchangeAudit",
            "operation": "MailItemsAccessed",
            "userId": "j.brooks@silvermesagroup.com",
            "clientIP": "72.193.44.18",
            "userAgent": "Microsoft Outlook 16.0",
            "details": "Accessed 4 items in Inbox",
        },
        {
            "timestamp_utc": "2026-11-17T16:22:18Z",
            "category": "ExchangeAudit",
            "operation": "New-InboxRule",
            "userId": "l.bennett@silvermesagroup.com",
            "clientIP": "68.104.22.91",
            "userAgent": "Safari/17.6",
            "ruleName": "Newsletter Sorting",
            "ruleParameters": "SubjectContainsWords=['Weekly Digest']; MoveToFolder='Newsletters'; MarkAsRead=False",
        },
        {
            "timestamp_utc": "2026-11-17T16:58:11Z",
            "category": "ExchangeAudit",
            "operation": "Send",
            "userId": "c.rivera@silvermesagroup.com",
            "clientIP": "72.193.44.18",
            "recipient": "vendors@desertsupply.example",
            "subject": "Q4 Linen Delivery Schedule Confirmation",
        },
        # ATTACK CHAIN — Defense Evasion: Hidden "." inbox rule
        {
            "timestamp_utc": "2026-11-17T17:28:10Z",
            "category": "ExchangeAudit",
            "operation": "New-InboxRule",
            "userId": "m.chen@silvermesagroup.com",
            "clientIP": "91.214.124.88",
            "userAgent": "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0",
            "ruleName": ".",
            "ruleParameters": "SubjectOrBodyContainsWords=['invoice','wire','ACH','payment','bank']; MoveToFolder='RSS Feeds'; MarkAsRead=True; StopProcessingRules=True",
        },
        # ATTACK CHAIN — Collection: Reading Finance vendor invoice emails
        {
            "timestamp_utc": "2026-11-17T17:31:05Z",
            "category": "ExchangeAudit",
            "operation": "MailItemsAccessed",
            "userId": "m.chen@silvermesagroup.com",
            "clientIP": "91.214.124.88",
            "userAgent": "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0",
            "details": "Accessed 14 items matching search 'invoice OR wire' (including thread: 'Apex Linen Supply - Q4 Invoice #44812 - $84,500')",
        },
        # ATTACK CHAIN — BEC Wire Fraud Attempt: Sending spoofed payment-change email to vendor
        {
            "timestamp_utc": "2026-11-17T17:36:22Z",
            "category": "ExchangeAudit",
            "operation": "Send",
            "userId": "m.chen@silvermesagroup.com",
            "clientIP": "91.214.124.88",
            "userAgent": "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0",
            "recipient": "ar@apexlinensupply.example",
            "subject": "RE: Q4 Invoice #44812 - Urgent Updated ACH/Wire Routing Instructions",
            "details": "Sent email instructing vendor/AP thread to redirect $84,500 payment to external account",
        },
        # ATTACK CHAIN — Attacker deletes sent email to cover tracks
        {
            "timestamp_utc": "2026-11-17T17:37:04Z",
            "category": "ExchangeAudit",
            "operation": "HardDelete",
            "userId": "m.chen@silvermesagroup.com",
            "clientIP": "91.214.124.88",
            "userAgent": "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0",
            "details": "Deleted item from Sent Items: 'RE: Q4 Invoice #44812 - Urgent Updated ACH/Wire Routing Instructions'",
        },
    ]

    events.sort(key=lambda x: x["timestamp_utc"])
    out_path = os.path.join(DATA_DIR, "exchange_audit_logs.jsonl")
    with open(out_path, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    return len(events)


if __name__ == "__main__":
    n_signin = generate_signin_logs()
    n_audit = generate_audit_logs()
    n_exch = generate_exchange_logs()
    print(f"Generated dataset in {DATA_DIR}:")
    print(f"  - entra_signin_logs.jsonl:   {n_signin} events")
    print(f"  - entra_audit_logs.jsonl:    {n_audit} events")
    print(f"  - exchange_audit_logs.jsonl: {n_exch} events")
