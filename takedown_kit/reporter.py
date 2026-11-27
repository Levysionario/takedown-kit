import datetime
import json
import os
import urllib.parse
from typing import Dict, List


def generate_abuse_report(
    target_url: str,
    hops: List[Dict],
    iocs: Dict[str, List[str]],
    infra_records: List[Dict],
    rdap_records: List[Dict],
    ssl_records: List[Dict],
    html_sha256: str,
    reporter_name: str
) -> str:
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    primary_domain = urllib.parse.urlparse(target_url).netloc.split(":")[0]

    lines = [
        f"Subject: [ABUSE REPORT] Phishing, Malicious Redirection & Deceptive Infrastructure - {primary_domain}",
        f"Date: {today}",
        "Category: Phishing / Malvertising / Deceptive Web Infrastructure",
        "",
        "1. EXECUTIVE SUMMARY",
        f"We are reporting an active malicious redirection, phishing, or deceptive distribution infrastructure hosted at {target_url}.",
        "Automated HTTP tracing and static source analysis confirmed deceptive impersonation and/or unauthorized payload delivery targeting end-users.",
        "",
        "2. HTTP REDIRECTION & DELIVERY TRACE (ANDROID MOBILE USER-AGENT)"
    ]

    for h in hops:
        loc_str = f" -> Location: {h['location']}" if h["location"] else ""
        lines.append(f"- Hop {h['hop']}: [{h['status']}] {h['url']} (Server: {h.get('server', 'N/A')}){loc_str}")

    lines.extend(["", "3. INFRASTRUCTURE, ASN & HOSTING ABUSE ATTRIBUTION"])
    for rec in infra_records:
        lines.append(
            f"- Host: {rec['host']} -> IP: {rec['ip']} | Prefix: {rec['prefix']} | "
            f"AS{rec['asn']} ({rec['as_name']}, {rec['cc']}) | Hosting Abuse: {rec['ip_abuse_email']}"
        )

    if ssl_records:
        lines.extend(["", "4. TLS/SSL CERTIFICATE FINGERPRINTS & SAN PIVOTING"])
        for cert in ssl_records:
            sans_str = ", ".join(cert["sans"][:10]) if cert["sans"] else "None"
            lines.append(
                f"- Host: {cert['host']} | SHA-256: {cert['sha256']} | "
                f"Issuer: {cert['issuer']} | SANs: {sans_str}"
            )

    lines.extend(["", "5. DOMAIN REGISTRAR & CUSTODY DETAILS (RDAP / WHOIS)"])
    for r in rdap_records:
        lines.append(
            f"- Domain: {r['domain']} | Registrar: {r['registrar']} | "
            f"Registrar Abuse: {r['abuse_email']} | Created: {r['created']} | NS: {r['nameservers']}"
        )

    lines.extend(["", "6. EXTRACTED INDICATORS OF COMPROMISE (IoCs)"])
    if html_sha256:
        lines.append(f"- Landing Page SHA-256: {html_sha256}")
    if iocs["domains"]:
        lines.append("- Suspicious Referenced Domains: " + ", ".join(iocs["domains"][:25]))
    if iocs["webhooks"]:
        lines.append("- Exfiltration Webhooks Detected: " + ", ".join(iocs["webhooks"]))
    if iocs["api_routes"]:
        lines.append("- Suspicious API/Auth Endpoints: " + ", ".join(iocs["api_routes"][:15]))
    if iocs["iframes"]:
        lines.append("- Embedded Iframes: " + ", ".join(iocs["iframes"][:10]))
    if iocs["scripts"]:
        lines.append("- External Scripts: " + ", ".join(iocs["scripts"][:10]))
    if iocs["histats_ids"]:
        lines.append("- Histats Tracker IDs: " + ", ".join(iocs["histats_ids"]))

    lines.extend([
        "",
        "7. REQUESTED ACTION",
        "We respectfully request that the responsible Hosting Provider (ASN owner) and Domain Registrar investigate this infrastructure and immediately suspend hosting services / domain resolution in accordance with your Acceptable Use and Anti-Abuse policies.",
        "",
        "Raw HTTP trace logs, HTML source captures, and extracted script samples (renamed as .txt) are attached for verification.",
        "",
        "Best regards,",
        reporter_name
    ])

    return "\n".join(lines)


def export_bundle(
    out_dir: str,
    target_url: str,
    timestamp: str,
    html_sha256: str,
    hops: List[Dict],
    infra_records: List[Dict],
    rdap_records: List[Dict],
    ssl_records: List[Dict],
    iocs: Dict[str, List[str]],
    reporter_name: str
) -> tuple:
    report_text = generate_abuse_report(
        target_url=target_url,
        hops=hops,
        iocs=iocs,
        infra_records=infra_records,
        rdap_records=rdap_records,
        ssl_records=ssl_records,
        html_sha256=html_sha256,
        reporter_name=reporter_name
    )

    report_path = os.path.join(out_dir, "ABUSE_REPORT.txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_text)

    json_path = os.path.join(out_dir, "iocs_bundle.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "target": target_url,
            "timestamp": timestamp,
            "html_sha256": html_sha256,
            "hops": hops,
            "infrastructure": infra_records,
            "tls_certificates": ssl_records,
            "rdap": rdap_records,
            "iocs": {k: v for k, v in iocs.items() if k != "inline_scripts"}
        }, f, indent=2)

    return report_path, json_path
