import argparse
import concurrent.futures
import datetime
import hashlib
import os
import sys
import urllib.parse
from typing import Set

from . import __version__
from .intel import (
    get_registrable_domain,
    inspect_host_parallel,
    inspect_ssl_cert,
    is_benign_domain,
    query_crtsh,
    query_rdap_domain,
)
from .parsers import extract_iocs_from_html, sanitize_filename, save_script_evidence
from .reporter import export_bundle
from .tracer import trace_redirects


def banner():
    print("=" * 76)
    print(f"  TAKEDOWN-KIT v{__version__} | Modular Threat Intel & Infrastructure Pivoting CLI")
    print("=" * 76)


def run_investigation(raw_url: str, reporter: str, no_crt: bool, workers: int):
    target_url = raw_url.strip()
    if not target_url:
        return
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base_host = sanitize_filename(urllib.parse.urlparse(target_url).netloc)
    out_dir = f"Evidence_{base_host}_{timestamp}"
    os.makedirs(out_dir, exist_ok=True)

    print(f"\n[*] Target URL  : {target_url}")
    print(f"[*] Output Dir  : {os.path.abspath(out_dir)}\n")

    print("[1/6] Tracing HTTP & client-side redirection chain (Mobile User-Agent)...")
    hops, final_html = trace_redirects(target_url)
    for h in hops:
        print(f"      Hop {h['hop']}: [{h['status']}] {h['url']} (Server: {h.get('server', 'N/A')})")
        if h["location"]:
            print(f"             -> {h['location']}")

    html_sha256 = ""
    if final_html:
        html_bytes = final_html.encode("utf-8", errors="replace")
        html_sha256 = hashlib.sha256(html_bytes).hexdigest()
        html_path = os.path.join(out_dir, "final_landing.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(final_html)
        print(f"      [+] Saved decompressed HTML ({len(final_html)} chars | SHA-256: {html_sha256[:16]}...) -> final_landing.html")

    print("\n[2/6] Extracting IoCs, webhooks and filtering benign third-party assets...")
    last_url = hops[-1]["url"] if hops else target_url
    raw_iocs = extract_iocs_from_html(final_html, last_url)

    suspicious_domains = [d for d in raw_iocs["domains"] if not is_benign_domain(d)]
    filtered_iocs = {**raw_iocs, "domains": suspicious_domains}

    saved_js = save_script_evidence(filtered_iocs, out_dir)
    print(f"      [+] Suspicious Domains: {len(suspicious_domains)} (Filtered out {len(raw_iocs['domains']) - len(suspicious_domains)} benign)")
    print(f"      [+] Ext JS: {len(filtered_iocs['scripts'])} | Inline JS: {len(filtered_iocs['inline_scripts'])} | APIs: {len(filtered_iocs['api_routes'])} | Webhooks: {len(filtered_iocs['webhooks'])}")
    if saved_js:
        print(f"      [+] Saved script evidence (.txt): {', '.join(saved_js)}")

    target_domains: Set[str] = set()
    for h in hops:
        netloc = urllib.parse.urlparse(h["url"]).netloc.split(":")[0].lower()
        if netloc and not is_benign_domain(netloc):
            target_domains.add(netloc)
    for dom in suspicious_domains:
        target_domains.add(dom)

    expanded_hosts: Set[str] = set(target_domains)
    if not no_crt:
        print("\n[3/6] Enumerating subdomains via crt.sh (Certificate Transparency)...")
        for dom in list(target_domains)[:5]:
            subs = query_crtsh(dom)
            for s in subs:
                expanded_hosts.add(s)
        print(f"      [+] Total unique suspicious hosts to resolve: {len(expanded_hosts)}")
    else:
        print("\n[3/6] Skipping crt.sh enumeration (--no-crt).")

    print(f"\n[4/6] Resolving IPs, BGP/ASN & Hosting Abuse contacts ({workers} threads)...")
    infra_records = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(inspect_host_parallel, host): host for host in sorted(expanded_hosts)}
        for future in concurrent.futures.as_completed(futures):
            for rec in future.result():
                infra_records.append(rec)
                flag = f" [DIRECT HOST -> {rec['ip_abuse_email']}]" if not rec["is_cdn"] else ""
                print(f"      {rec['host']} -> {rec['ip']} | AS{rec['asn']} ({rec['as_name']}){flag}")

    infra_records.sort(key=lambda x: x["host"])

    print("\n[5/6] Inspecting TLS/SSL Certificates & SANs...")
    ssl_records = []
    for dom in sorted(target_domains)[:8]:
        cert = inspect_ssl_cert(dom)
        if cert["sha256"] != "N/A":
            ssl_records.append(cert)
            print(f"      {dom} -> SHA-256: {cert['sha256'][:16]}... | Issuer: {cert['issuer']}")

    print("\n[6/6] Querying RDAP / WHOIS for Registrar & Abuse Contacts...")
    rdap_records = []
    seen_roots = set()
    for dom in sorted(target_domains):
        reg_dom = get_registrable_domain(dom)
        if reg_dom in seen_roots:
            continue
        seen_roots.add(reg_dom)
        rdap = query_rdap_domain(reg_dom)
        rdap_records.append(rdap)
        print(f"      {reg_dom} -> Registrar: {rdap['registrar']} | Abuse Email: {rdap['abuse_email']}")

    report_path, json_path = export_bundle(
        out_dir=out_dir,
        target_url=target_url,
        timestamp=timestamp,
        html_sha256=html_sha256,
        hops=hops,
        infra_records=infra_records,
        rdap_records=rdap_records,
        ssl_records=ssl_records,
        iocs=filtered_iocs,
        reporter_name=reporter
    )

    print("\n" + "=" * 76)
    print("  INVESTIGATION COMPLETE - EVIDENCE PACKAGE READY")
    print("=" * 76)
    print(f"  1. Abuse Report (Copy & Send) : {report_path}")
    print(f"  2. Structured IoCs (JSON)     : {json_path}")
    print(f"  3. Raw Attachments Folder     : {out_dir}/")
    print("=" * 76)


def main():
    banner()
    parser = argparse.ArgumentParser(
        description="Takedown-Kit: Modular Threat Intelligence & Abuse Report Generator"
    )
    parser.add_argument("url", nargs="?", help="Target suspicious URL or domain (optional: prompts interactively if omitted)")
    parser.add_argument("-f", "--file", help="Path to a .txt file containing one URL/domain per line")
    parser.add_argument("--reporter", default="Vitor Levy Santos", help="Reporter name")
    parser.add_argument("--no-crt", action="store_true", help="Skip crt.sh subdomain enumeration")
    parser.add_argument("--workers", type=int, default=15, help="Parallel threads for DNS/ASN/RDAP lookups")
    args = parser.parse_args()

    if args.file:
        if not os.path.isfile(args.file):
            print(f"[!] Arquivo não encontrado: {args.file}")
            sys.exit(1)
        with open(args.file, "r", encoding="utf-8") as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        print(f"[*] Modo Lote: {len(targets)} alvo(s) carregado(s) de {args.file}")
        for idx, t in enumerate(targets, 1):
            print(f"\n>>> Alvo [{idx}/{len(targets)}]")
            run_investigation(t, args.reporter, args.no_crt, args.workers)
        return

    if args.url:
        run_investigation(args.url, args.reporter, args.no_crt, args.workers)
        return

    while True:
        try:
            user_input = input("\n[?] Digite a URL ou domínio suspeito (ou 'sair' para encerrar): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n[*] Encerrado.")
            break
        if not user_input or user_input.lower() in ("sair", "exit", "quit", "q"):
            print("[*] Encerrado.")
            break
        run_investigation(user_input, args.reporter, args.no_crt, args.workers)


if __name__ == "__main__":
    main()
