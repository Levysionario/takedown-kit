# Takedown-Kit

Modular Threat Intelligence, Infrastructure Pivoting & Abuse Report Generator CLI.

Built with Python standard library (zero required dependencies) for rapid triage of phishing, malvertising, and deceptive web infrastructure, generating structured IoC bundles (JSON) and ready-to-send abuse reports (TXT).

## Features

- **HTTP & Client-Side Redirection Tracing:** Follows 301/302/307/308 chains, unpacks Google redirect wrappers, and detects meta-refresh and JavaScript redirects.
- **Optional WAF / TLS Fingerprint Bypass:** Uses standard library urllib by default with automatic fallback to curl_cffi or cloudscraper on Cloudflare 403/503 challenges.
- **IoC & Script Extraction:** Extracts referenced domains, external scripts, inline script blocks, API/auth endpoints, Discord/Telegram webhooks, and landing page SHA-256 hashes while filtering benign CDNs and reverse-proxied brand assets.
- **Parallel Infrastructure Attribution:** Resolves A records, queries Team Cymru BGP/ASN, checks Certificate Transparency logs (crt.sh) with Shared Hosting Suffix awareness, inspects TLS/SSL certificates (SHA-256, Issuer, SANs), and fetches domain/IP RDAP and WHOIS abuse contacts concurrently.
- **Evidence Packaging:** Exports ABUSE_REPORT.txt, structured iocs_bundle.json, decompressed HTML, and .txt-renamed script samples.

## Usage

```bash
python takedown.py https://suspicious-domain.example
python takedown.py                  # Interactive mode
python takedown.py --file targets.txt
```

## Disclaimer

Strictly for defensive security research, threat intelligence collection, and authorized abuse reporting.
