import hashlib
import json
import re
import socket
import ssl
import urllib.parse
import urllib.request
from typing import Dict, List

from .config import (
    BENIGN_ROOT_DOMAINS,
    CDN_ASNS,
    MOBILE_UA,
    SECOND_LEVEL_TLDS,
    SHARED_HOSTING_SUFFIXES,
)


def get_registrable_domain(hostname: str) -> str:
    host = hostname.lower().strip().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in SECOND_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def get_investigative_root(hostname: str) -> str:
    """Preserva o subdomínio do atacante se estiver em plataformas compartilhadas (ex: *.pages.dev)."""
    host = hostname.lower().strip().rstrip(".")
    reg = get_registrable_domain(host)
    if reg in SHARED_HOSTING_SUFFIXES:
        parts = host.split(".")
        reg_parts = reg.split(".")
        if len(parts) > len(reg_parts):
            return ".".join(parts[-(len(reg_parts) + 1):])
    return reg


def is_benign_domain(hostname: str) -> bool:
    reg = get_registrable_domain(hostname)
    return reg in BENIGN_ROOT_DOMAINS


def query_crtsh(domain: str) -> List[str]:
    inv_root = get_investigative_root(domain)
    if get_registrable_domain(inv_root) in BENIGN_ROOT_DOMAINS:
        return [domain.lower()]

    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(inv_root)}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": MOBILE_UA})
    subdomains = {domain.lower(), inv_root.lower()}
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            for entry in data:
                name_val = entry.get("name_value", "")
                for line in name_val.splitlines():
                    clean = line.strip().lower().lstrip("*.")
                    if (clean == inv_root or clean.endswith("." + inv_root)) and "@" not in clean:
                        subdomains.add(clean)
    except Exception:
        pass
    return sorted(subdomains)


def inspect_ssl_cert(hostname: str, port: int = 443) -> Dict:
    """Conecta na porta 443 para extrair SANs, Emissor e Fingerprint SHA-256 do certificado TLS."""
    info = {"host": hostname, "issuer": "N/A", "not_after": "N/A", "sha256": "N/A", "sans": []}
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((hostname, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)
                    if der_cert:
                        info["sha256"] = hashlib.sha256(der_cert).hexdigest()
                    cert_dict = ssock.getpeercert()
                    if cert_dict:
                        issuer_tuples = cert_dict.get("issuer", ())
                        issuer_flat = {k: v for item in issuer_tuples for k, v in item}
                        info["issuer"] = issuer_flat.get("organizationName", issuer_flat.get("commonName", "Unknown"))
                        info["not_after"] = cert_dict.get("notAfter", "Unknown")
                        sans = [val for typ, val in cert_dict.get("subjectAltName", ()) if typ == "DNS"]
                        info["sans"] = sorted(set(sans))
                    return info
        except ssl.SSLCertVerificationError:
            continue
        except Exception:
            break
    return info


def resolve_ips(hostname: str) -> List[str]:
    ips = set()
    try:
        infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
        for info in infos:
            ips.add(info[4][0])
    except Exception:
        pass
    return sorted(ips)


def query_cymru_asn(ip: str) -> Dict[str, str]:
    result = {"ip": ip, "asn": "Unknown", "prefix": "Unknown", "cc": "Unknown", "as_name": "Unknown"}
    try:
        with socket.create_connection(("whois.cymru.com", 43), timeout=10) as sock:
            sock.sendall(f" -v {ip}\r\n".encode("ascii"))
            response = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
            lines = response.decode("utf-8", errors="replace").strip().splitlines()
            if len(lines) >= 2:
                cols = [c.strip() for c in lines[1].split("|")]
                if len(cols) >= 7:
                    result = {
                        "asn": cols[0],
                        "ip": cols[1],
                        "prefix": cols[2],
                        "cc": cols[3],
                        "as_name": cols[6]
                    }
    except Exception as e:
        result["as_name"] = f"Lookup failed ({e})"
    return result


def parse_vcard_field(vcard_list: list, field_name: str) -> str:
    for item in vcard_list:
        if isinstance(item, list) and len(item) >= 4 and item[0] == field_name:
            return str(item[3])
    return ""


def query_ip_rdap_abuse(ip: str) -> Dict[str, str]:
    url = f"https://rdap.org/ip/{ip}"
    req = urllib.request.Request(url, headers={"User-Agent": MOBILE_UA, "Accept": "application/rdap+json, application/json"})
    info = {"ip": ip, "net_name": "Unknown", "abuse_email": "Not listed in IP RDAP", "cidr": "Unknown"}
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            info["net_name"] = data.get("name", "Unknown")
            start_ip = data.get("startAddress", "")
            end_ip = data.get("endAddress", "")
            if start_ip and end_ip:
                info["cidr"] = f"{start_ip} - {end_ip}"

            for ent in data.get("entities", []):
                roles = ent.get("roles", [])
                vcard = ent.get("vcardArray", [])
                if len(vcard) >= 2:
                    email = parse_vcard_field(vcard[1], "email")
                    if email and ("abuse" in roles or info["abuse_email"] == "Not listed in IP RDAP"):
                        info["abuse_email"] = email
                for sub_ent in ent.get("entities", []):
                    sub_roles = sub_ent.get("roles", [])
                    sub_vcard = sub_ent.get("vcardArray", [])
                    if len(sub_vcard) >= 2:
                        sub_email = parse_vcard_field(sub_vcard[1], "email")
                        if sub_email and ("abuse" in sub_roles or info["abuse_email"] == "Not listed in IP RDAP"):
                            info["abuse_email"] = sub_email
    except Exception:
        pass
    return info


def query_whois_fallback(domain: str) -> str:
    tld = domain.split(".")[-1]
    try:
        with socket.create_connection(("whois.iana.org", 43), timeout=10) as sock:
            sock.sendall(f"{tld}\r\n".encode("ascii"))
            resp = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
            text = resp.decode("utf-8", errors="replace")
            m = re.search(r"whois:\s*(\S+)", text, re.IGNORECASE)
            if m:
                tld_whois = m.group(1)
                with socket.create_connection((tld_whois, 43), timeout=10) as sock2:
                    sock2.sendall(f"{domain}\r\n".encode("ascii"))
                    resp2 = b""
                    while True:
                        chunk = sock2.recv(4096)
                        if not chunk:
                            break
                        resp2 += chunk
                    raw = resp2.decode("utf-8", errors="replace")
                    reg = re.search(r"(?:Registrar|Sponsoring Registrar):\s*(.+)", raw, re.IGNORECASE)
                    if reg:
                        return f"{reg.group(1).strip()} (via {tld_whois})"
                    return f"Registry WHOIS ({tld_whois}) - manual check required"
    except Exception:
        pass
    return "No public RDAP/WHOIS endpoint"


def query_rdap_domain(domain: str) -> Dict[str, str]:
    reg_domain = get_registrable_domain(domain)
    url = f"https://rdap.org/domain/{urllib.parse.quote(reg_domain)}"
    req = urllib.request.Request(url, headers={"User-Agent": MOBILE_UA, "Accept": "application/rdap+json, application/json"})

    info = {
        "domain": reg_domain,
        "registrar": "Unknown",
        "abuse_email": "Not listed in RDAP",
        "created": "Unknown",
        "expires": "Unknown",
        "nameservers": "Unknown",
        "status": "Unknown"
    }

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            info["status"] = ", ".join(data.get("status", []))
            ns_list = [ns.get("ldhName", "") for ns in data.get("nameservers", []) if ns.get("ldhName")]
            if ns_list:
                info["nameservers"] = ", ".join(ns_list)

            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    info["created"] = ev.get("eventDate", "Unknown")
                elif ev.get("eventAction") == "expiration":
                    info["expires"] = ev.get("eventDate", "Unknown")

            for ent in data.get("entities", []):
                roles = ent.get("roles", [])
                if "registrar" in roles:
                    vcard = ent.get("vcardArray", [])
                    if len(vcard) >= 2:
                        fn = parse_vcard_field(vcard[1], "fn")
                        if fn:
                            info["registrar"] = fn
                    for sub_ent in ent.get("entities", []):
                        if "abuse" in sub_ent.get("roles", []):
                            sub_vcard = sub_ent.get("vcardArray", [])
                            if len(sub_vcard) >= 2:
                                email = parse_vcard_field(sub_vcard[1], "email")
                                if email:
                                    info["abuse_email"] = email
                if "abuse" in roles:
                    vcard = ent.get("vcardArray", [])
                    if len(vcard) >= 2:
                        email = parse_vcard_field(vcard[1], "email")
                        if email:
                            info["abuse_email"] = email
    except Exception:
        info["registrar"] = query_whois_fallback(reg_domain)

    return info


def inspect_host_parallel(host: str) -> List[Dict]:
    records = []
    ips = resolve_ips(host)
    for ip in ips:
        asn_info = query_cymru_asn(ip)
        asn_num = asn_info["asn"]
        if asn_num in CDN_ASNS:
            ip_abuse = {
                "net_name": f"{CDN_ASNS[asn_num]} CDN/Proxy",
                "abuse_email": f"abuse@{CDN_ASNS[asn_num].lower().split()[0]}.com",
                "cidr": asn_info["prefix"]
            }
        else:
            ip_abuse = query_ip_rdap_abuse(ip)
        records.append({
            "host": host,
            **asn_info,
            "net_name": ip_abuse["net_name"],
            "ip_abuse_email": ip_abuse["abuse_email"],
            "is_cdn": asn_num in CDN_ASNS
        })
    return records

