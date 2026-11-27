import os
import re
import ssl
import urllib.parse
import urllib.request
from typing import Dict, List

from .config import BENIGN_ROOT_DOMAINS, BENIGN_SCRIPT_KEYWORDS, MOBILE_UA, SECOND_LEVEL_TLDS
from .tracer import decode_http_body


def sanitize_filename(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", name)


def _is_valid_hostname(host: str) -> bool:
    if not host or "." not in host:
        return False
    return bool(re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", host))


def _is_benign_url(url: str) -> bool:
    host = urllib.parse.urlparse(url).netloc.split(":")[0].lower().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        reg = host
    else:
        last_two = ".".join(parts[-2:])
        reg = ".".join(parts[-3:]) if (last_two in SECOND_LEVEL_TLDS and len(parts) >= 3) else last_two
    return reg in BENIGN_ROOT_DOMAINS


def extract_iocs_from_html(html: str, base_url: str) -> Dict[str, List[str]]:
    urls = set(re.findall(r"""(?:src|href|action)\s*=\s*["']([^"']+)["']""", html, re.IGNORECASE))
    raw_http = set(re.findall(r"""https?://[^\s"'<>\\]+""", html, re.IGNORECASE))
    js_endpoints = set(re.findall(r"""(?:fetch|axios\.(?:post|get)|open)\s*\(\s*["']([^"']+)["']""", html, re.IGNORECASE))
    all_links = urls.union(raw_http).union(js_endpoints)

    external_domains = set()
    scripts = set()
    iframes = set()
    api_routes = set()

    for link in all_links:
        if link.startswith(("whatsapp://", "intent://", "mailto:", "tel:", "javascript:", "data:")):
            continue
        full_link = urllib.parse.urljoin(base_url, link)
        parsed = urllib.parse.urlparse(full_link)
        if parsed.scheme not in ("http", "https"):
            continue
        if parsed.netloc:
            host = parsed.netloc.split(":")[0].lower()
            if _is_valid_hostname(host):
                external_domains.add(host)
        if ".js" in parsed.path.lower() or "cloudfront.net" in full_link.lower():
            scripts.add(full_link)
        if any(k in full_link.lower() for k in ("/api/", "webhook", "discord.com/api", "api.telegram.org", ".php", "/auth", "/login")):
            api_routes.add(full_link)

    for iframe_src in re.findall(r"""<iframe[^>]+src\s*=\s*["']([^"']+)["']""", html, re.IGNORECASE):
        iframes.add(urllib.parse.urljoin(base_url, iframe_src))

    histats_ids = re.findall(r"""histats\.com/0\.gif\?(\d+)""", html, re.IGNORECASE)
    cf_tokens = re.findall(r"""token["']?\s*[:=]\s*["']([a-f0-9]{32})["']""", html, re.IGNORECASE)
    webhooks = re.findall(
        r"""https://(?:discord(?:app)?\.com/api/webhooks/[^\s"'<>]+|api\.telegram\.org/bot[^\s"'<>]+)""",
        html,
        re.IGNORECASE
    )
    inline_scripts = re.findall(r"""<script[^>]*>(.*?)</script>""", html, re.IGNORECASE | re.DOTALL)
    non_empty_inline = [s.strip() for s in inline_scripts if len(s.strip()) > 30]

    return {
        "domains": sorted(external_domains),
        "scripts": sorted(scripts),
        "iframes": sorted(iframes),
        "api_routes": sorted(api_routes),
        "webhooks": sorted(set(webhooks)),
        "histats_ids": sorted(set(histats_ids)),
        "cf_analytics_tokens": sorted(set(cf_tokens)),
        "inline_scripts": non_empty_inline,
    }


def save_script_evidence(iocs: Dict[str, List[str]], out_dir: str) -> List[str]:
    saved_files = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    count = 0
    for sc_url in iocs["scripts"]:
        if count >= 4:
            break
        if _is_benign_url(sc_url) or any(cdn in sc_url.lower() for cdn in BENIGN_SCRIPT_KEYWORDS):
            continue
        try:
            req = urllib.request.Request(sc_url, headers={"User-Agent": MOBILE_UA})
            with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
                content = decode_http_body(resp.read(), resp.headers)
                if len(content) > 20:
                    parsed = urllib.parse.urlparse(sc_url)
                    base_name = os.path.basename(parsed.path) or f"external_script_{count+1}.js"
                    safe_name = sanitize_filename(base_name) + ".txt"
                    full_path = os.path.join(out_dir, safe_name)
                    with open(full_path, "w", encoding="utf-8") as f:
                        f.write(f"// Source URL: {sc_url}\n\n" + content)
                    saved_files.append(safe_name)
                    count += 1
        except Exception:
            continue

    if iocs["inline_scripts"]:
        inline_path = os.path.join(out_dir, "inline_scripts_extracted.js.txt")
        with open(inline_path, "w", encoding="utf-8") as f:
            for idx, block in enumerate(iocs["inline_scripts"], 1):
                f.write(f"// === INLINE SCRIPT BLOCK #{idx} ===\n{block}\n\n")
        saved_files.append("inline_scripts_extracted.js.txt")

    return saved_files
