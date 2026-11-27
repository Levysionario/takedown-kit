import gzip
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Dict, List, Tuple

from .config import MOBILE_UA

try:
    from curl_cffi import requests as cffi_requests
    HAS_CURL_CFFI = True
except ImportError:
    HAS_CURL_CFFI = False

try:
    import cloudscraper
    HAS_CLOUDSCRAPER = True
except ImportError:
    HAS_CLOUDSCRAPER = False


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def decode_http_body(body_bytes: bytes, headers) -> str:
    encoding = (headers.get("Content-Encoding", "") if headers else "").lower()
    raw = body_bytes
    try:
        if "gzip" in encoding or raw.startswith(b"\x1f\x8b"):
            raw = gzip.decompress(raw)
        elif "deflate" in encoding:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
    except Exception:
        pass
    return raw.decode("utf-8", errors="replace")


def extract_client_side_redirect(html: str, base_url: str) -> str:
    meta_match = re.search(
        r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)""",
        html,
        re.IGNORECASE
    )
    if meta_match:
        return urllib.parse.urljoin(base_url, meta_match.group(1).strip())

    js_match = re.search(
        r"""(?:window\.location(?:\.href)?|location\.replace)\s*(?:=|\()\s*["']([^"']+)["']""",
        html,
        re.IGNORECASE
    )
    if js_match:
        target = js_match.group(1).strip()
        if target.startswith(("http://", "https://", "/")):
            return urllib.parse.urljoin(base_url, target)
    return ""


def _bypass_waf_fallback(url: str) -> Tuple[int, str, str, str]:
    """
    Fallback opcional para contornar bloqueios TLS/JA3 (HTTP 403/503 da Cloudflare).
    Retorna: (status_code, location_header, server_header, html_body)
    """
    if HAS_CURL_CFFI:
        try:
            resp = cffi_requests.get(
                url,
                impersonate="chrome120",
                headers={"User-Agent": MOBILE_UA, "Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8"},
                allow_redirects=False,
                timeout=15,
                verify=False
            )
            loc = resp.headers.get("Location", "")
            srv = resp.headers.get("Server", "Unknown") + " [curl_cffi]"
            return resp.status_code, loc, srv, resp.text
        except Exception:
            pass

    if HAS_CLOUDSCRAPER:
        try:
            scraper = cloudscraper.create_scraper(browser={"browser": "chrome", "platform": "android", "mobile": True})
            resp = scraper.get(url, allow_redirects=False, timeout=15)
            loc = resp.headers.get("Location", "")
            srv = resp.headers.get("Server", "Unknown") + " [cloudscraper]"
            return resp.status_code, loc, srv, resp.text
        except Exception:
            pass

    return 0, "", "", ""


def _is_waf_block(status: int, server: str, body: str) -> bool:
    if status not in (403, 503):
        return False
    srv_l = server.lower()
    body_l = body.lower()
    waf_markers = ("cloudflare", "cf-browser-verification", "just a moment", "attention required", "ddos-guard", "akamai")
    return any(m in srv_l or m in body_l for m in waf_markers)


def trace_redirects(start_url: str, max_hops: int = 12) -> Tuple[List[Dict], str]:
    hops = []
    current_url = start_url
    final_body = ""
    visited = set()

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx)
    )

    for hop_num in range(1, max_hops + 1):
        if current_url in visited:
            hops.append({"hop": hop_num, "url": current_url, "status": "LOOP_DETECTED", "location": "", "server": "N/A"})
            break
        visited.add(current_url)

        req = urllib.request.Request(
            current_url,
            headers={
                "User-Agent": MOBILE_UA,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7",
                "Accept-Encoding": "gzip, deflate",
            }
        )

        try:
            with opener.open(req, timeout=15) as resp:
                status = resp.getcode()
                body_bytes = resp.read()
                final_body = decode_http_body(body_bytes, resp.headers)
                client_redir = extract_client_side_redirect(final_body, current_url)
                hops.append({
                    "hop": hop_num,
                    "url": current_url,
                    "status": status,
                    "location": client_redir,
                    "server": resp.headers.get("Server", "Unknown")
                })
                if client_redir and client_redir not in visited:
                    current_url = client_redir
                    continue
                break

        except urllib.error.HTTPError as e:
            status = e.code
            location = e.headers.get("Location", "")
            server = e.headers.get("Server", "Unknown")
            err_body = ""
            try:
                err_body = decode_http_body(e.read(), e.headers)
            except Exception:
                pass

            # Tenta bypass automático caso detecte bloqueio de WAF/TLS Fingerprint
            if _is_waf_block(status, server, err_body):
                fb_status, fb_loc, fb_srv, fb_body = _bypass_waf_fallback(current_url)
                if fb_status and fb_status not in (403, 503):
                    status, location, server, err_body = fb_status, fb_loc, fb_srv, fb_body
                elif not HAS_CURL_CFFI and not HAS_CLOUDSCRAPER:
                    server += " (Tip: pip install curl_cffi to bypass WAF)"

            final_body = err_body

            if status in (301, 302, 303, 307, 308) and location:
                hops.append({
                    "hop": hop_num,
                    "url": current_url,
                    "status": status,
                    "location": location,
                    "server": server
                })
                current_url = urllib.parse.urljoin(current_url, location)
                parsed = urllib.parse.urlparse(current_url)
                if "google." in parsed.netloc and parsed.path == "/url":
                    qs = urllib.parse.parse_qs(parsed.query)
                    if "q" in qs and qs["q"]:
                        extracted = qs["q"][0]
                        hops.append({
                            "hop": f"{hop_num}.5",
                            "url": current_url,
                            "status": "GOOGLE_WRAPPER_UNPACKED",
                            "location": extracted,
                            "server": "Google Redirector"
                        })
                        current_url = extracted
            else:
                client_redir = extract_client_side_redirect(final_body, current_url) if status == 200 else ""
                hops.append({
                    "hop": hop_num,
                    "url": current_url,
                    "status": status,
                    "location": client_redir,
                    "server": server
                })
                if client_redir and client_redir not in visited:
                    current_url = client_redir
                    continue
                break

        except Exception as e:
            hops.append({
                "hop": hop_num,
                "url": current_url,
                "status": f"ERROR: {str(e)}",
                "location": "",
                "server": "N/A"
            })
            break

    return hops, final_body

