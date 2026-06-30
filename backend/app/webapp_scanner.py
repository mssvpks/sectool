"""Web application security scanner — checks headers, SSL, common misconfigs."""
import logging
import re
import socket
import ssl
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

_REQUIRED_HEADERS = {
    "Strict-Transport-Security": ("High", "HSTS missing — browsers will not enforce HTTPS"),
    "Content-Security-Policy": ("Medium", "CSP missing — increases XSS risk"),
    "X-Frame-Options": ("Medium", "Clickjacking protection missing"),
    "X-Content-Type-Options": ("Low", "MIME sniffing protection missing — add 'nosniff'"),
    "Referrer-Policy": ("Low", "Referrer-Policy missing — may leak sensitive URLs"),
    "Permissions-Policy": ("Low", "Permissions-Policy missing"),
}

_BAD_HEADERS = {
    "Server": "Server header exposes technology stack",
    "X-Powered-By": "X-Powered-By exposes backend technology",
    "X-AspNet-Version": "ASP.NET version exposed",
    "X-AspNetMvc-Version": "ASP.NET MVC version exposed",
}

_SENSITIVE_PATHS = [
    ("/.git/HEAD",        "Critical", "Git repository exposed — source code and secrets may be accessible"),
    ("/.env",             "Critical", ".env file exposed — credentials/API keys may be readable"),
    ("/wp-config.php.bak","Critical", "WordPress config backup exposed"),
    ("/phpinfo.php",      "High",     "phpinfo() output exposed — reveals server config"),
    ("/server-status",    "Medium",   "Apache server-status exposed"),
    ("/actuator",         "High",     "Spring Boot Actuator exposed — management endpoints accessible"),
    ("/actuator/env",     "Critical", "Spring Actuator /env exposes environment variables"),
    ("/admin",            "Low",      "Admin panel path exists — verify auth is enforced"),
    ("/robots.txt",       "Info",     "robots.txt accessible (informational)"),
    ("/.well-known/security.txt", "Info", "security.txt present (good practice)"),
]

_XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><script>alert(1)</script>',
    "javascript:alert(1)",
]

_OPEN_REDIRECT_PAYLOADS = [
    "//evil.example.com",
    "https://evil.example.com",
]


def _fetch(url: str, timeout: int = 10) -> tuple[int, dict, str]:
    """Returns (status_code, headers_dict, body_snippet)."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecTool-Scanner/1.0"})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(4096).decode(errors="replace")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, body
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, headers, ""
    except Exception:
        return 0, {}, ""


def _check_ssl(host: str, port: int = 443) -> list[dict]:
    findings = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
                cipher = ssock.cipher()

                # Protocol version check
                if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append({
                        "type": "ssl_weak_protocol",
                        "title": f"Weak TLS protocol: {protocol}",
                        "severity": "High",
                        "description": f"{protocol} is deprecated and vulnerable. Upgrade to TLS 1.2+.",
                    })

                # Certificate expiry
                if cert:
                    expire_str = cert.get("notAfter", "")
                    if expire_str:
                        expire_dt = datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (expire_dt - datetime.now(timezone.utc)).days
                        if days_left < 0:
                            findings.append({"type": "ssl_expired", "title": "SSL certificate expired", "severity": "Critical",
                                             "description": f"Certificate expired {abs(days_left)} days ago."})
                        elif days_left < 14:
                            findings.append({"type": "ssl_expiring", "title": f"SSL certificate expires in {days_left} days", "severity": "High",
                                             "description": "Renew certificate immediately to avoid outage."})
                        elif days_left < 30:
                            findings.append({"type": "ssl_expiring", "title": f"SSL certificate expires in {days_left} days", "severity": "Medium",
                                             "description": "Certificate renewal due soon."})

                # Weak cipher
                if cipher and cipher[0]:
                    c = cipher[0].upper()
                    if "RC4" in c or "DES" in c or "NULL" in c or "EXPORT" in c or "MD5" in c:
                        findings.append({
                            "type": "ssl_weak_cipher",
                            "title": f"Weak cipher suite: {cipher[0]}",
                            "severity": "High",
                            "description": "Cipher suite provides weak encryption. Disable in server config.",
                        })
    except ssl.SSLError as e:
        findings.append({"type": "ssl_error", "title": f"SSL error: {e}", "severity": "Medium",
                         "description": "SSL handshake failed — certificate may be self-signed or misconfigured."})
    except Exception:
        pass
    return findings


def scan_webapp(url: str) -> dict[str, Any]:
    """
    Scan a web application for security misconfigurations.
    Returns structured findings list.
    """
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    findings: list[dict] = []
    errors: list[str] = []

    # Parse host for SSL check
    host = url.split("//", 1)[-1].split("/")[0].split(":")[0]

    # ── 1. Base request + header analysis ─────────────────────────────────────
    status, headers, body = _fetch(url)
    if status == 0:
        # Try HTTP fallback
        http_url = url.replace("https://", "http://")
        status, headers, body = _fetch(http_url)
        if status > 0:
            findings.append({
                "type": "no_https",
                "title": "Site does not serve HTTPS",
                "severity": "High",
                "description": "All traffic is unencrypted. Enable TLS on the server.",
            })

    if status == 0:
        errors.append(f"Could not reach {url}")
        return {"url": url, "status": 0, "findings": findings, "errors": errors}

    # Security headers
    for header, (severity, desc) in _REQUIRED_HEADERS.items():
        if header.lower() not in headers:
            findings.append({
                "type": "missing_header",
                "title": f"Missing security header: {header}",
                "severity": severity,
                "description": desc,
            })

    # Information disclosure headers
    for header, desc in _BAD_HEADERS.items():
        if header.lower() in headers:
            findings.append({
                "type": "info_disclosure",
                "title": f"Information disclosure via header: {header}: {headers[header.lower()]}",
                "severity": "Low",
                "description": desc,
            })

    # HSTS with short max-age
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        match = re.search(r"max-age=(\d+)", hsts)
        if match and int(match.group(1)) < 31536000:
            findings.append({
                "type": "weak_hsts",
                "title": f"HSTS max-age too short: {match.group(1)}s",
                "severity": "Low",
                "description": "Recommended HSTS max-age is at least 31536000 (1 year).",
            })

    # ── 2. Sensitive path enumeration ─────────────────────────────────────────
    base = url.rstrip("/")
    for path, severity, desc in _SENSITIVE_PATHS:
        if severity == "Info":
            continue
        path_status, _, path_body = _fetch(f"{base}{path}")
        if path_status in (200, 301, 302, 403):
            # 403 on admin = exists but protected (low severity)
            actual_sev = "Low" if path_status == 403 else severity
            findings.append({
                "type": "sensitive_path",
                "title": f"Sensitive path accessible: {path} (HTTP {path_status})",
                "severity": actual_sev,
                "description": desc,
                "path": path,
            })
            # Extra check: .git/HEAD contains "ref:"
            if path == "/.git/HEAD" and "ref:" in path_body:
                findings[-1]["severity"] = "Critical"

    # ── 3. Basic XSS reflection test ──────────────────────────────────────────
    for payload in _XSS_PAYLOADS[:1]:
        test_url = f"{base}/?q={urllib.request.quote(payload)}"
        _, _, xss_body = _fetch(test_url)
        if payload in xss_body:
            findings.append({
                "type": "reflected_xss",
                "title": "Potential reflected XSS vulnerability",
                "severity": "High",
                "description": f"Input '{payload}' was reflected in the response without encoding. "
                               "Verify this is not exploitable.",
            })
            break

    # ── 4. Open redirect probe ────────────────────────────────────────────────
    for redir in _OPEN_REDIRECT_PAYLOADS[:1]:
        test_url = f"{base}/?url={urllib.request.quote(redir)}&next={urllib.request.quote(redir)}&redirect={urllib.request.quote(redir)}"
        r_status, r_headers, _ = _fetch(test_url)
        location = r_headers.get("location", "")
        if r_status in (301, 302, 303, 307, 308) and "evil.example.com" in location:
            findings.append({
                "type": "open_redirect",
                "title": "Open redirect vulnerability",
                "severity": "Medium",
                "description": "Application redirects to attacker-controlled URL. Can be used for phishing.",
            })
            break

    # ── 5. SSL checks ─────────────────────────────────────────────────────────
    if url.startswith("https://"):
        findings.extend(_check_ssl(host))

    # ── 6. Cookie flags ───────────────────────────────────────────────────────
    set_cookie = headers.get("set-cookie", "")
    if set_cookie:
        if "httponly" not in set_cookie.lower():
            findings.append({
                "type": "cookie_flag",
                "title": "Session cookie missing HttpOnly flag",
                "severity": "Medium",
                "description": "JavaScript can access session cookie — XSS becomes session hijacking.",
            })
        if "secure" not in set_cookie.lower() and url.startswith("https://"):
            findings.append({
                "type": "cookie_flag",
                "title": "Session cookie missing Secure flag",
                "severity": "Medium",
                "description": "Cookie may be sent over HTTP. Add the Secure attribute.",
            })
        if "samesite" not in set_cookie.lower():
            findings.append({
                "type": "cookie_flag",
                "title": "Session cookie missing SameSite attribute",
                "severity": "Low",
                "description": "SameSite=Strict or Lax prevents CSRF attacks via cookie.",
            })

    # ── 7. Directory listing ──────────────────────────────────────────────────
    if any(phrase in body.lower() for phrase in ("index of /", "directory listing", "parent directory")):
        findings.append({
            "type": "directory_listing",
            "title": "Directory listing enabled",
            "severity": "Medium",
            "description": "Server exposes file directory structure. Disable in web server config.",
        })

    return {
        "url": url,
        "status": status,
        "findings": findings,
        "errors": errors,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
