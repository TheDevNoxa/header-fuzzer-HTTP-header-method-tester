#!/usr/bin/env python3
"""
header-fuzzer — HTTP header & method tester
Author : Noxa (Valentin Lagarde)
Usage  : python3 header_fuzzer.py -u https://example.com
"""

import argparse
import urllib.request
import urllib.error
import json
from dataclasses import dataclass, field

HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS",
                "HEAD", "TRACE", "CONNECT"]

INTERESTING_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-Generator",
    "X-Backend-Server", "Via", "X-Forwarded-For", "X-Real-IP",
    "X-Debug", "X-Request-Id", "CF-RAY", "X-Cache",
]

CORS_ORIGINS = [
    "https://evil.com",
    "null",
    "http://localhost",
    "https://attacker.example.com",
]

@dataclass
class Finding:
    severity: str
    category: str
    detail: str

@dataclass
class FuzzResult:
    url: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity, category, detail):
        self.findings.append(Finding(severity, category, detail))


def make_request(url: str, method: str = "GET",
                 extra_headers: dict | None = None,
                 timeout: float = 7.0) -> tuple[int, dict, str]:
    req = urllib.request.Request(url, method=method)
    req.add_header("User-Agent", "Mozilla/5.0 (NoxaFuzzer/1.0)")
    if extra_headers:
        for k, v in extra_headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = dict(resp.headers)
            body = resp.read(512).decode("utf-8", errors="ignore")
            return resp.status, headers, body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), ""
    except Exception as e:
        return 0, {}, str(e)


def check_allowed_methods(result: FuzzResult, url: str) -> None:
    allowed = []
    for method in HTTP_METHODS:
        code, headers, _ = make_request(url, method=method)
        if code not in (0, 405, 501):
            allowed.append((method, code))
    if "TRACE" in [m for m, _ in allowed]:
        result.add("MEDIUM", "HTTP Methods", "TRACE method allowed — potential XST risk")
    if "PUT" in [m for m, _ in allowed]:
        result.add("HIGH", "HTTP Methods", "PUT method allowed — file upload may be possible")
    if "DELETE" in [m for m, _ in allowed]:
        result.add("HIGH", "HTTP Methods", "DELETE method allowed")
    result.add("INFO", "HTTP Methods", f"Allowed: {', '.join(m for m,_ in allowed)}")


def check_info_disclosure(result: FuzzResult, headers: dict) -> None:
    found = []
    for h in INTERESTING_HEADERS:
        for key, val in headers.items():
            if key.lower() == h.lower():
                found.append(f"{h}: {val[:80]}")
    if found:
        for f in found:
            sev = "MEDIUM" if any(kw in f.lower() for kw in ("powered", "aspnet", "version", "generator")) else "LOW"
            result.add(sev, "Info Disclosure", f)
    else:
        result.add("INFO", "Info Disclosure", "No obvious technology headers found")


def check_cors(result: FuzzResult, url: str) -> None:
    for origin in CORS_ORIGINS:
        code, headers, _ = make_request(url, extra_headers={"Origin": origin})
        acao = ""
        for k, v in headers.items():
            if k.lower() == "access-control-allow-origin":
                acao = v
        if acao == "*":
            result.add("MEDIUM", "CORS", "Wildcard CORS: Access-Control-Allow-Origin: *")
            break
        elif acao == origin:
            result.add("HIGH", "CORS", f"Reflected Origin in CORS: {origin} → {acao}")
            break
        elif acao == "null":
            result.add("HIGH", "CORS", "CORS allows null origin")
            break
    else:
        result.add("INFO", "CORS", "No misconfigured CORS detected")


def check_clickjacking(result: FuzzResult, headers: dict) -> None:
    xfo = next((v for k, v in headers.items() if k.lower() == "x-frame-options"), None)
    csp = next((v for k, v in headers.items() if k.lower() == "content-security-policy"), None)
    if not xfo and (not csp or "frame-ancestors" not in csp.lower()):
        result.add("MEDIUM", "Clickjacking", "No X-Frame-Options or CSP frame-ancestors — clickjacking possible")
    else:
        val = xfo or "CSP frame-ancestors set"
        result.add("INFO", "Clickjacking", f"Protected: {val}")


def check_content_type_sniffing(result: FuzzResult, headers: dict) -> None:
    xcto = next((v for k, v in headers.items() if k.lower() == "x-content-type-options"), None)
    if not xcto or "nosniff" not in xcto.lower():
        result.add("LOW", "MIME Sniffing", "X-Content-Type-Options: nosniff not set")
    else:
        result.add("INFO", "MIME Sniffing", "X-Content-Type-Options: nosniff ✓")


COLORS = {"HIGH": "\033[93m", "MEDIUM": "\033[94m", "LOW": "\033[96m",
          "INFO": "\033[37m", "CRITICAL": "\033[91m"}
RESET = "\033[0m"


def print_results(r: FuzzResult) -> None:
    print(f"\n{'=' * 65}")
    print(f"  HEADER FUZZ RESULTS — {r.url}")
    print(f"{'=' * 65}")
    for f in r.findings:
        color = COLORS.get(f.severity, "")
        print(f"  {color}[{f.severity:<8}]{RESET} {f.category:<22} {f.detail}")
    print(f"{'=' * 65}\n")


def main():
    parser = argparse.ArgumentParser(description="HTTP header & method fuzzer (educational)")
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("--no-methods", action="store_true", help="Skip HTTP method check")
    parser.add_argument("--no-cors",    action="store_true", help="Skip CORS check")
    args = parser.parse_args()

    result = FuzzResult(url=args.url)
    print(f"[*] Fetching base response for {args.url} ...")
    code, headers, body = make_request(args.url)
    if code == 0:
        print(f"[!] Could not reach target")
        return
    print(f"[*] HTTP {code} — {len(headers)} headers\n")

    check_info_disclosure(result, headers)
    check_clickjacking(result, headers)
    check_content_type_sniffing(result, headers)

    if not args.no_cors:
        print("[*] Testing CORS ...")
        check_cors(result, args.url)

    if not args.no_methods:
        print("[*] Testing HTTP methods ...")
        check_allowed_methods(result, args.url)

    print_results(result)


if __name__ == "__main__":
    main()
