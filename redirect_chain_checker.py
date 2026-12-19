#!/usr/bin/env python3
"""URL Redirect Chain Checker.

Trace a URL's redirect chain hop by hop -- without blindly following it --
and flag the hops that deserve a second look:

  * URL shorteners hiding the real destination
  * hops that jump to a completely different domain
  * HTTPS -> HTTP downgrades (encryption lost mid-chain)
  * very long chains and redirect loops
  * meta-refresh redirects hiding in an HTML page

Useful before clicking a suspicious link, and for auditing your own
site's redirect hygiene (old URLs, www/non-www, http->https).

Standard library only. It sends plain GET requests and never submits
forms, sends cookies, or executes JavaScript.

Authorised use only: check URLs you own, administer, or have permission
to test, plus public links you are vetting before opening them.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "redirect-chain-checker/1.0 (+https://github.com/dewaariwijaya/url-redirect-chain-checker)"
MAX_HOPS = 15
TIMEOUT = 10

# Well-known URL shorteners / redirectors that hide the final destination.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
    "v.gd", "clck.ru", "lnkd.in", "youtu.be", "amzn.to", "fb.me",
    "trib.al", "dlvr.it", "ift.tt", "shorte.st", "adf.ly", "bc.vc",
}

REDIRECT_STATUSES = {301, 302, 303, 307, 308}
META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]+content\s*=\s*'
    r'["\'][^"\']*?url\s*=\s*([^"\'>]+)',
    re.IGNORECASE,
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Stop urllib from following redirects so we can inspect each hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def registrable_domain(host):
    """Best-effort registrable domain (last two labels).

    Good enough for spotting cross-domain hops; not a public-suffix list.
    """
    host = (host or "").lower().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # Common two-part public suffixes (co.jp, com.au, ...).
    if parts[-2] in {"co", "com", "org", "net", "ac", "gov", "ne", "or"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def fetch_hop(url):
    """GET one URL without following redirects.

    Returns (status, headers_dict, body_snippet).
    """
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        # 3xx and 4xx/5xx land here; headers are still what we need.
        try:
            body = e.read(65536).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, dict(e.headers or {}), body


def trace(url, max_hops=MAX_HOPS):
    """Walk the redirect chain. Returns (hops, findings)."""
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    hops = []
    findings = []
    seen = set()
    current = url

    for i in range(max_hops + 1):
        parsed = urllib.parse.urlparse(current)
        host = (parsed.hostname or "").lower()

        if current in seen:
            findings.append(f"Redirect loop: {current} was already visited.")
            break
        seen.add(current)

        try:
            status, headers, body = fetch_hop(current)
        except Exception as e:  # DNS failure, TLS error, timeout, ...
            hops.append({"url": current, "status": None, "error": str(e)})
            findings.append(f"Could not fetch {current}: {e}")
            break

        location = headers.get("Location") or headers.get("location")
        hop = {"url": current, "status": status}
        if location:
            hop["location"] = urllib.parse.urljoin(current, location)
        hops.append(hop)

        if host in SHORTENERS:
            findings.append(f"Hop {i + 1}: {host} is a URL shortener -- "
                            "the real destination was hidden until now.")

        if status in REDIRECT_STATUSES and location:
            nxt = urllib.parse.urljoin(current, location)
            nxt_parsed = urllib.parse.urlparse(nxt)
            if parsed.scheme == "https" and nxt_parsed.scheme == "http":
                findings.append(f"Hop {i + 1}: HTTPS -> HTTP downgrade "
                                f"({host} -> {nxt_parsed.hostname}); "
                                "encryption is lost from here on.")
            if registrable_domain(host) != registrable_domain(nxt_parsed.hostname):
                findings.append(f"Hop {i + 1}: cross-domain jump "
                                f"{registrable_domain(host)} -> "
                                f"{registrable_domain(nxt_parsed.hostname)}.")
            if status in (307, 308):
                pass  # method-preserving; nothing extra to flag
            current = nxt
            continue

        # Not an HTTP redirect: check for a meta-refresh hiding in HTML.
        ctype = (headers.get("Content-Type") or "").lower()
        if "text/html" in ctype and body:
            m = META_REFRESH_RE.search(body)
            if m:
                nxt = urllib.parse.urljoin(current, m.group(1).strip())
                findings.append(f"Hop {i + 1}: meta-refresh redirect in the "
                                f"page body -> {nxt} (easy to miss).")
                hops[-1]["location"] = nxt
                hops[-1]["meta_refresh"] = True
                current = nxt
                continue
        break
    else:
        findings.append(f"Chain longer than {max_hops} hops -- stopped. "
                        "Very long chains are a red flag on their own.")

    redirects = sum(1 for h in hops if h.get("location"))
    if redirects >= 4:
        findings.append(f"{redirects} redirects in total -- long chains "
                        "slow users down and can hide the destination.")
    return hops, findings


# Canned chain for --sample: shortener -> cross-domain -> downgrade -> page.
SAMPLE_HOPS = [
    {"url": "https://bit.ly/3example", "status": 301,
     "location": "https://tracker.example.net/click?id=42"},
    {"url": "https://tracker.example.net/click?id=42", "status": 302,
     "location": "http://shop.example.com/landing"},
    {"url": "http://shop.example.com/landing", "status": 200},
]
SAMPLE_FINDINGS = [
    "Hop 1: bit.ly is a URL shortener -- the real destination was hidden until now.",
    "Hop 1: cross-domain jump bit.ly -> example.net.",
    "Hop 2: HTTPS -> HTTP downgrade (tracker.example.net -> shop.example.com); "
    "encryption is lost from here on.",
    "Hop 2: cross-domain jump example.net -> example.com.",
]


def report(url, hops, findings):
    print(f"Redirect chain for: {url}")
    print("-" * 60)
    for i, hop in enumerate(hops, 1):
        if hop.get("error"):
            print(f"  {i}. ERROR  {hop['url']}")
            print(f"       {hop['error']}")
            continue
        kind = "meta-refresh" if hop.get("meta_refresh") else str(hop["status"])
        print(f"  {i}. [{kind}] {hop['url']}")
        if hop.get("location"):
            print(f"       -> {hop['location']}")
    print("-" * 60)
    final = hops[-1]["url"] if hops else url
    redirects = sum(1 for h in hops if h.get("location"))
    print(f"Final destination: {final}")
    print(f"Redirects: {redirects}")
    if findings:
        print("\nFindings:")
        for f in findings:
            print(f"  [!] {f}")
    else:
        print("\nFindings: none -- clean chain.")
    verdict = "REVIEW" if findings else "CLEAN"
    print(f"\nVerdict: {verdict}")
    return verdict


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Trace a URL's redirect chain and flag risky hops.")
    ap.add_argument("url", nargs="?", help="URL to check (https:// assumed if omitted)")
    ap.add_argument("--sample", action="store_true",
                    help="show a canned example chain (no network)")
    ap.add_argument("--json", action="store_true", help="output JSON")
    ap.add_argument("--max-hops", type=int, default=MAX_HOPS,
                    help=f"maximum redirects to follow (default {MAX_HOPS})")
    args = ap.parse_args(argv)

    if args.sample:
        url, hops, findings = "https://bit.ly/3example", SAMPLE_HOPS, SAMPLE_FINDINGS
    elif args.url:
        url = args.url
        hops, findings = trace(url, max_hops=args.max_hops)
    else:
        ap.error("give a URL or use --sample")

    if args.json:
        print(json.dumps({"input": url, "hops": hops, "findings": findings},
                         indent=2))
        return 0
    verdict = report(url, hops, findings)
    return 0 if verdict == "CLEAN" else 1


if __name__ == "__main__":
    sys.exit(main())
