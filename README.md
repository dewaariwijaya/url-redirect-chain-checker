# URL Redirect Chain Checker

Trace a URL's redirect chain hop by hop — without blindly following it — and
flag the hops that deserve a second look:

- **URL shorteners** (bit.ly, t.co, …) hiding the real destination
- **Cross-domain jumps** mid-chain
- **HTTPS → HTTP downgrades** where encryption is lost
- **Meta-refresh redirects** hiding in an HTML page body
- **Very long chains** and **redirect loops**

Handy before clicking a suspicious link, and for auditing your own site's
redirect hygiene (old URLs, www/non-www, http→https).

Pure Python 3 standard library — no installs. It sends plain GET requests and
never submits forms, sends cookies, or executes JavaScript.

## Usage

```bash
python3 redirect_chain_checker.py https://bit.ly/some-link
python3 redirect_chain_checker.py http://github.com
python3 redirect_chain_checker.py --sample          # canned example, no network
python3 redirect_chain_checker.py --json https://example.com
```

Exit code is `0` for a clean chain, `1` when there are findings — so it drops
into scripts and CI checks for your own site's redirects.

## Example

`python3 redirect_chain_checker.py --sample`

```
Redirect chain for: https://bit.ly/3example
------------------------------------------------------------
  1. [301] https://bit.ly/3example
       -> https://tracker.example.net/click?id=42
  2. [302] https://tracker.example.net/click?id=42
       -> http://shop.example.com/landing
  3. [200] http://shop.example.com/landing
------------------------------------------------------------
Final destination: http://shop.example.com/landing
Redirects: 2

Findings:
  [!] Hop 1: bit.ly is a URL shortener -- the real destination was hidden until now.
  [!] Hop 1: cross-domain jump bit.ly -> example.net.
  [!] Hop 2: HTTPS -> HTTP downgrade (tracker.example.net -> shop.example.com); encryption is lost from here on.
  [!] Hop 2: cross-domain jump example.net -> example.com.

Verdict: REVIEW
```

## How it works

Each hop is fetched with redirect-following disabled, so every `301/302/303/
307/308` and its `Location` header is inspected before moving on. Relative
`Location` values are resolved, loops are detected by remembering visited
URLs, and a final HTML page is scanned for `<meta http-equiv="refresh">`
redirects. Cross-domain detection compares registrable domains (with a small
built-in list of two-part public suffixes like `co.jp`).

## Authorised use only

Check URLs you own, administer, or have permission to test, plus public links
you are vetting before opening them. This tool only reads public redirect
responses; do not use it to probe systems you are not authorised to access.

## License

MIT — see [LICENSE](LICENSE).
