#!/usr/bin/env python3
"""export_browser_cookies.py - launch Chrome, let the operator log in, save cookies.

This is for authorized engagements where the operator owns the account. It opens
a dedicated Chrome profile window, waits for the target API to return 200, then
writes the session cookies into an identities JSON file for the harness.

The operator must complete login manually. Cookie values are never printed.
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print("playwright is required for cookie export. Install it with:\n"
          "  pip install playwright\n"
          "  python3 -m playwright install chrome", file=sys.stderr)
    raise SystemExit(2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True, choices=["owner", "tester", "admin"])
    ap.add_argument("--out", required=True, help="identities JSON to merge into")
    ap.add_argument("--login-url", required=True)
    ap.add_argument("--check-url", required=True,
                    help="API URL that returns 200 only when logged in")
    ap.add_argument("--inspectiv", default="",
                    help="optional X-Inspectiv-Tester value")
    ap.add_argument("--profile", default="",
                    help="persistent Chrome profile directory")
    ap.add_argument("--window-width", type=int, default=1280,
                    help="Chrome window width (default 1280)")
    ap.add_argument("--window-height", type=int, default=560,
                    help="Chrome window height (default 560; use ~560 on a 1364x616 display)")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--require-api-200", action="store_true",
                    help="only save after the check URL returns 200")
    args = ap.parse_args()

    profile = args.profile or f"/tmp/opencode/browser-{args.role}"
    Path(profile).mkdir(parents=True, exist_ok=True)
    extra = {"X-Inspectiv-Tester": args.inspectiv} if args.inspectiv else {}

    with sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            user_data_dir=profile,
            channel="chrome",
            headless=False,
            args=["--no-sandbox", "--disable-blink-features=AutomationControlled",
                  f"--window-size={args.window_width},{args.window_height}",
                  "--window-position=0,0"],
            viewport={"width": args.window_width, "height": args.window_height},
            extra_http_headers=extra,
        )
        page = context.pages[0] if context.pages else context.new_page()
        try:
            page.goto(args.login_url, wait_until="domcontentloaded", timeout=60000)
        except Exception as exc:  # noqa: BLE001
            print(f"[{args.role}] navigation warning: {exc}")

        print(f"[{args.role}] log in in the Chrome window. "
              f"Waiting up to {args.timeout}s; saves when the page leaves "
              f"the sign-in URL or {args.check_url} returns 200")
        deadline = time.time() + args.timeout
        last_note = 0
        while time.time() < deadline:
            api_ok = False
            try:
                response = context.request.get(args.check_url, timeout=30000)
                api_ok = response.status == 200
            except Exception:
                pass
            try:
                cookies = context.cookies([args.login_url, args.check_url])
                current_url = page.url
            except Exception:
                cookies, current_url = [], ""
            left_login = ("/sign_in" not in current_url
                          and "/signin" not in current_url
                          and args.login_url.rstrip("/") not in current_url)
            if cookies and (api_ok or (left_login
                                       and not args.require_api_200)):
                cookie_header = "; ".join(
                    f"{c['name']}={c['value']}" for c in cookies)
                path = Path(args.out)
                data = (json.load(open(path)) if path.exists()
                        else {"identities": {}})
                headers = {"Cookie": cookie_header}
                if args.inspectiv:
                    headers["X-Inspectiv-Tester"] = args.inspectiv
                entry = data.setdefault("identities", {}).setdefault(
                    args.role, {})
                entry.setdefault("headers", {}).update(headers)
                entry.setdefault("path_vars", {})
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(data, indent=2))
                os.chmod(path, 0o600)
                print(f"[{args.role}] saved {len(cookies)} cookie(s) to {path} "
                      f"(api_ok={api_ok}, url={current_url[:80]})")
                return 0
            if time.time() - last_note > 15:
                last_note = time.time()
                print(f"[{args.role}] waiting: url={current_url[:80]} "
                      f"cookies={len(cookies)}")
            time.sleep(2)

        print(f"[{args.role}] timed out waiting for login")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
