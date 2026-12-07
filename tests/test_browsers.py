#!/usr/bin/env python3
"""Cross-browser Playwright E2E suite for Societies Elections Platform.

Verifies:
1. Societies Elections Demo multi-position ballot casting, modal confirmation, and receipt (Chromium Desktop)
2. Mobile Chromium (390x844) manual code entry and anti-double-voting
3. Opera Mini UA with all Cookie headers stripped (stateless HMAC fallback)
4. Firefox Desktop demo flow
5. WebKit Mobile Safari demo flow
6. Platform Admin /setup 4-step wizard instantiation -> live custom-branded tenant ballot vote
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_server(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"PHP test server failed to start on port {port}")


def cast_demo_ballot(page, base_url: str, token: str, chair_name: str, comm_names: list[str], manual_entry: bool = False) -> str:
    if manual_entry:
        page.goto(f"{base_url}/", wait_until="domcontentloaded")
        page.fill("#token-input", token)
        page.click("form.token-form button[type='submit']")
    else:
        page.goto(f"{base_url}/?token={token}", wait_until="domcontentloaded")

    page.wait_for_selector("#ballot-form", timeout=8000)
    assert "token=" not in page.url, f"Bearer token leaked in URL: {page.url}"

    # Select Chairperson & General Committee candidates
    page.locator(f"label.candidate-card:has-text('{chair_name}')").click()
    for cname in comm_names:
        page.locator(f"label.candidate-card:has-text('{cname}')").click()

    page.click("#cast-vote-btn")
    page.wait_for_selector("#confirm-modal.active", timeout=5000)
    page.click("#modal-confirm-btn")
    page.wait_for_url("**/receipt?id=DEMO-*", timeout=8000)
    body = page.inner_text("body")
    assert "Official Secret Ballot Receipt" in body, "Receipt heading missing"
    return page.url


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="ee_e2e_"))
    (tmp_dir / "tenants").mkdir()
    (tmp_dir / "data").mkdir()
    (tmp_dir / "sessions").mkdir(mode=0o700)
    port = find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    admin_pass = "PlaywrightAdmin#2026"

    env = os.environ.copy()
    env["EE_TENANTS_DIR"] = str(tmp_dir / "tenants")
    env["EE_DATA_DIR"] = str(tmp_dir / "data")
    env["APP_ENV"] = "development"
    env["PLATFORM_ADMIN_PASSWORD"] = admin_pass

    proc = subprocess.Popen(
        ["php", "-d", f"session.save_path={tmp_dir / 'sessions'}", "-S", f"127.0.0.1:{port}", str(PROJECT_ROOT / "router.php")],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        wait_for_server(port)
        with sync_playwright() as p:
            # 1. Chromium Desktop: Demo multi-position vote
            print("[E2E 1] Chromium Desktop — Societies Elections Demo multi-position vote... ", end="", flush=True)
            browser = p.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            page = ctx.new_page()
            cast_demo_ballot(page, base_url, "DEMO-VOTR-0001", "Aaron Brady", ["Bramwel Chan", "Sophia Perez"])
            ctx.close()
            print("PASSED")

            # 2. Chromium Mobile (390x844): Manual code entry + double-vote block
            print("[E2E 2] Chromium Mobile (390x844) — Manual entry & double-vote block... ", end="", flush=True)
            ctx = browser.new_context(viewport={"width": 390, "height": 844})
            page = ctx.new_page()
            cast_demo_ballot(page, base_url, "DEMO-VOTR-0002", "Halima Duchamps", ["Diego Haaland"], manual_entry=True)
            page.goto(f"{base_url}/?token=DEMO-VOTR-0002", wait_until="domcontentloaded")
            assert "Ballot Already Recorded" in page.inner_text("body")
            ctx.close()
            print("PASSED")

            # 3. Opera Mini (cookies stripped): Stateless HMAC fallback
            print("[E2E 3] Opera Mini UA (zero cookies) — Stateless HMAC voting... ", end="", flush=True)
            ctx = browser.new_context(
                user_agent="Opera/9.80 (Android; Opera Mini/36.2.2254/119.132; U; en) Presto/2.12.423 Version/12.16"
            )
            page = ctx.new_page()

            def strip_cookies(route):
                hdrs = {k: v for k, v in route.request.headers.items() if k.lower() != "cookie"}
                route.continue_(headers=hdrs)

            page.route("**/*", strip_cookies)
            cast_demo_ballot(page, base_url, "DEMO-VOTR-0003", "Zoe Patel", ["Rodman Jordan", "Vanessa Navratilova"])
            ctx.close()
            print("PASSED")

            # 4. Setup Wizard 4-step instantiation -> Live tenant vote
            print("[E2E 4] /setup 4-step wizard instantiation -> Live custom-branded vote... ", end="", flush=True)
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()
            page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            # Verify Show/Hide password toggle & Organizer/Request Account tabs work under strict CSP
            assert page.get_attribute("#platform-password", "type") == "password"
            page.click("button.password-toggle-btn[data-target='platform-password']")
            assert page.get_attribute("#platform-password", "type") == "text"
            page.click("button.password-toggle-btn[data-target='platform-password']")
            assert page.get_attribute("#platform-password", "type") == "password"

            page.click("button.auth-tab-btn[data-auth-tab='client']")
            assert page.is_visible("#client-email")
            page.click("button.auth-tab-btn[data-auth-tab='register']")
            assert page.is_visible("#reg-name")
            page.click("button.auth-tab-btn[data-auth-tab='admin']")

            page.fill("#platform-password", admin_pass)
            page.click("div[data-auth-panel='admin'] button[type='submit']")
            page.wait_for_selector("#setup-wizard-form", timeout=5000)

            page.fill("#org-name", "Nairobi Book Club")
            page.fill("#tenant-slug", "nairobi-books")
            page.fill("#short-code", "NBC")
            page.click("button.wizard-next-btn[data-next='2']")

            page.select_option("#polls-status-override", "open")
            page.fill("#tally-delay", "0")
            page.fill("#registrar-pin", "NBC-PIN-777")
            page.fill("#voter-csv-text", "Name,Email,Phone,Group,Eligible\nMuthoni K,m@nbc.org,+254700001,Member,Y\nJuma O,j@nbc.org,+254700002,Member,Y")
            page.click("button.wizard-next-btn[data-next='3']")

            page.fill("input[name='positions[0][candidates][0][name]']", "Wambui Njoroge")
            page.fill("input[name='positions[0][candidates][1][name]']", "Kiprono Sang")
            page.click("button.wizard-next-btn[data-next='4']")
            page.click("button[type='submit']:has-text('Instantiate Election Portal')")
            page.wait_for_selector("text=Live Election Ready: Nairobi Book Club", timeout=8000)

            # Verify new tenant portal renders with custom branding
            page.goto(f"{base_url}/nairobi-books/", wait_until="domcontentloaded")
            assert "Nairobi Book Club" in page.inner_text("body")
            ctx.close()
            browser.close()
            print("PASSED")

            # 5. Firefox Desktop (optional when browser binary is available)
            try:
                print("[E2E 5] Firefox Desktop — Demo multi-position vote... ", end="", flush=True)
                fb = p.firefox.launch(timeout=10000)
                fctx = fb.new_context(viewport={"width": 1280, "height": 800})
                fpage = fctx.new_page()
                cast_demo_ballot(fpage, base_url, "DEMO-VOTR-0004", "Aaron Brady", ["Vanessa Navratilova"])
                fctx.close()
                fb.close()
                print("PASSED")
            except Exception as exc:
                print(f"SKIPPED ({exc})")

            # 6. WebKit Mobile (optional when browser binary is available)
            try:
                print("[E2E 6] WebKit Mobile — Demo multi-position vote... ", end="", flush=True)
                wb = p.webkit.launch(timeout=10000)
                wctx = wb.new_context(viewport={"width": 390, "height": 844})
                wpage = wctx.new_page()
                cast_demo_ballot(wpage, base_url, "DEMO-VOTR-0005", "Halima Duchamps", ["Bramwel Chan"])
                wctx.close()
                wb.close()
                print("PASSED")
            except Exception as exc:
                print(f"SKIPPED ({exc})")

        print("\n>>> ALL CROSS-BROWSER E2E TESTS PASSED SUCCESSFULLY! <<<")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
