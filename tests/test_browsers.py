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
        assert page.inner_text(".token-code-prefix").strip() == "DEMO", "Expected DEMO prefix pre-filled"
        assert page.locator(".token-code-dash").count() == 2, "Expected two pre-filled dashes"
        short_code = token[len("DEMO-"):].replace("-", "") if token.startswith("DEMO-") else token.replace("-", "")
        page.click("#token-part-1")
        page.keyboard.type(short_code.lower())
        assert page.input_value("#token-part-1") == short_code[:4].upper(), "Part 1 should auto-uppercase first 4 chars"
        assert page.input_value("#token-part-2") == short_code[4:].upper(), "Auto-advance should populate Part 2"
        assert page.input_value("#token-input") == f"DEMO-{short_code[:4].upper()}-{short_code[4:].upper()}"
        page.click("form.token-form button[type='submit']")
    else:
        page.goto(f"{base_url}/?token={token}", wait_until="domcontentloaded")
        page.wait_for_selector("button:has-text('Continue to My Secret Ballot')", timeout=8000)
        page.click("button:has-text('Continue to My Secret Ballot')")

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
    # Scope receipt assertions to stable data-testid containers (#197 D-24 / R1-04)
    receipt_card = page.locator("[data-testid='receipt-card']")
    assert receipt_card.is_visible(), "Receipt card missing"
    assert "Official Secret Ballot Receipt" in receipt_card.inner_text(), "Receipt heading missing"
    ballot_id_text = page.locator("[data-testid='receipt-ballot-id']").inner_text().strip()
    assert ballot_id_text.startswith("DEMO-"), f"Unexpected ballot ID: {ballot_id_text}"
    summary = page.locator("[data-testid='receipt-selections-summary']")
    assert summary.is_visible(), "On-screen selections summary must be visible on first render"
    summary_text = summary.inner_text()
    assert chair_name in summary_text, f"Chosen chair '{chair_name}' missing from selections summary"
    for cname in comm_names:
        assert cname in summary_text, f"Chosen committee candidate '{cname}' missing from selections summary"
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

            # 1b. Chromium Desktop: Abstain mutual-exclusion grey-out + incomplete submit warning + mixed abstain vote
            print("[E2E 1b] Chromium Desktop — Abstain grey-out, incomplete warning & mixed abstain receipt... ", end="", flush=True)
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            page = ctx.new_page()
            page.goto(f"{base_url}/?token=DEMO-VOTR-0010", wait_until="domcontentloaded")
            page.wait_for_selector("button:has-text('Continue to My Secret Ballot')", timeout=8000)
            page.click("button:has-text('Continue to My Secret Ballot')")
            page.wait_for_selector("#ballot-form", timeout=8000)

            # Clicking submit with nothing clicked MUST show the warning banner and NOT open confirm modal
            page.click("#cast-vote-btn")
            page.wait_for_selector("#ballot-validation-warning:not([hidden])", timeout=3000)
            warn_text = page.inner_text("#ballot-validation-warning")
            assert "Not all boxes that need to be clicked have been clicked" in warn_text, f"Missing incomplete warning: {warn_text}"
            assert not page.locator("#confirm-modal.active").is_visible(), "Confirm modal must not open on incomplete ballot"
            assert page.locator(".position-section.position-incomplete").count() == 2, "Both incomplete sections highlighted"

            # Clicking Abstain on Chairperson MUST grey out & disable all Chairperson candidate checkboxes
            chair_sec = page.locator(".position-section[data-position-id='chairperson']")
            chair_sec.locator("label.abstain-card").click()
            assert chair_sec.locator("input.abstain-checkbox").is_checked(), "Chairperson Abstain should be checked"
            assert chair_sec.locator("input.candidate-checkbox").first.is_disabled(), "Candidate checkboxes must be disabled when Abstain is checked"
            assert "disabled" in (chair_sec.locator("label.candidate-card").first.get_attribute("class") or ""), "Candidate cards must be greyed out when Abstain is checked"

            # Clicking a candidate on General Committee MUST grey out & disable General Committee Abstain box
            comm_sec = page.locator(".position-section[data-position-id='general_committee']")
            first_comm_card = comm_sec.locator("label.candidate-card").first
            chosen_comm_name = first_comm_card.locator("input.candidate-checkbox").get_attribute("value") or ""
            assert chosen_comm_name != "", "First committee candidate value missing"
            first_comm_card.click()
            assert comm_sec.locator("input.abstain-checkbox").is_disabled(), "Abstain checkbox must be disabled when a candidate is selected"
            assert "disabled" in (comm_sec.locator("label.abstain-card").get_attribute("class") or ""), "Abstain card must be greyed out when a candidate is selected"

            # Warning banner auto-clears once every position is complete; submit opens modal and casts cleanly
            assert page.locator("#ballot-validation-warning").is_hidden(), "Warning should clear once all sections are complete"
            page.click("#cast-vote-btn")
            page.wait_for_selector("#confirm-modal.active", timeout=5000)
            # Verify background form is inert while modal is open and Escape closes cleanly (#192 D-17)
            assert page.evaluate("() => Boolean(document.getElementById('ballot-form').inert)"), "Ballot form must be inert while confirmation modal is open"
            page.keyboard.press("Escape")
            assert not page.locator("#confirm-modal.active").is_visible(), "Escape key must close confirmation modal"
            assert not page.evaluate("() => Boolean(document.getElementById('ballot-form').inert)"), "Ballot form must become interactive again after closing modal"

            page.click("#cast-vote-btn")
            page.wait_for_selector("#confirm-modal.active", timeout=5000)
            modal_text = page.locator("[data-testid='confirm-modal-selections']").inner_text()
            assert "Abstain (no candidate selected)" in modal_text and chosen_comm_name in modal_text, f"Unexpected modal text: {modal_text}"
            page.click("#modal-confirm-btn")
            page.wait_for_url("**/receipt?id=DEMO-*", timeout=8000)
            summary_el = page.locator("[data-testid='receipt-selections-summary']")
            assert summary_el.is_visible(), "Selections summary must be visible on screen"
            summary_text = summary_el.inner_text()
            assert "Abstained (no selection recorded)" in summary_text and chosen_comm_name in summary_text, "Receipt summary must reflect Abstain + chosen candidate"

            # Emulate print media: candidate selections MUST be hidden while participation confirmation remains printable (#183 D-02)
            page.emulate_media(media="print")
            assert not summary_el.is_visible(), "Recorded selections summary MUST be hidden in print/PDF media"
            assert page.locator("[data-testid='receipt-ballot-id']").is_visible(), "Ballot reference code must remain visible in print media"
            page.emulate_media(media="screen")
            ctx.close()
            print("PASSED")

            # 2. Chromium Mobile (390x844): Pre-filled prefix UX, paste/backspace, manual code entry & double-vote block
            print("[E2E 2] Chromium Mobile (390x844) — Pre-filled code UX, manual entry & double-vote block... ", end="", flush=True)
            ctx = browser.new_context(viewport={"width": 390, "height": 844})
            page = ctx.new_page()
            page.goto(f"{base_url}/", wait_until="domcontentloaded")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), "Voter portal access-code form overflows horizontally on 390px mobile"
            # Verify pasting a full code strips the pre-filled DEMO- prefix and splits across both blocks
            page.evaluate("""() => {
                const p1 = document.getElementById('token-part-1');
                const dt = new DataTransfer();
                dt.setData('text/plain', 'DEMO-VOTR-0002');
                p1.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
            }""")
            assert page.input_value("#token-part-1") == "VOTR"
            assert page.input_value("#token-part-2") == "0002"
            assert page.input_value("#token-input") == "DEMO-VOTR-0002"
            # Verify Backspace crosses the dash cleanly back into part 1
            page.fill("#token-part-2", "")
            page.focus("#token-part-2")
            page.keyboard.press("Backspace")
            assert page.input_value("#token-part-1") == "VOT"
            # Verify Practice Sandbox pre-fills DEMO - TEST - PREVIEW
            page.goto(f"{base_url}/practice", wait_until="domcontentloaded")
            assert page.inner_text(".token-code-prefix").strip() == "DEMO"
            assert page.input_value("#token-part-1") == "TEST"
            assert page.input_value("#token-part-2") == "PREVIEW"

            cast_demo_ballot(page, base_url, "DEMO-VOTR-0002", "Halima Duchamps", ["Diego Haaland"], manual_entry=True)
            page.goto(f"{base_url}/?token=DEMO-VOTR-0002", wait_until="domcontentloaded")
            page.wait_for_selector("button:has-text('Continue to My Secret Ballot')", timeout=8000)
            page.click("button:has-text('Continue to My Secret Ballot')")
            page.wait_for_selector("text=Ballot Already Recorded", timeout=5000)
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
            # Super-Admin lands on dedicated /admin dashboard, then clicks + New Election Instance
            page.wait_for_url("**/admin", timeout=5000)
            assert "Signed-Up Organizations" in page.inner_text("body")
            page.click("a[href='/setup']:has-text('New Election Instance')")
            page.wait_for_selector("#setup-wizard-form", timeout=5000)

            page.fill("#org-name", "Nairobi Book Club")
            page.fill("#tenant-slug", "nairobi-books")
            page.fill("#short-code", "NBC")
            # Upload an optional Constitution / Election Rules PDF during Step 1
            sample_pdf = tmp_dir / "NBC_Constitution_2026.pdf"
            sample_pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\nxref\n0 2\ntrailer << /Size 2 /Root 1 0 R >>\n%%EOF\n")
            page.set_input_files("#governing-doc", str(sample_pdf))
            page.click("button.wizard-next-btn[data-next='2']")

            page.select_option("#polls-status-override", "open")
            page.fill("#tally-delay", "0")
            page.fill("#registrar-pin", "NBC-PIN-777")
            page.fill("#voter-csv-text", "Name,Email,Phone,Group,Eligible\nMuthoni K,m@nbc.org,+254700001,Member,Y\nJuma O,j@nbc.org,+254700002,Member,Y")
            page.click("button.wizard-next-btn[data-next='3']")

            # Step 3 defines positions only (zero manual candidate inputs — nominees come from Nominations Process)
            assert page.locator("#positions-builder-container input[name*='[candidates]']").count() == 0, "Setup Step 3 must not contain manual candidate inputs"
            page.click("button.wizard-next-btn[data-next='4']")
            assert "NBC_Constitution_2026.pdf" in page.inner_text("#wizard-review-summary")
            page.click("button[type='submit']:has-text('Instantiate Election Portal')")
            page.wait_for_selector("text=Live Election Ready: Nairobi Book Club", timeout=8000)

            # Verify /admin lists Nairobi Book Club with its Constitution PDF & live search works
            page.goto(f"{base_url}/admin", wait_until="domcontentloaded")
            assert "Nairobi Book Club" in page.inner_text("#orgs-directory-table")
            assert "NBC_Constitution_2026.pdf" in page.inner_text("#orgs-directory-table")
            page.fill("#org-search-input", "nonexistent-club-zzz")
            assert page.is_visible("#orgs-empty-filter-msg")
            page.fill("#org-search-input", "Nairobi Book")
            assert not page.is_visible("#orgs-empty-filter-msg")

            # Verify new tenant portal shows Nominations in Progress, Election Rules link, and Admin link -> /nominations
            page.goto(f"{base_url}/nairobi-books/", wait_until="domcontentloaded")
            assert "Nairobi Book Club" in page.inner_text("body")
            assert "Nominations in Progress" in page.inner_text("body")
            assert page.locator("a:has-text('Election Rules')").count() >= 1
            assert page.locator("a.admin-header-btn[href='/nairobi-books/nominations']").count() == 1
            # Practice sandbox works with mock candidates and pre-filled NBC prefix even before nominations
            page.goto(f"{base_url}/nairobi-books/practice", wait_until="domcontentloaded")
            assert page.inner_text(".token-code-prefix").strip() == "NBC"
            ctx.close()
            print("PASSED")

            # 4b. Mobile RO Roster: zero horizontal scroll + in-place AJAX attendance/proxy/early-vote updates preserve scrollY
            print("[E2E 4b] Chromium Mobile (390x844) — RO zero-horizontal-scroll roster & exact scroll preservation... ", end="", flush=True)
            ctx = browser.new_context(viewport={"width": 390, "height": 844})
            page = ctx.new_page()
            page.goto(f"{base_url}/results", wait_until="domcontentloaded")
            page.fill("#ro-pin-input", "246810")
            page.click("button:has-text('Unlock Scrutineer Dashboard')")
            page.wait_for_selector("table.roster-table", timeout=8000)

            # Telemetry link must NOT be visible to RO-only session
            assert page.locator("a[href*='telemetry']").count() == 0, "Telemetry link leaked to RO-only session"

            # Zero horizontal scroll on mobile (390px) and all pertinent cells visible inside viewport width
            overflow_info = page.evaluate("""() => {
                const docOverflow = document.documentElement.scrollWidth - window.innerWidth;
                const wrap = document.querySelector('.roster-table-wrap');
                const wrapOverflow = wrap ? (wrap.scrollWidth - wrap.clientWidth) : 0;
                const firstRow = document.querySelector('tr.roster-row');
                const cells = firstRow ? Array.from(firstRow.querySelectorAll('td.roster-cell')).map(td => {
                    const r = td.getBoundingClientRect();
                    return { label: td.getAttribute('data-label'), left: Math.round(r.left), right: Math.round(r.right), width: Math.round(r.width) };
                }) : [];
                return { docOverflow, wrapOverflow, innerWidth: window.innerWidth, cells };
            }""")
            assert overflow_info["docOverflow"] <= 1, f"Document horizontally overflows on mobile: {overflow_info}"
            assert overflow_info["wrapOverflow"] <= 1, f"Roster table wrapper overflows horizontally: {overflow_info}"
            assert len(overflow_info["cells"]) == 5, f"Expected 5 pertinent cells on AGM demo row: {overflow_info['cells']}"
            for cell in overflow_info["cells"]:
                assert cell["left"] >= 0 and cell["right"] <= overflow_info["innerWidth"] + 1, f"Cell clips off-screen horizontally: {cell}"

            # Scroll down to the bottom of the roster and update attendance + Proxy + Early Vote in place
            target_row = page.locator("tr.roster-row").last
            target_row.scroll_into_view_if_needed()
            page.wait_for_timeout(150)
            scroll_before = page.evaluate("window.scrollY")
            assert scroll_before > 150, f"Expected scrolled position > 150px before update, got {scroll_before}"

            # 1) Update attendance to Apology -> scrollY stays put & value persists
            target_row.locator(".attendance-status-select").select_option("Apology")
            page.wait_for_selector("#ro-toast.visible", timeout=5000)
            assert not page.locator("#ro-toast").evaluate("el => el.classList.contains('ro-toast-error')"), "Unexpected error toast on Apology update"
            assert target_row.locator(".attendance-status-select").input_value() == "Apology"
            scroll_after_apology = page.evaluate("window.scrollY")
            assert abs(scroll_after_apology - scroll_before) <= 2, f"Screen jumped after Apology update: {scroll_before} -> {scroll_after_apology}"

            # 2) Update attendance to Proxy (accept prompt dialog) -> proxy badge appears & scrollY stays put
            def accept_proxy_prompt(dialog):
                dialog.accept("Grace Wambui")

            page.once("dialog", accept_proxy_prompt)
            target_row.locator(".attendance-status-select").select_option("Proxy")
            page.wait_for_function(
                "(row) => row.querySelector('.roster-proxy-note') && row.querySelector('.roster-proxy-note').textContent.includes('Grace Wambui')",
                arg=target_row.element_handle(),
                timeout=5000,
            )
            scroll_after_proxy = page.evaluate("window.scrollY")
            assert abs(scroll_after_proxy - scroll_before) <= 2, f"Screen jumped after Proxy update: {scroll_before} -> {scroll_after_proxy}"

            # 3) Approve Early Vote -> button toggles to Revoke Early & scrollY stays put
            target_row.locator(".roster-early-btn").click()
            page.wait_for_function(
                "(row) => row.querySelector('.roster-early-btn') && row.querySelector('.roster-early-btn').textContent.trim() === 'Revoke Early'",
                arg=target_row.element_handle(),
                timeout=5000,
            )
            scroll_after_early = page.evaluate("window.scrollY")
            assert abs(scroll_after_early - scroll_before) <= 2, f"Screen jumped after Early Vote toggle: {scroll_before} -> {scroll_after_early}"

            ctx.close()
            print("PASSED")

            # 4c. Setup Wizard Standalone Election Mode -> decoupled RO dashboard without attendance column
            print("[E2E 4c] /setup Standalone Election mode -> decoupled RO dashboard... ", end="", flush=True)
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()
            page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            page.fill("#platform-password", admin_pass)
            page.click("div[data-auth-panel='admin'] button[type='submit']")
            page.wait_for_url("**/admin", timeout=5000)
            page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            page.wait_for_selector("#setup-wizard-form", timeout=5000)

            page.click("label.election-mode-option[data-mode='standalone']")
            assert page.input_value("#election-title") == "Executive & Committee Elections"
            page.fill("#org-name", "Kisumu Tennis Club")
            page.fill("#tenant-slug", "kisumu-tennis")
            page.fill("#short-code", "KTC")
            page.click("button.wizard-next-btn[data-next='2']")

            assert page.input_value("#quorum-preset") == "none", "Standalone mode should default quorum preset to none"
            assert not page.is_checked("#allow-early-voting"), "Standalone mode should default early voting unchecked"
            page.fill("#tally-delay", "0")
            page.fill("#registrar-pin", "KTC-PIN-555")
            page.fill("#voter-csv-text", "Name,Email,Phone,Group,Eligible\nOtieno A,a@ktc.org,+254700301,Member,Y\nAchieng B,b@ktc.org,+254700302,Member,Y")
            page.click("button.wizard-next-btn[data-next='3']")

            # Step 3 is positions-only (no manual candidates); clear slate and select only Chairperson for single-office finalization test
            page.click("#clear-exec-slate-btn")
            page.click("label.slate-pill-option[data-slate-key='chairperson']")
            assert page.locator("#positions-builder-container .builder-position-card").count() == 1
            page.click("button.wizard-next-btn[data-next='4']")
            assert "Standalone Election" in page.inner_text("#wizard-review-summary")
            page.click("button[type='submit']:has-text('Instantiate Election Portal')")
            page.wait_for_selector("text=Live Election Ready: Kisumu Tennis Club", timeout=8000)

            # Super-Admin sees Telemetry action in All Organization Portals
            assert page.locator("a[href='/kisumu-tennis/telemetry']").count() >= 1

            # Open standalone RO dashboard in a fresh non-super-admin context
            ctx.close()
            ro_ctx = browser.new_context(viewport={"width": 390, "height": 844})
            ro_page = ro_ctx.new_page()
            ro_page.goto(f"{base_url}/kisumu-tennis/results", wait_until="domcontentloaded")
            ro_page.fill("#ro-pin-input", "KTC-PIN-555")
            ro_page.click("button:has-text('Unlock Scrutineer Dashboard')")
            ro_page.wait_for_selector("table.roster-table.mode-standalone", timeout=8000)
            assert ro_page.locator(".attendance-status-select").count() == 0, "Standalone RO must not render attendance dropdowns"
            assert ro_page.locator("a[href*='telemetry']").count() == 0, "RO must not see Telemetry link"
            assert ro_page.locator("#portal-review").count() == 1, "Review Mode console must render on newly created portal"
            assert ro_page.locator("#open-finalize-design-modal-btn").is_disabled(), "Finalize must be disabled until nominations populate candidates"
            assert ro_page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), "Standalone mobile RO overflows horizontally"

            # Add E.G,egmgem@gmail.com,Y via inline Quick Add Voter form in Review Mode
            ro_page.fill("#voter-dispatch input[name='voter_csv_text']", "E.G,egmgem@gmail.com,Y")
            ro_page.click("#voter-dispatch button[type='submit']:has-text('+ Add Voter')")
            ro_page.wait_for_selector("#voter-dispatch td:has-text('egmgem@gmail.com')", timeout=8000)

            # Populate Chairperson via Nominations Committee Console -> Accept -> Submit & Auto-Populate
            ro_page.goto(f"{base_url}/kisumu-tennis/nominations", wait_until="domcontentloaded")
            ro_page.wait_for_selector("#nominations-register", timeout=8000)
            comm_combo = ro_page.locator("#nominations-register .nom-combobox-input").first
            comm_combo.click()
            comm_combo.fill("Otieno")
            ro_page.wait_for_selector(".nom-combobox-option:has-text('Otieno A')", timeout=5000)
            ro_page.locator(".nom-combobox-option:has-text('Otieno A')").first.dispatch_event("mousedown")
            ro_page.click("#nominations-register button:has-text('+ Add Nomination')")
            ro_page.wait_for_selector("tr.nom-decision-row:has-text('Otieno A')", timeout=8000)
            ro_page.locator("tr.nom-decision-row:has-text('Otieno A') input[data-choice='accepted']").first.check()
            ro_page.wait_for_selector("tr.nom-decision-row:has-text('Otieno A') .nom-status-accepted", timeout=5000)
            ro_page.reload(wait_until="domcontentloaded")
            ro_page.click("#open-populate-nominees-modal-btn")
            ro_page.wait_for_selector("#populate-nominees-modal.active", timeout=5000)
            ro_page.click("#populate-nominees-modal button[type='submit']")
            ro_page.wait_for_selector("text=Official Nominees list", timeout=8000)

            # Now Confirm Design & Finalize Portal is unlocked on /results
            ro_page.goto(f"{base_url}/kisumu-tennis/results", wait_until="domcontentloaded")
            ro_page.click("#open-finalize-design-modal-btn")
            ro_page.wait_for_selector("#finalize-design-modal.active", timeout=5000)
            ro_page.click("#finalize-design-modal button[type='submit']")
            ro_page.wait_for_selector("text=Portal Design Confirmed", timeout=8000)
            assert ro_page.locator("#open-finalize-design-modal-btn").count() == 0, "Finalize button must disappear after locking"
            ro_ctx.close()

            # 4d. Integrated Nominations E2E on Demo: searchable dropdown -> Committee Accept/Decline + RO button visibility
            nom_ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            nom_page = nom_ctx.new_page()
            nom_page.goto(f"{base_url}/nominate", wait_until="domcontentloaded")
            assert nom_page.locator("a.ro-trigger-btn").count() == 0, "Regular member nomination page must NOT show RO header button"
            nom_page.fill("#member-credential", "DEMO-VOTR-0001")
            nom_page.click("button:has-text('Continue to Nomination Form')")
            nom_page.wait_for_selector(".nom-combobox-input", timeout=8000)
            first_combo = nom_page.locator(".nom-combobox-input").first
            first_combo.click()
            first_combo.fill("Brian")
            nom_page.wait_for_selector(".nom-combobox-option:has-text('Brian Kamau')", timeout=5000)
            nom_page.locator(".nom-combobox-option:has-text('Brian Kamau')").first.dispatch_event("mousedown")
            nom_page.click("button:has-text('Submit Nominations')")
            nom_page.wait_for_selector("text=Nomination Submission Confirmed", timeout=8000)

            # Open Electoral Committee Console (/nominations) -> RO button visible, check Accept checkbox
            nom_page.goto(f"{base_url}/nominations", wait_until="domcontentloaded")
            nom_page.fill("#committee-pin-input", "246810")
            nom_page.click("button:has-text('Unlock Electoral Committee Console')")
            nom_page.wait_for_selector("#nominations-register", timeout=8000)
            assert nom_page.locator("a.ro-trigger-btn").count() == 1, "Committee Console must show Returning Officer button"
            accept_cb = nom_page.locator("tr.nom-decision-row:has-text('Brian Kamau') input[data-choice='accepted']").first
            accept_cb.check()
            nom_page.wait_for_selector("tr.nom-decision-row:has-text('Brian Kamau') .nom-status-accepted", timeout=5000)

            # 4e. Cast a decisive Demo ballot -> RO Closes Polls -> Winners' Dashboard -> New-Page Written Report -> PDF Download
            cast_demo_ballot(nom_page, base_url, "DEMO-VOTR-0006", "Aaron Brady", ["Bramwel Chan", "Diego Haaland", "Rodman Jordan"])
            nom_page.goto(f"{base_url}/results", wait_until="domcontentloaded")
            nom_page.click("#open-close-polls-modal-btn")
            nom_page.wait_for_selector("#close-polls-modal.active", timeout=5000)
            nom_page.click("#close-polls-modal button[type='submit']")
            nom_page.wait_for_selector("#ro-winners-dashboard", timeout=8000)
            assert nom_page.locator("#ro-winners-dashboard .winner-card").count() >= 1, "Winners Dashboard must render elected winner cards"

            # Open Full Written Report page and verify Winners' Dashboard + narrative + PDF endpoint
            nom_page.goto(f"{base_url}/report", wait_until="domcontentloaded")
            nom_page.wait_for_selector("#winners-dashboard", timeout=8000)
            assert "Executive Written Report" in nom_page.inner_text("body")
            pdf_resp = nom_ctx.request.get(f"{base_url}/report?download=pdf")
            assert pdf_resp.status == 200, f"Expected 200 PDF download, got {pdf_resp.status}"
            assert "application/pdf" in (pdf_resp.headers.get("content-type") or "")
            assert pdf_resp.body().startswith(b"%PDF-1.4"), "Downloaded file must be valid %PDF-1.4"

            # Reset Demo cleanly so subsequent Firefox/WebKit checks see open polls
            nom_page.goto(f"{base_url}/results", wait_until="domcontentloaded")
            nom_page.on("dialog", lambda d: d.accept())
            nom_page.click("button:has-text('Reset Counts')")
            nom_page.wait_for_selector("text=Polls Open", timeout=8000)
            nom_ctx.close()
            print("PASSED")

            # 4f. Setup Wizard hidden-step validation regression (Issue #62): Instantiate button never silently fails
            print("[E2E 4f] /setup Step 4 Instantiate button jumps to invalid hidden Step 2 fields... ", end="", flush=True)
            val_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            val_page = val_ctx.new_page()
            val_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            val_page.fill("#platform-password", admin_pass)
            val_page.click("div[data-auth-panel='admin'] button[type='submit']")
            val_page.wait_for_url("**/admin", timeout=5000)
            val_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            val_page.wait_for_selector("#setup-wizard-form", timeout=5000)

            val_page.fill("#org-name", "AGAA Validation Check")
            val_page.fill("#tenant-slug", "agaa-val-check")
            val_page.fill("#short-code", "AGAV")
            # Jump directly to Step 4 via step tab with missing RO PIN and Voter CSV
            val_page.click("button.wizard-step-tab[data-step='4']")
            review_txt = val_page.inner_text("#wizard-review-summary")
            assert "Missing or under 6 characters" in review_txt, f"Expected missing PIN hint in Step 4 summary, got: {review_txt}"
            assert "Missing — upload or paste CSV" in review_txt, f"Expected missing CSV hint in Step 4 summary, got: {review_txt}"

            # Clicking Instantiate must jump directly to Step 2 and show visible validation error
            val_page.click("#instantiate-submit-btn")
            val_page.wait_for_selector(".wizard-panel[data-panel='2'].active", timeout=4000)
            val_page.wait_for_selector("#wizard-validation-alert:not([hidden])", timeout=4000)
            assert "Returning Officer PIN" in val_page.inner_text("#wizard-validation-alert")

            # Enter too-short 4-char PIN, jump to Step 4, click Instantiate -> jumps back to Step 2
            val_page.fill("#registrar-pin", "1234")
            val_page.click("button.wizard-step-tab[data-step='4']")
            val_page.click("#instantiate-submit-btn")
            val_page.wait_for_selector(".wizard-panel[data-panel='2'].active", timeout=4000)
            assert "at least 6 characters" in val_page.inner_text("#wizard-validation-alert")

            # Fix PIN, leave Voter CSV empty -> jumps back to Step 2 flagging Voter Roster CSV
            val_page.fill("#registrar-pin", "AGAV-RO-2027")
            val_page.click("button.wizard-step-tab[data-step='4']")
            val_page.click("#instantiate-submit-btn")
            val_page.wait_for_selector(".wizard-panel[data-panel='2'].active", timeout=4000)
            assert "Voter Roster CSV" in val_page.inner_text("#wizard-validation-alert")

            # Supply Voter CSV -> advance cleanly & instantiate!
            val_page.fill("#voter-csv-text", "Alice Test,alice@agav.org,Y\nBob Test,bob@agav.org,Y")
            val_page.click("button.wizard-next-btn[data-next='3']")
            val_page.wait_for_selector(".wizard-panel[data-panel='3'].active", timeout=4000)
            val_page.click("button.wizard-next-btn[data-next='4']")
            val_page.wait_for_selector(".wizard-panel[data-panel='4'].active", timeout=4000)
            val_page.click("#instantiate-submit-btn")
            val_page.wait_for_selector("text=Live Election Ready: AGAA Validation Check", timeout=8000)

            # 4g. Testing-period full nominations reset (nominees, photos, bios) via Committee Console modal
            print("PASSED\n[E2E 4g] Chromium — Testing-period full nominations reset (nominees, photos, bios)... ", end="", flush=True)
            val_page.goto(f"{base_url}/agaa-val-check/nominations", wait_until="domcontentloaded")
            val_page.fill("#committee-pin-input", "AGAV-RO-2027")
            val_page.click("button:has-text('Unlock Electoral Committee Console')")
            val_page.wait_for_selector("#nominations-register", timeout=6000)

            # Record a floor nomination via searchable combobox, accept it, add a manual bio, and populate official nominees
            val_combo = val_page.locator("#nominations-register .nom-combobox-input").first
            val_combo.click()
            val_combo.fill("Alice")
            val_page.wait_for_selector(".nom-combobox-option:has-text('Alice Test')", timeout=5000)
            val_page.locator(".nom-combobox-option:has-text('Alice Test')").first.dispatch_event("mousedown")
            val_page.click("#nominations-register button:has-text('+ Add Nomination')")
            val_page.wait_for_selector("tr.nom-decision-row:has-text('Alice Test')", timeout=6000)
            val_page.locator("tr.nom-decision-row:has-text('Alice Test') input[data-choice='accepted']").first.check()
            val_page.wait_for_selector("tr.nom-decision-row:has-text('Alice Test') .nom-status-accepted", timeout=5000)
            val_page.reload(wait_until="domcontentloaded")
            val_page.click(".nom-manual-toggle-btn")
            val_page.fill("textarea[name='writeup_text']", "Alice test bio before reset.")
            val_page.click("button:has-text('Save Nominee Profile')")
            val_page.wait_for_selector("text=Accepted nominee photo/write-up updated", timeout=6000)
            val_page.click("#open-populate-nominees-modal-btn")
            val_page.wait_for_selector("#populate-nominees-modal.active", timeout=4000)
            val_page.click("#populate-nominees-modal button[type='submit']")
            val_page.wait_for_selector("text=Official Nominees list", timeout=6000)

            # Confirm candidate & bio appear on /nominees
            val_page.goto(f"{base_url}/agaa-val-check/nominees", wait_until="domcontentloaded")
            assert "Alice Test" in val_page.content()
            assert "Alice test bio before reset." in val_page.content()

            # Reset All Nominations via modal on Committee Console
            val_page.goto(f"{base_url}/agaa-val-check/nominations", wait_until="domcontentloaded")
            val_page.click("#open-reset-nominations-modal-btn")
            val_page.wait_for_selector("#reset-nominations-modal.active", timeout=4000)
            val_page.click("#confirm-reset-nominations-btn")
            val_page.wait_for_selector("text=All nominations reset cleanly", timeout=6000)
            assert val_page.locator(".nom-decision-row").count() == 0

            # Confirm /nominees is completely cleared back to Nominations in Progress
            val_page.goto(f"{base_url}/agaa-val-check/nominees", wait_until="domcontentloaded")
            nominees_after = val_page.content()
            assert "Alice Test" not in nominees_after
            assert "Alice test bio before reset." not in nominees_after
            assert "Nominations in Progress" in nominees_after

            # 4h. Voter Guide Hub (/guide) & 1-click "Nominate Myself" UX (#69, #70, HIGH-04 Personal Access Code)
            print("PASSED\n[E2E 4h] Chromium — Voter Guide Hub (/guide) & 1-click Nominate Myself UX... ", end="", flush=True)
            import re as _re
            csv_resp = val_ctx.request.get(f"{base_url}/agaa-val-check/results?export=dispatch")
            assert csv_resp.status == 200
            m_alice_code = _re.search(r"Alice Test[^\n]*?(AGAV-[A-Z0-9]{4,6}-[A-Z0-9]{4,6})", csv_resp.text())
            assert m_alice_code is not None, f"Could not extract Alice access code from dispatch CSV: {csv_resp.text()[:200]}"
            alice_code = m_alice_code.group(1)

            val_page.goto(f"{base_url}/agaa-val-check/guide", wait_until="domcontentloaded")
            assert "Voter &amp; Civic Education Hub" in val_page.content() or "Voter & Civic Education Hub" in val_page.content()
            val_page.goto(f"{base_url}/agaa-val-check/nominate", wait_until="domcontentloaded")
            # Email-only login is strictly rejected; Personal Access Code succeeds
            val_page.fill("#member-credential", "alice@agav.org")
            val_page.click("button:has-text('Continue to Nomination Form')")
            val_page.wait_for_selector("text=Email addresses alone are not accepted", timeout=5000)
            val_page.fill("#member-credential", alice_code)
            val_page.click("button:has-text('Continue to Nomination Form')")
            val_page.wait_for_selector(".nom-self-btn", timeout=6000)
            val_page.locator(".nom-self-btn").first.click()
            assert "Alice Test" in val_page.locator(".nom-combobox-input").first.input_value()
            val_page.click("button:has-text('Submit Nominations')")
            val_page.wait_for_selector("text=Nomination Submission Confirmed", timeout=6000)

            val_ctx.close()
            print("PASSED")

            # 4i. Setup Wizard Live Slug Availability Check (existing slug turns red & blocks advancing until changed)
            print("[E2E 4i] /setup live slug availability flags existing slug in red & blocks Next until changed... ", end="", flush=True)
            slug_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            slug_page = slug_ctx.new_page()
            slug_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            slug_page.fill("#platform-password", admin_pass)
            slug_page.click("div[data-auth-panel='admin'] button[type='submit']")
            slug_page.wait_for_url("**/admin", timeout=5000)
            slug_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            slug_page.wait_for_selector("#setup-wizard-form", timeout=5000)

            # Typing an org name that auto-generates an already-existing slug ("nairobi-books" from E2E 4) turns the slug portion red
            slug_page.fill("#org-name", "Nairobi Books")
            assert slug_page.input_value("#tenant-slug") == "nairobi-books"
            slug_page.wait_for_selector("#tenant-slug-group.is-slug-unavailable", timeout=5000)
            slug_page.wait_for_selector("#tenant-slug-status.is-unavailable", timeout=5000)
            status_text = slug_page.inner_text("#tenant-slug-status").lower()
            assert "not available" in status_text and "choose another" in status_text, f"Unexpected slug status text: {status_text}"
            assert slug_page.get_attribute("#tenant-slug", "aria-invalid") == "true"
            slug_page.wait_for_function("""() => {
                const el = document.getElementById('tenant-slug');
                const cs = window.getComputedStyle(el);
                return cs.color === 'rgb(185, 28, 28)'
                    && (cs.borderTopColor === 'rgb(220, 38, 38)' || cs.borderTopColor === 'rgb(185, 28, 28)');
            }""", timeout=5000)

            # Clicking Next Step while slug is taken must stay on Step 1 and display validation alert
            slug_page.click("button.wizard-next-btn[data-next='2']")
            slug_page.wait_for_selector("#wizard-validation-alert:not([hidden])", timeout=5000)
            assert "active" in (slug_page.get_attribute(".wizard-panel[data-panel='1']", "class") or "")

            # Reserved slug ("demo") is also flagged red
            slug_page.fill("#tenant-slug", "demo")
            slug_page.wait_for_selector("#tenant-slug-group.is-slug-unavailable", timeout=5000)
            assert "not available" in slug_page.inner_text("#tenant-slug-status").lower()

            # Changing to an unused slug clears red state, shows available, and permits advancing to Step 2
            slug_page.fill("#tenant-slug", "nairobi-books-2027")
            slug_page.wait_for_selector("#tenant-slug-group.is-slug-available", timeout=5000)
            slug_page.wait_for_selector("#tenant-slug-status.is-available", timeout=5000)
            assert slug_page.get_attribute("#tenant-slug", "aria-invalid") is None
            slug_page.click("button.wizard-next-btn[data-next='2']")
            slug_page.wait_for_selector(".wizard-panel[data-panel='2'].active", timeout=5000)

            # Verify Step 3 Standard Slate starts all 7 pre-selected, allows 1-click unselect, and offers preset selection on + Add Position
            slug_page.click("button.wizard-step-tab[data-step='3']")
            slug_page.wait_for_selector(".wizard-panel[data-panel='3'].active", timeout=5000)

            def read_slate_rows(p_obj):
                return p_obj.evaluate("""() => {
                    return Array.from(document.querySelectorAll('#positions-builder-container .builder-position-card')).map(card => ({
                        title: card.querySelector('input[name$="[title]"]')?.value || '',
                        desc: card.querySelector('input[name$="[description]"]')?.value || '',
                        seats: card.querySelector('input[name$="[seats]"]')?.value || '',
                        max: card.querySelector('input[name$="[max]"]')?.value || ''
                    }));
                }""")

            expected_slate = [
                {"title": "Chairperson", "desc": "Presides over all society and committee meetings", "seats": "1", "max": "1"},
                {"title": "Vice Chairperson", "desc": "Deputizes for the Chairperson", "seats": "1", "max": "1"},
                {"title": "Secretary", "desc": "Maintains society records, minutes, and correspondence", "seats": "1", "max": "1"},
                {"title": "Assistant Secretary", "desc": "Deputizes for the Secretary", "seats": "1", "max": "1"},
                {"title": "Treasurer", "desc": "Oversees financial stewardship and audited accounts", "seats": "1", "max": "1"},
                {"title": "Assistant Treasurer", "desc": "Deputizes for the Treasurer", "seats": "1", "max": "1"},
                {"title": "Executive Committee", "desc": "General Executive Committee members", "seats": "3", "max": "3"},
            ]
            assert slug_page.locator("#standard-slate-picker input.standard-slate-checkbox:checked").count() == 7
            assert read_slate_rows(slug_page) == expected_slate, f"Expected all 7 pre-selected on Step 3, got: {read_slate_rows(slug_page)}"

            # Unselect Assistant Secretary & Assistant Treasurer by clicking their pills
            slug_page.click("label.slate-pill-option[data-slate-key='assistant_secretary']")
            slug_page.click("label.slate-pill-option[data-slate-key='assistant_treasurer']")
            assert not slug_page.is_checked("input.standard-slate-checkbox[data-slate-key='assistant_secretary']")
            assert not slug_page.is_checked("input.standard-slate-checkbox[data-slate-key='assistant_treasurer']")
            remaining_titles = [r["title"] for r in read_slate_rows(slug_page)]
            assert remaining_titles == ["Chairperson", "Vice Chairperson", "Secretary", "Treasurer", "Executive Committee"], f"Unexpected remaining titles: {remaining_titles}"

            # Clicking + Add Position provides a Standard Slate dropdown; picking Assistant Treasurer fills it & syncs pill
            slug_page.click("#add-position-btn")
            new_select = slug_page.locator("#positions-builder-container .builder-position-card .slate-preset-select").last
            assert new_select.locator("option[value='chairperson']").is_disabled(), "Already-selected Chairperson should be disabled in preset dropdown"
            assert not new_select.locator("option[value='assistant_treasurer']").is_disabled(), "Unselected Assistant Treasurer should be selectable in preset dropdown"
            new_select.select_option("assistant_treasurer")
            assert slug_page.is_checked("input.standard-slate-checkbox[data-slate-key='assistant_treasurer']")
            last_row = read_slate_rows(slug_page)[-1]
            assert last_row == {"title": "Assistant Treasurer", "desc": "Deputizes for the Treasurer", "seats": "1", "max": "1"}, f"Unexpected preset fill: {last_row}"

            # Clear Slate empties cards, shows hint, and blocks Next until at least 1 office is selected
            slug_page.click("#clear-exec-slate-btn")
            assert slug_page.locator("#positions-builder-container .builder-position-card").count() == 0
            assert slug_page.is_visible("#positions-empty-hint")
            slug_page.click("button.wizard-next-btn[data-next='4']")
            slug_page.wait_for_selector("#wizard-validation-alert:not([hidden])", timeout=5000)

            # Select All restores all 7 offices in canonical ballot order
            slug_page.click("#load-exec-slate-btn")
            assert read_slate_rows(slug_page) == expected_slate, f"Unexpected Standard Slate after Select All: {read_slate_rows(slug_page)}"

            slug_ctx.close()
            print("PASSED")

            # 4j. Pre-submit file validation and inline warnings on /setup Steps 1 & 2 (#177)
            print("[E2E 4j] /setup pre-submit file validation rejects invalid logo/doc/CSV inline & blocks advancing... ", end="", flush=True)
            fv_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            fv_page = fv_ctx.new_page()
            fv_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            fv_page.fill("#platform-password", admin_pass)
            fv_page.click("div[data-auth-panel='admin'] button[type='submit']")
            fv_page.wait_for_url("**/admin", timeout=5000)
            fv_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            fv_page.wait_for_selector("#setup-wizard-form", timeout=5000)

            fv_page.fill("#org-name", "File Validation Society")
            fv_page.fill("#tenant-slug", "file-val-2027")
            fv_page.fill("#short-code", "FVS")
            fv_page.wait_for_selector("#tenant-slug-status.is-available", timeout=5000)

            # Step 1 Logo: reject spoofed .png (text bytes) immediately on change & block Next
            fv_page.set_input_files("#org-logo", {
                "name": "spoofed_logo.png",
                "mimeType": "image/png",
                "buffer": b"not actually a png image",
            })
            fv_page.wait_for_selector("#org-logo-status.is-invalid", timeout=5000)
            assert fv_page.get_attribute("#org-logo", "aria-invalid") == "true"
            assert "file-input-invalid" in (fv_page.get_attribute("#org-logo", "class") or "")
            fv_page.click("button.wizard-next-btn[data-next='2']")
            fv_page.wait_for_selector("#wizard-validation-alert:not([hidden])", timeout=5000)
            assert "active" in (fv_page.get_attribute(".wizard-panel[data-panel='1']", "class") or "")

            # Step 1 Logo: reject oversized > 5 MB file
            fv_page.set_input_files("#org-logo", {
                "name": "huge_logo.png",
                "mimeType": "image/png",
                "buffer": b"\x89PNG\r\n\x1a\n" + (b"\x00" * (5 * 1024 * 1024 + 64)),
            })
            fv_page.wait_for_selector("#org-logo-status.is-invalid", timeout=5000)
            assert "5 mb" in fv_page.inner_text("#org-logo-status").lower()

            # Replace logo with valid minimal 1x1 PNG -> valid status clears red state
            minimal_png = (
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
                b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0"
                b"\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
            )
            fv_page.set_input_files("#org-logo", {
                "name": "valid_logo.png",
                "mimeType": "image/png",
                "buffer": minimal_png,
            })
            fv_page.wait_for_selector("#org-logo-status.is-valid", timeout=5000)
            assert fv_page.get_attribute("#org-logo", "aria-invalid") is None

            # Step 1 Governing Doc: reject spoofed PDF (missing %PDF-) & block Next
            fv_page.set_input_files("#governing-doc", {
                "name": "fake_rules.pdf",
                "mimeType": "application/pdf",
                "buffer": b"<html>not a pdf</html>",
            })
            fv_page.wait_for_selector("#governing-doc-status.is-invalid", timeout=5000)
            assert fv_page.get_attribute("#governing-doc", "aria-invalid") == "true"
            fv_page.click("button.wizard-next-btn[data-next='2']")
            fv_page.wait_for_selector("#wizard-validation-alert:not([hidden])", timeout=5000)
            assert "active" in (fv_page.get_attribute(".wizard-panel[data-panel='1']", "class") or "")

            # Replace Governing Doc with valid PDF -> advances cleanly to Step 2
            fv_page.set_input_files("#governing-doc", {
                "name": "constitution.pdf",
                "mimeType": "application/pdf",
                "buffer": b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n",
            })
            fv_page.wait_for_selector("#governing-doc-status.is-valid", timeout=5000)
            fv_page.click("button.wizard-next-btn[data-next='2']")
            fv_page.wait_for_selector(".wizard-panel[data-panel='2'].active", timeout=5000)

            # Step 2 Voter CSV: reject .xlsx binary, empty CSV, header-only CSV, and missing-contact CSV
            fv_page.fill("#registrar-pin", "FVS-PIN-2027")
            fv_page.set_input_files("#voter-csv-file", {
                "name": "roster.xlsx",
                "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "buffer": b"PK\x03\x04fake-xlsx-content",
            })
            fv_page.wait_for_selector("#voter-csv-file-status.is-invalid", timeout=5000)
            fv_page.click("button.wizard-next-btn[data-next='3']")
            fv_page.wait_for_selector("#wizard-validation-alert:not([hidden])", timeout=5000)
            assert "active" in (fv_page.get_attribute(".wizard-panel[data-panel='2']", "class") or "")

            fv_page.set_input_files("#voter-csv-file", {
                "name": "header_only.csv",
                "mimeType": "text/csv",
                "buffer": b"Name,Email,Phone,Group,Eligible\n",
            })
            fv_page.wait_for_selector("#voter-csv-file-status.is-invalid", timeout=5000)

            fv_page.set_input_files("#voter-csv-file", {
                "name": "missing_contact.csv",
                "mimeType": "text/csv",
                "buffer": b"Name,Email,Phone,Group,Eligible\nJane Wanjiku,,,Member,Y\n",
            })
            fv_page.wait_for_selector("#voter-csv-file-status.is-invalid", timeout=5000)
            assert "contact" in fv_page.inner_text("#voter-csv-file-status").lower()

            # Valid CSV updates status + #csv-preview-count and allows advancing cleanly to Step 3 & Step 4
            fv_page.set_input_files("#voter-csv-file", {
                "name": "accredited.csv",
                "mimeType": "text/csv",
                "buffer": b"Name,Email,Phone,Group,Eligible\nJane Wanjiku,jane@fvs.org,+254700001,Member,Y\nPeter Otieno,peter@fvs.org,+254700002,Member,Y\n",
            })
            fv_page.wait_for_selector("#voter-csv-file-status.is-valid", timeout=5000)
            assert "2 voter row(s)" in fv_page.inner_text("#csv-preview-count")
            fv_page.click("button.wizard-next-btn[data-next='3']")
            fv_page.wait_for_selector(".wizard-panel[data-panel='3'].active", timeout=5000)
            fv_page.click("button.wizard-next-btn[data-next='4']")
            fv_page.wait_for_selector(".wizard-panel[data-panel='4'].active", timeout=5000)
            assert "accredited.csv" in fv_page.inner_text("#wizard-review-summary")
            fv_ctx.close()
            print("PASSED")

            # 4k. Server-side POST error on /setup preserves all Step 1-3 entries & syncs UI (#178)
            print("[E2E 4k] /setup preserves Step 1-3 entries, brand preview, CSV count & slate pills on POST error... ", end="", flush=True)
            dp_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            dp_page = dp_ctx.new_page()
            dp_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            dp_page.fill("#platform-password", admin_pass)
            dp_page.click("div[data-auth-panel='admin'] button[type='submit']")
            dp_page.wait_for_url("**/admin", timeout=5000)
            dp_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            dp_page.wait_for_selector("#setup-wizard-form", timeout=5000)

            # Fill Step 1 completely (Standalone mode + custom colors + valid-header-only corrupt PNG to trigger real server-side POST error)
            dp_page.click("label.election-mode-option[data-mode='standalone']")
            dp_page.fill("#org-name", "Meru Coffee Growers")
            dp_page.fill("#tenant-slug", "meru-coffee-2027")
            dp_page.fill("#short-code", "MCG")
            dp_page.fill("#election-title", "2027 Board Elections")
            dp_page.fill("#tagline", "Member Voting Portal")
            dp_page.select_option("#timezone", "UTC")
            dp_page.fill("#primary-color", "#123456")
            dp_page.fill("#accent-color", "#abcdef")
            dp_page.fill("#governing-rule", "Bylaw 4.1")
            dp_page.fill("#contact-label", "Board Secretary")
            dp_page.fill("#privacy-law", "Kenya DPA 2019")
            # PNG magic header with truncated/corrupt body: passes browser header check, fails server GD decode cleanly
            dp_page.set_input_files("#org-logo", {
                "name": "truncated_logo.png",
                "mimeType": "image/png",
                "buffer": b"\x89PNG\r\n\x1a\n" + (b"\x00" * 24),
            })
            dp_page.wait_for_selector("#org-logo-status.is-valid", timeout=5000)
            dp_page.wait_for_selector("#tenant-slug-status.is-available", timeout=5000)

            # Fill Step 2
            dp_page.click("button.wizard-next-btn[data-next='2']")
            dp_page.wait_for_selector(".wizard-panel[data-panel='2'].active", timeout=5000)
            dp_page.fill("#voting-window-hours", "36")
            dp_page.fill("#tally-delay", "15")
            dp_page.select_option("#public-report-mode", "winners_only")
            dp_page.select_option("#quorum-preset", "1/2")
            dp_page.select_option("#polls-status-override", "open")
            dp_page.fill("#edit-deadline-note", "Freeze 48h prior")
            step2_panel = dp_page.get_by_test_id("setup-step-2-panel")
            step2_panel.locator("input[name='mod_register']").check()
            step2_panel.locator("input[name='controller_adult_eligibility']").check()
            dp_page.uncheck("input[name='enable_runoffs']")
            dp_page.fill("#guide-nominations-window", "June 1 - June 15, 2027")
            dp_page.fill("#guide-support-contact", "board@merucoffee.org")
            dp_page.fill("#guide-custom-notices", "Bring member ID to verify eligibility.")
            dp_page.fill("#registrar-pin", "MERU-PIN-999")
            dp_page.fill("#voter-csv-text", "Name,Email,Phone,Group,Eligible\nWanjiru M,w@mcg.org,+254711001,Member,Y\nMwangi K,m@mcg.org,+254711002,Member,Y")

            # Customize Step 3: uncheck 2 standard offices, edit Chairperson description, add custom Chaplain position
            dp_page.click("button.wizard-next-btn[data-next='3']")
            dp_page.wait_for_selector(".wizard-panel[data-panel='3'].active", timeout=5000)
            dp_page.click("label.slate-pill-option[data-slate-key='assistant_secretary']")
            dp_page.click("label.slate-pill-option[data-slate-key='assistant_treasurer']")
            dp_page.locator(".builder-position-card[data-slate-key='chairperson'] input[name$='[description]']").fill("Leads the Board")
            dp_page.click("#add-position-btn")
            custom_card = dp_page.locator("#positions-builder-container .builder-position-card").last
            custom_card.locator("input[name$='[title]']").fill("Chaplain")
            custom_card.locator("input[name$='[description]']").fill("Member pastoral care")
            custom_card.locator("input[name$='[seats]']").fill("2")
            custom_card.locator("input[name$='[min]']").fill("0")
            custom_card.locator("input[name$='[max]']").fill("2")

            # Submit Step 4 -> server rejects truncated PNG and redirects back to /setup with full draft preserved
            dp_page.click("button.wizard-next-btn[data-next='4']")
            dp_page.wait_for_selector(".wizard-panel[data-panel='4'].active", timeout=5000)
            dp_page.click("#instantiate-submit-btn")
            dp_page.wait_for_selector("#setup-flash-error", timeout=8000)

            # Verify Step 1 values, mode card, brand preview, slug check, and logo re-attach reminder
            assert dp_page.is_checked("#election-mode-standalone")
            assert "selected" in (dp_page.get_attribute("label.election-mode-option[data-mode='standalone']", "class") or "")
            assert dp_page.input_value("#org-name") == "Meru Coffee Growers"
            assert dp_page.input_value("#tenant-slug") == "meru-coffee-2027"
            assert dp_page.input_value("#short-code") == "MCG"
            assert dp_page.input_value("#election-title") == "2027 Board Elections"
            assert dp_page.input_value("#tagline") == "Member Voting Portal"
            assert dp_page.input_value("#timezone") == "UTC"
            assert dp_page.input_value("#primary-color").lower() == "#123456"
            assert dp_page.input_value("#accent-color").lower() == "#abcdef"
            assert dp_page.input_value("#governing-rule") == "Bylaw 4.1"
            assert dp_page.input_value("#contact-label") == "Board Secretary"
            assert dp_page.input_value("#privacy-law") == "Kenya DPA 2019"
            assert (dp_page.text_content("#preview-org-title") or "").strip() == "Meru Coffee Growers"
            assert (dp_page.text_content("#preview-org-tagline") or "").strip() == "Member Voting Portal"
            assert dp_page.evaluate("getComputedStyle(document.getElementById('brand-preview')).backgroundColor") == "rgb(18, 52, 86)"
            assert dp_page.is_visible("#org-logo-reattach-note")
            assert "truncated_logo.png" in dp_page.inner_text("#org-logo-reattach-note")

            # Verify Step 2 values, checkboxes, CSV row count preview, and PIN security reminder
            dp_page.click("button.wizard-step-tab[data-step='2']")
            dp_page.wait_for_selector(".wizard-panel[data-panel='2'].active", timeout=5000)
            assert dp_page.input_value("#voting-window-hours") == "36"
            assert dp_page.input_value("#tally-delay") == "15"
            assert dp_page.input_value("#public-report-mode") == "winners_only"
            assert dp_page.input_value("#quorum-preset") == "1/2"
            assert dp_page.input_value("#polls-status-override") == "open"
            assert dp_page.input_value("#edit-deadline-note") == "Freeze 48h prior"
            step2_panel_after = dp_page.get_by_test_id("setup-step-2-panel")
            assert step2_panel_after.locator("input[name='mod_register']").is_checked()
            assert step2_panel_after.locator("input[name='controller_adult_eligibility']").is_checked()
            assert not dp_page.is_checked("input[name='enable_runoffs']")
            assert dp_page.input_value("#guide-nominations-window") == "June 1 - June 15, 2027"
            assert dp_page.input_value("#guide-support-contact") == "board@merucoffee.org"
            assert dp_page.input_value("#guide-custom-notices") == "Bring member ID to verify eligibility."
            assert "Wanjiru M,w@mcg.org" in dp_page.input_value("#voter-csv-text")
            assert "2 voter row(s)" in dp_page.inner_text("#csv-preview-count")
            assert dp_page.input_value("#registrar-pin") == ""
            assert dp_page.is_visible("#registrar-pin-reenter-note")

            # Verify Step 3 positions & synced Standard Slate toggle pills
            dp_page.click("button.wizard-step-tab[data-step='3']")
            dp_page.wait_for_selector(".wizard-panel[data-panel='3'].active", timeout=5000)
            assert dp_page.is_checked("input.standard-slate-checkbox[data-slate-key='chairperson']")
            assert not dp_page.is_checked("input.standard-slate-checkbox[data-slate-key='assistant_secretary']")
            assert not dp_page.is_checked("input.standard-slate-checkbox[data-slate-key='assistant_treasurer']")
            restored_rows = read_slate_rows(dp_page)
            assert len(restored_rows) == 6, f"Expected 6 restored positions, got {restored_rows}"
            assert restored_rows[0]["title"] == "Chairperson" and restored_rows[0]["desc"] == "Leads the Board"
            assert restored_rows[-1] == {"title": "Chaplain", "desc": "Member pastoral care", "seats": "2", "max": "2"}

            dp_ctx.close()
            print("PASSED")

            # 4l. Standalone Section 29 /privacy, /demo/verify & /demo/scrutineer render with zero external network requests (#201, #206, #207)
            print("[E2E 4l] /privacy, /demo/verify & /demo/scrutineer — zero external requests... ", end="", flush=True)
            priv_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            priv_page = priv_ctx.new_page()
            external_reqs = []
            page_errors = []
            priv_page.on("request", lambda req: external_reqs.append(req.url) if not req.url.startswith(base_url) and not req.url.startswith("data:") else None)
            priv_page.on("pageerror", lambda err: page_errors.append(str(err)))

            priv_resp = priv_page.goto(f"{base_url}/privacy", wait_until="networkidle")
            assert priv_resp is not None and priv_resp.status == 200
            priv_txt = priv_page.inner_text("body")
            assert "Section 29" in priv_txt and "Angry Hosting" in priv_txt and "Cloudflare" in priv_txt

            ver_resp = priv_page.goto(f"{base_url}/demo/verify", wait_until="networkidle")
            assert ver_resp is not None and ver_resp.status == 200
            ver_txt = priv_page.inner_text("body")
            assert "MERKLE ROOT" in ver_txt and "Mechanical Accounting Invariant Report" in ver_txt

            scrut_resp = priv_page.goto(f"{base_url}/demo/scrutineer", wait_until="networkidle")
            assert scrut_resp is not None and scrut_resp.status == 200
            priv_page.fill("#scrutineer_pin", "135790")
            priv_page.click("button:has-text('Open Read-Only Audit Console')")
            priv_page.wait_for_selector("text=Independent Audit Feed", timeout=8000)
            assert "LIVE MERKLE ROOT" in priv_page.inner_text("body")
            assert len(external_reqs) == 0, f"Unexpected external network requests: {external_reqs}"
            assert len(page_errors) == 0, f"Unexpected JS page errors: {page_errors}"

            priv_ctx.close()
            print("PASSED")

            # 4m. Super-Admin persistent 2-step purge confirmation modal on /admin & /setup (#214)
            print("[E2E 4m] Super-Admin persistent 2-step purge modal (Step 1 intent + Step 2 exact name)... ", end="", flush=True)
            purge_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            purge_page = purge_ctx.new_page()
            purge_errors = []
            purge_page.on("pageerror", lambda err: purge_errors.append(str(err)))

            purge_page.goto(f"{base_url}/admin", wait_until="domcontentloaded")
            purge_page.fill("#admin-platform-password", admin_pass)
            purge_page.click("button[type='submit']")
            purge_page.wait_for_selector("#orgs-directory-table", timeout=8000)

            # Verify /setup also wires the 2-step purge modal for Super-Admin
            purge_page.goto(f"{base_url}/setup", wait_until="domcontentloaded")
            setup_purge_btn = purge_page.locator("button[data-open-purge-modal='1'][data-purge-slug='nairobi-books']")
            assert setup_purge_btn.count() == 1
            setup_purge_btn.click()
            assert purge_page.is_visible("#ee-purge-confirm-modal")
            assert purge_page.is_visible("#purge-modal-step-1")
            assert not purge_page.is_visible("#purge-modal-step-2")
            assert "Unexpected bad things will happen if you don't read this!" in purge_page.inner_text("#ee-purge-confirm-modal")
            purge_page.keyboard.press("Escape")
            assert not purge_page.is_visible("#ee-purge-confirm-modal")

            # Exercise full 2-step purge flow on /admin for Nairobi Book Club
            purge_page.goto(f"{base_url}/admin", wait_until="domcontentloaded")
            admin_purge_btn = purge_page.locator("button[data-open-purge-modal='1'][data-purge-slug='nairobi-books']")
            assert admin_purge_btn.count() == 1
            admin_purge_btn.click()
            assert purge_page.is_visible("#ee-purge-confirm-modal")
            assert purge_page.is_visible("#purge-modal-step-1")
            assert not purge_page.is_visible("#purge-modal-step-2")
            assert "Nairobi Book Club" in purge_page.inner_text("#purge-modal-org-label")
            assert "/nairobi-books/" in purge_page.inner_text("#purge-modal-slug-label")

            # Cancel on Step 1 -> modal closes and instance stays listed
            purge_page.click("#btn-purge-step1-cancel")
            assert not purge_page.is_visible("#ee-purge-confirm-modal")
            assert "Nairobi Book Club" in purge_page.inner_text("#orgs-directory-table")

            # Re-open -> Step 1 Proceed -> Step 2 type-to-confirm unlocks strictly on exact case-sensitive match
            admin_purge_btn.click()
            purge_page.click("#btn-purge-step1-yes")
            assert not purge_page.is_visible("#purge-modal-step-1")
            assert purge_page.is_visible("#purge-modal-step-2")
            assert purge_page.is_disabled("#btn-purge-final-submit")

            purge_page.fill("#purge-confirm-name-input", "Wrong Club Name")
            assert purge_page.is_disabled("#btn-purge-final-submit")
            purge_page.fill("#purge-confirm-name-input", "nairobi book club")
            assert purge_page.is_disabled("#btn-purge-final-submit")

            purge_page.fill("#purge-confirm-name-input", "Nairobi Book Club")
            assert not purge_page.is_disabled("#btn-purge-final-submit")
            purge_page.click("#btn-purge-final-submit")
            purge_page.wait_for_selector("text=permanently purged", timeout=8000)

            assert purge_page.locator("button[data-open-purge-modal='1'][data-purge-slug='nairobi-books']").count() == 0
            gone_resp = purge_page.goto(f"{base_url}/nairobi-books/", wait_until="domcontentloaded")
            assert gone_resp is not None and gone_resp.status == 404
            assert len(purge_errors) == 0, f"Unexpected JS errors during purge flow: {purge_errors}"

            purge_ctx.close()
            print("PASSED")

            # 4n. Returning Officer nominee congratulation, accept/decline & write-up/photo email button (#216)
            print("[E2E 4n] Returning Officer — Email Nominee congratulation, accept/decline & photo/write-up button... ", end="", flush=True)
            nom_mail_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            nom_mail_page = nom_mail_ctx.new_page()
            nom_mail_errors = []
            nom_mail_page.on("pageerror", lambda err: nom_mail_errors.append(str(err)))

            nom_mail_page.goto(f"{base_url}/nominations", wait_until="domcontentloaded")
            nom_mail_page.fill("#committee-pin-input", "246810")
            nom_mail_page.click("button:has-text('Unlock Electoral Committee Console')")
            nom_mail_page.wait_for_selector("#nominations-register", timeout=8000)

            # Ensure at least one nominee exists in Section 1 via floor nomination
            if nom_mail_page.locator("button.nom-notice-btn:not([disabled])").count() == 0:
                first_member_val = nom_mail_page.eval_on_selector(
                    "#comm-add-member",
                    "sel => { const opt = Array.from(sel.options).find(o => o.value !== ''); return opt ? opt.value : ''; }"
                )
                assert first_member_val != "", "Expected a good-standing member for Demo floor nomination"
                nom_mail_page.select_option("#comm-add-member", first_member_val)
                nom_mail_page.click("button:has-text('+ Add Nomination')")
                nom_mail_page.wait_for_selector("button.nom-notice-btn:not([disabled])", timeout=8000)

            nom_mail_page.locator("button.nom-notice-btn:not([disabled])").first.click()
            nom_mail_page.wait_for_selector("text=Last Nomination Notice Email", timeout=8000)
            reg_text = nom_mail_page.inner_text("#nominations-register")
            assert "Congratulations! You have been nominated" in reg_text
            assert "ACCEPT or DECLINE" in reg_text
            assert "write-up" in reg_text and "passport-style photograph" in reg_text
            assert "Resend Notice" in reg_text
            assert "Sent " in reg_text
            assert len(nom_mail_errors) == 0, f"Unexpected JS errors: {nom_mail_errors}"

            nom_mail_ctx.close()
            print("PASSED")

            browser.close()

            # 5. Firefox Desktop (skip ONLY if browser binary is not installed; never swallow assertion failures, #193 R1-02)
            skipped_browsers = 0
            print("[E2E 5] Firefox Desktop — Demo multi-position vote... ", end="", flush=True)
            fb = None
            try:
                fb = p.firefox.launch(timeout=10000)
            except Exception as launch_exc:
                err_txt = str(launch_exc)
                if "Executable doesn't exist" in err_txt or "Please run the following command to download new browsers" in err_txt:
                    skipped_browsers += 1
                    print(f"SKIPPED (browser binary not installed)")
                else:
                    raise
            if fb is not None:
                try:
                    fctx = fb.new_context(viewport={"width": 1280, "height": 800})
                    fpage = fctx.new_page()
                    cast_demo_ballot(fpage, base_url, "DEMO-VOTR-0004", "Aaron Brady", ["Vanessa Navratilova"])
                    fctx.close()
                    print("PASSED")
                finally:
                    fb.close()

            # 6. WebKit Mobile (skip ONLY if browser binary is not installed; never swallow assertion failures, #193 R1-02)
            print("[E2E 6] WebKit Mobile — Demo multi-position vote... ", end="", flush=True)
            wb = None
            try:
                wb = p.webkit.launch(timeout=10000)
            except Exception as launch_exc:
                err_txt = str(launch_exc)
                if "Executable doesn't exist" in err_txt or "Please run the following command to download new browsers" in err_txt:
                    skipped_browsers += 1
                    print(f"SKIPPED (browser binary not installed)")
                else:
                    raise
            if wb is not None:
                try:
                    wctx = wb.new_context(viewport={"width": 390, "height": 844})
                    wpage = wctx.new_page()
                    cast_demo_ballot(wpage, base_url, "DEMO-VOTR-0005", "Halima Duchamps", ["Bramwel Chan"])
                    wctx.close()
                    print("PASSED")
                finally:
                    wb.close()

        print(f"\n>>> ALL CROSS-BROWSER E2E TESTS PASSED SUCCESSFULLY! (optional skipped={skipped_browsers}) <<<")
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
