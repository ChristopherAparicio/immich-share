#!/usr/bin/env python3
"""Optional local browser regression for invitation selection and lifetime.

Requires Python Playwright with Chromium installed. Run from the repository with
python3 scripts/test-invitation-console.py. Uses the monitor's loopback fixture
and synthetic albums. The public portal, NAS and CLI are never contacted.
"""

import json
import runpy
from datetime import datetime, timedelta, timezone
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, fixture, width, height):
    mod = fixture["mod"]
    links = []
    album = {"id": "11111111-2222-4333-8444-555555555555", "albumName": "Trip", "assetCount": 5}
    mod.S.immich.list_albums = lambda: [album]
    mod.S.immich.list_links = lambda: links
    mod._preview_request = lambda *args: None
    qr_requests = []

    def render_qr(*args, **kwargs):
        qr_requests.append(True)
        return b"mock"

    mod.cli.render_qr = render_qr

    def run(args):
        assert args[0] == "open"
        key = f"sample_key_{len(links)}"
        data = {
            "key": key,
            "link": f"https://photos.example.com/share/{key}",
            "password": f"demo0.fakes.codes.show{len(links)}",
            "expiresAt": (datetime.now(timezone.utc) + timedelta(days=len(links) + 1)).isoformat(),
            "description": next(s[6:] for s in args if s.startswith("--for=")),
            "album": {"name": "Trip", "albumName": "Trip"},
            "allowDownload": "--no-download" not in args,
        }
        links.append(data)
        return 0, json.dumps(data), ""

    mod._run_cli = run
    page = browser.new_page(
        locale="fr-FR", viewport={"width": width, "height": height},
        http_credentials={"username": "immich-share", "password": fixture["PASSWORD"]},
    )
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.clock.install()
    page.goto(f"http://127.0.0.1:{fixture['SERVER'].server_port}/")
    field = page.locator
    switch = field("#uiLang")
    expect(field("#placeholder h3")).to_have_text("Ton invitation apparaîtra ici")
    switch.press("Enter")
    expect(field("html")).to_have_attribute("lang", "en")
    expect(field("#placeholder h3")).to_have_text("Your invitation will appear here")
    page.reload()
    expect(field("#shareTab")).to_have_text("Sharing")
    expect(field("#lang")).to_have_value("fr")
    switch.click()
    expect(field("html")).to_have_attribute("lang", "fr")
    page.fill("#for", "Marie, marie")
    page.click("#create")
    expect(field("#failure")).not_to_be_empty()
    switch.click()
    expect(field("#failure")).to_contain_text("Use distinct names")
    switch.click()
    assert not links

    for index, access in enumerate(("off", "on"), start=1):
        page.fill("#for", "Marie")
        page.select_option("#downloads", access)
        page.select_option("#duration", "24h" if index == 1 else "48h")
        page.click("#create")
        expect(field("#count")).to_have_text(str(index))
    for link in links:
        key = link["key"]
        ref = "#" + mod._share_ref(key)[:8].upper()
        expect(field(f'#guests option[value="{key}"]')).to_contain_text(ref)
        expect(field("#shares .person").filter(has_text=ref)).to_have_count(1)
        page.select_option("#guests", key)
        expect(field("#text")).to_contain_text(link["link"])
        expect(field("#secret")).to_contain_text(link["password"])
        expect(field("#access")).to_have_text(
            "Téléchargements autorisés" if link["allowDownload"] else "Consultation seule"
        )

    # Changing the UI must not change the message, selection or draft.
    page.select_option("#lang", "en")
    page.fill("#note", "Private draft")
    message = field("#text").text_content()
    secret = field("#secret").text_content()
    switch.click()
    expect(field("#access")).to_have_text("Downloads allowed")
    expect(field("#shares .close").first).to_have_text("Close")
    expect(field("#guests")).to_have_value(links[1]["key"])
    expect(field("#text")).to_have_attribute("lang", "fr")
    assert field("#text").text_content() == message
    assert field("#secret").text_content() == secret
    switch.click()
    expect(field("#lang")).to_have_value("en")
    expect(field("#note")).to_have_value("Private draft")
    assert page.evaluate("Object.values(localStorage)") == ["fr"]

    # Do not destroy one-time passwords on a transient upstream failure.
    mod.S.immich.list_links = lambda: None
    page.clock.fast_forward(16000)
    expect(field("#count")).to_have_text("—")
    expect(field("#secret")).to_contain_text(links[1]["password"])
    mod.S.immich.list_links = lambda: links
    page.locator("label:has(#qrMode)").click()
    page.check("#unlock")
    expect(field("#downloadQR")).to_be_visible()

    calls = len(qr_requests)
    qr = field("#qrImage").get_attribute("src")
    switch.click()
    expect(field("#unlock")).to_be_checked()
    expect(field("#downloadQR")).to_have_text("Download PNG")
    expect(field("#downloadQR")).to_have_attribute("href", qr)

    assert len(qr_requests) == calls

    # Revocation elsewhere must clear the QR without switching to the first guest.
    links.pop()
    page.clock.fast_forward(16000)
    expect(field("#count")).to_have_text("1")
    expect(field("#guests")).to_have_value("")
    expect(field("#inactive")).to_be_visible()
    expect(field("#unlock")).not_to_be_checked()
    expect(field("#downloadQR")).to_be_hidden()
    assert not field("#qrImage").get_attribute("src")
    assert not field("#downloadQR").get_attribute("href")
    expect(field("#guests option:checked")).to_have_text("Choose an invitation")
    switch.click()
    expect(field("#guests option:checked")).to_have_text("Choisir une invitation")
    page.select_option("#guests", links[0]["key"])
    page.locator("label:has(#two)").click()
    expect(field("#secret")).to_contain_text(links[0]["password"])

    # An expired invitation disappears even when the next poll is unavailable.
    mod.S.immich.list_links = lambda: None
    page.clock.fast_forward(86400000)
    expect(field("#inactive")).to_be_visible()
    expect(field("#prepared")).to_be_hidden()
    expect(field("#text")).to_be_empty()
    expect(field("#secret")).to_be_empty()
    # A blocked preference store must not prevent use of the console.
    page.add_init_script("Object.defineProperty(window, 'localStorage', {get(){throw Error()}})")
    page.reload()
    expect(field("#shareTab")).to_have_text("Partages")
    switch.click()
    expect(field("#shareTab")).to_have_text("Sharing")
    assert not errors, errors
    page.close()
    print(f"Invitation checks passed at {width} × {height}")


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        fixture = runpy.run_path(str(Path(__file__).with_name("test-photo-share-monitor.py")))
        fixture["setUpModule"]()
        try:
            for size in [(1280, 800), (390, 844)]:
                exercise(browser, fixture["setUpModule"].__globals__, *size)
        finally:
            fixture["tearDownModule"]()
            browser.close()
