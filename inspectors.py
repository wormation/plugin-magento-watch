"""Verify the installed node with a fresh browser at the disposable tenant origin."""

from urllib.parse import urlsplit

import cutover
from playwright.sync_api import expect, sync_playwright


def inspect(call, flow, dist):
    def jobs():
        return int(
            call.sql("SELECT count(*) FROM credential_jobs WHERE kind='plugin_choices'")
        )

    before = jobs()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 920})
        page.set_default_timeout(10000)

        def asset(route):
            path = urlsplit(route.request.url).path
            if not route.request.url.startswith(call.url + "/"):
                return route.abort()
            if route.request.method != "GET" or path.startswith("/wormation."):
                return route.continue_()
            file = (dist / path.lstrip("/")).resolve()
            if not file.is_relative_to(dist):
                return route.abort()
            return route.fulfill(path=file if file.is_file() else dist / "index.html")

        def button(name):
            return page.get_by_role("button", name=name, exact=True)

        def choose(name, label):
            button(name).press("Enter")
            search = page.get_by_label("Search " + name, exact=True)
            search.fill(label)
            page.get_by_role("option", name=label, exact=True).click()
            expect(button(name)).to_have_text(label)

        page.route("**/*", asset)
        page.goto(call.url + "/flows/" + flow, wait_until="networkidle")
        page.get_by_label("Email", exact=True).fill(cutover.EMAIL)
        page.get_by_label("Password", exact=True).fill(cutover.PASSWORD)
        button("Sign in").click()
        node = (
            page.locator(".rm-node").filter(has_text="List all").locator(".node-tile")
        )
        node.dblclick()
        picker = page.get_by_role("combobox", name="Magento Watch connection")
        expect(button("Resource")).to_be_visible()
        expect(picker).to_have_count(0)
        expect(button("Create credential")).to_have_count(0)
        button("Resource").press("Tab")
        expect(button("Operation")).to_be_focused()
        choose("Resource", "Quality patch")
        expect(button("Operation")).to_have_text("Select…")
        choose("Operation", "Search")
        expect(
            page.get_by_role("textbox", name="Search text", exact=True)
        ).to_be_visible()
        button("Expand node details").click()
        choose("Operation", "Get patch")
        expect(picker).to_have_count(0)
        assert jobs() == before
        distribution = page.get_by_role("combobox", name="Distribution (optional)")
        distribution.click()
        page.get_by_role("option", name="Magento Open Source").click()
        version = page.get_by_role("textbox", name="Version (optional)", exact=True)
        version.fill("2.4.7-p5")
        patch = page.get_by_role("textbox", name="Patch ID", exact=True)
        expect(button("Look up Patch ID")).to_have_count(0)
        patch.fill("AC-10698")
        button("Restore sidebar").click()
        button("Save draft*").click()
        expect(button("Save draft")).to_be_visible()
        # The authenticated editor keeps a stream open after reload.
        page.reload(wait_until="domcontentloaded")
        node.dblclick()
        expect(patch).to_have_value("AC-10698")
        expect(picker).to_have_count(0)
        assert jobs() == before
        browser.close()
        print(
            "PASS both inspectors, keyboard, direct ID, save and reopen without a credential"
        )
