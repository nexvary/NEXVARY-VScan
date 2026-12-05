"""Capture the Stage 2000 browser matrix against a disposable local database."""
import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

ROUTES = {
    "dashboard": "/", "assets": "/targets", "assessments": "/scan-center",
    "reports": "/reports", "approval": "/admin", "system": "/about-system",
    "developer": "/about-developer", "assessment": "/scans/2",
    "executive-report": "/scans/2/report",
}
VIEWPORTS = ((1920, 1080), (1366, 768), (768, 1024), (390, 844))


def verify_and_capture(page, name, path, base, locale, theme, width, height, output):
    response = page.goto(base + path)
    assert response and response.ok and page.url == base + path, (name, page.url)
    root = page.locator("html")
    assert root.get_attribute("lang") == locale, name
    assert root.get_attribute("dir") == ("rtl" if locale == "ar" else "ltr"), name
    assert root.get_attribute("data-theme") == theme, name
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (name, width)
    images = page.locator("img.soc-icon")
    assert images.evaluate_all("(items) => items.every(img => img.complete && img.naturalWidth > 0)"), name
    for link in page.locator(".side-nav a").all():
        assert link.is_visible() and link.inner_text().strip(), name
    if locale == "ar" and name == "executive-report":
        assert page.get_by_text("تقرير التقييم الأمني للموقع", exact=True).is_visible()
    if name == "dashboard":
        assert page.locator(".dashboard-meter").first.evaluate("(meter) => meter.offsetHeight < 20")
        if theme == "light":
            assert page.locator(".workspace").evaluate(
                "(area) => getComputedStyle(area).backgroundColor === 'rgb(237, 242, 246)'"
            )
        assert page.locator('[class*="severity-critical"][value="1"]').count() == 1
        assert page.locator('[class*="status-failed"][value="1"]').count() == 1
    page.screenshot(path=output / f"{locale}-{theme}-{name}-{width}x{height}.png", full_page=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--url", default="http://127.0.0.1:3210")
    parser.add_argument("--chromium-path")
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=options.chromium_path)
        for width, height in VIEWPORTS:
            for locale in ("en", "ar"):
                for theme in ("dark", "light"):
                    page = browser.new_page(viewport={"width": width, "height": height})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.goto(options.url + "/login")
                    page.keyboard.press("Tab")
                    assert page.locator("[name=language_choice]").evaluate("(el) => el === document.activeElement")
                    assert page.locator("[name=language_choice]").evaluate(
                        "(el) => getComputedStyle(el).outlineStyle !== 'none'"
                    )
                    page.locator('[name=language_choice]').select_option(locale)
                    page.locator('[name=theme_choice]').select_option(theme)
                    page.locator('form[action="/appearance"] button').click()
                    verify_and_capture(page, "login", "/login", options.url, locale, theme, width, height, options.output)
                    page.locator('[name=username]').fill("admin")
                    page.locator('[name=password]').fill("ChangeMe123!")
                    page.locator('form[action="/login"] button').click()
                    page.wait_for_url(options.url + "/")
                    for name, path in ROUTES.items():
                        verify_and_capture(page, name, path, options.url, locale, theme, width, height, options.output)
                    if (width, locale, theme) == (390, "ar", "light"):
                        page.goto(options.url + "/")
                        page.locator('form[action="/logout"] button').click()
                        page.wait_for_url(options.url + "/login")
                        page.locator('[name=username]').fill("qa-analyst")
                        page.locator('[name=password]').fill("Only-for-isolated-browser-QA")
                        page.locator('form[action="/login"] button').click()
                        page.wait_for_url(options.url + "/")
                        assert page.locator('.side-nav a[href="/admin"]').count() == 0
                        assert page.goto(options.url + "/admin").status == 403
                    assert not errors, errors
                    page.close()
        browser.close()
    print(f"{len(VIEWPORTS) * 4 * (len(ROUTES) + 1)} screenshots captured")


if __name__ == "__main__":
    main()
