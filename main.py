#!/usr/bin/env python3
"""
تسجيل عبر SMS فقط + رقم مع مقدمة الدولة + حل كابتشا
Authorized – own site only
"""

import asyncio
import os
from playwright.async_api import async_playwright, TimeoutError as PlaywrightTimeout

from stealth import get_fingerprint, STEALTH_JS
from captcha_solver import CaptchaSolver

# ==================== الإعدادات ====================
BASE_URL = "https://xxxxxx.com"
REG_URL = f"{BASE_URL}/en/registration?type=fast&bonus=CASINO&currency=ILS"

COUNTRY_CODE = "+970"
PHONE_NUMBER = "5xxxxxxxx"
FULL_PHONE = f"{COUNTRY_CODE}{PHONE_NUMBER}"

TWOCAPTCHA_API_KEY = os.getenv("TWOCAPTCHA_API_KEY", "")

HEADLESS = True
TIMEOUT = 45000


async def select_sms_method(page):
    sms_selectors = [
        'button:has-text("Phone")',
        'button:has-text("SMS")',
        'button:has-text("Mobile")',
        'div:has-text("Phone")',
        'div:has-text("SMS")',
        '[data-test*="phone"]',
        '[class*="phone"]',
        'label:has-text("Phone")',
        'label:has-text("SMS")',
    ]
    for sel in sms_selectors:
        try:
            el = await page.wait_for_selector(sel, timeout=4000)
            if el and await el.is_visible():
                await el.click()
                print("[+] تم اختيار طريقة SMS / Phone")
                await page.wait_for_timeout(800)
                return True
        except PlaywrightTimeout:
            continue
    print("[!] لم يتم العثور على زر SMS – قد يكون هو الخيار الافتراضي")
    return False


async def fill_phone_with_country(page, full_phone: str, country_code: str):
    code_selectors = [
        'input[name*="code"]',
        'input[placeholder*="+"]',
        'select[name*="country"]',
        'div[class*="country"] input',
        'input[class*="prefix"]',
    ]
    phone_selectors = [
        'input[type="tel"]',
        'input[name*="phone"]',
        'input[placeholder*="phone" i]',
        'input[placeholder*="هاتف"]',
        'input[autocomplete="tel"]',
    ]
    for sel in code_selectors:
        el = await page.query_selector(sel)
        if el and await el.is_visible():
            tag = await el.evaluate("el => el.tagName.toLowerCase()")
            if tag == "select":
                try:
                    await el.select_option(value=country_code.replace("+", ""))
                except Exception:
                    pass
            else:
                await el.fill(country_code)
            print(f"[+] تم إدخال المقدمة: {country_code}")
            break

    for sel in phone_selectors:
        el = await page.query_selector(sel)
        if el and await el.is_visible():
            current = await el.input_value()
            if not current or len(current) < 5:
                await el.fill(full_phone)
                print(f"[+] تم إدخال الرقم الكامل: {full_phone}")
            else:
                await el.fill(PHONE_NUMBER)
                print(f"[+] تم إدخال الرقم: {PHONE_NUMBER}")
            return True

    print("[!] لم يتم العثور على حقل الهاتف")
    return False


async def detect_and_solve_captcha(page, solver: CaptchaSolver):
    page_url = page.url

    recaptcha = await page.query_selector('iframe[src*="recaptcha"], .g-recaptcha, [data-sitekey]')
    if recaptcha:
        site_key = await page.evaluate("""() => {
            const el = document.querySelector('[data-sitekey]');
            return el ? el.getAttribute('data-sitekey') : null;
        }""")
        if not site_key:
            site_key = await page.evaluate("""() => {
                const iframe = document.querySelector('iframe[src*="recaptcha"]');
                if (!iframe) return null;
                const match = iframe.src.match(/[?&]k=([^&]+)/);
                return match ? match[1] : null;
            }""")
        if site_key:
            print(f"[*] تم اكتشاف reCAPTCHA v2 – sitekey: {site_key[:20]}...")
            token = await solver.solve_recaptcha_v2(site_key, page_url)
            print("[+] تم حل reCAPTCHA")
            await page.evaluate("""(token) => {
                document.querySelectorAll('[name="g-recaptcha-response"]').forEach(el => {
                    el.value = token;
                    el.innerHTML = token;
                });
                if (typeof ___grecaptcha_cfg !== 'undefined') {
                    Object.keys(___grecaptcha_cfg.clients).forEach(key => {
                        const client = ___grecaptcha_cfg.clients[key];
                        if (client && client.callback) client.callback(token);
                    });
                }
            }""", token)
            return True

    hcaptcha = await page.query_selector('iframe[src*="hcaptcha"], .h-captcha')
    if hcaptcha:
        site_key = await page.evaluate("""() => {
            const el = document.querySelector('[data-sitekey]');
            return el ? el.getAttribute('data-sitekey') : null;
        }""")
        if site_key:
            print(f"[*] تم اكتشاف hCaptcha – sitekey: {site_key[:20]}...")
            token = await solver.solve_hcaptcha(site_key, page_url)
            print("[+] تم حل hCaptcha")
            await page.evaluate("""(token) => {
                document.querySelectorAll('[name="h-captcha-response"], [name="g-recaptcha-response"]').forEach(el => {
                    el.value = token;
                });
            }""", token)
            return True

    print("[*] لم يتم اكتشاف كابتشا معروفة أو تم حلها مسبقاً")
    return False


async def submit_form(page):
    submit_selectors = [
        'button[type="submit"]',
        'button:has-text("Register")',
        'button:has-text("Continue")',
        'button:has-text("Next")',
        'button:has-text("تسجيل")',
        'button:has-text("إرسال")',
        'button:has-text("التالي")',
        '.ui-button--theme-accent',
        'button.ui-button--theme-accent',
    ]
    for sel in submit_selectors:
        btn = await page.query_selector(sel)
        if btn and await btn.is_visible() and await btn.is_enabled():
            await btn.click()
            print("[+] تم الضغط على زر الإرسال")
            return True
    print("[!] لم يتم العثور على زر الإرسال")
    return False


async def main():
    if not TWOCAPTCHA_API_KEY:
        print("[!] ضع مفتاح 2captcha في متغير البيئة TWOCAPTCHA_API_KEY")
        return

    fingerprint = get_fingerprint()
    solver = CaptchaSolver(TWOCAPTCHA_API_KEY)

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=HEADLESS,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--hide-scrollbars",
                "--window-size=1920,1080",
            ]
        )
        context = await browser.new_context(
            user_agent=fingerprint["user_agent"],
            viewport=fingerprint["viewport"],
            locale=fingerprint["locale"],
            timezone_id=fingerprint["timezone"],
        )
        await context.add_init_script(STEALTH_JS)
        page = await context.new_page()

        try:
            wd = await page.evaluate("() => navigator.webdriver")
            print(f"[*] navigator.webdriver = {wd}  (يجب أن يكون None)")
        except Exception:
            pass

        print("[*] فتح صفحة التسجيل...")
        await page.goto(REG_URL, wait_until="domcontentloaded", timeout=TIMEOUT)
        await page.wait_for_timeout(2500)

        await select_sms_method(page)
        await fill_phone_with_country(page, FULL_PHONE, COUNTRY_CODE)
        await detect_and_solve_captcha(page, solver)
        await submit_form(page)

        try:
            await page.wait_for_selector(
                'input[placeholder*="code" i], input[name*="code"], '
                'input[placeholder*="كود"], input[type="number"]',
                timeout=25000
            )
            print("[+] ظهر حقل كود التأكيد (OTP) – جاهز للإدخال")
            await page.screenshot(path="otp_ready.png", full_page=True)
        except PlaywrightTimeout:
            print("[!] لم يظهر حقل OTP – تحقق من screenshot")
            await page.screenshot(path="after_submit.png", full_page=True)

        await page.wait_for_timeout(10000)
        await browser.close()


if __name__ == "__main__":
    asyncio.run(main())
