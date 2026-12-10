import asyncio
import httpx


class CaptchaSolver:
    BASE = "https://2captcha.com"

    def __init__(self, api_key: str):
        self.api_key = api_key

    async def _submit(self, endpoint_data: dict, timeout: int = 120) -> str:
        if not self.api_key:
            raise ValueError("مفتاح 2captcha غير موجود")

        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(f"{self.BASE}/in.php", data=endpoint_data)
            ct = r.headers.get("content-type", "")
            if "application/json" in ct:
                data = r.json()
                if data.get("status") != 1:
                    raise RuntimeError(f"فشل إرسال الطلب: {data}")
                captcha_id = data["request"]
            else:
                text = r.text.strip()
                if text.startswith("OK|"):
                    captcha_id = text.split("|", 1)[1]
                else:
                    raise RuntimeError(f"رد غير متوقع من 2captcha: {text}")

            elapsed = 0
            while elapsed < timeout:
                await asyncio.sleep(5)
                elapsed += 5
                r = await client.get(
                    f"{self.BASE}/res.php",
                    params={"key": self.api_key, "action": "get", "id": captcha_id, "json": 1},
                )
                ct = r.headers.get("content-type", "")
                if "application/json" in ct:
                    data = r.json()
                    if data.get("status") == 1:
                        return data["request"]
                    if data.get("request") != "CAPCHA_NOT_READY":
                        raise RuntimeError(f"خطأ من 2captcha: {data}")
                else:
                    text = r.text.strip()
                    if text.startswith("OK|"):
                        return text.split("|", 1)[1]
                    if text != "CAPCHA_NOT_READY":
                        raise RuntimeError(f"خطأ من 2captcha: {text}")

            raise TimeoutError("انتهت مهلة 2captcha")

    async def solve_recaptcha_v2(self, site_key: str, page_url: str, timeout: int = 120) -> str:
        return await self._submit({
            "key": self.api_key, "method": "userrecaptcha",
            "googlekey": site_key, "pageurl": page_url, "json": 1,
        }, timeout)

    async def solve_recaptcha_v3(self, site_key: str, page_url: str,
                                 action: str = "submit", min_score: float = 0.7,
                                 timeout: int = 120) -> str:
        return await self._submit({
            "key": self.api_key, "method": "userrecaptcha", "version": "v3",
            "googlekey": site_key, "pageurl": page_url,
            "action": action, "min_score": min_score, "json": 1,
        }, timeout)

    async def solve_hcaptcha(self, site_key: str, page_url: str, timeout: int = 120) -> str:
        return await self._submit({
            "key": self.api_key, "method": "hcaptcha",
            "sitekey": site_key, "pageurl": page_url, "json": 1,
        }, timeout)

    async def solve_turnstile(self, site_key: str, page_url: str, timeout: int = 120) -> str:
        return await self._submit({
            "key": self.api_key, "method": "turnstile",
            "sitekey": site_key, "pageurl": page_url, "json": 1,
        }, timeout)
