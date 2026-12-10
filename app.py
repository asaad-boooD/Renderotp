import asyncio
import csv
import io
import os
import uuid
from datetime import datetime

from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from playwright.async_api import async_playwright

from stealth import get_fingerprint, STEALTH_JS
from captcha_solver import CaptchaSolver


app = FastAPI(title="Renderotp Panel")

TWOCAPTCHA_API_KEY = os.getenv("TWOCAPTCHA_API_KEY", "")
JOBS = {}          # job_id -> state
MAX_PHONES = 500   # حماية من الرفع الضخم


# ============================ HTML ============================
INDEX_HTML = """<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head>
<meta charset="utf-8">
<title>Renderotp Panel</title>
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;max-width:960px;margin:auto}
  h1{color:#38bdf8}h2{color:#94a3b8;font-size:18px;margin-top:0}
  .card{background:#1e293b;border-radius:12px;padding:20px;margin-bottom:20px}
  label{display:block;margin-top:12px;color:#94a3b8;font-size:14px}
  input,button{width:100%;padding:10px;border-radius:8px;border:none;font-size:14px;box-sizing:border-box}
  input{background:#0f172a;color:#e2e8f0;margin-top:4px;border:1px solid #334155}
  button{background:#38bdf8;color:#0f172a;font-weight:bold;cursor:pointer;margin-top:16px}
  button:hover{background:#0ea5e9}button:disabled{background:#475569;cursor:not-allowed}
  .row{display:flex;gap:12px}.row>div{flex:1}
  .status{padding:12px;background:#0f172a;border-radius:8px;margin-top:12px;font-family:monospace;font-size:13px}
  table{width:100%;border-collapse:collapse;margin-top:12px;font-size:13px}
  th,td{padding:8px;border-bottom:1px solid #334155;text-align:right}
  th{color:#38bdf8}
  .ok{color:#22c55e}.fail{color:#ef4444}.pend{color:#eab308}
  .progress{height:8px;background:#0f172a;border-radius:4px;overflow:hidden;margin-top:8px}
  .progress-bar{height:100%;background:#38bdf8;transition:width .3s}
  a{color:#38bdf8}
</style>
</head>
<body>
  <h1>🎯 Renderotp — لوحة التسجيل</h1>

  <div class="card">
    <h2>⚙️ بدء عملية جديدة</h2>
    <form id="form">
      <label>ملف الأرقام (txt — رقم في كل سطر، بدون مقدمة الدولة):</label>
      <input type="file" id="phones_file" accept=".txt" required>

      <div class="row">
        <div>
          <label>مقدمة الدولة:</label>
          <input type="text" id="country_code" value="+970" required>
        </div>
        <div>
          <label>عدد الدورات:</label>
          <input type="number" id="cycles" value="1" min="1" required>
        </div>
        <div>
          <label>فاصل بين الأرقام (ث):</label>
          <input type="number" id="delay" value="5" min="1" required>
        </div>
      </div>

      <label>رابط الموقع (BASE_URL):</label>
      <input type="text" id="base_url" placeholder="https://example.com" required>

      <button type="submit" id="startBtn">🚀 بدء</button>
    </form>
    <div class="status" id="status" style="display:none"></div>
  </div>

  <div class="card" id="resultsCard" style="display:none">
    <h2>📊 النتائج الحية</h2>
    <div class="progress"><div class="progress-bar" id="progressBar" style="width:0%"></div></div>
    <p id="progressText"></p>
    <a id="downloadLink" style="display:none">📥 تحميل CSV</a>
    <table id="resultsTable">
      <thead><tr><th>#</th><th>الدورة</th><th>الرقم</th><th>الحالة</th><th>الملاحظة</th></tr></thead>
      <tbody></tbody>
    </table>
  </div>

<script>
const form=document.getElementById('form');
const statusEl=document.getElementById('status');
const resultsCard=document.getElementById('resultsCard');
let currentJob=null, pollTimer=null;

form.addEventListener('submit',async e=>{
  e.preventDefault();
  const btn=document.getElementById('startBtn');btn.disabled=true;
  statusEl.style.display='block';statusEl.textContent='📤 جاري الرفع...';
  const fd=new FormData();
  fd.append('file',document.getElementById('phones_file').files[0]);
  fd.append('country_code',document.getElementById('country_code').value);
  fd.append('cycles',document.getElementById('cycles').value);
  fd.append('delay',document.getElementById('delay').value);
  fd.append('base_url',document.getElementById('base_url').value);
  try{
    const r=await fetch('/start',{method:'POST',body:fd});
    const data=await r.json();
    if(!r.ok) throw new Error(data.detail||'خطأ');
    currentJob=data.job_id;
    statusEl.textContent=`✅ بدأت العملية (${data.total} محاولة)`;
    resultsCard.style.display='block';
    startPolling();
  }catch(err){
    statusEl.textContent='❌ '+err.message;btn.disabled=false;
  }
});

function startPolling(){if(pollTimer)clearInterval(pollTimer);pollTimer=setInterval(fetchStatus,2000);}

async function fetchStatus(){
  if(!currentJob)return;
  try{
    const r=await fetch('/status/'+currentJob);
    const data=await r.json();
    updateUI(data);
    if(['completed','error','stopped'].includes(data.status)){
      clearInterval(pollTimer);document.getElementById('startBtn').disabled=false;
    }
  }catch(e){console.error(e);}
}

function updateUI(d){
  const pct=d.total?Math.round(d.done/d.total*100):0;
  document.getElementById('progressBar').style.width=pct+'%';
  document.getElementById('progressText').textContent=`${d.done} / ${d.total} (${pct}%) — ${d.status}`;
  const tb=document.querySelector('#resultsTable tbody');tb.innerHTML='';
  d.results.slice().reverse().forEach((r,i)=>{
    const cls=r.status==='otp_pending'?'pend':r.status==='success'?'ok':'fail';
    tb.innerHTML+=`<tr><td>${d.results.length-i}</td><td>${r.cycle||'-'}</td><td>${r.phone}</td><td class="${cls}">${r.status}</td><td>${r.reason||''}</td></tr>`;
  });
  const dl=document.getElementById('downloadLink');
  if(d.results.length){dl.style.display='inline';dl.href='/download/'+currentJob;}
}
</script>
</body>
</html>
"""


# ============================ ROUTES ============================
@app.get("/", response_class=HTMLResponse)
async def index():
    return INDEX_HTML


@app.get("/health")
async def health():
    return {"status": "ok", "has_api_key": bool(TWOCAPTCHA_API_KEY)}


@app.post("/start")
async def start(
    file: UploadFile = File(...),
    country_code: str = Form(...),
    cycles: int = Form(...),
    delay: int = Form(...),
    base_url: str = Form(...),
):
    if not TWOCAPTCHA_API_KEY:
        raise HTTPException(400, "TWOCAPTCHA_API_KEY غير مضبوط")
    if cycles < 1 or cycles > 100:
        raise HTTPException(400, "عدد الدورات بين 1 و 100")

    raw = await file.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")

    phones = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    # حذف التكرار مع الحفاظ على الترتيب
    phones = list(dict.fromkeys(phones))

    if not phones:
        raise HTTPException(400, "الملف فارغ أو لا يحتوي أرقاماً صالحة")
    if len(phones) > MAX_PHONES:
        raise HTTPException(400, f"الحد الأقصى {MAX_PHONES} رقم")

    job_id = str(uuid.uuid4())[:8]
    JOBS[job_id] = {
        "status": "queued",
        "total": len(phones) * cycles,
        "done": 0,
        "results": [],
        "started_at": datetime.utcnow().isoformat(),
        "config": {
            "country_code": country_code,
            "cycles": cycles,
            "delay": delay,
            "base_url": base_url,
            "phones_count": len(phones),
        },
    }
    asyncio.create_task(run_job(job_id, phones, country_code, cycles, delay, base_url))
    return {"job_id": job_id, "total": len(phones) * cycles}


@app.get("/status/{job_id}")
async def status(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    return job


@app.post("/stop/{job_id}")
async def stop(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    job["status"] = "stopped"
    return {"ok": True}


@app.get("/download/{job_id}")
async def download(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["#", "cycle", "phone", "status", "reason", "timestamp"])
    for i, r in enumerate(job["results"], 1):
        w.writerow([i, r.get("cycle", ""), r.get("phone", ""),
                    r.get("status", ""), r.get("reason", ""), r.get("timestamp", "")])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="results_{job_id}.csv"'},
    )


# ============================ JOB RUNNER ============================
async def run_job(job_id, phones, country_code, cycles, delay, base_url):
    job = JOBS[job_id]
    job["status"] = "running"
    solver = CaptchaSolver(TWOCAPTCHA_API_KEY)
    reg_url = f"{base_url.rstrip('/')}/en/registration?type=fast&bonus=CASINO&currency=ILS"

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--hide-scrollbars",
                    "--window-size=1920,1080",
                ]
            )
            try:
                for cycle in range(1, cycles + 1):
                    for phone in phones:
                        if job["status"] == "stopped":
                            return
                        result = await run_one(browser, solver, phone, country_code, reg_url, cycle)
                        job["results"].append(result)
                        job["done"] += 1
                        print(f"[+] {phone} cycle={cycle} -> {result['status']}")
                        await asyncio.sleep(delay)
            finally:
                await browser.close()
        job["status"] = "completed"
    except Exception as e:
        job["status"] = "error"
        job["error"] = str(e)
        print(f"[!] job error: {e}")


async def run_one(browser, solver, phone, country_code, reg_url, cycle):
    fingerprint = get_fingerprint()
    full_phone = f"{country_code}{phone}"
    result = {
        "phone": phone,
        "cycle": cycle,
        "status": "failed",
        "reason": "",
        "timestamp": datetime.utcnow().isoformat(),
    }

    context = await browser.new_context(
        user_agent=fingerprint["user_agent"],
        viewport=fingerprint["viewport"],
        locale=fingerprint["locale"],
        timezone_id=fingerprint["timezone"],
    )
    try:
        await context.add_init_script(STEALTH_JS)
        page = await context.new_page()
        await page.goto(reg_url, wait_until="domcontentloaded", timeout=45000)
        await page.wait_for_timeout(2500)

        await _select_sms(page)
        await _fill_phone(page, full_phone, country_code)
        await _solve_captcha(page, solver)

        for sel in ['button[type="submit"]',
                    'button:has-text("Register")',
                    'button:has-text("Continue")',
                    'button:has-text("Next")']:
            btn = await page.query_selector(sel)
            if btn and await btn.is_visible() and await btn.is_enabled():
                await btn.click()
                break

        try:
            await page.wait_for_selector(
                'input[placeholder*="code" i], input[name*="code"], input[type="number"]',
                timeout=25000
            )
            result["status"] = "otp_pending"
            result["reason"] = "OTP field appeared"
        except Exception:
            result["status"] = "failed"
            result["reason"] = "no OTP field"

    except Exception as e:
        result["status"] = "failed"
        result["reason"] = str(e)[:200]
    finally:
        try:
            await context.close()
        except Exception:
            pass
    return result


async def _select_sms(page):
    for sel in ['button:has-text("Phone")', 'button:has-text("SMS")',
                'button:has-text("Mobile")', '[data-test*="phone"]',
                'label:has-text("Phone")']:
        try:
            el = await page.wait_for_selector(sel, timeout=3000)
            if el and await el.is_visible():
                await el.click()
                await page.wait_for_timeout(600)
                return
        except Exception:
            continue


async def _fill_phone(page, full_phone, country_code):
    for sel in ['input[name*="code"]', 'input[placeholder*="+"]',
                'select[name*="country"]', 'input[class*="prefix"]']:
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
            break
    for sel in ['input[type="tel"]', 'input[name*="phone"]',
                'input[placeholder*="phone" i]', 'input[autocomplete="tel"]']:
        el = await page.query_selector(sel)
        if el and await el.is_visible():
            await el.fill(full_phone)
            return


async def _solve_captcha(page, solver):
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
                const m = iframe.src.match(/[?&]k=([^&]+)/);
                return m ? m[1] : null;
            }""")
        if site_key:
            token = await solver.solve_recaptcha_v2(site_key, page_url)
            await page.evaluate("""(token) => {
                document.querySelectorAll('[name="g-recaptcha-response"]').forEach(el => {
                    el.value = token; el.innerHTML = token;
                });
                if (typeof ___grecaptcha_cfg !== 'undefined') {
                    Object.keys(___grecaptcha_cfg.clients).forEach(k => {
                        const c = ___grecaptcha_cfg.clients[k];
                        if (c && c.callback) c.callback(token);
                    });
                }
            }""", token)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
