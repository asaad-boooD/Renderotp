import asyncio
import base64
import csv
import io
import os
import tempfile
import uuid
import ipaddress
import time
from datetime import datetime

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse, FileResponse
from playwright.async_api import async_playwright

from stealth import get_fingerprint, STEALTH_JS
from captcha_solver import CaptchaSolver


app = FastAPI(title="Renderotp Panel")

TWOCAPTCHA_API_KEY = os.getenv("TWOCAPTCHA_API_KEY", "")
JOBS = {}
MAX_PHONES = 500
SHOT_DIR = os.path.join(tempfile.gettempdir(), "renderotp_shots")
os.makedirs(SHOT_DIR, exist_ok=True)


INDEX_HTML = """<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head>
<meta charset="utf-8">
<title>Renderotp Panel</title>
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;max-width:1100px;margin:auto}
  h1{color:#38bdf8}h2{color:#94a3b8;font-size:18px;margin-top:0}
  .card{background:#1e293b;border-radius:12px;padding:20px;margin-bottom:20px}
  label{display:block;margin-top:12px;color:#94a3b8;font-size:14px}
  input,button{width:100%;padding:10px;border-radius:8px;border:none;font-size:14px;box-sizing:border-box}
  input{background:#0f172a;color:#e2e8f0;margin-top:4px;border:1px solid #334155}
  button{background:#38bdf8;color:#0f172a;font-weight:bold;cursor:pointer;margin-top:16px}
  button:hover{background:#0ea5e9}button:disabled{background:#475569;cursor:not-allowed}
  .row{display:flex;gap:12px}.row>div{flex:1}
  .status{padding:12px;background:#0f172a;border-radius:8px;margin-top:12px;font-family:monospace;font-size:13px}
  table{width:100%;border-collapse:collapse;margin-top:12px;font-size:12px}
  th,td{padding:6px;border-bottom:1px solid #334155;text-align:right;vertical-align:top}
  th{color:#38bdf8}
  .ok{color:#22c55e}.fail{color:#ef4444}.pend{color:#eab308}
  .progress{height:8px;background:#0f172a;border-radius:4px;overflow:hidden;margin-top:8px}
  .progress-bar{height:100%;background:#38bdf8;transition:width .3s}
  a{color:#38bdf8}
  details summary{cursor:pointer;color:#38bdf8;font-size:11px}
  .fields-list{font-size:11px;color:#94a3b8;background:#0f172a;padding:8px;border-radius:6px;margin-top:6px;max-height:180px;overflow:auto}
</style>
</head>
<body>
  <h1>🎯 Renderotp — لوحة التسجيل</h1>

  <div class="card">
    <h2>⚙️ بدء عملية جديدة</h2>
    <form id="form">
      <label>ملف الأرقام (txt — رقم في كل سطر):</label>
      <input type="file" id="phones_file" accept=".txt" required>

      <div class="row">
        <div><label>مقدمة الدولة:</label><input type="text" id="country_code" value="+970" required></div>
        <div><label>عدد الدورات:</label><input type="number" id="cycles" value="1" min="1" required></div>
        <div><label>فاصل بين الأرقام (ث):</label><input type="number" id="delay" value="5" min="1" required></div>
      </div>

      <label>البروكسي (اختياري - Residential/Mobile فقط):</label>
      <input type="text" id="proxy_url" placeholder="http://user:pass@ip:port أو socks5://ip:port">
      
      <label>رابط الموقع (BASE_URL):</label>
      <input type="text" id="base_url" placeholder="https://real-site.com" required>

      <button type="submit" id="startBtn">🚀 بدء</button>
    </form>
    <div class="status" id="status" style="display:none"></div>
  </div>

  <div class="card">
    <h2>🕵️ مفتش الصفحات (لتحديد الـ selectors)</h2>
    <form action="/inspect" method="get" target="_blank">
      <label>افتح أي URL لفحص حقوله بصرياً:</label>
      <input type="text" name="url" placeholder="https://real-site.com/en/registration" style="width:50%">
<input type="text" name="proxy" placeholder="Proxy (http://user:pass@ip:port)" style="width:30%">
      <button type="submit">🔍 فحص</button>
    </form>
  </div>

  <div class="card" id="resultsCard" style="display:none">
    <h2>📊 النتائج الحية</h2>
    <div class="progress"><div class="progress-bar" id="progressBar" style="width:0%"></div></div>
    <p id="progressText"></p>
    <a id="downloadLink" style="display:none">📥 تحميل CSV</a>
    <table id="resultsTable">
      <thead><tr><th>#</th><th>دورة</th><th>رقم</th><th>حالة</th><th>سبب</th><th>تشخيص</th></tr></thead>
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
  fd.append('proxy_url',document.getElementById('proxy_url').value);
  try{
    const r=await fetch('/start',{method:'POST',body:fd});
    const data=await r.json();
    if(!r.ok) throw new Error(data.detail||'خطأ');
    currentJob=data.job_id;
    statusEl.textContent=`✅ بدأت العملية (${data.total} محاولة)`;
    resultsCard.style.display='block';
    startPolling();
  }catch(err){statusEl.textContent='❌ '+err.message;btn.disabled=false;}
});

function startPolling(){if(pollTimer)clearInterval(pollTimer);pollTimer=setInterval(fetchStatus,2000);}

async function fetchStatus(){
  if(!currentJob)return;
  try{
    const r=await fetch('/status/'+currentJob);
    const data=await r.json();
    updateUI(data);
    if(['completed','error','stopped'].includes(data.status)){clearInterval(pollTimer);document.getElementById('startBtn').disabled=false;}
  }catch(e){console.error(e);}
}

function updateUI(d){
  const pct=d.total?Math.round(d.done/d.total*100):0;
  document.getElementById('progressBar').style.width=pct+'%';
  document.getElementById('progressText').textContent=`${d.done} / ${d.total} (${pct}%) — ${d.status}`;
  const tb=document.querySelector('#resultsTable tbody');tb.innerHTML='';
  d.results.slice().reverse().forEach((r,i)=>{
    const cls=r.status==='otp_pending'?'pend':r.status==='success'?'ok':'fail';
    let diag='';
    if(r.has_screenshot){diag+=`<a href="/screenshot/${currentJob}/${r.phone}/${r.cycle}" target="_blank">📸 لقطة</a> `;}
    if(r.fields && r.fields.length){
      const fh=r.fields.map(f=>`<div>${f.tag} type=${f.type} name=${f.name||'-'} id=${f.id||'-'} ph="${f.placeholder||''}" txt="${f.text||''}"</div>`).join('');
      diag+=`<details><summary>${r.fields.length} حقل</summary><div class="fields-list">${fh}</div></details>`;
    }
    if(r.page_title){diag+=`<div style="font-size:10px;color:#64748b">${r.page_title}</div>`;}
    tb.innerHTML+=`<tr><td>${d.results.length-i}</td><td>${r.cycle||'-'}</td><td>${r.phone}</td><td class="${cls}">${r.status}</td><td>${r.reason||''}</td><td>${diag}</td></tr>`;
  });
  const dl=document.getElementById('downloadLink');
  if(d.results.length){dl.style.display='inline';dl.href='/download/'+currentJob;}
}
</script>

  <div class="card">
    <h2>🌐 مكتشف الراوترات (IP Range)</h2>
    <p style="color:#94a3b8;font-size:13px">
      يفحص نطاق IP ويعرض <b>الراوترات فقط</b> — الكشف عبر: العنوان، Server header، HTML، ومسار URL.
    </p>

    <div style="display:flex;gap:6px;flex-wrap:wrap;margin:10px 0">
      <button type="button" onclick="preset('192.168.1.0/24','80,443,8080,8443')"
              style="padding:6px 10px;font-size:12px;background:#334155;color:#e2e8f0;border:none;border-radius:6px;cursor:pointer">🏠 192.168.1.x</button>
      <button type="button" onclick="preset('192.168.0.0/24','80,443,8080,8443')"
              style="padding:6px 10px;font-size:12px;background:#334155;color:#e2e8f0;border:none;border-radius:6px;cursor:pointer">🏠 192.168.0.x</button>
      <button type="button" onclick="preset('10.0.0.0/24','80,443,8080,8443,8000,8888,9000')"
              style="padding:6px 10px;font-size:12px;background:#334155;color:#e2e8f0;border:none;border-radius:6px;cursor:pointer">🏢 10.0.0.x</button>
      <button type="button" onclick="preset('192.168.1.1/32','80,443,8080,8443')"
              style="padding:6px 10px;font-size:12px;background:#334155;color:#e2e8f0;border:none;border-radius:6px;cursor:pointer">🎯 راوتر واحد</button>
      <button type="button" onclick="preset('192.168.1.0/28','80,443')"
              style="padding:6px 10px;font-size:12px;background:#334155;color:#e2e8f0;border:none;border-radius:6px;cursor:pointer">🔍 مثال سريع</button>
    </div>

    <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:12px">
      <div style="flex:1;min-width:220px">
        <label style="font-size:12px;color:#94a3b8">IP Range (CIDR)</label>
        <input type="text" id="scanCidr" placeholder="192.168.1.0/24"
               oninput="document.getElementById('scanEstimate').textContent=estimateChecks()"
               style="width:100%;padding:8px;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#e2e8f0">
      </div>
      <div style="flex:1;min-width:220px">
        <label style="font-size:12px;color:#94a3b8">Ports</label>
        <input type="text" id="scanPorts" placeholder="80,443,8080,8443"
               oninput="document.getElementById('scanEstimate').textContent=estimateChecks()"
               style="width:100%;padding:8px;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#e2e8f0">
      </div>
    </div>

    <div id="scanEstimate" style="color:#fbbf24;font-size:12px;margin:10px 0;min-height:16px"></div>

    <label style="display:block;color:#22c55e;font-size:13px;margin:8px 0;cursor:pointer">
      <input type="checkbox" id="scanRoutersOnly" checked style="margin-left:6px">
      🎯 عرض الراوترات فقط
    </label>
    <label style="display:block;color:#fbbf24;font-size:12px;margin:10px 0;cursor:pointer">
      <input type="checkbox" id="scanAuth" style="margin-left:6px">
      أُقرّ بأنني أملك هذه العناوين أو لديّ تفويض صريح بفحصها.
    </label>

    <button type="button" onclick="startScan()" id="scanBtn">▶️ بدء الفحص</button>

    <div id="scanResult" class="status" style="display:none;margin-top:10px"></div>
    <div id="scanWarn" style="color:#fbbf24;font-size:12px;margin-top:6px"></div>
    <div id="scanProgress" style="color:#94a3b8;font-size:12px;margin-top:8px"></div>
    <div id="scanGrid" style="margin-top:12px"></div>
  </div>

  <script>
  let scanPollTimer = null;
  function preset(cidr, ports){
    document.getElementById('scanCidr').value = cidr;
    document.getElementById('scanPorts').value = ports;
    document.getElementById('scanEstimate').textContent = estimateChecks();
  }
  function estimateChecks(){
    const cidr = document.getElementById('scanCidr').value.trim();
    const ports = document.getElementById('scanPorts').value.trim();
    if(!cidr || !ports) return '';
    try {
      const pfx = parseInt(cidr.split('/')[1]);
      if(isNaN(pfx)) return '⚠️ صيغة CIDR غير صحيحة';
      const hosts = Math.max(0, Math.pow(2, 32 - pfx) - 2);
      let pcount = 0;
      ports.split(',').forEach(function(p){
        p = p.trim(); if(!p) return;
        if(p.indexOf('-') > -1){
          const ab = p.split('-'); const a = Number(ab[0]); const b = Number(ab[1]);
          if(!isNaN(a) && !isNaN(b)) pcount += Math.abs(b - a) + 1;
        } else if(!isNaN(Number(p))) pcount++;
      });
      const total = hosts * pcount;
      const est = Math.ceil(total / 200);
      let msg = '📊 ' + hosts.toLocaleString() + ' IP × ' + pcount + ' بورت = ' + total.toLocaleString() + ' فحص';
      if(total > 20000) msg += '  ⚠️ يتجاوز الحد — سيُرفض';
      else msg += '  ✅ تقدير: ~' + est + ' ثانية';
      return msg;
    } catch(e){ return ''; }
  }
  async function startScan(){
    const cidr = document.getElementById('scanCidr').value.trim();
    const ports = document.getElementById('scanPorts').value.trim();
    const auth = document.getElementById('scanAuth').checked;
    const routersOnly = document.getElementById('scanRoutersOnly').checked;
    const btn = document.getElementById('scanBtn');
    const out = document.getElementById('scanResult');
    const warnEl = document.getElementById('scanWarn');
    const prog = document.getElementById('scanProgress');
    const grid = document.getElementById('scanGrid');
    if(!auth){ out.style.display='block'; out.innerHTML='<div style="color:#ef4444">❌ يجب تأكيد التفويض</div>'; return; }
    if(!cidr || !ports){ out.style.display='block'; out.innerHTML='<div style="color:#ef4444">❌ أدخل CIDR والبورتات</div>'; return; }
    btn.disabled = true; btn.textContent = '⏳ جاري البدء...';
    out.style.display = 'block'; out.innerHTML = '⏳ جاري تجهيز الفحص...';
    prog.textContent = ''; grid.innerHTML = ''; warnEl.textContent = '';
    try {
      const r = await fetch('/scan/start', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({cidr: cidr, ports: ports, authorized: auth, routers_only: routersOnly})
      });
      const d = await r.json();
      if(d.error){
        out.innerHTML = '<div style="color:#ef4444">❌ ' + d.error + '</div>';
        btn.disabled = false; btn.textContent = '▶️ بدء الفحص'; return;
      }
      out.innerHTML = '<div style="color:#22c55e">✅ بدأ الفحص — ' + d.total_checks.toLocaleString() + ' فحص | job: ' + d.job_id.slice(0,8) + '</div>';
      if(scanPollTimer) clearInterval(scanPollTimer);
      scanPollTimer = setInterval(function(){ pollScan(d.job_id); }, 2000);
      pollScan(d.job_id);
    } catch(e){
      out.innerHTML = '<div style="color:#ef4444">❌ ' + e.message + '</div>';
      btn.disabled = false; btn.textContent = '▶️ بدء الفحص';
    }
  }
  async function pollScan(jobId){
    try {
      const r = await fetch('/scan/' + jobId);
      const d = await r.json();
      if(d.error) return;
      const prog = document.getElementById('scanProgress');
      const out  = document.getElementById('scanResult');
      const warnEl = document.getElementById('scanWarn');
      const grid = document.getElementById('scanGrid');
      const btn  = document.getElementById('scanBtn');
      if(d.warn) warnEl.textContent = '⚠️ ' + d.warn;
      if(d.status === 'port-scan'){
        const pct = d.total ? Math.round(d.done / d.total * 100) : 0;
        prog.textContent = '🔍 فحص البورتات: ' + d.done.toLocaleString() + ' / ' + d.total.toLocaleString() + ' (' + pct + '%) — مفتوح: ' + d.open_count;
      } else if(d.status === 'screenshots'){
        prog.textContent = '📸 فحص الصفحات: ' + d.shot_done + ' / ' + d.total_shot + (d.routers_only ? ' — 🎯 مطابق: ' + d.matched : '');
      } else if(d.status === 'done'){
        prog.textContent = '✅ اكتمل — ' + (d.routers_only ? (d.matched + ' راوتر') : (d.open_count + ' هدف'));
        out.innerHTML = '<div style="color:#22c55e">✅ انتهى — ' + d.results.length + ' نتيجة</div>';
        btn.disabled = false; btn.textContent = '▶️ بدء الفحص';
        if(scanPollTimer){ clearInterval(scanPollTimer); scanPollTimer = null; }
      } else if(d.status === 'error'){
        prog.innerHTML = '<span style="color:#ef4444">❌ ' + d.error + '</span>';
        btn.disabled = false; btn.textContent = '▶️ بدء الفحص';
        if(scanPollTimer){ clearInterval(scanPollTimer); scanPollTimer = null; }
      }
      if(d.results && d.results.length){
        grid.innerHTML = d.results.map(function(r){
          var head = '<div style="font-size:12px;color:#94a3b8">' + (r.url || (r.ip + ':' + r.port)) + '</div>';
          if(r.match) head += '<div style="font-size:11px;color:#22c55e;margin:2px 0">🎯 ' + r.match + '</div>';
          head += '<div style="font-size:13px;color:#e2e8f0;margin:4px 0">' + (r.title || '(بدون عنوان)') + '</div>';
          var body = r.screenshot_b64
            ? '<img src="data:image/png;base64,' + r.screenshot_b64 + '" style="max-width:100%;border-radius:4px;margin-top:6px">'
            : '<div style="color:#ef4444;font-size:11px">' + (r.error || 'لا صورة') + '</div>';
          return '<div style="background:#1e293b;border-radius:8px;padding:10px;margin:8px 0">' + head + body + '</div>';
        }).join('');
      }
    } catch(e){ console.error('poll error', e); }
  }
  </script>
  <style>
    .scan-preset { padding: 6px 12px; font-size: 12px; background: #1e293b; color: #e2e8f0;
      border: 1px solid #334155; border-radius: 6px; cursor: pointer; transition: all .2s; }
    .scan-preset:hover { background: #334155; border-color: #3b82f6; }
    .scan-shot-card { background: #1e293b; border-radius: 8px; padding: 10px;
      border: 1px solid #334155; overflow: hidden; }
    .scan-shot-card img { width: 100%; border-radius: 6px; margin-top: 6px; display: block; }
  </style>

  <div class="card">
    <h2>🌐 فحص IP + سكرين شوت</h2>
    <p style="color:#94a3b8;font-size:13px;margin-bottom:14px">
      يفتح كل عناوين النطاق على البورت المحدد ويعرض لقطة شاشة للصفحات التي تستجيب.
    </p>

    <div style="display:grid;grid-template-columns:2fr 1fr;gap:10px;margin-bottom:12px">
      <div>
        <label style="font-size:12px;color:#94a3b8;display:block;margin-bottom:4px">IP Range (CIDR)</label>
        <input type="text" id="scanCidr" placeholder="192.168.1.0/24" oninput="updateEstimate()"
               style="width:100%;padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:14px">
      </div>
      <div>
        <label style="font-size:12px;color:#94a3b8;display:block;margin-bottom:4px">Port</label>
        <input type="text" id="scanPorts" value="80" placeholder="80" oninput="updateEstimate()"
               style="width:100%;padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:14px">
      </div>
    </div>

    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px">
      <button type="button" class="scan-preset" onclick="preset('192.168.1.0/24','80')">🏠 192.168.1.x/24</button>
      <button type="button" class="scan-preset" onclick="preset('192.168.0.0/24','80')">🏠 192.168.0.x/24</button>
      <button type="button" class="scan-preset" onclick="preset('10.0.0.0/24','80')">🏢 10.0.0.x/24</button>
      <button type="button" class="scan-preset" onclick="preset('192.168.1.0/28','80')">🔍 /28 سريع</button>
    </div>

    <div id="scanEstimate" style="color:#fbbf24;font-size:12px;margin-bottom:10px;min-height:18px"></div>

    <label style="display:block;color:#fbbf24;font-size:12px;margin-bottom:12px;cursor:pointer">
      <input type="checkbox" id="scanAuth" style="margin-left:6px">
      أُقرّ بأنني أملك هذه العناوين أو لديّ تفويض صريح بفحصها.
    </label>

    <button type="button" onclick="startScan()" id="scanBtn"
            style="width:100%;padding:12px;border-radius:8px;border:none;background:linear-gradient(135deg,#3b82f6,#8b5cf6);color:#fff;font-size:15px;font-weight:600;cursor:pointer">
      ▶️ بدء الفحص
    </button>

    <div id="scanResult" style="display:none;margin-top:14px;padding:10px;border-radius:8px;background:#0f172a"></div>
    <div id="scanProgressWrap" style="display:none;margin-top:14px">
      <div style="background:#0f172a;border-radius:8px;overflow:hidden;height:8px">
        <div id="scanProgressFill" style="height:100%;background:linear-gradient(90deg,#3b82f6,#22c55e);width:0%;transition:width .4s ease"></div>
      </div>
      <div id="scanProgress" style="color:#94a3b8;font-size:13px;margin-top:8px"></div>
    </div>
    <div id="scanWarn" style="color:#fbbf24;font-size:12px;margin-top:8px"></div>
    <div id="scanGrid" style="margin-top:16px;display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px"></div>
  </div>

  <script>
  let scanPollTimer = null;
  let scanLastCount = 0;

  function preset(cidr, ports){
    document.getElementById('scanCidr').value = cidr;
    document.getElementById('scanPorts').value = ports;
    updateEstimate();
  }
  function updateEstimate(){
    const cidr = document.getElementById('scanCidr').value.trim();
    const ports = document.getElementById('scanPorts').value.trim();
    const el = document.getElementById('scanEstimate');
    if(!cidr || !ports){ el.textContent = ''; return; }
    try {
      const pfx = parseInt(cidr.split('/')[1]);
      if(isNaN(pfx)){ el.textContent = '⚠️ صيغة CIDR غير صحيحة'; return; }
      const hosts = Math.max(0, Math.pow(2, 32 - pfx) - 2);
      let pcount = 0;
      ports.split(',').forEach(function(p){
        p = p.trim(); if(!p) return;
        if(p.indexOf('-') > -1){
          const ab = p.split('-');
          const a = Number(ab[0]), b = Number(ab[1]);
          if(!isNaN(a) && !isNaN(b)) pcount += Math.abs(b - a) + 1;
        } else if(!isNaN(Number(p))) pcount++;
      });
      const total = hosts * pcount;
      if(total > 20000){
        el.textContent = '⚠️ ' + total.toLocaleString() + ' فحص — يتجاوز الحد (20,000)';
        el.style.color = '#ef4444';
      } else {
        el.textContent = '📊 ' + hosts.toLocaleString() + ' IP × ' + pcount + ' بورت = ' + total.toLocaleString() + ' فحص';
        el.style.color = '#fbbf24';
      }
    } catch(e){ el.textContent = ''; }
  }
  async function startScan(){
    const cidr = document.getElementById('scanCidr').value.trim();
    const ports = document.getElementById('scanPorts').value.trim() || '80';
    const auth = document.getElementById('scanAuth').checked;
    const btn = document.getElementById('scanBtn');
    const out = document.getElementById('scanResult');
    const progWrap = document.getElementById('scanProgressWrap');
    const progFill = document.getElementById('scanProgressFill');
    const prog = document.getElementById('scanProgress');
    const grid = document.getElementById('scanGrid');
    const warnEl = document.getElementById('scanWarn');
    if(!auth){ out.style.display='block'; out.innerHTML='<div style="color:#ef4444">❌ يجب تأكيد التفويض</div>'; return; }
    if(!cidr){ out.style.display='block'; out.innerHTML='<div style="color:#ef4444">❌ أدخل CIDR</div>'; return; }
    btn.disabled = true; btn.textContent = '⏳ جاري البدء...';
    out.style.display = 'block'; out.innerHTML = '⏳ جاري تجهيز الفحص...';
    progWrap.style.display = 'block'; progFill.style.width = '0%';
    prog.textContent = ''; grid.innerHTML = ''; warnEl.textContent = '';
    scanLastCount = 0;
    if(scanPollTimer) clearInterval(scanPollTimer);
    try {
      const r = await fetch('/scan/start', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({cidr: cidr, ports: ports, authorized: auth})
      });
      const d = await r.json();
      if(d.error){
        out.innerHTML = '<div style="color:#ef4444">❌ ' + d.error + '</div>';
        btn.disabled = false; btn.textContent = '▶️ بدء الفحص'; progWrap.style.display = 'none';
        return;
      }
      out.innerHTML = '<div style="color:#22c55e">✅ بدأ الفحص — ' + d.total_checks.toLocaleString() + ' فحص</div>';
      scanPollTimer = setInterval(function(){ pollScan(d.job_id); }, 2000);
      pollScan(d.job_id);
    } catch(e){
      out.innerHTML = '<div style="color:#ef4444">❌ ' + e.message + '</div>';
      btn.disabled = false; btn.textContent = '▶️ بدء الفحص'; progWrap.style.display = 'none';
    }
  }
  async function pollScan(jobId){
    try {
      const r = await fetch('/scan/' + jobId + '?since=' + scanLastCount);
      const d = await r.json();
      if(d.error) return;
      const prog = document.getElementById('scanProgress');
      const progFill = document.getElementById('scanProgressFill');
      const out = document.getElementById('scanResult');
      const warnEl = document.getElementById('scanWarn');
      const grid = document.getElementById('scanGrid');
      const btn = document.getElementById('scanBtn');
      if(d.warn) warnEl.textContent = '⚠️ ' + d.warn;
      if(d.status === 'port-scan'){
        const pct = d.total ? Math.round(d.done / d.total * 100) : 0;
        prog.textContent = '🔍 فحص البورتات: ' + d.done.toLocaleString() + ' / ' + d.total.toLocaleString() + ' (' + pct + '%) — مفتوح: ' + d.open_count;
        progFill.style.width = (pct * 0.4) + '%';
      } else if(d.status === 'screenshots'){
        const pct = d.total_shot ? Math.round(d.shot_done / d.total_shot * 100) : 0;
        prog.textContent = '📸 سكرين شوت: ' + d.shot_done + ' / ' + d.total_shot + ' (' + pct + '%)';
        progFill.style.width = (40 + pct * 0.6) + '%';
      } else if(d.status === 'done'){
        prog.textContent = '✅ اكتمل — ' + d.results_total + ' صورة';
        progFill.style.width = '100%';
        out.innerHTML = '<div style="color:#22c55e">✅ انتهى الفحص — ' + d.results_total + ' نتيجة</div>';
        btn.disabled = false; btn.textContent = '▶️ بدء الفحص';
        if(scanPollTimer){ clearInterval(scanPollTimer); scanPollTimer = null; }
      } else if(d.status === 'error'){
        prog.innerHTML = '<span style="color:#ef4444">❌ ' + d.error + '</span>';
        btn.disabled = false; btn.textContent = '▶️ بدء الفحص';
        if(scanPollTimer){ clearInterval(scanPollTimer); scanPollTimer = null; }
      }
      if(d.results && d.results.length){
        scanLastCount += d.results.length;
        const html = d.results.map(function(r){
          const title = r.title ? escapeHtml(r.title) : '(بدون عنوان)';
          const url = escapeHtml(r.url || (r.ip + ':' + r.port));
          let imgHtml;
          if(r.screenshot_b64){
            imgHtml = '<img src="data:' + (r.screenshot_mime || 'image/jpeg') + ';base64,' + r.screenshot_b64 + '">';
          } else {
            imgHtml = '<div style="color:#ef4444;font-size:11px;padding:10px;background:#0f172a;border-radius:6px;margin-top:6px">' +
                      escapeHtml(r.error || 'فشل التصوير') + '</div>';
          }
          return '<div class="scan-shot-card">' +
                 '<div style="font-size:11px;color:#64748b;font-family:monospace">' + url + '</div>' +
                 '<div style="font-size:13px;color:#e2e8f0;margin:4px 0;font-weight:500">' + title + '</div>' +
                 imgHtml + '</div>';
        }).join('');
        grid.insertAdjacentHTML('beforeend', html);
      }
    } catch(e){ console.error('poll error', e); }
  }
  function escapeHtml(s){
    return String(s).replace(/[&<>"']/g, function(c){
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }
  </script>

</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def index():
    return INDEX_HTML


@app.get("/health")
async def health():
    return {"status": "ok", "has_api_key": bool(TWOCAPTCHA_API_KEY)}


@app.get("/inspect", response_class=HTMLResponse)
async def inspect(url: str = "", proxy: str = ""):
    if not url:
        return """<!DOCTYPE html><html dir="rtl"><head><meta charset="utf-8"><title>Inspector</title>
        <style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:24px;max-width:1100px;margin:auto}
        input{padding:10px;width:70%;border-radius:8px;border:none;background:#0f172a;color:#e2e8f0;border:1px solid #334155}
        button{padding:10px 20px;background:#38bdf8;color:#0f172a;font-weight:bold;border:none;border-radius:8px;cursor:pointer}
        </style></head><body><h1>🕵️ مفتش الصفحات</h1>
        <form method="get"><input name="url" placeholder="https://real-site.com/en/registration" required> <button>فحص</button></form>
        </body></html>"""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        if url.startswith("//"):
            url = "https:" + url
        else:
            url = "https://" + url

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled", "--no-sandbox",
                  "--disable-dev-shm-usage", "--disable-gpu", "--window-size=1920,1080"]
        )
        try:
            fp = get_fingerprint()
            ctx = await browser.new_context(user_agent=fp["user_agent"], viewport=fp["viewport"],
                                            locale=fp["locale"], timezone_id=fp["timezone"])
            await ctx.add_init_script(STEALTH_JS)
            page = await ctx.new_page()
            await page.goto(url, wait_until="domcontentloaded", timeout=45000)
            await page.wait_for_timeout(3000)

            info = await page.evaluate("""() => {
                const visible = el => !!(el.offsetWidth || el.offsetHeight);
                const inputs = [...document.querySelectorAll('input, button, select, textarea')]
                    .filter(visible)
                    .map(el => ({
                        tag: el.tagName.toLowerCase(),
                        type: el.type || '',
                        name: el.name || '',
                        id: el.id || '',
                        placeholder: el.placeholder || '',
                        text: (el.innerText || '').trim().slice(0, 80),
                        aria: el.getAttribute('aria-label') || '',
                    }));
                const iframes = [...document.querySelectorAll('iframe')].map(f => f.src);
                return {title: document.title, url: location.href, inputs, iframes};
            }""")
            shot = await page.screenshot(full_page=False)
            info["screenshot_b64"] = base64.b64encode(shot).decode()

            rows = "".join(
                f"<tr><td>{i+1}</td><td>{f['tag']}</td><td>{f['type']}</td><td>{f['name']}</td>"
                f"<td>{f['id']}</td><td>{f['placeholder']}</td><td>{f['text']}</td><td>{f['aria']}</td></tr>"
                for i, f in enumerate(info["inputs"])
            )
            ifr = "".join(f"<li>{u}</li>" for u in info["iframes"])

            return f"""<!DOCTYPE html><html dir="rtl"><head><meta charset="utf-8"><title>Inspect</title>
            <style>body{{font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:24px;max-width:1100px;margin:auto}}
            h1,h2{{color:#38bdf8}} table{{width:100%;border-collapse:collapse;font-size:12px;margin:12px 0}}
            th,td{{padding:6px;border-bottom:1px solid #334155;text-align:right}} th{{color:#38bdf8}}
            code{{background:#1e293b;padding:2px 6px;border-radius:4px}}</style></head><body>
            <h1>🕵️ نتيجة الفحص</h1>
            <p><b>URL:</b> <code>{info['url']}</code></p>
            <p><b>Title:</b> <code>{info['title']}</code></p>
            <h2>📸 لقطة الشاشة</h2>
            <img src="data:image/png;base64,{info['screenshot_b64']}" style="max-width:100%;border-radius:8px">
            <h2>🔍 الحقول والأزرار المرئية ({len(info['inputs'])})</h2>
            <table><thead><tr><th>#</th><th>tag</th><th>type</th><th>name</th><th>id</th><th>placeholder</th><th>text</th><th>aria-label</th></tr></thead>
            <tbody>{rows}</tbody></table>
            <h2>🖼️ iframes ({len(info['iframes'])})</h2>
            <ul>{ifr or '<li>لا يوجد</li>'}</ul>
            <p><a href="/">← رجوع للوحة</a></p>
            </body></html>"""
        finally:
            await browser.close()


@app.post("/start")
async def start(
    file: UploadFile = File(...),
    country_code: str = Form(...),
    cycles: int = Form(...),
    delay: int = Form(...),
    base_url: str = Form(...),
    proxy_url: str = Form(None),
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
    phones = list(dict.fromkeys(phones))

    if not phones:
        raise HTTPException(400, "الملف فارغ")
    if len(phones) > MAX_PHONES:
        raise HTTPException(400, f"الحد الأقصى {MAX_PHONES} رقم")

    job_id = str(uuid.uuid4())[:8]
    JOBS[job_id] = {
        "status": "queued",
        "total": len(phones) * cycles,
        "done": 0,
        "results": [],
        "started_at": datetime.utcnow().isoformat(),
        "config": {"country_code": country_code, "cycles": cycles, "delay": delay, "proxy": proxy_url,
                   "base_url": base_url, "phones_count": len(phones)},
    }
    asyncio.create_task(run_job(job_id, phones, country_code, cycles, delay, base_url, proxy_url))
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


@app.get("/screenshot/{job_id}/{phone}/{cycle}")
async def screenshot(job_id: str, phone: str, cycle: int):
    path = os.path.join(SHOT_DIR, job_id, f"{phone}_{cycle}.png")
    if not os.path.exists(path):
        raise HTTPException(404, "screenshot not found")
    return FileResponse(path, media_type="image/png")


@app.get("/download/{job_id}")
async def download(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["#", "cycle", "phone", "status", "reason", "timestamp"])
    for i, r in enumerate(job["results"], 1):
        w.writerow([i, r.get("cycle", ""), r.get("phone", ""), r.get("status", ""),
                    r.get("reason", ""), r.get("timestamp", "")])
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="results_{job_id}.csv"'})


async def run_job(job_id, phones, country_code, cycles, delay, base_url, proxy_url=None):
    job = JOBS[job_id]
    job["status"] = "running"
    solver = CaptchaSolver(TWOCAPTCHA_API_KEY)
    reg_url = f"{base_url.rstrip('/')}/en/registration?type=fast&bonus=CASINO&currency=ILS"

    try:
        async with async_playwright() as p:
            launch_args = {"headless": True}
            if proxy_url:
                launch_args["proxy"] = {"server": proxy_url}
            browser = await p.chromium.launch(
                **launch_args,
                args=["--disable-blink-features=AutomationControlled", "--no-sandbox",
                      "--disable-dev-shm-usage", "--disable-gpu", "--hide-scrollbars",
                      "--window-size=1920,1080"]
            )
            try:
                for cycle in range(1, cycles + 1):
                    for phone in phones:
                        if job["status"] == "stopped":
                            return
                        result = await run_one(browser, solver, phone, country_code, reg_url, cycle, job_id)
                        job["results"].append(result)
                        job["done"] += 1
                        print(f"[+] {phone} cycle={cycle} -> {result['status']} ({result.get('reason','')})")
                        await asyncio.sleep(delay)
            finally:
                await browser.close()
        job["status"] = "completed"
    except Exception as e:
        job["status"] = "error"
        job["error"] = str(e)
        print(f"[!] job error: {e}")


async def run_one(browser, solver, phone, country_code, reg_url, cycle, job_id):
    fingerprint = get_fingerprint()
    full_phone = f"{country_code}{phone}"
    result = {"phone": phone, "cycle": cycle, "status": "failed", "reason": "",
              "timestamp": datetime.utcnow().isoformat()}

    context = await browser.new_context(
        user_agent=fingerprint["user_agent"], viewport=fingerprint["viewport"],
        locale=fingerprint["locale"], timezone_id=fingerprint["timezone"],
    )
    page = None
    try:
        await context.add_init_script(STEALTH_JS)
        page = await context.new_page()
        await page.goto(reg_url, wait_until="domcontentloaded", timeout=45000)
        await page.wait_for_timeout(2500)

        result["page_url"] = page.url
        try:
            result["page_title"] = await page.title()
        except Exception:
            result["page_title"] = ""

        try:
            result["fields"] = await page.evaluate("""() => {
                const v = el => !!(el.offsetWidth || el.offsetHeight);
                return [...document.querySelectorAll('input, button, select, textarea')]
                    .filter(v).slice(0, 40)
                    .map(el => ({tag: el.tagName.toLowerCase(), type: el.type || '',
                                 name: el.name || '', id: el.id || '',
                                 placeholder: el.placeholder || '',
                                 text: (el.innerText || '').trim().slice(0, 50)}));
            }""")
        except Exception:
            result["fields"] = []

        await _select_sms(page)
        await _fill_phone(page, full_phone, country_code)
        await _solve_captcha(page, solver)

        for sel in ['button[type="submit"]', 'button:has-text("Register")',
                    'button:has-text("Continue")', 'button:has-text("Next")']:
            btn = await page.query_selector(sel)
            if btn and await btn.is_visible() and await btn.is_enabled():
                await btn.click()
                break

        try:
            await page.wait_for_selector(
                'input[placeholder*="code" i], input[name*="code" i], input[name*="otp" i], input[name*="sms" i], input[type="number"], input[inputmode="numeric"]',
                timeout=25000)
            result["status"] = "otp_pending"
            result["reason"] = "OTP field appeared"
        except Exception:
            result["status"] = "failed"
            result["reason"] = "no OTP field"

    except Exception as e:
        result["status"] = "failed"
        result["reason"] = str(e)[:200]
    finally:
        if page and result["status"] == "failed":
            try:
                shot_path = os.path.join(SHOT_DIR, job_id, f"{phone}_{cycle}.png")
                os.makedirs(os.path.dirname(shot_path), exist_ok=True)
                await page.screenshot(path=shot_path, full_page=False)
                result["has_screenshot"] = True
            except Exception as e:
                result["screenshot_error"] = str(e)[:80]
        try:
            await context.close()
        except Exception:
            pass
    return result


async def _select_sms(page):
    # Melbet غالباً يعرض خيارات (One-click / Phone / Email) في تبويبات علوية
    for sel in [
        'button:has-text("Phone")', 'button:has-text("By phone")',
        'div[role="tab"]:has-text("Phone")', 'label:has-text("Phone")',
        '[data-testid*="phone"]', '.registration-tab:has-text("Phone")',
        'button:has-text("SMS")', 'button:has-text("Mobile")'
    ]:
        try:
            el = await page.wait_for_selector(sel, timeout=2000)
            if el and await el.is_visible():
                await el.click(); await page.wait_for_timeout(500); return
        except Exception: continue

async def _fill_phone(page, full_phone, country_code):
    # 1) ملء حقل كود الدولة إن وُجد منفصلاً (select أو input)
    for sel in ['select[name*="country" i]', 'select[name*="phone_code"]',
                'input[name*="code" i]', 'input[placeholder*="+"]',
                'input[name*="prefix"]']:
        el = await page.query_selector(sel)
        if el and await el.is_visible():
            tag = await el.evaluate("el => el.tagName.toLowerCase()")
            if tag == "select":
                try: await el.select_option(value=country_code.replace("+", ""))
                except Exception: pass
            else:
                await el.fill(country_code)
            break
    # 2) ملء رقم الهاتف
    for sel in ['input[type="tel"]', 'input[name*="phone" i]',
                'input[autocomplete="tel"]', 'input[placeholder*="phone" i]',
                'input[data-testid*="phone"]']:
        el = await page.query_selector(sel)
        if el and await el.is_visible():
            cur = await el.input_value()
            await el.fill(full_phone if (not cur or len(cur) < 5) else full_phone.lstrip('+'))
            return
    print("[!] تعذر إيجاد حقل الهاتف")

async def _solve_captcha(page, solver):
    page_url = page.url
    rc = await page.query_selector('iframe[src*="recaptcha"], .g-recaptcha, [data-sitekey]')
    if rc:
        site_key = await page.evaluate("""() => {
            const el = document.querySelector('[data-sitekey]');
            return el ? el.getAttribute('data-sitekey') : null;
        }""")
        if not site_key:
            site_key = await page.evaluate("""() => {
                const f = document.querySelector('iframe[src*="recaptcha"]');
                if (!f) return null;
                const m = f.src.match(/[?&]k=([^&]+)/);
                return m ? m[1] : null;
            }""")
        if site_key:
            token = await solver.solve_recaptcha_v2(site_key, page_url)
            await page.evaluate("""(t) => {
                document.querySelectorAll('[name="g-recaptcha-response"]').forEach(el => {
                    el.value = t; el.innerHTML = t;
                });
                if (typeof ___grecaptcha_cfg !== 'undefined') {
                    Object.keys(___grecaptcha_cfg.clients).forEach(k => {
                        const c = ___grecaptcha_cfg.clients[k];
                        if (c && c.callback) c.callback(t);
                    });
                }
            }""", token)



# ==============================================================
#  Router Scanner v2 — standalone
# ==============================================================
SCAN_JOBS = {}
SCAN_MAX_CHECKS       = 20000
SCAN_MAX_SCREENSHOTS  = 500
SCAN_PORT_CONCURRENCY = 100
SCAN_SHOT_CONCURRENCY = 3
SCAN_PORT_TIMEOUT     = 2.0
SCAN_PAGE_TIMEOUT     = 12000

ROUTER_TITLE_SIGS = [
    "router", "modem", "gateway", "tplink", "tp-link", "dlink", "d-link",
    "netgear", "asus", "mikrotik", "ubiquiti", "huawei", "zte", "tenda",
    "cisco", "linksys", "openwrt", "dd-wrt", "routeros", "edgeos",
    "fritz", "archer", "nighthawk", "eero", "deco", "orbi",
    "router login", "router admin", "webui", "web interface",
    "router configuration", "router management", "totolink", "comfast",
]
ROUTER_STRONG_SERVER = ["mikrotik", "routeros", "dd-wrt", "openwrt",
                        "micro_httpd", "goahead-webs", "rompager", "mini_httpd"]
ROUTER_WEAK_SERVER   = ["thttpd", "boa", "lighttpd", "httpd", "webserver"]
ROUTER_HTML_SIGS = [
    "routeros", "mikrotik", "tp-link", "tplink", "d-link", "dlink",
    "netgear", "asus router", "cgi-bin/luci", "login.cgi",
    "goahead-webs", "rompager", "webproc", "dd-wrt", "openwrt",
    "archer c", "nighthawk", "fritz!box", "asuswrt", "huawei",
    "zte corporation", "tenda", "totolink", "mercury", "comfast",
    "router password", "admin password",
]
ROUTER_PATH_HINTS = ["/cgi-bin/luci", "/login.cgi", "/cgi-bin/webproc",
                     "/setup.cgi", "/goform/", "/cgi-bin/admin", "/cgi-bin/home"]


def _detect_router(title, html, headers, final_url=None):
    t = (title or "").lower()
    h = (html or "").lower()[:30000]
    srv = (headers.get("server") or "").lower() if headers else ""
    www = (headers.get("www-authenticate") or "").lower() if headers else ""
    if any(k in www for k in ("router", "modem", "gateway")):
        return True, "WWW-Authenticate: " + www[:60]
    for sig in ROUTER_TITLE_SIGS:
        if sig in t:
            return True, "title: " + sig
    for sig in ROUTER_STRONG_SERVER:
        if sig in srv:
            return True, "server: " + sig
    for sig in ROUTER_WEAK_SERVER:
        if sig in srv:
            for s2 in ROUTER_TITLE_SIGS:
                if s2 in t:
                    return True, "server " + sig + " + title " + s2
            for m in ROUTER_HTML_SIGS:
                if m in h:
                    return True, "server " + sig + " + html " + m
    for marker in ROUTER_HTML_SIGS:
        if marker in h:
            return True, "html: " + marker
    if final_url:
        u = final_url.lower()
        for path in ROUTER_PATH_HINTS:
            if path in u:
                return True, "path: " + path
    return False, None


def _parse_ports(spec):
    out = set()
    for raw in (spec or "").split(","):
        raw = raw.strip()
        if not raw:
            continue
        if "-" in raw:
            a, b = raw.split("-", 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            out.update(range(a, b + 1))
        else:
            out.add(int(raw))
    return sorted(x for x in out if 1 <= x <= 65535)


def _parse_cidr(spec):
    net = ipaddress.ip_network((spec or "").strip(), strict=False)
    if net.num_addresses <= 2:
        return [str(net.network_address)]
    return [str(ip) for ip in net.hosts()]


async def _port_open(ip, port, timeout=SCAN_PORT_TIMEOUT):
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _scan_worker(job_id, ips, ports, routers_only):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return
    try:
        job["status"] = "port-scan"
        job["total"] = len(ips) * len(ports)
        job["done"] = 0
        sem = asyncio.Semaphore(SCAN_PORT_CONCURRENCY)
        lock = asyncio.Lock()

        async def check(ip, port):
            async with sem:
                try:
                    if await _port_open(ip, port):
                        async with lock:
                            job["open"].append((ip, port))
                finally:
                    async with lock:
                        job["done"] += 1

        await asyncio.gather(*[check(ip, port) for ip in ips for port in ports])
        if not job["open"]:
            job["status"] = "done"
            job["finished_at"] = time.time()
            return
        if len(job["open"]) > SCAN_MAX_SCREENSHOTS:
            job["warn"] = (f"الأهداف المفتوحة {len(job['open'])} > "
                           f"{SCAN_MAX_SCREENSHOTS} — سيُفحص أول {SCAN_MAX_SCREENSHOTS} فقط")
            job["open"] = job["open"][:SCAN_MAX_SCREENSHOTS]

        job["status"] = "screenshots"
        job["total_shot"] = len(job["open"])
        job["shot_done"] = 0

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            try:
                context = await browser.new_context(
                    viewport={"width": 1280, "height": 720},
                    ignore_https_errors=True,
                )
                sem2 = asyncio.Semaphore(SCAN_SHOT_CONCURRENCY)

                async def process(ip, port):
                    async with sem2:
                        res = {"ip": ip, "port": port, "url": None,
                               "title": None, "screenshot_b64": None,
                               "error": None, "match": None}
                        try:
                            for scheme in ("http", "https"):
                                url = f"{scheme}://{ip}:{port}"
                                page = None
                                try:
                                    page = await context.new_page()
                                    resp = await page.goto(
                                        url, wait_until="domcontentloaded",
                                        timeout=SCAN_PAGE_TIMEOUT)
                                    title = await page.title()
                                    headers = dict(resp.headers) if resp else {}
                                    html = await page.content()
                                    final_url = page.url
                                    if routers_only:
                                        is_r, reason = _detect_router(
                                            title, html, headers, final_url)
                                        if not is_r:
                                            continue
                                        res["match"] = reason
                                    buf = await page.screenshot(full_page=False)
                                    res["screenshot_b64"] = base64.b64encode(buf).decode()
                                    res["url"] = url
                                    res["title"] = title
                                    break
                                except Exception as e:
                                    res["error"] = str(e)[:200]
                                finally:
                                    if page:
                                        try:
                                            await page.close()
                                        except Exception:
                                            pass
                        finally:
                            async with lock:
                                job["shot_done"] += 1
                                if routers_only and not res.get("match"):
                                    pass
                                else:
                                    job["results"].append(res)
                                    if routers_only and res.get("match"):
                                        job["matched"] = job.get("matched", 0) + 1

                await asyncio.gather(*[process(ip, port) for ip, port in job["open"]])
            finally:
                await browser.close()

        job["status"] = "done"
        job["finished_at"] = time.time()
    except Exception as e:
        job["status"] = "error"
        job["error"] = str(e)[:500]
        job["finished_at"] = time.time()


@app.post("/scan/start")
async def scan_start(request: Request):
    data = await request.json()
    cidr         = (data.get("cidr") or "").strip()
    ports_s      = (data.get("ports") or "").strip()
    authorized   = bool(data.get("authorized"))
    routers_only = bool(data.get("routers_only", True))
    if not authorized:
        return {"error": "يجب تأكيد التفويض قبل البدء"}
    if not cidr or not ports_s:
        return {"error": "أدخل IP Range والبورتات"}
    try:
        ips   = _parse_cidr(cidr)
        ports = _parse_ports(ports_s)
    except Exception as e:
        return {"error": f"مدخلات غير صحيحة: {e}"}
    if not ips:
        return {"error": "لا توجد عناوين IP"}
    if not ports:
        return {"error": "لا توجد بورتات صالحة"}
    total = len(ips) * len(ports)
    if total > SCAN_MAX_CHECKS:
        return {"error": (f"عدد الفحوصات {total:,} يتجاوز الحد {SCAN_MAX_CHECKS:,}")}
    if len(SCAN_JOBS) > 30:
        done = sorted(
            [(jid, j) for jid, j in SCAN_JOBS.items()
             if j.get("status") in ("done", "error")],
            key=lambda x: x[1].get("created_at", 0),
        )
        for jid, _ in done[: max(0, len(SCAN_JOBS) - 30)]:
            SCAN_JOBS.pop(jid, None)
    job_id = str(uuid.uuid4())
    SCAN_JOBS[job_id] = {
        "status": "starting", "done": 0, "total": 0, "open": [],
        "results": [], "error": None, "warn": None,
        "created_at": time.time(),
        "ip_count": len(ips), "port_count": len(ports),
        "total_shot": 0, "shot_done": 0, "matched": 0,
        "routers_only": routers_only,
    }
    asyncio.create_task(_scan_worker(job_id, ips, ports, routers_only))
    return {"job_id": job_id, "ip_count": len(ips),
            "port_count": len(ports), "total_checks": total,
            "routers_only": routers_only}


@app.get("/scan/{job_id}")
async def scan_status(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return {"error": "not found"}
    return {
        "status": job["status"], "done": job["done"], "total": job["total"],
        "open_count": len(job["open"]), "total_shot": job["total_shot"],
        "shot_done": job["shot_done"], "matched": job.get("matched", 0),
        "routers_only": job.get("routers_only", True), "warn": job.get("warn"),
        "results": job["results"], "error": job["error"],
        "ip_count": job["ip_count"], "port_count": job["port_count"],
    }



# ==============================================================
#  IP Range -> Port 80 Screenshot Scanner
# ==============================================================
SCAN_JOBS = {}
SCAN_MAX_CHECKS       = 20000
SCAN_MAX_SCREENSHOTS  = 200
SCAN_PORT_CONCURRENCY = 100
SCAN_SHOT_CONCURRENCY = 3
SCAN_PORT_TIMEOUT     = 2.0
SCAN_PAGE_TIMEOUT     = 15000


def _parse_ports(spec):
    out = set()
    for raw in (spec or "").split(","):
        raw = raw.strip()
        if not raw:
            continue
        if "-" in raw:
            a, b = raw.split("-", 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            out.update(range(a, b + 1))
        else:
            out.add(int(raw))
    return sorted(x for x in out if 1 <= x <= 65535)


def _parse_cidr(spec):
    net = ipaddress.ip_network((spec or "").strip(), strict=False)
    if net.num_addresses <= 2:
        return [str(net.network_address)]
    return [str(ip) for ip in net.hosts()]


async def _port_open(ip, port, timeout=SCAN_PORT_TIMEOUT):
    try:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _scan_worker(job_id, ips, ports):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return
    try:
        job["status"] = "port-scan"
        job["total"] = len(ips) * len(ports)
        job["done"] = 0
        sem = asyncio.Semaphore(SCAN_PORT_CONCURRENCY)
        lock = asyncio.Lock()

        async def check(ip, port):
            async with sem:
                try:
                    if await _port_open(ip, port):
                        async with lock:
                            job["open"].append((ip, port))
                finally:
                    async with lock:
                        job["done"] += 1

        await asyncio.gather(*[check(ip, p) for ip in ips for p in ports])

        if not job["open"]:
            job["status"] = "done"
            job["finished_at"] = time.time()
            return

        if len(job["open"]) > SCAN_MAX_SCREENSHOTS:
            job["warn"] = (f"{len(job['open'])} هدف مفتوح — سيُصوَّر أول "
                           f"{SCAN_MAX_SCREENSHOTS} فقط")
            job["open"] = job["open"][:SCAN_MAX_SCREENSHOTS]

        job["status"] = "screenshots"
        job["total_shot"] = len(job["open"])
        job["shot_done"] = 0

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            try:
                ctx = await browser.new_context(
                    viewport={"width": 1280, "height": 720},
                    ignore_https_errors=True,
                )
                sem2 = asyncio.Semaphore(SCAN_SHOT_CONCURRENCY)

                async def shot(ip, port):
                    async with sem2:
                        res = {"ip": ip, "port": port, "url": None,
                               "title": None, "screenshot_b64": None,
                               "screenshot_mime": "image/jpeg", "error": None}
                        for scheme in ("http", "https"):
                            url = f"{scheme}://{ip}:{port}"
                            page = None
                            try:
                                page = await ctx.new_page()
                                await page.goto(url, wait_until="domcontentloaded",
                                                timeout=SCAN_PAGE_TIMEOUT)
                                res["title"] = await page.title()
                                buf = await page.screenshot(
                                    full_page=False, type="jpeg", quality=60)
                                res["screenshot_b64"] = base64.b64encode(buf).decode()
                                res["url"] = url
                                break
                            except Exception as e:
                                res["error"] = str(e)[:200]
                            finally:
                                if page:
                                    try:
                                        await page.close()
                                    except Exception:
                                        pass
                        async with lock:
                            job["results"].append(res)
                            job["shot_done"] += 1

                await asyncio.gather(*[shot(ip, p) for ip, p in job["open"]])
            finally:
                await browser.close()

        job["status"] = "done"
        job["finished_at"] = time.time()
    except Exception as e:
        job["status"] = "error"
        job["error"] = str(e)[:500]
        job["finished_at"] = time.time()


@app.post("/scan/start")
async def scan_start(request: Request):
    data = await request.json()
    cidr       = (data.get("cidr") or "").strip()
    ports_s    = (data.get("ports") or "").strip() or "80"
    authorized = bool(data.get("authorized"))
    if not authorized:
        return {"error": "يجب تأكيد التفويض قبل البدء"}
    if not cidr:
        return {"error": "أدخل IP Range"}
    try:
        ips   = _parse_cidr(cidr)
        ports = _parse_ports(ports_s)
    except Exception as e:
        return {"error": f"مدخلات غير صحيحة: {e}"}
    if not ips:
        return {"error": "لا توجد عناوين IP"}
    if not ports:
        return {"error": "لا توجد بورتات صالحة"}
    total = len(ips) * len(ports)
    if total > SCAN_MAX_CHECKS:
        return {"error": (f"{total:,} فحص > الحد {SCAN_MAX_CHECKS:,} — "
                          f"قسّم الرينج أو قلّل البورتات")}
    if len(SCAN_JOBS) > 30:
        done = sorted(
            [(jid, j) for jid, j in SCAN_JOBS.items()
             if j.get("status") in ("done", "error")],
            key=lambda x: x[1].get("created_at", 0),
        )
        for jid, _ in done[: max(0, len(SCAN_JOBS) - 30)]:
            SCAN_JOBS.pop(jid, None)
    job_id = str(uuid.uuid4())
    SCAN_JOBS[job_id] = {
        "status": "starting", "done": 0, "total": 0, "open": [],
        "results": [], "error": None, "warn": None,
        "created_at": time.time(),
        "ip_count": len(ips), "port_count": len(ports),
        "total_shot": 0, "shot_done": 0,
    }
    asyncio.create_task(_scan_worker(job_id, ips, ports))
    return {"job_id": job_id, "ip_count": len(ips),
            "port_count": len(ports), "total_checks": total}


@app.get("/scan/{job_id}")
async def scan_status(job_id: str, since: int = 0):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return {"error": "not found"}
    all_results = job["results"]
    new_results = all_results[since:] if since < len(all_results) else []
    return {
        "status":        job["status"],
        "done":          job["done"],
        "total":         job["total"],
        "open_count":    len(job["open"]),
        "total_shot":    job["total_shot"],
        "shot_done":     job["shot_done"],
        "warn":          job.get("warn"),
        "results":       new_results,
        "results_total": len(all_results),
        "error":         job["error"],
        "ip_count":      job["ip_count"],
        "port_count":    job["port_count"],
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
