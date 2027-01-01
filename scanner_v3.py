#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scanner_v3 — Detection Scanner
Order: BCS/Milesight → Cudy → LuCI → Moxa → Generic Cellular
"""
import re
import socket
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
HEADERS_HTML = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Connection": "close",
}

def _extract_title(html):
    try:
        low = html.lower()
        if "<title>" in low:
            si = low.find("<title>") + 7
            ei = low.find("</title>", si)
            if ei > si:
                return html[si:ei].strip()[:80]
    except Exception:
        pass
    return ""

# ===== BCS / Milesight =====
BCS_KNOWN_MODELS = {"UR32","UR32L","UR35","UR41","UR75","UR75S","UF51","UR32X","BCS","BCS-R4GDS"}
BCS_KNOWN_OEM = {"4801","0000","0001","4800","4802"}
BCS_KNOWN_PN = ("L04","L05","L07","L08","MS","UR")
BCS_KNOWN_STRINGS = ["yruo","yruo_sms","yruo_status","yruo_port","BCS Router","Milesight","nowSupportModel","router_login_logo","oem4801","oem0000","32.3.4801","modem_status","SMS Send"]

def _bcs_session():
    sess = requests.Session()
    sess.verify = False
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

def _bcs_probe(ip, port, timeout=4):
    for scheme in ("http","https"):
        base = f"{scheme}://{ip}:{port}"
        try:
            sess = _bcs_session()
            sess.headers["Origin"] = base
            sess.headers["Referer"] = f"{base}/login.html"
            r = sess.post(f"{base}/islogin", timeout=timeout)
            if r.status_code != 200: continue
            text = r.text
            try: data = r.json()
            except Exception: data = {}
            if not _bcs_is_milesight(data, text): continue
            return {"vendor_id":"milesight","vendor":"Milesight UR / BCS","scheme":scheme,"url":base,
                    "model":data.get("model",""),"oem":data.get("oem",""),"rtver":data.get("rtver",""),"pn":data.get("pn",""),
                    "title":data.get("model","") or "Milesight"}
        except Exception: continue
    return None

# ===== Cudy LTE SMS =====
CUDY_MODELS = {
    "lt700v": "LT700V",
    "lt700": "LT700",
    "lt500": "LT500",
    "lt400v": "LT400V",
    "lt400": "LT400",
    "lt450v": "LT450V",
    "lt450": "LT450",
    "lt300": "LT300",
    "lt18p": "LT18P",
    "lt18": "LT18",
    "lt15": "LT15",
    "lt12": "LT12",
    "lt11": "LT11",
}

def _cudy_probe(ip, port, timeout=4):
    for scheme in ("http", "https"):
        base = f"{scheme}://{ip}:{port}"
        try:
            sess = requests.Session()
            sess.verify = False
            sess.headers.update({"User-Agent": UA, "Connection": "close"})
            r = sess.get(f"{base}/cgi-bin/luci/", timeout=timeout, allow_redirects=True)
            if r.status_code not in (200, 302, 401, 403):
                continue
            text = (r.text or "").lower()
            title = _extract_title(r.text) or ""
            title_low = title.lower()
            model_found = ""
            for key, name in CUDY_MODELS.items():
                pat = r'\b' + re.escape(key) + r'\b'
                if re.search(pat, title_low) or re.search(pat, text):
                    model_found = name
                    break
            if not model_found:
                continue
            return {
                "vendor_id": "cudy",
                "vendor": "Cudy " + model_found,
                "scheme": scheme,
                "url": base,
                "title": title,
                "model": model_found,
                "oem": "",
                "rtver": "",
                "pn": "",
                "reasons": ["model:" + model_found],
            }
        except Exception:
            continue
    return None

# ===== LuCI =====
def _luci_port_open(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout): return True
    except Exception: return False

def _luci_probe(ip, port, timeout=4):
    if not _luci_port_open(ip, port, min(timeout, 2.8)): return None
    scheme = "https" if port == 443 else "http"
    base = f"{scheme}://{ip}:{port}"
    session = requests.Session()
    session.headers.update(HEADERS_HTML)
    session.verify = False
    try:
        r = session.get(f"{base}/cgi-bin/luci", timeout=timeout, allow_redirects=True)
        if r.status_code not in (200, 302, 401, 403): return None
        text = r.text or ""
        low = text.lower()
        title = _extract_title(text)
        is_target = False
        reasons = []
        if "luci_username" in low and "luci-static/bootstrap" in low:
            is_target = True; reasons.append("luci-form")
        if "cellular status" in low or ("cellular" in low and "strength" in low):
            is_target = True; reasons.append("Cellular")
        if "cell_router" in low: reasons.append("Cell_Router")
        if "cm685" in low: reasons.append("CM685")
        if not is_target: return None
        return {"vendor_id":"luci","vendor":"OpenWrt LuCI","scheme":scheme,"url":base,
                "title":title,"model":"","oem":"","rtver":"","pn":"","reasons":reasons}
    except Exception: return None

# ===== Moxa OnCell =====
MOXA_STRINGS = ["moxa oncell","oncell 3120","oncell g3150","oncell g3110","3120-lte"]

def _moxa_probe(ip, port, timeout=4):
    for scheme in ("http","https"):
        base = f"{scheme}://{ip}:{port}"
        try:
            sess = requests.Session()
            sess.verify = False
            sess.headers.update(HEADERS_HTML)
            r = sess.get(f"{base}/Login.asp", timeout=timeout, allow_redirects=True)
            if r.status_code != 200: continue
            text = r.text or ""
            low = text.lower()
            title = _extract_title(text)
            is_moxa = False
            if any(sig in low for sig in MOXA_STRINGS): is_moxa = True
            if not is_moxa and 'name="username"' in low and 'name="password"' in low and 'name="submit"' in low:
                server = (r.headers.get("Server","") or "").lower()
                if "goahead" in server: is_moxa = True
            if not is_moxa: continue
            return {"vendor_id":"moxa","vendor":"Moxa OnCell","scheme":scheme,"url":base,
                    "title":title,"model":"","oem":"","rtver":"","pn":"","reasons":["moxa-oncell"]}
        except Exception: continue
    return None


# ===== QTECH QMO (Russian LTE CPE with SMS) =====
QTECH_MODELS = {
    "qmo-234": "QMO-234",
    "qmo-225": "QMO-225",
    "qmo-235": "QMO-235",
    "qmo-242": "QMO-242",
    "qmo-245": "QMO-245",
}

def _qtech_probe(ip, port, timeout=4):
    for scheme in ("http", "https"):
        base = f"{scheme}://{ip}:{port}"
        for path in ("/", "/login.html", "/index.html"):
            try:
                sess = requests.Session()
                sess.verify = False
                sess.headers.update(HEADERS_HTML)
                r = sess.get(f"{base}{path}", timeout=timeout, allow_redirects=True)
                if r.status_code != 200:
                    continue
                text = r.text or ""
                if len(text) < 100:
                    continue
                low = text.lower()
                title = _extract_title(text)
                title_low = title.lower()
                is_qtech = False
                model_found = ""
                reasons = []
                for key, name in QTECH_MODELS.items():
                    if key in title_low:
                        is_qtech = True
                        model_found = name
                        reasons.append("title-model:" + name)
                        break
                if not is_qtech and "qtech" in title_low:
                    is_qtech = True
                    reasons.append("title-brand:qtech")
                if not is_qtech and "qtech" in low:
                    is_qtech = True
                    reasons.append("text-brand:qtech")
                if not is_qtech:
                    for key, name in QTECH_MODELS.items():
                        if key in low:
                            is_qtech = True
                            model_found = name
                            reasons.append("text-model:" + name)
                            break
                if not is_qtech and "qmo-" in low:
                    is_qtech = True
                    reasons.append("text-qmo")
                if not is_qtech:
                    ru_sms = ["функция sms", "новое сообщение", "ящик входящих сообщений", "черновики", "отправленные", "входящие"]
                    ru_hits = [x for x in ru_sms if x in text]
                    if len(ru_hits) >= 2:
                        is_qtech = True
                        reasons.append("ru-sms:" + ",".join(ru_hits[:3]))
                if is_qtech:
                    return {
                        "vendor_id": "qtech",
                        "vendor": ("QTECH " + model_found).strip() if model_found else "QTECH QMO",
                        "scheme": scheme,
                        "url": base,
                        "title": title,
                        "model": model_found,
                        "oem": "",
                        "rtver": "",
                        "pn": "",
                        "reasons": reasons,
                    }
            except Exception:
                continue
    return None

# ===== Generic Cellular =====
GENERIC_STRONG = ["cellular router","lte router","4g router","3g router","cellular status","sms inbox","sms outbox","sim card","sim status","modem status","sms gateway","send sms","cellular signal"]
GENERIC_MEDIUM = ["lte","4g","3g","cellular","sms","sim","modem","wwan"]
GENERIC_ALARM_EXCLUDE = ["satel","integra","versa","perfecta","ethm-1","alarm","control panel","zone","partition","dloadx","int-gsm","monitoring","pco","paradox","dsc ","honeywell","ajax"]
GENERIC_NOISE = ["animal","game","casino","porn","xxx","adult","news","blog","forum","wiki","shop","store","article"]

def _generic_cellular_probe(ip, port, timeout=4):
    for scheme in ("http", "https"):
        base = f"{scheme}://{ip}:{port}"
        for path in ("/", "/login.html", "/index.html", "/login", "/admin"):
            try:
                sess = requests.Session()
                sess.verify = False
                sess.headers.update(HEADERS_HTML)
                r = sess.get(f"{base}{path}", timeout=timeout, allow_redirects=True)
                if r.status_code != 200: continue
                text = (r.text or "").lower()
                if len(text) < 200: continue
                if any(ex in text for ex in GENERIC_ALARM_EXCLUDE): continue
                if any(ex in text[:800] for ex in GENERIC_NOISE): continue
                has_password = (
                    'type="password"' in text or "type='password'" in text or
                    'name="password"' in text or "name='password'" in text or
                    'name="passwd"' in text
                )
                if not has_password: continue
                strong_router = ["router","gateway","admin","wan","firmware","apn","dhcp","wlan","wireless"]
                router_hits = [kw for kw in strong_router if kw in text]
                if len(router_hits) < 2: continue
                title_low = _extract_title(r.text).lower()
                very_specific = [kw for kw in ("imsi","imei","iccid") if kw in text]
                strong_hits = [kw for kw in GENERIC_STRONG if kw in text]
                medium_hits = [kw for kw in GENERIC_MEDIUM if kw in text]
                title_strong = [kw for kw in GENERIC_STRONG if kw in title_low]
                # Rule 1: very-specific (imsi/imei/iccid)
                if len(very_specific) >= 1:
                    return {"vendor_id":"generic_cellular","vendor":"Generic Cellular Router",
                            "scheme":scheme,"url":base,"title":_extract_title(r.text),
                            "model":"","oem":"","rtver":"","pn":"",
                            "reasons":["very-specific:" + ",".join(very_specific[:3])]}
                # Rule 2: title_strong + router
                if len(title_strong) >= 1:
                    return {"vendor_id":"generic_cellular","vendor":"Generic Cellular Router",
                            "scheme":scheme,"url":base,"title":_extract_title(r.text),
                            "model":"","oem":"","rtver":"","pn":"",
                            "reasons":["title-strong:" + ",".join(title_strong[:3])]}
                # Rule 3: 2+ strong hits
                if len(strong_hits) >= 2:
                    return {"vendor_id":"generic_cellular","vendor":"Generic Cellular Router",
                            "scheme":scheme,"url":base,"title":_extract_title(r.text),
                            "model":"","oem":"","rtver":"","pn":"",
                            "reasons":["strong:" + ",".join(strong_hits[:3])]}
                # Rule 4: 3+ medium + 3+ router
                if len(medium_hits) >= 3 and len(router_hits) >= 3:
                    return {"vendor_id":"generic_cellular","vendor":"Generic Cellular Router",
                            "scheme":scheme,"url":base,"title":_extract_title(r.text),
                            "model":"","oem":"","rtver":"","pn":"",
                            "reasons":["medium:" + ",".join(medium_hits[:3])]}
            except Exception: continue
    return None

# ===== UNIFIED SCANNER =====
def scan_target(ip, port, timeout=4):
    r = _bcs_probe(ip, port, timeout)
    if r: return r
    r = _cudy_probe(ip, port, timeout)
    if r: return r
    r = _qtech_probe(ip, port, timeout)
    if r: return r
    r = _luci_probe(ip, port, timeout)
    if r: return r
    r = _moxa_probe(ip, port, timeout)
    if r: return r
    r = _generic_cellular_probe(ip, port, timeout)
    if r: return r
    return None
