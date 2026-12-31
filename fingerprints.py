#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The Sniffing Wolf - Fingerprint Database v10
More vendors with KNOWN defaults + strict unique anchors
Notes include default creds where documented
"""

FINGERPRINTS = {
    "milesight": {
        "name": "Milesight UR32/UR35/UR75",
        "priority": 100,
        "unique": ["milesight", "yruo_sms", "ursalink", "yruo"],
        "keywords": ['core":"yruo_sms"', "phone & sms", "sms remote control",
            "sim1_monthly_sms", "ur32", "ur35", "ur75", "ur5x",
            "query_outbox", "query_inbox"],
        "titles": ["milesight", "ursalink"],
        "notes": "SMS API yruo_sms | default: admin/password"
    },
    "moxa": {
        "name": "Moxa OnCell",
        "priority": 95,
        "unique": ["moxa oncell", "oncell 3120", "oncell g3150", "oncell g3110", "3120-lte"],
        "keywords": ["webnonce", "checkcookie", "iw_web.js", "goahead-webs",
            "none.asp", "g3150", "g3110", "oncell"],
        "titles": ["moxa oncell", "oncell"],
        "notes": "OnCell only | default often admin/moxa or on label"
    },
    "old_gprs_oem": {
        "name": "Old GPRS OEM Router",
        "priority": 92,
        "unique": ["basicform_gprs", "basicform_gprs.asp", "welcome to use router web config"],
        "keywords": ['default username is "admin"', "contents1.asp",
            "showproduct", "hm_icon.gif", "formframe", "help_wan"],
        "titles": ["welcome to use router"],
        "notes": "Live tested | default mentioned as admin on page"
    },
    "huawei_cpe": {
        "name": "Huawei HiLink/CPE",
        "priority": 91,
        "unique": ["huawei", "hilink", "gigacube"],
        "keywords": ["b310s-22", "b310s", "b525s", "b525", "b535", "e3372", "e5186",
            "api/sms", "api/webserver/sestokinfo", "huawei mobile broadband"],
        "titles": ["huawei", "hilink", "gigacube"],
        "notes": "Full SMS API | default: admin/admin (many) or on sticker"
    },
    "draytek": {
        "name": "DrayTek Vigor LTE",
        "priority": 89,
        "unique": ["draytek", "vigor"],
        "keywords": ["cgi-bin/sms_send", "vigor router sms gateway", "draytek vigor"],
        "titles": ["draytek", "vigor"],
        "notes": "/cgi-bin/sms_send | default: admin/admin"
    },
    "tplink_lte": {
        "name": "TP-Link Archer LTE",
        "priority": 88,
        "unique": ["tp-link", "tplink", "archer mr", "tl-mr6400"],
        "keywords": ["archer mr200", "archer mr400", "archer mr600", "archer nx200",
            "cgi_gdpr", "lte_sms_sendnewmsg", "lte_sms_recvmsgbox",
            "mr6400", "mr200", "mr400", "mr600", "m7350"],
        "titles": ["tp-link", "tplink"],
        "notes": "SMS via cgi_gdpr | default: admin/admin"
    },
    "qtech": {
        "name": "QTECH QMO",
        "priority": 87,
        "unique": ["qtech", "qmo-234", "qmo-"],
        "keywords": ["функция sms", "новое сообщение",
            "ящик входящих сообщений", "черновики", "отправленные"],
        "titles": ["qtech", "qmo"],
        "notes": "Russian SMS UI | default often admin/admin"
    },
    "tenda_4g": {
        "name": "Tenda 4G",
        "priority": 86,
        "unique": ["tenda", "tendawifi"],
        "keywords": ["4g03", "4g05", "4g06", "4g09", "mf6",
            "sms > messages", "message center",
            "manage sms messages", "send sms messages"],
        "titles": ["tenda"],
        "notes": "SMS UI | default: admin/admin"
    },
    "netgear_lte": {
        "name": "Netgear LM1200",
        "priority": 85,
        "unique": ["netgear", "lm1200", "aircard"],
        "keywords": ["api/model.json", "sms memory full"],
        "titles": ["netgear", "lm1200"],
        "notes": "/api/model.json SMS | default: admin/password"
    },
    "sierra": {
        "name": "Sierra AirLink",
        "priority": 84,
        "unique": ["aleos", "airlink", "sierra wireless"],
        "keywords": ["/sms/send", "rv50", "rv55", "lx40", "gx450"],
        "titles": ["aleos", "airlink", "sierra"],
        "notes": "/sms/send API | default: user/12345 or on label"
    },
    "peplink": {
        "name": "Peplink/Pepwave",
        "priority": 83,
        "unique": ["peplink", "pepwave"],
        "keywords": ["cmd.sms.get", "cmd.sms.delete", "cmd.sms",
            "incontrol", "max br1", "speedfusion"],
        "titles": ["peplink", "pepwave"],
        "notes": "cmd.sms API | default: admin/admin"
    },
    "robustel": {
        "name": "Robustel",
        "priority": 82,
        "unique": ["robustel"],
        "keywords": ["r-sms", "eg5100", "r1510", "r5020", "r3000", "r1511", "r1500",
            "sms management", "robustos"],
        "titles": ["robustel"],
        "notes": "SMS Management | default: on product label (often admin)"
    },
    "zte_cpe": {
        "name": "ZTE CPE",
        "priority": 80,
        "unique": ["zte corporation", "zte"],
        "keywords": ["goform", "mf28d", "mf28", "mf90", "mf286", "mf289", "zte 4g", "zte cpe"],
        "titles": ["zte"],
        "notes": "goform API | default: admin/admin"
    },
    "glinet": {
        "name": "GL.iNet",
        "priority": 79,
        "unique": ["gl.inet", "glinet", "gl-x3000", "gl-e750"],
        "keywords": ["modem.send_sms", "jsonrpc", "gl-xe300", "gl-x750"],
        "titles": ["gl.inet", "glinet"],
        "notes": "modem.send_sms RPC | default: on sticker / goodcloud"
    },
    "inhand": {
        "name": "InHand InRouter",
        "priority": 78,
        "unique": ["inhand", "inrouter", "inhand networks"],
        "keywords": ["ir302", "ir615", "ir915", "ir305", "ir615-s",
            "inhand router", "cellular router"],
        "titles": ["inhand", "inrouter"],
        "notes": "Industrial cellular | default: adm/123456 (InRouter 615-S)"
    },
    "fourfaith": {
        "name": "Four-Faith",
        "priority": 77,
        "unique": ["four-faith", "4faith", "four faith"],
        "keywords": ["f3x14", "f3x26", "f8l10", "iwr202", "f8l10gw",
            "four-faith router"],
        "titles": ["four-faith", "4faith"],
        "notes": "Industrial LTE | default often admin/admin"
    },
    "pusr": {
        "name": "PUSR / USR-G",
        "priority": 76,
        "unique": ["pusr", "usr-g", "usr iot"],
        "keywords": ["usr-g781", "usr-g806", "usr-g816", "usr-g771",
            "at command", "sms control"],
        "titles": ["pusr", "usr"],
        "notes": "SMS/AT control | known default account issues (CVE)"
    },
    "digi": {
        "name": "Digi International",
        "priority": 75,
        "unique": ["digi international", "digi wr", "dal os"],
        "keywords": ["ix20", "wr31", "tx64", "connectport", "digi transport",
            "wr44", "wr21"],
        "titles": ["digi"],
        "notes": "Cellular routers | default varies / on label"
    },
    "multitech": {
        "name": "MultiTech rCell",
        "priority": 74,
        "unique": ["multitech", "multiconnect", "rcell"],
        "keywords": ["rcell 100", "rcell 300", "telnet radio access", "quectel"],
        "titles": ["multitech", "multiconnect"],
        "notes": "SMS via cellular module | default often admin/admin"
    },
    "zyxel_lte": {
        "name": "Zyxel LTE",
        "priority": 73,
        "unique": ["zyxel", "lte3301", "lte3302", "lte7480"],
        "keywords": ["amsessionid", "lte5398", "zyxel lte", "lte3311"],
        "titles": ["zyxel"],
        "notes": "LTE SMS UI | default: admin/1234 (classic Zyxel)"
    },
    "advantech": {
        "name": "Advantech ICR/SmartFlex",
        "priority": 72,
        "unique": ["smartflex", "bb-smartworx", "bb smartworx", "advantech icr"],
        "keywords": ["icr-3200", "icr-2701", "icr-2734", "icr-2834",
            "icr-4401", "at-sms", "advantech czech"],
        "titles": ["smartflex", "advantech icr"],
        "notes": "AT-SMS | default often root/root or on label"
    },
    "cudy": {
        "name": "Cudy LTE",
        "priority": 71,
        "unique": ["cudy", "lt400", "lt400v"],
        "keywords": ["cudy lte", "cudy router", "lt500", "lt700"],
        "titles": ["cudy"],
        "notes": "LTE router | default: admin/admin"
    },
    "asus_4g": {
        "name": "Asus 4G-AC",
        "priority": 70,
        "unique": ["4g-ac86u", "4g-ac68u", "asus 4g"],
        "keywords": ["asuswrt", "mobile broadband", "asus router"],
        "titles": ["asus"],
        "notes": "4G-AC86U | default: admin/admin"
    },
}


def match_fingerprints(text: str, headers: dict = None, title: str = "") -> list:
    text_l = (text or "").lower()
    title_l = (title or "").lower()
    headers_l = " ".join(str(v).lower() for v in (headers or {}).values())
    combined = f"{text_l} {title_l} {headers_l}"

    matches = []
    for fid, fp in FINGERPRINTS.items():
        unique_hit = None
        for u in fp.get("unique", []):
            if u.lower() in combined:
                unique_hit = u
                break
        if not unique_hit:
            continue

        score = 30
        matched = [unique_hit]

        for kw in fp.get("keywords", []):
            if kw.lower() in combined:
                score += 12
                matched.append(kw)

        for t in fp.get("titles", []):
            if t.lower() in title_l:
                score += 20

        matches.append({
            "id": fid,
            "name": fp["name"],
            "score": score + fp["priority"],
            "matched_keywords": matched[:8],
            "notes": fp.get("notes", "")
        })

    matches.sort(key=lambda x: x["score"], reverse=True)
    return matches


def get_all_vendors():
    return [(fid, fp["name"], fp["priority"]) for fid, fp in sorted(
        FINGERPRINTS.items(), key=lambda x: x[1]["priority"], reverse=True
    )]
