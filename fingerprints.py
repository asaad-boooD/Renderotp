#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The Sniffing Wolf - Fingerprint Database v7"""

FINGERPRINTS = {
    "milesight": {
        "name": "Milesight Industrial Cellular (UR32/UR35/UR75/UR5X)",
        "priority": 100,
        "keywords": ["milesight","yruo_sms",'core":"yruo_sms"','function":"send"',"phone & sms","sms remote control","sim1_monthly_sms","sim2_monthly_sms","ur32","ur35","ur75","ur5x","ursalink","rt_title","yruo","query_outbox","query_inbox"],
        "titles": ["milesight","ursalink"],
        "paths": ["/","/cgi","/login.html"],
        "notes": "Strongest SMS API via /cgi (yruo_sms)"
    },
    "moxa": {
        "name": "Moxa OnCell (3120-LTE / G3150 / G3110)",
        "priority": 95,
        "keywords": ["moxa oncell","oncell 3120","oncell","moxa","webnonce","checkcookie","iw_web.js","md5.js","goahead-webs","none.asp","home.asp","ssionid1","g3150","g3110","3120-lte"],
        "titles": ["moxa oncell","oncell","moxa"],
        "paths": ["/","/home.asp","/webNonce","/checkCookie"],
        "notes": "Tested on 79.100.161.38"
    },
    "old_gprs_oem": {
        "name": "Old Industrial GPRS/Cellular OEM Router",
        "priority": 92,
        "keywords": ["basicform_gprs","basicform_gprs.asp","welcome to use router web config pages",'default username is "admin"',"contents1.asp","call center","showproduct","hm_icon.gif","formframe","help_wan","adobe golive"],
        "titles": ["welcome to use router"],
        "paths": ["/","/top.html","/welcome.html","/contents1.asp","/basicform_gprs.asp"],
        "notes": "Tested on 77.209.79.108"
    },
    "huawei_cpe": {
        "name": "Huawei LTE/5G CPE (B310/B525/B535/E3372/HiLink)",
        "priority": 91,
        "keywords": ["huawei","hilink","gigacube","b310s-22","b310s","b525s","b525","b535","b818","b315","e3372","e5186","huawei mobile broadband","api/sms","sms/send","sms inbox","api/webserver/sestokinfo","hi button"],
        "titles": ["huawei","hilink","gigacube"],
        "paths": ["/","/html/index.html","/api/sms/","/api/webserver/SesTokInfo"],
        "notes": "B310s-22, B525s, E3372 confirmed"
    },
    "draytek": {
        "name": "DrayTek Vigor LTE (SMS Gateway)",
        "priority": 89,
        "keywords": ["draytek","vigor","sms gateway","cgi-bin/sms_send","lte >> sms","vigor router sms gateway","sms_send?username"],
        "titles": ["draytek","vigor"],
        "paths": ["/","/cgi-bin/sms_send"],
        "notes": "Official /cgi-bin/sms_send SMS Gateway"
    },
    "qtech": {
        "name": "QTECH QMO-234 / QTECH LTE CPE (Russia)",
        "priority": 88,
        "keywords": ["qtech","qmo-234","qmo-","функция sms","новое сообщение","ящик входящих сообщений","черновики","отправленные","leadcore lc1761","qualcomm atheros 9341"],
        "titles": ["qtech","qmo"],
        "paths": ["/","/index.html"],
        "notes": "Full SMS web UI"
    },
    "tenda_4g": {
        "name": "Tenda 4G LTE (4G03 Pro / 4G05 / 4G06 / 4G09 / MF6)",
        "priority": 87,
        "keywords": ["tenda","4g03","4g05","4g06","4g09","mf6","sms > messages","new messages","message center","tendawifi.com","4g180","4g185","manage sms messages","send sms messages"],
        "titles": ["tenda"],
        "paths": ["/","/index.html"],
        "notes": "Official SMS UI"
    },
    "tplink_lte": {
        "name": "TP-Link LTE (Archer MR200/MR400/MR450/MR600/NX200 / TL-MR6400)",
        "priority": 87,
        "keywords": ["tp-link","tplink","tl-mr6400","archer mr200","archer mr400","archer mr450","archer mr600","archer nx200","cgi_gdpr","lte_sms_sendnewmsg","lte_sms_recvmsgbox","mr6400","mr200","mr400","mr450","mr600","nx200"],
        "titles": ["tp-link","tplink","archer"],
        "paths": ["/","/cgi_gdpr","/index.html"],
        "notes": "MR200/MR400/MR600 SMS confirmed"
    },
    "netgear_lte": {
        "name": "Netgear LM1200 / LTE Modem",
        "priority": 86,
        "keywords": ["netgear","lm1200","aircard","api/model.json","sms memory full","netgear lm"],
        "titles": ["netgear","lm1200"],
        "paths": ["/","/api/model.json","/index.html"],
        "notes": "SMS via /api/model.json"
    },
    "sierra": {
        "name": "Sierra Wireless AirLink (ALEOS)",
        "priority": 86,
        "keywords": ["aleos","airlink","sierra wireless","/sms/send","rv50","rv55","lx40","gx450"],
        "titles": ["aleos","airlink","sierra"],
        "paths": ["/","/sms/send"],
        "notes": "HTTP API /sms/send"
    },
    "peplink": {
        "name": "Peplink / Pepwave",
        "priority": 85,
        "keywords": ["peplink","pepwave","incontrol","max br1","cmd.sms.get","cmd.sms.delete","cmd.sms","balance","speedfusion"],
        "titles": ["peplink","pepwave"],
        "paths": ["/","/api/","/index.html"],
        "notes": "API cmd.sms.*"
    },
    "robustel": {
        "name": "Robustel Industrial",
        "priority": 84,
        "keywords": ["robustel","r-sms","eg5100","r1510","r5020","robustel web server","r3000","r1511","r1520","services -> sms","sms management"],
        "titles": ["robustel"],
        "paths": ["/","/index.html"],
        "notes": "SMS Management"
    },
    "zyxel_lte": {
        "name": "Zyxel LTE (LTE3302 / LTE series)",
        "priority": 83,
        "keywords": ["zyxel","lte3302","amsessionid","lte3301","zyxel lte","lte7480","lte5398"],
        "titles": ["zyxel"],
        "paths": ["/","/index.html"],
        "notes": "SMS via web UI"
    },
    "advantech": {
        "name": "Advantech ICR / SmartFlex",
        "priority": 82,
        "keywords": ["smartflex","bb smartworx","bb-smartworx","icr-3200","icr-2701","icr-2734","icr-2834","icr-4401","icr-3800","icr-1600","at-sms","webaccess/dmp","advantech czech"],
        "titles": ["smartflex","advantech icr"],
        "paths": ["/","/index.html"],
        "notes": "Strict fingerprint"
    },
    "zte_cpe": {
        "name": "ZTE CPE (MF28D / MF90 / MF286 / MF289)",
        "priority": 81,
        "keywords": ["zte corporation","goform","ubus","mf28d","mf28","mf90","mf286","mf289","zte 4g","zte cpe","mf833","mf79"],
        "titles": ["zte"],
        "paths": ["/","/index.html","/goform/"],
        "notes": "MF28D / MF90 + goform API"
    },
    "glinet": {
        "name": "GL.iNet (GL-X3000 / GL-E750 / Spitz)",
        "priority": 80,
        "keywords": ["gl.inet","glinet","gl-x3000","gl-e750","spitz","modem.send_sms","jsonrpc","gl-inet","gl-xe300"],
        "titles": ["gl.inet","glinet"],
        "paths": ["/","/rpc","/index.html"],
        "notes": "GL-X3000 + GL-E750, JSON-RPC SMS"
    },
    "asus_4g": {
        "name": "Asus 4G-AC86U / 4G LTE Router",
        "priority": 77,
        "keywords": ["asus","4g-ac86u","4g-ac68u","asus 4g","mobile broadband","asuswrt"],
        "titles": ["asus"],
        "paths": ["/","/index.html"],
        "notes": "4G-AC86U"
    },
    "cudy": {
        "name": "Cudy LT400V / LTE Router",
        "priority": 76,
        "keywords": ["cudy","lt400v","lt400","cudy lte","cudy router"],
        "titles": ["cudy"],
        "paths": ["/","/index.html"],
        "notes": "LT400V"
    },
    "phoenix_contact": {
        "name": "Phoenix Contact TC ROUTER 3002T-4G",
        "priority": 75,
        "keywords": ["phoenix contact","tc router","3002t-4g","tc router 3002","phoenixcontact"],
        "titles": ["phoenix","tc router"],
        "paths": ["/","/index.html"],
        "notes": "TC ROUTER 3002T-4G GL"
    },
    "alcatel": {
        "name": "Alcatel Y855 / LTE Modem",
        "priority": 74,
        "keywords": ["alcatel","y855","alcatel y855","one touch"],
        "titles": ["alcatel"],
        "paths": ["/","/index.html"],
        "notes": "Y855"
    },
    "dlink_lte": {
        "name": "D-Link DSL-G2452GR / LTE",
        "priority": 73,
        "keywords": ["d-link","dlink","dsl-g2452gr","g2452gr","d-link dsl"],
        "titles": ["d-link","dlink"],
        "paths": ["/","/index.html"],
        "notes": "DSL-G2452GR"
    },
    "multitech": {
        "name": "MultiTech MultiConnect rCell",
        "priority": 76,
        "keywords": ["multitech","multiconnect","rcell","rcell 100","telnet radio access","quectel eg95"],
        "titles": ["multitech","multiconnect"],
        "paths": ["/","/cellular/","/index.html"],
        "notes": "SMS via cellular module"
    },
    "pusr": {
        "name": "PUSR / USR-G series",
        "priority": 75,
        "keywords": ["pusr","usr-g","usr-g781","usr-g806","usr-g816","at command","sms control"],
        "titles": ["pusr","usr"],
        "paths": ["/","/index.html"],
        "notes": "AT over SMS"
    },
    "inhand": {
        "name": "InHand Networks / InRouter",
        "priority": 72,
        "keywords": ["inhand networks","inrouter","ir302","ir615","ir915"],
        "titles": ["inhand","inrouter"],
        "paths": ["/","/index.html"],
        "notes": ""
    },
    "fourfaith": {
        "name": "Four-Faith",
        "priority": 70,
        "keywords": ["four-faith","4faith","f3x14","iwr202","f8l10","f3x26"],
        "titles": ["four-faith","4faith"],
        "paths": ["/","/index.html"],
        "notes": ""
    },
    "digi": {
        "name": "Digi International",
        "priority": 68,
        "keywords": ["digi international","dal os","ix20","wr31","tx64","connectport"],
        "titles": ["digi"],
        "paths": ["/","/index.html"],
        "notes": ""
    },
    "openwrt_sms": {
        "name": "OpenWrt + SMS tools",
        "priority": 60,
        "keywords": ["luci-app-sms","cbid.sms","sms-tools","smsd","gammu","smstools","modemmanager","qmi","mbim"],
        "titles": ["openwrt","luci"],
        "paths": ["/","/cgi-bin/luci","/luci"],
        "notes": "smstools / gammu"
    },
    "generic_industrial": {
        "name": "Generic Industrial Cellular Router",
        "priority": 40,
        "keywords": ["industrial cellular","cellular router","gprs router","lte router","sms gateway","send sms","sim status","modem status"],
        "titles": ["industrial cellular"],
        "paths": ["/","/index.html"],
        "notes": "Fallback"
    },
    "generic_sms": {
        "name": "Generic SMS Gateway indicators",
        "priority": 25,
        "keywords": ["sms gateway","send sms","sms service","sms center","ussd","sms inbox","sms outbox"],
        "titles": [],
        "paths": ["/","/sms"],
        "notes": "Lowest priority"
    }
}

def match_fingerprints(text, headers=None, title=""):
    text_l = (text or "").lower()
    title_l = (title or "").lower()
    headers_l = " ".join(str(v).lower() for v in (headers or {}).values())
    combined = f"{text_l} {title_l} {headers_l}"
    matches = []
    for fid, fp in FINGERPRINTS.items():
        score = 0
        matched_kws = []
        for kw in fp["keywords"]:
            if kw.lower() in combined:
                score += 12
                matched_kws.append(kw)
        for t in fp.get("titles", []):
            if t.lower() in title_l:
                score += 20
        if score > 0 and (matched_kws or fp["priority"] >= 80):
            matches.append({"id": fid, "name": fp["name"], "score": score + fp["priority"], "matched_keywords": matched_kws[:8], "notes": fp.get("notes", "")})
    matches.sort(key=lambda x: x["score"], reverse=True)
    return matches

def get_all_vendors():
    return [(fid, fp["name"], fp["priority"]) for fid, fp in sorted(FINGERPRINTS.items(), key=lambda x: x[1]["priority"], reverse=True)]
