#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
The Sniffing Wolf - Fingerprint Database v11
FOCUSED: only 3 tested vendors (Moxa OnCell, LuCI/OpenWrt, Milesight/BCS)
Anchors are from LIVE scans (HAR / curl / /islogin)
"""

FINGERPRINTS = {
    "milesight": {
        "name": "Milesight UR / BCS",
        "priority": 100,
        "unique": [
            "milesight", "yruo_sms", "ursalink", "yruo",
        ],
        "keywords": [
            'core":"yruo_sms"',
            'function":"query_outbox"',
            "phone & sms",
            "sms remote control",
            "sim1_monthly_sms",
            "sim2_monthly_sms",
            "ur32", "ur32l", "ur35", "ur41", "ur75", "ur5x",
            "uf51", "ur32x", "bcs-r4gds",
            "query_outbox", "query_inbox",
            '"oem":"4801"', '"oem":"0000"', '"oem":"0001"',
            "nowSupportModel",
        ],
        "titles": ["milesight", "ursalink"],
        "notes": "yruo_sms API | default: admin/admin"
    },
    "moxa": {
        "name": "Moxa OnCell",
        "priority": 95,
        "unique": [
            "moxa oncell", "oncell 3120", "oncell g3150",
            "oncell g3110", "3120-lte",
        ],
        "keywords": [
            "webnonce", "checkcookie", "iw_web.js",
            "goahead-webs", "none.asp", "home.asp",
            "ssionid1", "g3150", "g3110", "oncell",
            "iw_interface",
        ],
        "titles": ["moxa oncell", "oncell"],
        "notes": "MD5 nonce login | default: admin/moxa"
    },
    "luci": {
        "name": "OpenWrt LuCI",
        "priority": 85,
        "unique": [
            "luci_username", "luci_password",
            "luci-static/bootstrap", "luci-static/",
            "/cgi-bin/luci",
        ],
        "keywords": [
            "cell_router", "cm685",
            "cellular status", "cellular strength",
            "sysauth", "rpc/auth", "rpc/sys",
            "luci-app-sms", "cbid.sms",
            "sms-tools", "smsd", "gammu", "smstools",
            "modemmanager",
        ],
        "titles": ["luci", "openwrt"],
        "notes": "CVE-2025-67038 | default: admin/admin"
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
