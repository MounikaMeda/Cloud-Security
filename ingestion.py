import os, re, json, ipaddress, requests
from datetime import datetime, timezone, timedelta
from collections import Counter
from dotenv import load_dotenv
from common import IOC, TS, now_str

load_dotenv()
OTX_KEY = os.environ.get("OTX_API_KEY")
ABUSE_KEY = os.environ.get("ABUSECH_AUTH_KEY")
TIMEOUT = 30
MAX_STALE_DAYS = 30        # drop indicators not seen for this long
OTX_BASE_CONF = 60         # OTX gives no per-indicator confidence

def norm_time(s):
    """Convert feed timestamps to YYYY-MM-DDTHH:MM:SSZ, or None."""
    if not s:
        return None
    s = str(s).replace(" UTC", "").replace("Z", "").split(".")[0].replace("T", " ")
    try:
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").strftime(TS)
    except ValueError:
        return None

def detect_type(v):
    v = v.strip()
    try:
        ip = ipaddress.ip_address(v)
        return "ip" if ip.version == 4 else None      # IPv6 dropped
    except ValueError:
        pass
    if re.match(r"^https?://", v, re.I):
        return "url"
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", v):
        return "hash"
    if re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}", v, re.I):
        return "domain"
    return None

def fetch_threatfox(days=1):
    if not ABUSE_KEY:
        print("abuse.ch: no key, skipped"); return []
    r = requests.post("https://threatfox-api.abuse.ch/api/v1/",
                      headers={"Auth-Key": ABUSE_KEY},
                      json={"query": "get_iocs", "days": days}, timeout=TIMEOUT)
    r.raise_for_status()
    data = r.json().get("data")
    if not isinstance(data, list):
        print("abuse.ch: no data returned:", r.json().get("query_status")); return []
    out = []
    for d in data:
        val = d.get("ioc", "")
        if d.get("ioc_type") == "ip:port":
            val = val.rsplit(":", 1)[0]
        first = norm_time(d.get("first_seen_utc") or d.get("first_seen"))
        last = norm_time(d.get("last_seen_utc") or d.get("last_seen")) or first
        out.append({"value": val, "source": "abuse.ch", "first_seen": first,
                    "last_seen": last, "confidence": int(d.get("confidence_level") or 50)})
    print(f"abuse.ch: {len(out)} raw records")
    return out

def fetch_otx(days=7, limit=30):
    if not OTX_KEY:
        print("otx: no key, skipped"); return []
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
    pulses = []
    for ep in ("activity", "subscribed"):
        try:
            r = requests.get(f"https://otx.alienvault.com/api/v1/pulses/{ep}",
                             headers={"X-OTX-API-KEY": OTX_KEY},
                             params={"limit": limit, "modified_since": since}, timeout=TIMEOUT)
            r.raise_for_status()
            pulses = r.json().get("results", [])
        except Exception as e:
            print(f"otx {ep}: {e}")
        if pulses:
            break
    out = []
    for p in pulses:
        modified = norm_time(p.get("modified"))
        for ind in p.get("indicators", []):
            first = norm_time(ind.get("created")) or modified
            out.append({"value": ind.get("indicator", ""), "source": "otx",
                        "first_seen": first, "last_seen": modified or first,
                        "confidence": OTX_BASE_CONF})
    print(f"otx: {len(pulses)} pulses, {len(out)} raw records")
    return out

def merge(raw):
    """Detect type, validate, drop stale, dedupe across feeds."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=MAX_STALE_DAYS)
    by = {}
    dropped = Counter()
    for x in raw:
        val = x["value"].strip()
        t = detect_type(val)
        if not t:
            dropped["bad syntax / unsupported"] += 1; continue
        if not x["first_seen"] or not x["last_seen"]:
            x["first_seen"] = x["last_seen"] = now_str()
        if datetime.strptime(x["last_seen"], TS).replace(tzinfo=timezone.utc) < cutoff:
            dropped["stale"] += 1; continue
        key = (val.lower() if t != "ip" else val, t)
        if key not in by:
            by[key] = {"value": val, "type": t, "sources": {x["source"]},
                       "first_seen": x["first_seen"], "last_seen": x["last_seen"],
                       "confidence": x["confidence"], "report_count": 1}
        else:
            b = by[key]
            b["sources"].add(x["source"])
            b["first_seen"] = min(b["first_seen"], x["first_seen"])
            b["last_seen"] = max(b["last_seen"], x["last_seen"])
            b["confidence"] = max(b["confidence"], x["confidence"])
            b["report_count"] += 1
            dropped["duplicate (merged)"] += 1
    iocs = []
    for b in by.values():
        b["source"] = "+".join(sorted(b.pop("sources")))
        b["confidence"] = max(0, min(100, b["confidence"]))
        iocs.append(IOC(**b).model_dump())
    return iocs, dropped

if __name__ == "__main__":
    raw = []
    for fn in (fetch_threatfox, fetch_otx):
        try:
            raw += fn()
        except Exception as e:
            print(f"{fn.__name__} failed: {e}")
    iocs, dropped = merge(raw)
    with open("iocs_live.json", "w") as f:
        json.dump(iocs, f, indent=2)
    print(f"\nwrote {len(iocs)} IOCs to iocs_live.json")
    print("by type:  ", dict(Counter(i["type"] for i in iocs)))
    print("by source:", dict(Counter(i["source"] for i in iocs)))
    print("dropped:  ", dict(dropped))