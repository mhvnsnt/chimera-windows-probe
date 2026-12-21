#!/usr/bin/env python3
"""Windows runner READ-ONLY v2: enumerate ALL Title Hub titles, target WWE 2K26 only.

Why v2: Save Garage discovery.discover() is hard-coded GTA VI only - it reads
titlehistory, discards every other game, always returns exactly [GTA VI]
ready=True. Run#4 GAMES_FOUND 1 was that filter, not the account. v2 bypasses
discover() and asks the broker for titlehistory directly (broker allowlist
permits GET titlehistory/*), paginates maxItems=100, prints every title,
matches WWE 2K26 explicitly, NEVER falls back to GTA or any other title.
Absent = plain failure exit 2. No lock, no upload, no edits.
Requires patch_broker_for_wwe.py applied to the sg clone first (broker +
require_gta6 are GTA-only upstream); without it storage stage fails plain.
Prints game ids/names/sizes/hashes only - never xuid/etag/email/secrets.
"""
import argparse, base64, hashlib, json, sys, time, urllib.request
from pathlib import Path
from urllib.parse import urlencode, quote

MARKERS = [b"MyFACTION", b"Persona", b"King Booker", b"Matt Hardy",
           b"unlock", b"Unlock", b"VC", b"MFP"]
WWE_PRODUCT_ID = "9NHGLR8C8NMW"  # WWE 2K26 Standard Edition store bigId
HEADERS = {'x-xbl-contract-version': '2', 'accept-language': 'en-US',
           'accept': 'application/json'}

def sha(b): return hashlib.sha256(b).hexdigest()

def ask(broker, url):
    reply = broker.exchange({'command': 'http', 'method': 'GET', 'url': url,
                             'headers': dict(HEADERS), 'body_base64': ''})
    if reply.get('status') != 200:
        raise RuntimeError(f"titlehub HTTP {reply.get('status')}")
    payload = json.loads(base64.b64decode(reply['body_base64']))
    if not isinstance(payload.get('titles'), list):
        raise RuntimeError("titlehub: no titles list")
    return payload

def all_titles(broker, xuid):
    """Every titlehistory entry, all pages. Played titles only (Title Hub
    excludes owned-but-never-launched; privacy-hidden history = empty/refused)."""
    base = (f"https://titlehub.xboxlive.com/users/xuid({xuid})/titles/"
            "titlehistory/decoration/scid,image,detail")
    titles, seen, token = [], set(), None
    for page in range(1000):
        q = {'maxItems': 100}
        if token: q['continuationToken'] = token
        payload = ask(broker, base + '?' + urlencode(q))
        titles.extend(payload['titles'])
        print("TITLEHISTORY_PAGE", page + 1, "batch", len(payload['titles']),
              "total", len(titles), flush=True)
        token = (payload.get('pagingInfo') or {}).get('continuationToken') \
            or payload.get('continuationToken')
        if not token: break
        if token in seen: raise RuntimeError("repeated continuation token")
        seen.add(token)
    return titles

def field(raw, *keys):
    for k in keys:
        if raw.get(k) not in (None, ''): return str(raw[k])
    return ''

def is_wwe(raw):
    name = field(raw, 'name').lower()
    blob = json.dumps(raw, default=str).lower()
    return (('wwe' in name and '2k26' in name)
            or WWE_PRODUCT_ID.lower() in blob)

def catalog_ids():
    """Unauthenticated displaycatalog lookup for WWE ids Title Hub may omit.
    Returns dict with any of title_id/pfn/package_identity/publisher_cert.
    SCID is probable only: 00000000-...-0000<hex titleId> (MS Learn pattern,
    same form GTA VI uses); confirm against titlehistory scid when present."""
    url = ("https://displaycatalog.mp.microsoft.com/v7.0/products?bigIds="
           + WWE_PRODUCT_ID + "&market=US&languages=en-US,neutral")
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            data = json.loads(r.read())
    except Exception as e:
        print("CATALOG_FAILED", type(e).__name__, str(e)[:160], flush=True)
        return {}
    found = {}
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                lk = k.lower()
                if lk == 'xboxtitleid' and v: found.setdefault('title_id', str(v))
                elif lk == 'packagefamilyname' and v: found.setdefault('pfn', str(v))
                elif lk == 'packageidentityname' and v: found.setdefault('package_identity', str(v))
                elif lk == 'publishercertificatename' and v: found.setdefault('publisher_cert', str(v))
                walk(v)
        elif isinstance(o, list):
            for v in o: walk(v)
    walk(data)
    print("CATALOG_IDS", json.dumps(found), flush=True)
    return found

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--sg", required=True); a = ap.parse_args()
    sg = Path(a.sg).resolve(); sys.path.insert(0, str(sg))
    from engine.xbox_cloud import native_bridge
    from engine.xbox_cloud.native_bridge import NativeIdentity
    from engine.xbox_cloud.storage import Storage, atoms_of
    from engine.xbox_cloud.transport import Transport
    work = Path.cwd() / "broker-data"; work.mkdir(exist_ok=True)
    out = Path.cwd() / "wwe-sealed-backup-fresh"; out.mkdir(exist_ok=True)
    scripts = sg / "engine" / "xbox_cloud" / "windows"
    broker = None
    for attempt in range(1, 10):
        try:
            broker = native_bridge.start(None, data_dir=work, scripts_dir=scripts,
                log=lambda m: print("BROKER_LOG", str(m)[:200], flush=True))
            if broker.state.get("xuid"): break
            broker.close(); broker = None
        except Exception as e:
            print("BROKER_INIT_RETRY", attempt, type(e).__name__, str(e)[:200], flush=True)
            broker = None
        time.sleep(20)
    if broker is None:
        print("FAIL broker sign-in did not register", flush=True); return 2
    print("BROKER_SIGNED_IN True", flush=True)
    try:
        xuid = broker.state['xuid']  # never printed
        titles = all_titles(broker, xuid)
        print("ALL_TITLES_FOUND", len(titles), flush=True)
        for raw in titles:
            hist = raw.get('titleHistory') or {}
            print("TITLE", json.dumps({
                'name': field(raw, 'name'), 'titleId': field(raw, 'titleId', 'title_id'),
                'scid': field(raw, 'scid', 'serviceConfigId'),
                'pfn': field(raw, 'pfn', 'packageFamilyName'),
                'devices': raw.get('devices'), 'type': field(raw, 'type', 'titleType'),
                'lastTimePlayed': hist.get('lastTimePlayed')}), flush=True)
        matches = [t for t in titles if is_wwe(t)]
        print("WWE_MATCHES", len(matches), flush=True)
        if not matches:
            cat = catalog_ids()
            print("WWE_NOT_IN_TITLE_HISTORY titles_read", len(titles),
                  "catalog_title_id", cat.get('title_id', ''),
                  "- played-history only: never-launched on this account, "
                  "privacy-hidden history, or different account. "
                  "NO fallback title touched.", flush=True)
            return 2
        raw = matches[0]
        target = {'name': field(raw, 'name') or 'WWE 2K26',
                  'title_id': field(raw, 'titleId', 'title_id'),
                  'scid': field(raw, 'scid', 'serviceConfigId'),
                  'pfn': field(raw, 'pfn', 'packageFamilyName'),
                  'xuid': xuid, 'raw_titlehub_entry': raw}
        if not (target['title_id'] and target['scid'] and target['pfn']):
            cat = catalog_ids()
            target['title_id'] = target['title_id'] or cat.get('title_id', '')
            target['pfn'] = target['pfn'] or cat.get('pfn', '')
            if not target['scid'] and target['title_id'].isdigit():
                target['scid'] = ('00000000-0000-0000-0000-0000%08x'
                                  % int(target['title_id']))
                print("SCID_DERIVED_PROBABLE", target['scid'], flush=True)
        print("WWE_TARGET", json.dumps({k: v for k, v in target.items()
              if k not in ('xuid', 'raw_titlehub_entry')}), flush=True)
        if not (target['title_id'].isdigit() and target['scid'] and target['pfn']):
            print("FAIL WWE ids incomplete, storage not attempted", flush=True)
            return 2
        # Storage stage: needs patched broker (upstream GTA-only allowlist +
        # require_gta6 refuse WWE). Fail plain, never substitute GTA.
        broker.close()
        try:
            broker = native_bridge.start(target, data_dir=work, scripts_dir=scripts,
                log=lambda m: print("BROKER_LOG", str(m)[:200], flush=True))
        except Exception as e:
            print("FAIL WWE_BROKER_REFUSED", type(e).__name__, str(e)[:240],
                  "- apply patch_broker_for_wwe.py to sg clone", flush=True)
            return 2
        storage = Storage(Transport(broker), NativeIdentity(broker), target,
                          lock_file=work / "locks.json")
        containers, _ = storage.list_containers()
        print("CONTAINERS", len(containers), flush=True)
        rows = []
        for cont in containers:
            name = cont.get("fileName")
            print("CONTAINER", name, "size", cont.get("size"), flush=True)
            try:
                manifest, _ = storage.manifest(name)
            except Exception as e:
                print("MANIFEST_FAILED", name, type(e).__name__, str(e)[:200], flush=True)
                continue
            for atom in atoms_of(manifest):
                aname, aid = atom.get("name"), atom.get("atom")
                print("ATOM", name, aname, atom.get("size"), flush=True)
                try:
                    raw_bytes = storage.download(aid)
                except Exception as e:
                    print("DOWNLOAD_FAILED", aname, type(e).__name__, str(e)[:200], flush=True)
                    continue
                digest = sha(raw_bytes)
                counts = {m.decode(): raw_bytes.count(m) for m in MARKERS}
                print("ATOM_DATA", aname, len(raw_bytes), digest, "magic",
                      raw_bytes[:16].hex(), "markers", counts, flush=True)
                fn = f"{name}__{aname}".replace("/", "_").replace(",", "_").replace(" ", "_")
                (out / fn).write_bytes(raw_bytes)
                rows.append({"container": name, "atom": aname, "bytes": len(raw_bytes),
                             "sha256": digest, "magic_hex": raw_bytes[:16].hex(),
                             "markers": counts})
        (out / "MANIFEST.json").write_text(json.dumps(rows, indent=2))
        print("SEALED_BACKUP_ROWS", len(rows), flush=True)
        old={"lastTimePlayed":"2026-12-14T13:07:15.6164656Z","container_size":363049935,"atoms":95}
        print("NEWEST_COMPARE",json.dumps({"old":old,"new_lastTimePlayed":(raw.get("titleHistory") or {}).get("lastTimePlayed"),"new_rows":len(rows),"new_total_bytes":sum(r["bytes"] for r in rows)}),flush=True)
        print("READONLY_DONE WWE_2K26_FRESH", flush=True)
        return 0
    finally:
        try: broker.close()
        except Exception: pass

def selftest():
    assert is_wwe({"name":"WWE 2K26 Standard Edition"})
    print("SELFTEST PASS fresh-pull compare"); return 0
if __name__ == "__main__":
    import sys as _s
    if "--selftest" in _s.argv: _s.exit(selftest())
    try: sys.exit(main())
    except Exception as e:
        print("READONLY_FAILED", type(e).__name__, str(e)[:300], flush=True); sys.exit(1)
