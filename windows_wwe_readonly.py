#!/usr/bin/env python3
"""Windows runner READ-ONLY: list account games + WWE 2K26 containers/atoms.

No lock, no upload, no edits. Downloads atoms only into ./wwe-sealed-backup/
(runner artifact, private repo) with SHA-256 manifest. Prints names/sizes/
hashes/magic/marker counts only - never xuid, etag, email, or secret values.
Scope: offline selectable roster unlock investigation. No currency, no
MyFACTION inventory/collection edits.
"""
import argparse, hashlib, json, sys, time
from pathlib import Path

MARKERS = [b"MyFACTION", b"Persona", b"King Booker", b"Matt Hardy",
           b"unlock", b"Unlock", b"VC", b"MFP"]

def sha(b): return hashlib.sha256(b).hexdigest()

def safe(o):
    if isinstance(o, dict):
        return {k: safe(v) for k, v in o.items()
                if k.lower() not in ("xuid", "etag", "email", "token", "authorization")}
    if isinstance(o, (list, tuple)):
        return [safe(v) for v in o]
    if isinstance(o, (str, int, float, bool)) or o is None:
        return o
    return type(o).__name__

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--sg", required=True); a = ap.parse_args()
    sg = Path(a.sg).resolve(); sys.path.insert(0, str(sg))
    from engine.xbox_cloud import native_bridge, discovery
    from engine.xbox_cloud.native_bridge import NativeIdentity
    from engine.xbox_cloud.storage import Storage, atoms_of
    from engine.xbox_cloud.transport import Transport
    work = Path.cwd() / "broker-data"; work.mkdir(exist_ok=True)
    out = Path.cwd() / "wwe-sealed-backup"; out.mkdir(exist_ok=True)
    scripts = sg / "engine" / "xbox_cloud" / "windows"
    # 0x89245106 = E_GAMEUSER_NO_DEFAULT_USER: broker init needs the Xbox
    # app sign-in fully registered as default user. Registration can lag
    # the "Let's go" click, so retry init instead of dying on first try.
    broker = None
    for attempt in range(1, 10):
        try:
            broker = native_bridge.start(None, data_dir=work, scripts_dir=scripts,
                                         log=lambda m: print("BROKER_LOG", str(m)[:200], flush=True))
            if broker.state.get("xuid"):
                break
            print("BROKER_NO_XUID attempt", attempt, flush=True)
            broker.close(); broker = None
        except Exception as e:
            print("BROKER_INIT_RETRY", attempt, type(e).__name__, str(e)[:200], flush=True)
            broker = None
        time.sleep(20)
    if broker is None:
        raise RuntimeError("broker init: no default user after retries (sign-in did not register)")
    print("BROKER_SIGNED_IN", bool(broker.state.get("xuid")), flush=True)
    manifest_rows = []
    try:
        games = discovery.discover(broker, {})
        print("GAMES_FOUND", len(games), flush=True)
        for g in games:
            print("GAME", json.dumps(safe(g), default=str)[:800], flush=True)
        # WWE target: match by name/title hints; fall back to listing all.
        def is_wwe(g):
            s = json.dumps(safe(g), default=str).lower()
            return "wwe" in s or "2k26" in s or "9nhglr8c8nmw" in s
        targets = [g for g in games if is_wwe(g)] or games
        print("TARGETS", len(targets), "wwe_match", any(is_wwe(g) for g in games), flush=True)
        for g in targets:
            target = g["target"] if isinstance(g, dict) and "target" in g else g
            broker.close()
            broker = native_bridge.start(target, data_dir=work, scripts_dir=scripts,
                                         log=lambda m: print("BROKER_LOG", str(m)[:200], flush=True))
            identity = NativeIdentity(broker)
            storage = Storage(Transport(broker), identity, target, lock_file=work / "locks.json")
            containers, _ = storage.list_containers()
            print("CONTAINERS", len(containers), flush=True)
            for cont in containers:
                name = cont.get("fileName")
                print("CONTAINER", name, "size", cont.get("size"), flush=True)
                try:
                    manifest, _resp = storage.manifest(name)
                except Exception as e:
                    print("MANIFEST_FAILED", name, type(e).__name__, str(e)[:200], flush=True)
                    continue
                for atom in atoms_of(manifest):
                    aname = atom.get("name"); aid = atom.get("atom")
                    print("ATOM", name, aname, atom.get("size"), flush=True)
                    try:
                        raw = storage.download(aid)
                    except Exception as e:
                        print("DOWNLOAD_FAILED", aname, type(e).__name__, str(e)[:200], flush=True)
                        continue
                    digest = sha(raw)
                    counts = {m.decode(): raw.count(m) for m in MARKERS}
                    print("ATOM_DATA", aname, len(raw), digest,
                          "magic", raw[:16].hex(), "markers", counts, flush=True)
                    fn = f"{name}__{aname}".replace("/", "_").replace(",", "_").replace(" ", "_")
                    (out / fn).write_bytes(raw)
                    manifest_rows.append({"container": name, "atom": aname,
                                          "bytes": len(raw), "sha256": digest,
                                          "magic_hex": raw[:16].hex(), "markers": counts})
        (out / "MANIFEST.json").write_text(json.dumps(manifest_rows, indent=2))
        print("SEALED_BACKUP_ROWS", len(manifest_rows), flush=True)
        print("READONLY_DONE", flush=True)
        return 0
    finally:
        try: broker.close()
        except Exception: pass

if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        print("READONLY_FAILED", type(e).__name__, str(e)[:300], flush=True); sys.exit(1)
