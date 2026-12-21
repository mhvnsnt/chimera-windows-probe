#!/usr/bin/env python3
"""READ-ONLY: list every car in the most recent GTA VI save.

Boss order 2026-12-21: which car to sell/replace for a story car, storage
garages full. Downloads every SARC slot through the signed-in Save Garage
broker (same route as windows_v9.py), picks the newest by header time,
decodes, prints garage.read() vehicles/spots/properties as compact JSON.
No lock, no edit, no upload. No etag/xuid/email/password/key values printed.
"""
import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sg", required=True)
    a = ap.parse_args()
    sg = Path(a.sg).resolve()
    sys.path.insert(0, str(sg))
    sys.path.insert(0, str(sg / "engine"))

    from engine.xbox_cloud import native_bridge, discovery
    from engine.xbox_cloud.native_bridge import NativeIdentity
    from engine.xbox_cloud.storage import Storage, atoms_of
    from engine.xbox_cloud.transport import Transport
    import garage
    import xboxsave

    work = Path.cwd() / "broker-data"
    work.mkdir(exist_ok=True)
    scripts = sg / "engine" / "xbox_cloud" / "windows"
    broker = native_bridge.start(
        None, data_dir=work, scripts_dir=scripts,
        log=lambda m: print("BROKER_LOG", str(m)[:200], flush=True))
    print("BROKER_SIGNED_IN", bool(broker.state.get("xuid")), flush=True)
    if not broker.state.get("xuid"):
        print("ABORT_BROKER_NOT_SIGNED_IN"); broker.close(); return 2
    try:
        games = discovery.discover(broker, {})
        target = games[0]["target"]
        broker.close()
        broker = native_bridge.start(
            target, data_dir=work, scripts_dir=scripts,
            log=lambda m: print("BROKER_LOG", str(m)[:200], flush=True))
        print("BROKER_SIGNED_IN", bool(broker.state.get("xuid")), flush=True)
        if not broker.state.get("xuid"):
            print("ABORT_BROKER_NOT_SIGNED_IN"); return 2
        storage = Storage(Transport(broker), NativeIdentity(broker), target,
                          lock_file=work / "locks.json")
        containers, _ = storage.list_containers()
        saves = []
        for c in containers:
            name = c.get("fileName") or ""
            if not name.startswith("SARC"):
                continue
            try:
                manifest, _resp = storage.manifest(name)
                atoms = {x["name"]: x["atom"] for x in atoms_of(manifest)}
                if "Save Game Data" not in atoms:
                    continue
                data = storage.download(atoms["Save Game Data"])
                h = xboxsave.parse_header(data)
            except Exception as e:
                print("SLOT_SKIP", name, type(e).__name__, flush=True)
                continue
            print("SLOT", h.slot, "time", h.time, "percent", h.percent,
                  "autosave", h.autosave, "title", h.title, flush=True)
            saves.append((h.time, h, data))
        if not saves:
            print("ABORT_NO_SAVES"); return 2
        saves.sort(key=lambda x: x[0])
        _t, h, data = saves[-1]
        print("MOST_RECENT", h.slot, "time", h.time, "percent", h.percent,
              "autosave", h.autosave, "title", h.title, flush=True)
        print("SEALED_SHA256", sha(data), len(data), flush=True)

        req = urllib.request.Request(xboxsave.KEYS_SOURCE_URL,
                                     headers={"User-Agent": "save-garage-list"})
        with urllib.request.urlopen(req, timeout=60) as r:
            key_file = r.read(xboxsave.MAX_KEY_FILE + 1)
        if sha(key_file) != xboxsave.KEYS_SOURCE_SHA256:
            print("ABORT_KEYS_FILE_MISMATCH"); return 2
        keys = xboxsave.parse_keys(key_file)
        jsav, _h = xboxsave.decode(data, keys)
        if isinstance(jsav, str):
            jsav = jsav.encode()

        out = garage.read(jsav)
        print("GARAGE_PROBLEM", out.get("problem"), flush=True)
        vehicles = out.get("vehicles") or []
        print("VEHICLE_COUNT", len(vehicles), flush=True)
        keep = ("label", "where", "storage", "spotId", "spot", "owner",
                "plate", "appName", "tracked", "modded", "tagged",
                "trackerKind", "protection", "repairCost", "perf",
                "condition", "installedParts", "trunkGame", "policeLook")
        for v in vehicles:
            row = {k: v.get(k) for k in keep}
            up = v.get("upgrades") or {}
            row["upgradesInstalled"] = up.get("installed")
            mods = v.get("mods")
            row["mods"] = mods
            print("CAR", json.dumps(row, default=str), flush=True)
        spots = out.get("spots") or []
        print("SPOTS_TOTAL", len(spots), "FREE", out.get("freeSpots"), flush=True)
        for s in spots:
            print("SPOT", json.dumps(
                {k: s.get(k) for k in ("id", "label", "garage", "ambient",
                                       "index", "free", "experimental",
                                       "notInGame")}, default=str), flush=True)
        for p in out.get("properties") or []:
            if p.get("owned"):
                print("PROPERTY_OWNED", json.dumps(
                    {k: p.get(k) for k in ("label", "kind", "garages",
                                           "storyGiven", "inGame")},
                    default=str), flush=True)
        print("GARAGE_LIST_OK", flush=True)
        return 0
    finally:
        try:
            broker.close()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print("GARAGE_LIST_FAILED", type(e).__name__,
              getattr(e, "name", "") or getattr(e, "code", "") or str(e)[:200],
              flush=True)
        import traceback; traceback.print_exc()
        sys.exit(1)
