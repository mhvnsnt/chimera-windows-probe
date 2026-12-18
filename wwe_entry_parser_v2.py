#!/usr/bin/env python3
"""WWE 2K26 contents index entry parser v2 - EVIDENCE ONLY, no writes
to any save. Stride is a 96-byte multiple; A/B diffs cluster in
header + entries. 723480 = 24 + 7536*96 exactly, so primary model:
24B header + 96B entries (also scored: 192/288/384 multiples and
header=24+96k / 24B footer, so data confirms or refutes 96).
Parses fields, GUID columns, u32/u64 classification, maps entries
to blobs by size/offset/hash, ranks profile/unlock candidates by
type enum / small size / recent timestamp / A-B mutation.
GUIDs and hash fields are SHA-256-truncated in output; raw save
bytes, identifiers and secrets are never printed.
Usage: wwe_entry_parser_v2.py <sealed-dir> [--json out.json]
       wwe_entry_parser_v2.py --selftest"""
import argparse, collections, datetime, hashlib, json, math, struct, sys, tempfile
from pathlib import Path

STRIDE = 96
def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def h16(b): return hashlib.sha256(b).hexdigest()[:16]
def rows_of(data, stride, base):
    return [data[o:o+stride] for o in range(base, len(data)-stride+1, stride)]
def guid_ok(g):
    return len(g) == 16 and (g[6] >> 4) in (1,2,3,4,5) and (g[8] >> 6) == 2
def iso(ts):
    try: return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()
    except Exception: return None

def guid_columns(rows, stride):
    out = []
    for c in range(stride-15):
        gs = [r[c:c+16] for r in rows]
        pct = round(100*sum(map(guid_ok, gs))/max(1, len(gs)), 1)
        uniq = len(set(gs))
        if pct > 40 or uniq > 0.9*len(gs):
            out.append({"col": c, "guid_pct": pct, "unique": uniq,
                        "repeated": len(gs)-uniq,
                        "sample_hashes": [h16(g) for g in gs[:5]]})
    return out

def classify_u32(vals, blob_sizes, total):
    nz = [v for v in vals if v]; n = len(vals)
    if not nz: return {"class": "zero", "distinct": 1, "nonzero_pct": 0.0}
    ts = sum(1 for v in vals if 1577836800 < v < 1798761600)   # 2020-2027
    return {
        "nonzero_pct": round(100*len(nz)/n, 1), "distinct": len(set(vals)),
        "min": min(nz), "max": max(nz),
        "blob_size_hits": sum(1 for v in vals if v in blob_sizes),
        "timestamp_hits": ts,
        "small_enum_pct": round(100*sum(1 for v in vals if v < 256)/n, 1),
        "bool_pct": round(100*sum(1 for v in vals if v in (0,1))/n, 1),
        "offset_like_pct": round(100*sum(1 for v in vals if v < total)/n, 1),
        "class": ("timestamp" if ts > 0.5*n else
                  "blob_size" if sum(1 for v in vals if v in blob_sizes) > 0.2*n else
                  "bool" if all(v in (0,1) for v in vals) else
                  "small_enum" if sum(1 for v in vals if v < 256) > 0.9*n else
                  "offset_or_size" if sum(1 for v in vals if v < total) > 0.9*n else
                  "hash_or_id"),
        "top": collections.Counter(vals).most_common(5)}

def classify_u64(vals, blob_sizes, total):
    nz = [v for v in vals if v]; n = len(vals)
    if not nz: return {"class": "zero", "distinct": 1, "nonzero_pct": 0.0}
    ts_s  = sum(1 for v in vals if 1577836800 < v < 1798761600)
    ts_ms = sum(1 for v in vals if 1577836800000 < v < 1798761600000)
    # Windows FILETIME (100ns since 1601) for 2020-2027
    ts_ft = sum(1 for v in vals if 132223104000000000 < v < 134312928000000000)
    hi_zero = sum(1 for v in vals if v < 2**32)
    return {
        "nonzero_pct": round(100*len(nz)/n, 1), "distinct": len(set(vals)),
        "min": min(nz), "max": max(nz), "hi32_zero_pct": round(100*hi_zero/n, 1),
        "blob_size_hits": sum(1 for v in vals if v in blob_sizes),
        "ts_sec_hits": ts_s, "ts_ms_hits": ts_ms, "ts_filetime_hits": ts_ft,
        "offset_like_pct": round(100*sum(1 for v in vals if v < total)/n, 1),
        "monotonic_pct": round(100*sum(1 for a,b in zip(vals, vals[1:]) if b >= a)
                               / max(1, n-1), 1),
        "class": ("timestamp_ms" if ts_ms > 0.5*n else
                  "timestamp_filetime" if ts_ft > 0.5*n else
                  "timestamp_sec" if ts_s > 0.5*n else
                  "u32_in_u64" if hi_zero > 0.95*n else
                  "offset_or_size" if sum(1 for v in vals if v < total) > 0.9*n else
                  "hash_or_id"),
        "top": collections.Counter(vals).most_common(5)}

def field_map(rows, stride, blob_sizes, total):
    u32, u64 = [], []
    for c in range(0, stride-3, 4):
        vals = [struct.unpack_from("<I", r, c)[0] for r in rows]
        d = classify_u32(vals, blob_sizes, total); d["col"] = c; u32.append(d)
    for c in range(0, stride-7, 8):
        vals = [struct.unpack_from("<Q", r, c)[0] for r in rows]
        d = classify_u64(vals, blob_sizes, total); d["col"] = c; u64.append(d)
    zero_cols, hi_ent_cols = [], []
    for c in range(stride):
        col = bytes(r[c] for r in rows)
        if col.count(0) > 0.9*len(col): zero_cols.append(c)
        if ent(col) > 6.5: hi_ent_cols.append(c)
    return {"u32": u32, "u64": u64, "zero_cols": zero_cols,
            "high_entropy_cols": hi_ent_cols}

def blob_mapping(rows, stride, blobs):
    """blobs: name -> bytes. Match size cols, offset+size pairs that
    fit inside some blob, and hash cols (md5/sha1/sha256/truncated)."""
    sizes = {len(b) for b in blobs.values()}
    total = sum(sizes)
    digests = {}
    for name, b in blobs.items():
        for algo, fn in (("md5", hashlib.md5), ("sha1", hashlib.sha1),
                         ("sha256", hashlib.sha256)):
            digests.setdefault(algo, {})[fn(b).digest()] = name
    hash_cols = []
    for width, algo in ((16, "md5"), (20, "sha1"), (32, "sha256")):
        for c in range(stride-width+1):
            hits = [digests[algo].get(r[c:c+width]) for r in rows]
            hit = [x for x in hits if x]
            if hit:
                hash_cols.append({"col": c, "width": width, "algo": algo,
                                  "hits": len(hit),
                                  "blobs": collections.Counter(hit).most_common(10)})
    size_cols, pair_cols = [], []
    u32vals = {c: [struct.unpack_from("<I", r, c)[0] for r in rows]
               for c in range(0, stride-3, 4)}
    u64vals = {c: [struct.unpack_from("<Q", r, c)[0] for r in rows]
               for c in range(0, stride-7, 8)}
    for c, vals in {**u32vals}.items():
        hits = sum(1 for v in vals if v in sizes)
        if hits: size_cols.append({"col": c, "width": 4, "exact_blob_size_hits": hits})
    for c, vals in u64vals.items():
        hits = sum(1 for v in vals if v in sizes)
        if hits: size_cols.append({"col": c, "width": 8, "exact_blob_size_hits": hits})
    max_blob = max(sizes) if sizes else 0
    for oc, offs in list(u32vals.items()) + list(u64vals.items()):
        for sc, szs in u32vals.items():
            if sc == oc: continue
            fit = sum(1 for o, s in zip(offs, szs)
                      if 0 < s <= max_blob and o + s <= max_blob)
            if fit > 0.5*len(rows):
                pair_cols.append({"offset_col": oc, "size_col": sc,
                                  "fit_inside_largest_blob": fit})
    return {"blob_count": len(blobs), "blob_sizes": sorted(sizes),
            "total_blob_bytes": total, "hash_cols": hash_cols,
            "size_cols": size_cols, "offset_size_pairs": pair_cols[:20]}

def ab_diff(a, b, base, stride):
    if len(a) != len(b):
        return {"same_length": False, "len_a": len(a), "len_b": len(b)}
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    clusters = []
    for i in diffs:
        if clusters and i - clusters[-1][-1] <= 16: clusters[-1].append(i)
        else: clusters.append([i])
    def locate(off):
        if off < base: return {"region": "header", "col": off}
        rel = off - base
        return {"region": "entry", "entry": rel // stride, "col": rel % stride}
    cl = [{"start": c[0], "end": c[-1], "bytes": len(c),
           "start_loc": locate(c[0]), "end_loc": locate(c[-1])}
          for c in clusters]
    mutated = sorted({(d-base)//stride for d in diffs if d >= base})
    header_cols = sorted({d for d in diffs if d < base})
    per_entry = {}
    for e in mutated:
        cols = sorted({(d-base) % stride for d in diffs
                       if d >= base and (d-base)//stride == e})
        per_entry[str(e)] = {"mutated_cols": cols,
                             "col_ranges": _ranges(cols)}
    return {"same_length": True, "diff_bytes": len(diffs),
            "clusters": cl, "header_mutated_cols": header_cols,
            "mutated_entries": mutated, "per_entry": per_entry}
def _ranges(cols):
    out = []
    for c in cols:
        if out and c == out[-1][1]+1: out[-1][1] = c
        else: out.append([c, c])
    return out

def score_model(data, stride, base, blob_sizes, total):
    rows = rows_of(data, stride, base)
    if len(rows) < 50: return None
    g = guid_columns(rows, stride)
    best_guid = max([x["guid_pct"] for x in g], default=0)
    fm = field_map(rows, stride, blob_sizes, total)
    sane = sum(1 for f in fm["u32"]
               if f["class"] in ("timestamp","small_enum","bool","blob_size"))
    return {"stride": stride, "base": base, "entries": len(rows),
            "remainder": (len(data)-base) % stride,
            "best_guid_pct": best_guid, "guid_cols": g,
            "zero_cols": fm["zero_cols"], "sane_u32_fields": sane,
            "score": round(best_guid + 5*sane + len(fm["zero_cols"]), 1)}

def candidates(rows, fm, mapping, mutated, guid_cols):
    """Rank profile/unlock candidates. Reasons, never raw GUIDs."""
    size_col = None
    if mapping["size_cols"]:
        size_col = max(mapping["size_cols"],
                       key=lambda x: x["exact_blob_size_hits"])["col"]
    ts_cols = [f["col"] for f in fm["u32"] if f["class"] == "timestamp"]
    type_cols = [f for f in fm["u32"] if f["class"] == "small_enum"
                 and 2 <= f["distinct"] <= 64]
    type_freq = {}
    for f in type_cols:
        vals = [struct.unpack_from("<I", r, f["col"])[0] for r in rows]
        type_freq[f["col"]] = collections.Counter(vals)
    sizes = ([struct.unpack_from("<I", r, size_col)[0] for r in rows]
             if size_col is not None else [None]*len(rows))
    nz_sizes = sorted(s for s in sizes if s)
    small_cut = nz_sizes[len(nz_sizes)//10] if nz_sizes else 0
    ts_max = {}
    for c in ts_cols:
        ts_max[c] = max(struct.unpack_from("<I", r, c)[0] for r in rows)
    out = []
    for i, r in enumerate(rows):
        score, reasons = 0, []
        if i in mutated: score += 40; reasons.append("a_b_mutated")
        if sizes[i] and sizes[i] <= max(small_cut, 65536):
            score += 15; reasons.append(f"small_size={sizes[i]}")
        for c in ts_cols:
            v = struct.unpack_from("<I", r, c)[0]
            if ts_max[c] - v < 7*86400:
                score += 15; reasons.append(f"recent_ts_col{c}={iso(v)}")
        types = {}
        for f in type_cols:
            v = struct.unpack_from("<I", r, f["col"])[0]
            types[f["col"]] = v
            if type_freq[f["col"]][v] <= max(5, len(rows)//100):
                score += 10; reasons.append(f"rare_type_col{f['col']}={v}"
                                            f"(n={type_freq[f['col']][v]})")
        if score >= 25:
            g = (h16(r[guid_cols[0]["col"]:guid_cols[0]["col"]+16])
                 if guid_cols else None)
            out.append({"entry": i, "score": score, "reasons": reasons,
                        "size": sizes[i], "types": types, "guid_hash": g})
    return {"size_col": size_col, "timestamp_cols": ts_cols,
            "type_cols": [{"col": f["col"], "distinct": f["distinct"],
                           "top": f["top"]} for f in type_cols],
            "ranked": sorted(out, key=lambda x: -x["score"])[:50]}

def analyze(root):
    paths = sorted(p for p in Path(root).rglob("*") if p.is_file())
    blobs = {p.name: p.read_bytes() for p in paths if "blob_" in p.name}
    contents = {p.name: p.read_bytes() for p in paths
                if "contents_file" in p.name}
    if not contents: raise SystemExit("no contents_file* found")
    name, data = sorted(contents.items())[0]
    blob_sizes = {len(b) for b in blobs.values()}
    total = sum(blob_sizes) or len(data)
    # model hypotheses: 96B multiples x header 24+96k (and base 0)
    models = []
    for stride in (96, 192, 288, 384):
        for base in [0] + [24+96*k for k in range(4)]:
            m = score_model(data, stride, base, blob_sizes, total)
            if m: models.append(m)
    models.sort(key=lambda m: -m["score"])
    # primary = 96B at smallest base with exact fit (24 for 723480)
    primary = next((m for m in models if m["stride"] == 96
                    and m["remainder"] == 0), models[0])
    rows = rows_of(data, primary["stride"], primary["base"])
    fm = field_map(rows, primary["stride"], blob_sizes, total)
    mapping = blob_mapping(rows, primary["stride"], blobs)
    report = {"contents_file": name, "bytes": len(data),
              "entropy": round(ent(data), 3),
              "math": f"{len(data)} = {primary['base']} + "
                      f"{primary['entries']}*{primary['stride']} + "
                      f"{primary['remainder']}",
              "models_scored": models, "primary_model": primary,
              "header_u32": [struct.unpack_from("<I", data, c)[0]
                             for c in range(0, min(primary["base"], 64)-3, 4)],
              "header_u64": [struct.unpack_from("<Q", data, c)[0]
                             for c in range(0, min(primary["base"], 64)-7, 8)],
              "field_map": fm, "blob_mapping": mapping}
    mutated = set()
    if len(contents) >= 2:
        a, b = [contents[k] for k in sorted(contents)[:2]]
        report["a_b"] = ab_diff(a, b, primary["base"], primary["stride"])
        mutated = set(report["a_b"].get("mutated_entries", []))
    report["candidates"] = candidates(rows, fm, mapping, mutated,
                                      primary["guid_cols"])
    return report

def selftest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); blobs = {}
        for i in range(6):
            b = bytes([i+1]) * (1000*(i+1)); blobs[f"blob_{i}.bin"] = b
            (root/f"blob_{i}.bin").write_bytes(b)
        def entry(i, ts, size, blob):
            e = bytearray(96)
            g = bytearray(hashlib.sha256(f"g{i}".encode()).digest()[:16])
            g[6] = (g[6] & 0x0F) | 0x40; g[8] = (g[8] & 0x3F) | 0x80
            e[0:16] = g
            struct.pack_into("<I", e, 16, 7 if i == 3 else 1)      # type
            struct.pack_into("<I", e, 20, size)                    # size
            struct.pack_into("<Q", e, 24, i*1000)                  # offset
            struct.pack_into("<I", e, 32, ts)                      # timestamp
            e[40:72] = hashlib.sha256(blob).digest()               # hash
            return bytes(e)
        ts = 1766000000
        ents = [entry(i, ts-86400*30, len(blobs[f"blob_{i%6}.bin"]),
                      blobs[f"blob_{i%6}.bin"]) for i in range(200)]
        # profile-like: entry 3 rare type, small, recent
        ents[3] = entry(3, ts, 1000, blobs["blob_0.bin"])
        header = struct.pack("<6I", 200, 96, 1, 0, ts, 0)
        a = header + b"".join(ents)
        b_ents = list(ents); b_ents[3] = entry(3, ts+3600, 1000, blobs["blob_0.bin"])
        b = struct.pack("<6I", 200, 96, 1, 0, ts+3600, 0) + b"".join(b_ents)
        (root/"contents_file_a.bin").write_bytes(a)
        (root/"contents_file_b.bin").write_bytes(b)
        r = analyze(root)
        assert r["primary_model"]["stride"] == 96, r["primary_model"]
        assert r["primary_model"]["base"] == 24, r["primary_model"]
        assert r["primary_model"]["entries"] == 200
        assert any(g["col"] == 0 and g["guid_pct"] == 100.0
                   for g in r["primary_model"]["guid_cols"]), r["primary_model"]
        assert any(h["col"] == 40 and h["algo"] == "sha256" and h["hits"] == 200
                   for h in r["blob_mapping"]["hash_cols"]), r["blob_mapping"]
        assert r["candidates"]["size_col"] == 20, r["candidates"]
        assert 32 in r["candidates"]["timestamp_cols"], r["candidates"]
        assert r["a_b"]["mutated_entries"] == [3], r["a_b"]
        assert r["a_b"]["header_mutated_cols"], r["a_b"]
        top = r["candidates"]["ranked"][0]
        assert top["entry"] == 3 and "a_b_mutated" in top["reasons"], top
        print("SELFTEST PASS primary", r["math"], "guid_col0 100%",
              "sha256_col40 hits200 size_col20 ts_col32",
              "mutated=[3] top_candidate=entry3 score", top["score"])
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    r = analyze(a.dir)
    print("CONTENTS", r["contents_file"], r["math"], "ent", r["entropy"])
    for m in r["models_scored"][:6]:
        print(" MODEL stride", m["stride"], "base", m["base"], "entries",
              m["entries"], "rem", m["remainder"], "guid%",
              m["best_guid_pct"], "score", m["score"], flush=True)
    print("GUID_COLS", json.dumps(r["primary_model"]["guid_cols"])[:800])
    print("U32", json.dumps([{k: f[k] for k in ("col","class","distinct")}
                             for f in r["field_map"]["u32"]])[:1200])
    print("U64", json.dumps([{k: f[k] for k in ("col","class","distinct")}
                             for f in r["field_map"]["u64"]])[:800])
    print("BLOB_MAP", json.dumps(r["blob_mapping"])[:1200])
    if "a_b" in r: print("A_B", json.dumps(r["a_b"])[:1500])
    print("CANDIDATES", json.dumps(r["candidates"])[:2000])
    if a.json: Path(a.json).write_text(json.dumps(r, default=str, indent=1))
    print("DONE evidence only, no writes to save")
    return 0

if __name__ == "__main__":
    sys.exit(main())
