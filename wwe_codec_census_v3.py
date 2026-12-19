#!/usr/bin/env python3
"""WWE 2K26 codec census v3 - EVIDENCE ONLY, no save writes.

Discrepancy to resolve: codec-id-v2 = all zero hits, focus55 out0,
12341 no_deflate 2196, AES weak. Earlier chunk-header run:
entry55 raw-deflate@skip16 (and @20) out12162 MATT HARDY.
Hypotheses tested explicitly, per chunk, both contents copies:
 H1 contents A vs B entry55 row/span/chunk differ (span size is
    next-offset-diff, so neighbour rows change chunk length even
    when entry55 row itself is unmutated; blob89-style stale A).
 H2 skip start: stream may start at 16 (pre8) / 24 (SBOS) / 28
    (SBOS+4) / 32, not where v2 assumed for focus (only skip16).
 H3 validation strictness: v2 census required eof or consumed>80%
    and discarded ALL output on exception; oneshot zlib.decompress
    (earlier script) vs decompressobj vs incremental salvage can
    disagree on trailing/padded/truncated streams.
 H4 chunk length source: next-diff vs col64 vs 16+hdr+8 payload.
SBOS semantics: census SBOS+4 (observed =1, version-like, NOT type;
type is entry col52), +8/+12/+16 field distributions + relations.
Usage: wwe_codec_census_v3.py <sealed-dir> [--json out] [--entry 55]
       wwe_codec_census_v3.py --selftest"""
import argparse, collections, hashlib, json, math, re, statistics
import struct, sys, tempfile, zlib
from pathlib import Path
BASE, STRIDE = 24, 96
SKIPS = (0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 64)
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY",
           b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER", b"SBOS"]
def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def u32(r, c): return struct.unpack_from("<I", r, c)[0] if c+4 <= len(r) else 0
def pct(a, b): return round(100*a/b, 2) if b else 0.0
def sha(b): return hashlib.sha256(b).hexdigest()[:16]
def load(root):
    blobs, contents, dup = {}, {}, []
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file()):
        m = re.search(r"blob_(\d+)", p.name)
        if m:
            k = int(m.group(1))
            if k in blobs: dup.append(p.name)
            blobs[k] = p.read_bytes()
        if "contents_file" in p.name:
            if p.name in contents: dup.append(p.name)
            contents[p.name] = p.read_bytes()
    if not contents or not blobs: raise SystemExit("need sealed dir")
    return blobs, contents, dup
def pick_ab(contents):
    names = sorted(contents)
    a = next((n for n in names if "_a" in n.lower()), names[0])
    b = next((n for n in names if "_b" in n.lower()), names[-1])
    return a, b, names
def rows_of(d):
    return [d[o:o+STRIDE] for o in range(BASE, len(d)-STRIDE+1, STRIDE)]
def spans(rows, blobs):
    g = collections.defaultdict(list)
    for i, r in enumerate(rows): g[u32(r, 84)].append((u32(r, 88), i))
    out = {}
    for blob, items in g.items():
        s = sorted(items)
        for j, (off, i) in enumerate(s):
            nxt = s[j+1][0] if j+1 < len(s) else len(blobs.get(blob, b""))
            out[i] = (blob, off, max(0, nxt-off))
    return out
def chunk(blobs, sp):
    b, o, s = sp
    return blobs.get(b, b"")[o:o+s] if o >= 0 else b""
def markers_of(data):
    up = data.upper()
    return {m.decode(): up.count(m) for m in MARKERS if up.count(m)}
def tier(out, eof, cons, src):
    if not out or len(out) < 64: return "none"
    if eof and cons > 0.8*src: return "strict"
    if markers_of(out) or (len(out) > src*1.02 and ent(out) < 7.2):
        return "partial"
    return "weak"
def trial(data, skip, wbits, method):
    seg = data[skip:]
    if len(seg) < 8: return None
    out, eof, cons, err = b"", False, 0, None
    try:
        if method == "oneshot":      # exact earlier-script method
            out = zlib.decompress(seg, wbits); eof, cons = True, len(seg)
        elif method == "obj":        # exact codec-v2 method
            d = zlib.decompressobj(wbits)
            out = d.decompress(seg, 64 << 20)
            eof, cons = d.eof, len(seg)-len(d.unused_data)
        else:                        # salvage: keep output pre-error
            d = zlib.decompressobj(wbits)
            for i in range(0, len(seg), 64):
                out += d.decompress(seg[i:i+64])
                if d.eof: break
            eof = d.eof
            cons = len(seg)-len(d.unused_data)
    except Exception as e:
        err = f"{type(e).__name__}:{e}"[:90]
        if method != "salvage": out = b""
    if not out and not err: return None
    return {"skip": skip, "wbits": wbits, "method": method,
            "out_len": len(out), "eof": eof, "consumed": cons,
            "consumed_pct": pct(cons, len(seg)), "err": err,
            "markers": markers_of(out), "ent": round(ent(out), 3),
            "tier": tier(out, eof, cons, len(seg)),
            "out_sha": sha(out) if out else None}
def matrix(data):
    res = []
    for skip in SKIPS:
        for wb in (-15, 15, 31):
            for meth in ("oneshot", "obj", "salvage"):
                t = trial(data, skip, wb, meth)
                if t and (t["out_len"] >= 64 or t["markers"]):
                    res.append(t)
    return sorted(res, key=lambda t: -t["out_len"])
def entry_report(i, label, rows, sp, blobs):
    r, s = rows[i], sp[i]; data = chunk(blobs, s)
    variants = {"nextdiff": data}
    blob = blobs.get(s[0], b"")
    if u32(r, 64): variants["col64"] = blob[s[1]:s[1]+u32(r, 64)]
    if len(data) >= 16:
        variants["hdr16+pay"] = blob[s[1]:s[1]+16+u32(data, 8)]
    return {"contents": label, "entry": i, "type": u32(r, 52),
            "ts": u32(r, 4), "slot63": r[63], "col64": u32(r, 64),
            "span": s, "chunk_len": len(data), "chunk_sha": sha(data),
            "head32_hex": data[:32].hex(),
            "sbos_offsets": [m.start() for m in
                             re.finditer(rb"SBOS", data)][:8],
            "plain_markers": markers_of(data),
            "variants": {k: {"len": len(v), "sha": sha(v),
                             "matrix_top": matrix(v)[:6]}
                         for k, v in variants.items()}}
def analyze(root, focus=55, focus_type=12341):
    blobs, contents, dup = load(root)
    an, bn, names = pick_ab(contents)
    rows = {"A": rows_of(contents[an]), "B": rows_of(contents[bn])}
    sp = {k: spans(v, blobs) for k, v in rows.items()}
    rep = {"contents_files": names, "A": an, "B": bn,
           "duplicate_files_overwritten": dup,
           "entries": {k: len(v) for k, v in rows.items()},
           "focus": {k: entry_report(focus, k, rows[k], sp[k], blobs)
                     for k in "AB"}}
    fa, fb = rep["focus"]["A"], rep["focus"]["B"]
    rep["focus_AB_same_row"] = rows["A"][focus] == rows["B"][focus]
    rep["focus_AB_same_chunk"] = fa["chunk_sha"] == fb["chunk_sha"]
    # census: focus type, contents B, tiers + method disagreement
    census = collections.Counter(); disagree = 0; examples = []
    idx = [i for i, r in enumerate(rows["B"])
           if u32(r, 52) == focus_type]
    for i in idx:
        data = chunk(blobs, sp["B"][i])
        if len(data) < 32: census["tiny"] += 1; continue
        best = None
        for skip in SKIPS:
            for wb in (-15, 15, 31):
                ts = {m: trial(data, skip, wb, m)
                      for m in ("oneshot", "obj", "salvage")}
                ok = {m: t for m, t in ts.items()
                      if t and t["tier"] in ("strict", "partial")}
                if ok and len(ok) < 3: disagree += 1
                for m, t in ok.items():
                    key = (t["tier"], skip, wb)
                    if best is None or t["out_len"] > best[1]["out_len"]:
                        best = (key, t, i)
        if best:
            (tr, skip, wb), t, _ = best
            census[f"{tr}@skip{skip}/wb{wb}"] += 1
            if len(examples) < 20:
                examples.append({"entry": i, **t})
        else:
            census["no_deflate_any_tier"] += 1
    rep["census_B"] = {"type": focus_type, "n": len(idx),
                       "counts": dict(census),
                       "method_disagreements": disagree,
                       "examples": examples}
    # SBOS semantics: +4 census global/per-type, +8/+12/+16 fields
    sbos = collections.defaultdict(collections.Counter)
    fields = {c: collections.Counter() for c in (8, 12, 16, 20)}
    pre8 = collections.Counter()
    for i, r in enumerate(rows["B"]):
        data = chunk(blobs, sp["B"][i])
        if len(data) >= 32 and data[24:28] == b"SBOS":
            sbos["global"][u32(data, 28)] += 1
            sbos[str(u32(r, 52))][u32(data, 28)] += 1
            for c in fields: fields[c][u32(data, 24+c)] += 1
            pre8[(u32(data, 16), u32(data, 20))] += 1
    rep["sbos_plus4"] = {k: v.most_common(4) for k, v in sbos.items()}
    rep["sbos_fields_top"] = {f"+{c}": v.most_common(4)
                              for c, v in fields.items()}
    rep["pre8_top"] = [(list(k), v) for k, v in pre8.most_common(6)]
    return rep
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plain = (b"MATT HARDY PROFILE " * 300) + bytes(500)
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = c.compress(plain) + c.flush()
        def mkchunk(payload):
            hdr = struct.pack("<IIII", 1, 0, len(payload)+16, 0)
            return hdr + payload
        # stream at skip32: hdr16 + pre8 + SBOS + u32(1) + deflate
        body = struct.pack("<II", 0, 1) + b"SBOS" + \
            struct.pack("<I", 1) + packed
        good = mkchunk(body)
        bad = mkchunk(struct.pack("<II", 0, 1) + b"SBOS" +
                      struct.pack("<I", 1) + bytes(range(256))*8)
        blob = bytearray(); rowsA, rowsB = [], []
        for k in range(80):
            data = good if k % 2 == 1 else bad
            off = len(blob); blob.extend(data)
            for rows, blobid in ((rowsA, 89), (rowsB, 0)):
                r = bytearray(96)
                struct.pack_into("<I", r, 52, 12341); r[63] = 66
                struct.pack_into("<I", r, 64, len(data))
                struct.pack_into("<I", r, 84, blobid if k == 55 else 0)
                struct.pack_into("<I", r, 88, off)
                rows.append(bytes(r))
        (root/"x_blob_0_00.bin").write_bytes(bytes(blob))
        (root/"x_contents_file_a.bin").write_bytes(
            bytes(24)+b"".join(rowsA))
        (root/"x_contents_file_b.bin").write_bytes(
            bytes(24)+b"".join(rowsB))
        rep = analyze(root, focus=55)
        assert rep["focus"]["A"]["chunk_len"] == 0, rep["focus"]["A"]
        top = rep["focus"]["B"]["variants"]["nextdiff"]["matrix_top"]
        assert top and top[0]["skip"] == 32, top
        assert top[0]["markers"].get("MATT HARDY"), top
        assert rep["sbos_plus4"]["global"][0][0] == 1, rep["sbos_plus4"]
        assert rep["census_B"]["counts"].get(
            "no_deflate_any_tier", 0) < 80, rep["census_B"]
        print("SELFTEST PASS", rep["census_B"]["counts"],
              "focusB_top", top[0]["skip"], top[0]["out_len"])
    return 0
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--entry", type=int, default=55)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    rep = analyze(a.dir, focus=a.entry)
    print("CONTENTS", rep["contents_files"], "A", rep["A"],
          "B", rep["B"], "dup", rep["duplicate_files_overwritten"])
    for k in "AB":
        f = rep["focus"][k]
        print(f"FOCUS_{k}", json.dumps(
            {x: f[x] for x in f if x != "variants"}))
        for vn, v in f["variants"].items():
            print(f" FOCUS_{k}_{vn} len={v['len']} sha={v['sha']}")
            for t in v["matrix_top"]: print("  ", json.dumps(t))
    print("FOCUS_AB same_row", rep["focus_AB_same_row"],
          "same_chunk", rep["focus_AB_same_chunk"])
    print("CENSUS_B", json.dumps(rep["census_B"])[:3000])
    print("SBOS_PLUS4", json.dumps(rep["sbos_plus4"])[:2000])
    print("SBOS_FIELDS", json.dumps(rep["sbos_fields_top"]))
    print("PRE8_TOP", json.dumps(rep["pre8_top"]))
    if a.json: Path(a.json).write_text(json.dumps(rep, default=str,
                                                    indent=1))
    print("DONE evidence only, no writes to save")
    return 0
if __name__ == "__main__":
    sys.exit(main())
