#!/usr/bin/env python3
"""WWE 2K26 chunk-map hypothesis tester - EVIDENCE ONLY, no save writes.
Entry-parser evidence (2026-12-17): contents = 24 + 7536*96, col4 u32
timestamp, col84 small_enum distinct=93, col88 offset_or_size
distinct=7446, col52 offset/size candidate, A/B mutated entries=17
with mutated cols 63 + 84-90. Blobs on account: blob_0..93 (94).
Hypotheses tested, never assumed:
  H1 col84=blob index (0-92/93), col88=offset in blob,
     size = next sorted offset in same blob - offset
     (last chunk ends at blob end)
  H2 col84=blob, col88=offset, size=col52
  H3 col84=blob, col52=offset, size=next-diff / col88
  H4 col84=type (not blob), col88=global offset across blobs
     concatenated in index order, size=next-diff / col52
  H5 every other u32 col as size candidate under H1, and every u32
     col as offset candidate under col84=blob (col92 included)
Validation per blob: fit inside blob, entry-order monotonic %,
sorted unique offsets, duplicates, union coverage %, gaps, overlaps,
first offset, last end vs blob length, size stats, alignment.
Candidate chunks for A/B-mutated entries (A and B variants) are
classified in memory only: sha256-truncated, entropy, zero/printable
%, plain-string + known-marker counts, <=16B header magic, bounded
decompress trials. No raw chunk bytes / arbitrary strings / GUIDs /
identifiers / secrets are printed. Chunks ranked as profile/unlock
candidates with reasons.
Usage: wwe_chunk_map.py <sealed-dir> [--json out.json]
       wwe_chunk_map.py --selftest"""
import argparse, bz2, collections, datetime, gzip, hashlib, json, lzma
import math, re, statistics, struct, sys, tempfile, zlib
from pathlib import Path

BASE, STRIDE = 24, 96
COL_TS, COL_A, COL_BLOB, COL_OFF = 4, 52, 84, 88
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY",
           b"HARDY", b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER",
           b"MYFACTION", b"MY FACTION", b"CAW", b"CAS", b"UNIVERSE",
           b"CHAMPION", b"ENTRANCE", b"MOVESET", b"ATTRIBUTE"]
MAGICS = [(b"\x78\x01", "zlib"), (b"\x78\x9c", "zlib"),
          (b"\x78\xda", "zlib"), (b"\x1f\x8b", "gzip"),
          (b"\x28\xb5\x2f\xfd", "zstd"), (b"\x04\x22\x4d\x18", "lz4frame"),
          (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "xz"),
          (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"),
          (b"DDS ", "dds"), (b"BK2", "bink2"), (b"CAK", "cak?"),
          (b"JSFB", "jsfb"), (b"TCAW", "tcaw"), (b"PAC", "pac?"),
          (b"HSPC", "hspc"), (b"SHDC", "shdc"), (b"OggS", "ogg"),
          (b"RIFF", "riff"), (b"\x00\x00\x00\x00", "zero-head")]

def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def h16(b): return hashlib.sha256(b).hexdigest()[:16]
def u32(row, c): return struct.unpack_from("<I", row, c)[0]
def iso(ts):
    try: return datetime.datetime.fromtimestamp(
        ts, datetime.timezone.utc).isoformat()
    except Exception: return None
def pct(a, b): return round(100*a/b, 2) if b else 0.0

def parse_entries(data):
    if (len(data)-BASE) % STRIDE:
        raise SystemExit(f"contents {len(data)} != {BASE}+n*{STRIDE}")
    rows = [data[o:o+STRIDE] for o in range(BASE, len(data), STRIDE)]
    return rows

def load(root):
    paths = sorted(p for p in Path(root).rglob("*") if p.is_file())
    blobs = {}
    for p in paths:
        m = re.search(r"blob_(\d+)", p.name)
        if m: blobs[int(m.group(1))] = p.read_bytes()
    contents = {p.name: p.read_bytes() for p in paths
                if "contents_file" in p.name}
    if not contents or not blobs:
        raise SystemExit("need contents_file* and blob_* in sealed dir")
    return blobs, contents

def field_stats(rows):
    out = {}
    for c in range(0, STRIDE-3, 4):
        vals = [u32(r, c) for r in rows]
        out[c] = {"distinct": len(set(vals)), "min": min(vals),
                  "max": max(vals), "nonzero_pct": pct(
                      sum(1 for v in vals if v), len(vals)),
                  "top": collections.Counter(vals).most_common(5)}
    return out

def validate_map(entries, blobs, size_mode, size_col=None):
    """entries: list of (idx, blob, offset, row). size_mode:
    'next' (next sorted offset / blob end) or 'col' (size_col u32).
    Returns per-blob + aggregate validation. Pure arithmetic."""
    by_blob = collections.defaultdict(list)
    bad_blob = 0
    for idx, blob, off, row in entries:
        if blob in blobs: by_blob[blob].append((off, idx, row))
        else: bad_blob += 1
    per, tot_cov, tot_len, tot_gap, tot_ovl = {}, 0, 0, 0, 0
    fit = sized = exact_next = 0
    sizes_all, offs_all = [], []
    for blob in sorted(blobs):
        blen = len(blobs[blob]); tot_len += blen
        items = by_blob.get(blob, [])
        entry_order = [o for o, _, _ in items]  # rows already idx order
        mono = pct(sum(1 for a, b in zip(entry_order, entry_order[1:])
                       if b >= a), max(0, len(entry_order)-1))
        srt = sorted(items)
        spans, gaps, overlaps = [], 0, 0
        for j, (off, idx, row) in enumerate(srt):
            nxt = srt[j+1][0] if j+1 < len(srt) else blen
            next_size = nxt - off
            size = next_size if size_mode == "next" else u32(row, size_col)
            sized += 1; sizes_all.append(size); offs_all.append(off)
            if 0 <= off < blen and size > 0 and off+size <= blen:
                fit += 1; spans.append((off, off+size))
            if size_mode == "col" and size == next_size and size > 0:
                exact_next += 1
            if j+1 < len(srt):
                end = off + (size if size_mode == "col" else next_size)
                if end < nxt: gaps += nxt - end
                elif end > nxt: overlaps += end - nxt
        cov, cur_s, cur_e = 0, None, None
        for s, e in sorted(spans):
            if cur_s is None: cur_s, cur_e = s, e
            elif s <= cur_e: cur_e = max(cur_e, e)
            else: cov += cur_e-cur_s; cur_s, cur_e = s, e
        if cur_s is not None: cov += cur_e-cur_s
        tot_cov += cov; tot_gap += gaps; tot_ovl += overlaps
        per[blob] = {
            "blob_len": blen, "entries": len(items),
            "offset_min": min(entry_order) if items else None,
            "offset_max": max(entry_order) if items else None,
            "first_sorted_offset": srt[0][0] if srt else None,
            "unique_offsets": len(set(entry_order)),
            "dup_offsets": len(entry_order)-len(set(entry_order)),
            "entry_order_monotonic_pct": mono,
            "coverage_bytes": cov, "coverage_pct": pct(cov, blen),
            "gap_bytes": gaps, "overlap_bytes": overlaps,
            "last_end": max([e for _, e in spans], default=None),
            "ends_at_blob_end": bool(spans) and
                max(e for _, e in spans) == blen}
    n = len(entries)
    def align(vals, a):
        return pct(sum(1 for v in vals if v % a == 0), len(vals))
    score = round(pct(fit, n)*0.4 + pct(tot_cov, tot_len)*0.4
                  + (100 if tot_ovl == 0 else 0)*0.1
                  + (100 if bad_blob == 0 else 0)*0.1, 2)
    return {"entries": n, "bad_blob_refs": bad_blob, "fit": fit,
            "fit_pct": pct(fit, n),
            "exact_next_diff_pct": pct(exact_next, n)
                if size_mode == "col" else None,
            "coverage_pct": pct(tot_cov, tot_len),
            "gap_bytes": tot_gap, "overlap_bytes": tot_ovl,
            "size_min": min(sizes_all) if sizes_all else None,
            "size_median": int(statistics.median(sizes_all))
                if sizes_all else None,
            "size_max": max(sizes_all) if sizes_all else None,
            "size_le_64k_pct": pct(sum(1 for s in sizes_all
                                       if 0 < s <= 65536), n),
            "offset_align16_pct": align(offs_all, 16),
            "offset_align512_pct": align(offs_all, 512),
            "size_align16_pct": align(sizes_all, 16),
            "blobs_referenced": len(by_blob),
            "blobs_unreferenced": sorted(set(blobs)-set(by_blob)),
            "score": score, "per_blob": per}

def chunk_spans(rows, blobs, blob_col, off_col, size_mode, size_col):
    """entry idx -> (blob, offset, size) under one hypothesis."""
    groups = collections.defaultdict(list)
    for i, r in enumerate(rows):
        groups[u32(r, blob_col)].append((u32(r, off_col), i))
    out = {}
    for blob, items in groups.items():
        srt = sorted(items)
        for j, (off, i) in enumerate(srt):
            if size_mode == "next":
                nxt = srt[j+1][0] if j+1 < len(srt) else \
                    len(blobs.get(blob, b""))
                size = nxt - off
            else:
                size = u32(rows[i], size_col)
            out[i] = (blob, off, size)
    return out

def classify_chunk(data):
    if not data:
        return {"bytes": 0, "class": "empty"}
    strings = re.findall(rb"[\x20-\x7e]{4,}", data)
    upper = data.upper()
    markers = {m.decode(): upper.count(m) for m in MARKERS
               if upper.count(m)}
    magic = [name for sig, name in MAGICS if data.startswith(sig)]
    decomp = []
    for name, fn in (("zlib", lambda d: zlib.decompress(d)),
                     ("raw-deflate", lambda d: zlib.decompress(d, -15)),
                     ("gzip", gzip.decompress), ("bz2", bz2.decompress),
                     ("lzma", lzma.decompress)):
        try:
            out = fn(data[:1 << 20])
            if len(out) > len(data[:1 << 20]) * 1.2:
                decomp.append({"codec": name, "out_bytes": len(out),
                               "out_entropy": round(ent(out[:65536]), 3),
                               "out_markers": [m.decode() for m in MARKERS
                                               if m in out.upper()]})
        except Exception:
            pass
    e = ent(data[:262144])
    cls = ("decompressible" if decomp else
           "plain/structured" if e < 6.5 or markers else
           "packed/encrypted-like" if e > 7.9 else "mixed")
    return {"bytes": len(data), "sha256_16": h16(data),
            "entropy": round(e, 3), "class": cls, "magic": magic,
            "head16_hex": data[:16].hex(),
            "u32le_head": [struct.unpack_from("<I", data, c)[0]
                           for c in range(0, min(32, len(data)-3), 4)],
            "zero_pct": pct(data.count(0), len(data)),
            "printable_pct": pct(sum(1 for b in data
                                     if 32 <= b < 127), len(data)),
            "strings_ge4": len(strings),
            "string_bytes": sum(len(s) for s in strings),
            "longest_string": max([len(s) for s in strings], default=0),
            "markers": markers, "decompress": decomp}

def ab_mutated(a, b):
    if len(a) != len(b):
        return {"same_length": False, "len_a": len(a), "len_b": len(b),
                "mutated_entries": [], "per_entry": {}}
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    per = {}
    for d in diffs:
        if d < BASE: continue
        e, c = (d-BASE)//STRIDE, (d-BASE) % STRIDE
        per.setdefault(e, []).append(c)
    return {"same_length": True, "diff_bytes": len(diffs),
            "header_mutated_cols": sorted({d for d in diffs if d < BASE}),
            "mutated_entries": sorted(per),
            "per_entry": {str(e): sorted(set(cs))
                          for e, cs in sorted(per.items())}}

def entry_fields(row):
    return {"col4_ts": u32(row, COL_TS), "col4_iso": iso(u32(row, COL_TS)),
            "col52": u32(row, COL_A), "col63_byte": row[63],
            "col84": u32(row, COL_BLOB), "col88": u32(row, COL_OFF),
            "col92": u32(row, 92)}

def analyze(root):
    blobs, contents = load(root)
    names = sorted(contents)
    rows_a = parse_entries(contents[names[0]])
    rows_b = parse_entries(contents[names[1]]) if len(names) > 1 else rows_a
    ab = ab_mutated(contents[names[0]], contents[names[-1]]) \
        if len(names) > 1 else {"mutated_entries": [], "per_entry": {}}
    mutated = ab["mutated_entries"]
    fs = field_stats(rows_a)
    report = {
        "contents_files": names,
        "math": f"{len(contents[names[0]])} = {BASE} + "
                f"{len(rows_a)}*{STRIDE}",
        "blob_count": len(blobs),
        "blob_indices": [min(blobs), max(blobs)],
        "blob_sizes": {str(k): len(v) for k, v in sorted(blobs.items())},
        "key_fields": {f"col{c}": fs[c] for c in
                       (COL_TS, COL_A, COL_BLOB, COL_OFF, 92)},
        "col84_widths": {
            "u8_distinct": len({r[84] for r in rows_a}),
            "u16_distinct": len({struct.unpack_from("<H", r, 84)[0]
                                 for r in rows_a}),
            "u32_distinct": fs[84]["distinct"],
            "u32_min_max": [fs[84]["min"], fs[84]["max"]],
            "values": sorted({u32(r, 84) for r in rows_a})[:120]},
        "col63_byte_distinct": len({r[63] for r in rows_a}),
        "col63_top": collections.Counter(r[63] for r in rows_a)
            .most_common(10),
        "a_b": ab, "hypotheses": {}}
    # H1/H2/H3 + size-col sweep + offset-col sweep (A rows, then B)
    hyps = {}
    def add(name, rows, blob_col, off_col, mode, size_col=None):
        ents = [(i, u32(r, blob_col), u32(r, off_col), r)
                for i, r in enumerate(rows)]
        v = validate_map(ents, blobs, mode, size_col)
        hyps[name] = {k: v[k] for k in v if k != "per_blob"}
        hyps[name]["per_blob"] = v["per_blob"]
        return v
    add("H1_blob84_off88_size_next", rows_a, 84, 88, "next")
    add("H2_blob84_off88_size_col52", rows_a, 84, 88, "col", 52)
    add("H3a_blob84_off52_size_next", rows_a, 84, 52, "next")
    add("H3b_blob84_off52_size_col88", rows_a, 84, 52, "col", 88)
    add("H1_B_blob84_off88_size_next", rows_b, 84, 88, "next")
    add("H2_B_blob84_off88_size_col52", rows_b, 84, 88, "col", 52)
    # size-col sweep under blob84/off88; offset-col sweep under blob84
    sweep_size, sweep_off = [], []
    for c in range(0, STRIDE-3, 4):
        if c in (84, 88): continue
        v = validate_map([(i, u32(r, 84), u32(r, 88), r)
                          for i, r in enumerate(rows_a)], blobs, "col", c)
        sweep_size.append({"size_col": c, "score": v["score"],
                           "fit_pct": v["fit_pct"],
                           "coverage_pct": v["coverage_pct"],
                           "exact_next_diff_pct":
                               v["exact_next_diff_pct"],
                           "overlap_bytes": v["overlap_bytes"]})
        v2 = validate_map([(i, u32(r, 84), u32(r, c), r)
                           for i, r in enumerate(rows_a)], blobs, "next")
        sweep_off.append({"offset_col": c, "score": v2["score"],
                          "fit_pct": v2["fit_pct"],
                          "coverage_pct": v2["coverage_pct"]})
    report["size_col_sweep_top"] = sorted(
        sweep_size, key=lambda x: -x["score"])[:8]
    report["offset_col_sweep_top"] = sorted(
        sweep_off, key=lambda x: -x["score"])[:8]
    # H4 global offset across concatenated blobs
    starts, pos = {}, 0
    for k in sorted(blobs):
        starts[k] = pos; pos += len(blobs[k])
    def global_to_blob(goff):
        for k in sorted(blobs, reverse=True):
            if goff >= starts[k]: return k, goff - starts[k]
        return None, goff
    g_ents = []
    for i, r in enumerate(rows_a):
        bk, lo = global_to_blob(u32(r, 88))
        g_ents.append((i, bk if bk is not None else -1, lo, r))
    gv = validate_map(g_ents, blobs, "next")
    hyps["H4_global_off88_size_next"] = {
        k: gv[k] for k in gv if k != "per_blob"}
    report["hypotheses"] = hyps
    report["hypothesis_ranking"] = sorted(
        ({"name": k, "score": v["score"], "fit_pct": v["fit_pct"],
          "coverage_pct": v["coverage_pct"],
          "overlap_bytes": v["overlap_bytes"],
          "bad_blob_refs": v["bad_blob_refs"]}
         for k, v in hyps.items()), key=lambda x: -x["score"])
    # Candidate chunks: mutated entries under H1 + H2, A and B variants
    spans = {
        "A_H1_next": chunk_spans(rows_a, blobs, 84, 88, "next", None),
        "A_H2_col52": chunk_spans(rows_a, blobs, 84, 88, "col", 52),
        "B_H1_next": chunk_spans(rows_b, blobs, 84, 88, "next", None),
        "B_H2_col52": chunk_spans(rows_b, blobs, 84, 88, "col", 52)}
    mut_detail = []
    for e in mutated:
        d = {"entry": e, "mutated_cols": ab["per_entry"].get(str(e)),
             "fields_a": entry_fields(rows_a[e]),
             "fields_b": entry_fields(rows_b[e]), "chunks": {}}
        for label, sp in spans.items():
            blob, off, size = sp[e]
            data = blobs.get(blob, b"")[off:off+size] \
                if 0 <= off and 0 < size <= 64*1024*1024 else b""
            d["chunks"][label] = {"blob": blob, "offset": off,
                                  "size": size,
                                  **classify_chunk(data)}
        mut_detail.append(d)
    report["mutated_entry_chunks"] = mut_detail
    # Rank ALL chunks (A, H1 sizes; H2 size noted) as profile/unlock
    ts_max = max(u32(r, COL_TS) for r in rows_a)
    blob_counts = collections.Counter(u32(r, 84) for r in rows_a)
    ranked = []
    for i, r in enumerate(rows_a):
        blob, off, size = spans["A_H1_next"][i]
        if blob not in blobs or not (0 < size <= 64*1024*1024) \
                or off < 0 or off+size > len(blobs[blob]):
            continue
        data = blobs[blob][off:off+size]
        c = classify_chunk(data)
        score, reasons = 0, []
        if i in mutated:
            score += 40; reasons.append("a_b_mutated")
        if size <= 65536:
            score += 15; reasons.append(f"small={size}")
        if size <= 4096:
            score += 10; reasons.append("tiny_le_4k")
        if ts_max - u32(r, COL_TS) < 7*86400:
            score += 15; reasons.append("recent_ts")
        if blob_counts[blob] <= max(5, len(rows_a)//100):
            score += 10; reasons.append(
                f"rare_blob84={blob}(n={blob_counts[blob]})")
        if c["markers"]:
            score += 20; reasons.append(f"markers={list(c['markers'])}")
        if c["decompress"]:
            score += 15; reasons.append("decompressible")
        if c["entropy"] < 6.5:
            score += 10; reasons.append(f"low_entropy={c['entropy']}")
        if c["strings_ge4"] >= 20:
            score += 5; reasons.append(f"strings={c['strings_ge4']}")
        if size > 1024*1024:
            score -= 20; reasons.append("huge_gt_1mb")
        if c["entropy"] > 7.9 and not c["markers"]:
            score -= 10; reasons.append("packed_no_strings")
        if score >= 25:
            ranked.append({"entry": i, "score": score,
                           "reasons": reasons, "blob": blob,
                           "offset": off, "size_next": size,
                           "size_col52": u32(r, COL_A),
                           "fields": entry_fields(r),
                           "chunk": c})
    report["profile_unlock_ranked_top50"] = sorted(
        ranked, key=lambda x: -x["score"])[:50]
    report["verdict_hints"] = [
        "H1/H2 score ~100 + coverage ~100 + overlap 0 = col84 blob "
        "index + col88 offset CONFIRMED as chunk map",
        "exact_next_diff_pct high for a size col = that col is chunk "
        "size; col52 vs col92 sweep decides",
        "mutated chunks relocated (84/88 changed A->B) + col63 byte "
        "= rewritten profile/content chunks; rank list is decode order",
        "all hypotheses low = col84 is type not blob; fall back to "
        "global-offset / contents-only profile table"]
    return report

def selftest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        # 4 blobs tiled exactly by chunks; entry 5 = profile chunk
        plan = []  # (blob, offset, size, payload)
        blobs = {k: bytearray() for k in range(4)}
        payloads = []
        for i in range(120):
            blob = i % 4
            if i == 5:
                payload = (b"KING BOOKER MATT HARDY PERSONA UNLOCK "
                           b"PROFILE ROSTER\x00" * 8)
            elif i == 9:
                payload = zlib.compress(b"UNIVERSE CHAMPION " * 200)
            else:
                payload = bytes([(i*37) % 251 + 1]) * (512 + (i % 7)*256)
            payloads.append(payload)
            plan.append((blob, len(blobs[blob]), len(payload)))
            blobs[blob] += payload
        for k, b in blobs.items():
            (root/f"blob_{k}.bin").write_bytes(bytes(b))
        ts = 1766000000
        def build(mut):
            ents = []
            for i, (blob, off, size) in enumerate(plan):
                e = bytearray(STRIDE)
                struct.pack_into("<I", e, COL_TS, ts if i == 5
                                 else ts-86400*30)
                struct.pack_into("<I", e, COL_A, size)       # col52 size
                e[63] = 2 if (mut and i == 5) else 1         # col63
                b2, o2 = blob, off
                if mut and i == 5:  # relocated in B: cols 84-90 change
                    b2, o2 = 3, 257
                struct.pack_into("<I", e, COL_BLOB, b2)
                struct.pack_into("<I", e, COL_OFF, o2)
                ents.append(bytes(e))
            return struct.pack("<6I", len(plan), STRIDE, 1, 0, ts, 0) \
                + b"".join(ents)
        (root/"contents_file_a.bin").write_bytes(build(False))
        (root/"contents_file_b.bin").write_bytes(build(True))
        r = analyze(root)
        h1 = r["hypotheses"]["H1_blob84_off88_size_next"]
        h2 = r["hypotheses"]["H2_blob84_off88_size_col52"]
        assert h1["coverage_pct"] == 100.0 and h1["overlap_bytes"] == 0, h1
        assert h1["bad_blob_refs"] == 0 and h1["fit_pct"] == 100.0, h1
        assert h2["exact_next_diff_pct"] == 100.0, h2
        assert r["size_col_sweep_top"][0]["size_col"] == 52, \
            r["size_col_sweep_top"]
        assert r["a_b"]["mutated_entries"] == [5], r["a_b"]
        mc = r["a_b"]["per_entry"]["5"]
        assert 63 in mc and 84 in mc and 88 in mc, mc
        top = r["profile_unlock_ranked_top50"][0]
        assert top["entry"] == 5 and "a_b_mutated" in top["reasons"], top
        assert "KING BOOKER" in top["chunk"]["markers"], top["chunk"]
        print("SELFTEST PASS", r["math"], "H1 coverage100 overlap0",
              "H2 exact_next100 size_col52 mutated=[5] cols63+84-90",
              "top_profile=entry5 score", top["score"])
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    r = analyze(a.dir)
    print("CONTENTS", r["math"], "blobs", r["blob_count"],
          r["blob_indices"], flush=True)
    print("KEY_FIELDS", json.dumps(r["key_fields"])[:1000])
    print("COL84", json.dumps(r["col84_widths"])[:600])
    print("A_B mutated", r["a_b"].get("mutated_entries"),
          "header_cols", r["a_b"].get("header_mutated_cols"))
    print("HYPOTHESES", json.dumps(r["hypothesis_ranking"], indent=1))
    print("SIZE_SWEEP", json.dumps(r["size_col_sweep_top"]))
    print("OFFSET_SWEEP", json.dumps(r["offset_col_sweep_top"]))
    for d in r["mutated_entry_chunks"]:
        print("MUTATED", json.dumps(d)[:1500], flush=True)
    print("RANKED_TOP", json.dumps(
        r["profile_unlock_ranked_top50"][:10])[:3000])
    if a.json:
        Path(a.json).write_text(json.dumps(r, default=str, indent=1))
    print("DONE evidence only, no writes to save")
    return 0

if __name__ == "__main__":
    sys.exit(main())
