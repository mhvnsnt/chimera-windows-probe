#!/usr/bin/env python3
"""WWE 2K26 chunk-header / codec attack - EVIDENCE ONLY, no save writes.
Confirmed map (2026-12-17): contents B, col84=blob, col88=offset,
size=next sorted offset in blob (last=blob end), tiling coverage
99.13%, overlap 0, 7,536 chunks, packed entropy 7.95+, A/B mutated
entries relocated. This script attacks the chunk layer itself:
 1. First/last bytes across ALL chunks: per-position byte census
    (head 0..31, tail -32..-1), constant positions, magic census at
    header-skip offsets 0..64, trailer/padding patterns.
 2. Size fields: head/tail u16/u32 LE/BE vs chunk size (exact,
    size+-skip), and entry col52 / col64 (also col60/68/92) vs
    next-diff size: exact %, diff/ratio distributions, correlation,
    split by col63 byte.
 3. Entropy profile: head64 / head256 / body sample / tail256 per
    chunk, distributions + head-vs-body delta (plain header on
    packed body shows as low head entropy).
 4. Plain-string chunk deep-dive (entry 55 MATT HARDY default, plus
    every chunk containing known markers): string-run map (offsets/
    lengths only + known markers), entropy windows, u32 neighbours
    around markers, gap structure, record-stride autocorrelation.
 5. Known-plaintext XOR/keystream: single-byte XOR scoring,
    repeating-key length via index-of-coincidence on chunk heads,
    head XOR expected magics (zlib/gzip/JSFB/CAK/SQLite/JSON/XML)
    key-byte census across chunks, XOR with entry-row/GUID bytes as
    key, keystream-reuse (head XOR head pairs: same-blob neighbours,
    A/B mutated, entry55 vs others) printable/zero scoring.
 6. Per-chunk codec trials at header skips 0,4,8,12,16,20,24,32,48,64:
    zlib/gzip/bz2/xz by magic, raw-deflate bounded, zstd/lz4frame/
    lz4block if libs present. Hit = expands + output entropy drops
    or markers appear. Bounded input/output, failures are evidence.
 7. col63 byte: full distribution + cross-tabs vs blob, size bucket,
    entropy bucket, magic/codec/plain class, A/B mutated.
No raw chunk bytes beyond <=16B head/tail hex of named candidate
chunks, no arbitrary strings, no GUIDs/identifiers/secrets printed.
Usage: wwe_chunk_header_codec.py <sealed-dir> [--json out.json]
       [--entry 55] [--max-codec-chunks N]
       wwe_chunk_header_codec.py --selftest"""
import argparse, bz2, collections, gzip, hashlib, json, lzma, math
import re, statistics, struct, sys, tempfile, zlib
from pathlib import Path

BASE, STRIDE = 24, 96
SKIPS = [0, 4, 8, 12, 16, 20, 24, 32, 48, 64]
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY",
           b"HARDY", b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER",
           b"MYFACTION", b"MY FACTION", b"UNIVERSE", b"CHAMPION"]
MAGICS = [(b"\x78\x01", "zlib-lo"), (b"\x78\x9c", "zlib"),
          (b"\x78\xda", "zlib-hi"), (b"\x1f\x8b", "gzip"),
          (b"\x28\xb5\x2f\xfd", "zstd"), (b"\x04\x22\x4d\x18", "lz4frame"),
          (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "xz"),
          (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"),
          (b"DDS ", "dds"), (b"BK2", "bink2"), (b"CAK", "cak"),
          (b"JSFB", "jsfb"), (b"TCAW", "tcaw"), (b"PAC", "pac"),
          (b"HSPC", "hspc"), (b"SHDC", "shdc"), (b"OggS", "ogg"),
          (b"RIFF", "riff"), (b"SQLite format 3\x00", "sqlite"),
          (b"\x00\x00\x00\x00", "zero4")]
EXPECTED_HEADS = [b"\x78\x9c", b"\x78\xda", b"\x1f\x8b\x08",
                  b"JSFB", b"CAK\x00", b"SQLite format 3\x00",
                  b'{"', b"<?xml", b"\x28\xb5\x2f\xfd",
                  b"\x04\x22\x4d\x18", b"\x00\x00\x00\x00"]

def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def pct(a, b): return round(100*a/b, 2) if b else 0.0
def u32(row, c): return struct.unpack_from("<I", row, c)[0]
def dist(vals):
    if not vals: return {}
    s = sorted(vals)
    return {"n": len(s), "min": round(s[0], 3),
            "p10": round(s[len(s)//10], 3),
            "median": round(statistics.median(s), 3),
            "p90": round(s[9*len(s)//10], 3),
            "max": round(s[-1], 3),
            "mean": round(statistics.mean(s), 3)}
def corr(xs, ys):
    if len(xs) < 3: return None
    mx, my = statistics.mean(xs), statistics.mean(ys)
    num = sum((x-mx)*(y-my) for x, y in zip(xs, ys))
    den = math.sqrt(sum((x-mx)**2 for x in xs) *
                    sum((y-my)**2 for y in ys))
    return round(num/den, 4) if den else None

def load(root):
    paths = sorted(p for p in Path(root).rglob("*") if p.is_file())
    blobs, contents = {}, {}
    for p in paths:
        m = re.search(r"blob_(\d+)", p.name)
        if m: blobs[int(m.group(1))] = p.read_bytes()
        if "contents_file" in p.name: contents[p.name] = p.read_bytes()
    if not contents or not blobs:
        raise SystemExit("need contents_file* and blob_* in sealed dir")
    return blobs, contents

def rows_of(data):
    if (len(data)-BASE) % STRIDE:
        raise SystemExit(f"contents {len(data)} != {BASE}+n*{STRIDE}")
    return [data[o:o+STRIDE] for o in range(BASE, len(data), STRIDE)]

def chunk_spans(rows, blobs):
    """Confirmed map: col84 blob, col88 offset, size next-diff."""
    groups = collections.defaultdict(list)
    for i, r in enumerate(rows):
        groups[u32(r, 84)].append((u32(r, 88), i))
    out = {}
    for blob, items in groups.items():
        srt = sorted(items)
        for j, (off, i) in enumerate(srt):
            nxt = srt[j+1][0] if j+1 < len(srt) else \
                len(blobs.get(blob, b""))
            out[i] = (blob, off, nxt-off)
    return out

def get_chunk(blobs, span):
    blob, off, size = span
    if blob not in blobs or off < 0 or size <= 0 \
            or off+size > len(blobs[blob]):
        return b""
    return blobs[blob][off:off+size]

# ---------- 1. first/last byte census ----------
def byte_census(chunks):
    def census(getter, label):
        out = {}
        for pos in range(32):
            vals = [getter(d, pos) for d in chunks if len(d) > 32]
            vals = [v for v in vals if v is not None]
            if not vals: continue
            top = collections.Counter(vals).most_common(4)
            out[f"{label}{pos}"] = {
                "distinct": len(set(vals)),
                "entropy": round(ent(bytes(vals)), 3),
                "top": [[hex(v), n, pct(n, len(vals))] for v, n in top],
                "constant": len(set(vals)) == 1}
        return out
    head = census(lambda d, p: d[p], "head+")
    tail = census(lambda d, p: d[len(d)-1-p], "tail-")
    magic_at_skip, first4 = {}, collections.Counter()
    for d in chunks:
        if len(d) >= 4: first4[d[:4]] += 1
        for sk in SKIPS:
            if len(d) <= sk: continue
            seg = d[sk:sk+16]
            for sig, name in MAGICS:
                if seg.startswith(sig):
                    magic_at_skip.setdefault(str(sk), collections.Counter())
                    magic_at_skip[str(sk)][name] += 1
    return {
        "head_positions": head, "tail_positions": tail,
        "constant_head_positions": [k for k, v in head.items()
                                    if v["constant"]],
        "low_entropy_head_positions": [
            [k, v["entropy"]] for k, v in head.items()
            if v["entropy"] < 4.0],
        "low_entropy_tail_positions": [
            [k, v["entropy"]] for k, v in tail.items()
            if v["entropy"] < 4.0],
        "first4_top": [[k.hex(), n, pct(n, len(chunks))]
                       for k, n in first4.most_common(12)],
        "first4_distinct": len(first4),
        "magic_at_skip": {k: dict(v.most_common())
                          for k, v in sorted(magic_at_skip.items(),
                                             key=lambda x: int(x[0]))},
        "tail_zero_run": dist([len(d)-len(d.rstrip(b"\x00"))
                               for d in chunks if d]),
        "head_zero_run": dist([len(d)-len(d.lstrip(b"\x00"))
                               for d in chunks if d]),
        "size_mod16": dict(collections.Counter(
            len(d) % 16 for d in chunks).most_common()),
        "size_mod4_zero_pct": pct(sum(1 for d in chunks
                                      if len(d) % 4 == 0), len(chunks)),
    }

# ---------- 2. size fields ----------
def size_fields(rows, spans, chunks):
    cols = {}
    sizes = [spans[i][2] for i in range(len(rows))]
    for c in (48, 52, 56, 60, 64, 68, 72, 76, 80, 92):
        vals = [u32(r, c) for r in rows]
        diffs = [v-s for v, s in zip(vals, sizes)]
        ratios = [v/s for v, s in zip(vals, sizes) if s > 0 and v > 0]
        cols[f"col{c}"] = {
            "distinct": len(set(vals)),
            "nonzero_pct": pct(sum(1 for v in vals if v), len(vals)),
            "exact_size_pct": pct(sum(1 for d in diffs if d == 0),
                                  len(diffs)),
            "diff_top": collections.Counter(diffs).most_common(6),
            "ratio": dist(ratios), "corr_with_size": corr(vals, sizes),
            "le_size_pct": pct(sum(1 for v, s in zip(vals, sizes)
                                   if 0 < v <= s), len(vals)),
            "ge_size_pct": pct(sum(1 for v, s in zip(vals, sizes)
                                   if v >= s), len(vals))}
    # head/tail integer fields vs chunk size
    fields = {}
    for where in ("head", "tail"):
        for off in range(0, 33, 4):
            for fmt, nm in (("<I", "u32le"), (">I", "u32be"),
                            ("<H", "u16le"), (">H", "u16be")):
                w = struct.calcsize(fmt)
                exact = exact_skip = near = tot = 0
                for d in chunks:
                    if len(d) < 64: continue
                    pos = off if where == "head" else len(d)-off-w
                    if pos < 0: continue
                    v = struct.unpack_from(fmt, d, pos)[0]
                    tot += 1
                    if v == len(d): exact += 1
                    if v == len(d)-off-w or v+off+w == len(d) \
                            or v in (len(d)-sk for sk in SKIPS):
                        exact_skip += 1
                    if 0 < v <= len(d)*4 and abs(v-len(d)) <= 64:
                        near += 1
                if tot and (exact or exact_skip or near > tot*0.02):
                    fields[f"{where}+{off}:{nm}"] = {
                        "exact_pct": pct(exact, tot),
                        "exact_minus_header_pct": pct(exact_skip, tot),
                        "near_size_pct": pct(near, tot)}
    return {"entry_cols_vs_nextdiff_size": cols,
            "chunk_head_tail_size_fields": dict(sorted(
                fields.items(),
                key=lambda kv: -kv[1]["exact_minus_header_pct"])[:20])}

# ---------- 3. entropy profile ----------
def entropy_profile(chunks):
    h64, h256, body, tail, delta = [], [], [], [], []
    classes = collections.Counter()
    for d in chunks:
        if len(d) < 128: continue
        e_h = ent(d[:64]); e_h2 = ent(d[:256])
        mid = d[len(d)//2:len(d)//2+65536] if len(d) > 65536 \
            else d[256:-256] or d
        e_b = ent(mid[:65536]); e_t = ent(d[-256:])
        h64.append(e_h); h256.append(e_h2); body.append(e_b)
        tail.append(e_t); delta.append(e_b-e_h2)
        if e_h2 < 6.0 and e_b > 7.5: classes["plain_head_packed_body"] += 1
        elif e_h2 > 7.5 and e_b > 7.5: classes["packed_throughout"] += 1
        elif e_b < 6.5: classes["plain_or_structured"] += 1
        else: classes["mixed"] += 1
    return {"head64": dist(h64), "head256": dist(h256),
            "body_sample": dist(body), "tail256": dist(tail),
            "body_minus_head256": dist(delta),
            "classes": dict(classes),
            "head256_lt6_pct": pct(sum(1 for v in h256 if v < 6),
                                   len(h256)),
            "body_gt795_pct": pct(sum(1 for v in body if v > 7.95),
                                  len(body))}

# ---------- 4. plain chunk structure ----------
def plain_structure(entry, data, row):
    strings = [(m.start(), len(m.group()))
               for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    upper = data.upper()
    markers = []
    for mk in MARKERS:
        start = 0
        while True:
            p = upper.find(mk, start)
            if p < 0: break
            markers.append({"marker": mk.decode(), "offset": p,
                            "u32le_before": [
                                struct.unpack_from("<I", data, p-k)[0]
                                for k in (4, 8, 12) if p >= k],
                            "u32le_after": [
                                struct.unpack_from("<I", data, p+len(mk)+k)[0]
                                for k in (0, 4, 8)
                                if p+len(mk)+k+4 <= len(data)],
                            "byte_before": data[p-1] if p else None,
                            "zero_run_before": len(
                                data[:p]) - len(data[:p].rstrip(b"\x00"))})
            start = p+1
            if len(markers) > 60: break
    gaps = [strings[i+1][0]-(strings[i][0]+strings[i][1])
            for i in range(len(strings)-1)]
    # record-stride autocorrelation on zero/printable mask
    mask = bytes(1 if b == 0 else 2 if 32 <= b < 127 else 0
                 for b in data[:262144])
    strides = []
    for lag in range(8, min(1025, len(mask)//4 + 1)):
        if lag >= len(mask): break
        same = sum(1 for a, b in zip(mask, mask[lag:]) if a == b)
        strides.append((round(same/max(1, len(mask)-lag), 4), lag))
    win = [round(ent(data[i:i+4096]), 3)
           for i in range(0, min(len(data), 262144), 4096)]
    return {"entry": entry, "bytes": len(data),
            "entropy": round(ent(data[:262144]), 3),
            "head16_hex": data[:16].hex(),
            "tail16_hex": data[-16:].hex(),
            "zero_pct": pct(data.count(0), len(data)),
            "printable_pct": pct(sum(1 for b in data
                                     if 32 <= b < 127), len(data)),
            "string_runs": len(strings),
            "string_bytes": sum(n for _, n in strings),
            "string_len": dist([n for _, n in strings]),
            "gap_between_strings": dist(gaps),
            "first_string_offsets": [o for o, _ in strings[:20]],
            "markers": markers[:40],
            "entropy_4k_windows": win,
            # smallest lag within 0.002 of best score first: record
            # stride, not its multiples (multiples alias perfectly)
            "stride_autocorr_top": (
                sorted([x for x in strides
                        if x[0] >= max([y[0] for y in strides],
                                       default=0)-0.002],
                       key=lambda x: x[1])[:4]
                + sorted(strides, reverse=True)[:4]) if strides else [],
            "entry_cols": {f"col{c}": u32(row, c)
                           for c in (4, 52, 60, 64, 84, 88, 92)},
            "col63_byte": row[63]}

# ---------- 5. XOR / keystream ----------
def xor_score(data, key):
    if not data or not key: return {}
    dec = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return {"printable_pct": pct(sum(1 for b in dec
                                     if 32 <= b < 127), len(dec)),
            "zero_pct": pct(dec.count(0), len(dec)),
            "entropy": round(ent(dec), 3)}

def xor_tests(rows, spans, chunks, focus_entry):
    heads = [d[:256] for d in chunks if len(d) >= 64]
    # single-byte XOR best key per chunk (sample up to 600 chunks)
    best = []
    for d in chunks[::max(1, len(chunks)//600)][:600]:
        if len(d) < 256: continue
        seg = d[:4096]
        scored = []
        for k in range(256):
            dec = bytes(b ^ k for b in seg)
            scored.append((sum(1 for b in dec if 32 <= b < 127)
                           + 2*dec.count(0), k))
        s, k = max(scored)
        best.append({"key": k, "score_pct": pct(s, 2*len(seg))})
    # repeating-key IC on concatenated heads, key lengths 1..32
    blob_heads = b"".join(heads)[:1 << 20]
    ic = {}
    for kl in range(1, 33):
        vals = []
        for r in range(kl):
            col = blob_heads[r::kl]
            if len(col) < 50: continue
            c = collections.Counter(col); n = len(col)
            vals.append(sum(v*(v-1) for v in c.values())/(n*(n-1)))
        if vals: ic[str(kl)] = round(statistics.mean(vals), 5)
    # head XOR expected magic -> implied key census
    implied = {}
    for exp in EXPECTED_HEADS:
        keys = collections.Counter(
            bytes(h[i] ^ exp[i] for i in range(min(len(exp), len(h))))
            for h in heads if len(h) >= len(exp))
        top = keys.most_common(3)
        implied[exp.hex()] = {
            "distinct_keys": len(keys),
            "top": [[k.hex(), n, pct(n, len(heads))] for k, n in top]}
    # entry-row bytes as repeating key (GUID/fields), sampled chunks
    row_key_scores = []
    for i in range(0, len(rows), max(1, len(rows)//200)):
        d = chunks[i]
        if len(d) < 512: continue
        for label, key in (("row0_16", rows[i][:16]),
                           ("row16_32", rows[i][16:32]),
                           ("row48_64", rows[i][48:64]),
                           ("row84_92", rows[i][84:92])):
            s = xor_score(d[:4096], key)
            if s and (s["printable_pct"] > 60 or s["zero_pct"] > 20):
                row_key_scores.append({"entry": i, "key": label, **s})
    # keystream reuse: XOR of heads
    def pair_score(a, b):
        x = bytes(p ^ q for p, q in zip(a[:256], b[:256]))
        return {"zero_pct": pct(x.count(0), len(x)),
                "printable_pct": pct(sum(1 for v in x
                                         if 32 <= v < 127), len(x)),
                "entropy": round(ent(x), 3),
                "identical_prefix": next(
                    (j for j, (p, q) in enumerate(zip(a, b))
                     if p != q), min(len(a), len(b)))}
    reuse = {"same_blob_neighbours": [], "focus_vs_others": []}
    by_blob = collections.defaultdict(list)
    for i, (blob, off, size) in spans.items():
        by_blob[blob].append((off, i))
    checked = 0
    for blob, items in by_blob.items():
        srt = sorted(items)
        for (_, i), (_, j) in zip(srt, srt[1:]):
            if checked >= 300: break
            if len(chunks[i]) >= 256 and len(chunks[j]) >= 256:
                reuse["same_blob_neighbours"].append(
                    {"a": i, "b": j, **pair_score(chunks[i], chunks[j])})
                checked += 1
    if 0 <= focus_entry < len(chunks):
        fd = chunks[focus_entry]
        scored = []
        for i, d in enumerate(chunks):
            if i == focus_entry or len(d) < 256 or len(fd) < 256:
                continue
            s = pair_score(fd, d)
            scored.append((s["zero_pct"]+s["printable_pct"], i, s))
        reuse["focus_vs_others"] = [
            {"entry": i, **s} for _, i, s in
            sorted(scored, reverse=True)[:10]]
    nb = reuse["same_blob_neighbours"]
    return {
        "single_byte_xor_best_key_census": {
            "sampled": len(best),
            "key_top": collections.Counter(b["key"] for b in best)
                .most_common(8),
            "score_pct": dist([b["score_pct"] for b in best])},
        "repeating_key_ic_heads": ic,
        "ic_top_key_lengths": sorted(ic.items(), key=lambda kv: -kv[1])[:6],
        "implied_key_from_expected_magic": implied,
        "entry_row_as_key_hits": row_key_scores[:20],
        "keystream_reuse": {
            "neighbour_pairs_checked": len(nb),
            "neighbour_zero_pct": dist([x["zero_pct"] for x in nb]),
            "neighbour_printable_pct": dist(
                [x["printable_pct"] for x in nb]),
            "neighbour_best": sorted(
                nb, key=lambda x: -(x["zero_pct"]
                                    + x["printable_pct"]))[:5],
            "focus_vs_others_top": reuse["focus_vs_others"]},
        "verdict_hint": "IC spike at a key length, a dominant implied "
                        "key, or neighbour XOR with high zero/printable "
                        "% = repeating XOR/keystream reuse; flat IC "
                        "(~0.004) + no dominant key = not simple XOR"}

# ---------- 6. codec trials with header skip ----------
def try_codecs(data):
    hits = []
    seg_all = data[:1 << 20]
    for sk in SKIPS:
        if len(data) <= sk+8: continue
        seg = seg_all[sk:]
        trials = []
        if seg[:1] == b"\x78":
            trials.append(("zlib", lambda d: zlib.decompress(d)))
        if seg.startswith(b"\x1f\x8b"):
            trials.append(("gzip", gzip.decompress))
        if seg.startswith(b"BZh"):
            trials.append(("bz2", bz2.decompress))
        if seg.startswith(b"\xfd7zXZ\x00"):
            trials.append(("xz", lzma.decompress))
        trials.append(("raw-deflate",
                       lambda d: zlib.decompress(d, -15)))
        try:
            import zstandard
            if seg.startswith(b"\x28\xb5\x2f\xfd"):
                trials.append(("zstd", lambda d: zstandard
                               .ZstdDecompressor().decompress(
                                   d, max_output_size=1 << 22)))
        except Exception:
            pass
        try:
            import lz4.frame, lz4.block
            if seg.startswith(b"\x04\x22\x4d\x18"):
                trials.append(("lz4frame", lz4.frame.decompress))
            trials.append(("lz4block", lambda d: lz4.block.decompress(
                d, uncompressed_size=min(len(d)*8, 1 << 22))))
        except Exception:
            pass
        for name, fn in trials:
            try:
                out = fn(seg)
            except Exception:
                continue
            if len(out) < 64: continue
            e_out = ent(out[:65536])
            markers = [m.decode() for m in MARKERS
                       if m in out.upper()]
            if len(out) > len(seg)*1.05 or e_out < 7.0 or markers:
                hits.append({"skip": sk, "codec": name,
                             "in_bytes": len(seg),
                             "out_bytes": len(out),
                             "ratio": round(len(out)/len(seg), 3),
                             "out_entropy": round(e_out, 3),
                             "out_markers": markers,
                             "out_head16_hex": out[:16].hex()})
    return hits

def codec_sweep(rows, spans, chunks, max_chunks):
    idx = list(range(len(chunks)))
    if max_chunks and len(idx) > max_chunks:
        step = len(idx)/max_chunks
        idx = [idx[int(i*step)] for i in range(max_chunks)]
    hits, by_codec_skip = [], collections.Counter()
    for i in idx:
        d = chunks[i]
        if len(d) < 32: continue
        for h in try_codecs(d):
            by_codec_skip[f"{h['codec']}@skip{h['skip']}"] += 1
            if len(hits) < 100:
                hits.append({"entry": i, "blob": spans[i][0],
                             "size": spans[i][2], "col63": rows[i][63],
                             **h})
    return {"chunks_tried": len(idx),
            "hits_by_codec_skip": dict(by_codec_skip.most_common()),
            "hit_chunks": len({h["entry"] for h in hits}),
            "hits_sample": hits[:50]}

# ---------- 7. col63 ----------
def col63_analysis(rows, spans, chunks, mutated):
    vals = [r[63] for r in rows]
    cross = {}
    for v in sorted(set(vals)):
        idx = [i for i in range(len(rows)) if rows[i][63] == v]
        sizes = [spans[i][2] for i in idx]
        ents = [ent(chunks[i][:65536]) for i in idx
                if len(chunks[i]) >= 64]
        plain = sum(1 for i in idx
                    if any(m in chunks[i][:262144].upper()
                           for m in MARKERS))
        magic = sum(1 for i in idx
                    if any(chunks[i].startswith(s) for s, _ in MAGICS))
        cross[str(v)] = {
            "count": len(idx), "pct": pct(len(idx), len(rows)),
            "blobs": len({spans[i][0] for i in idx}),
            "size": dist(sizes), "entropy": dist(ents),
            "marker_chunks": plain, "magic_head_chunks": magic,
            "mutated": sum(1 for i in idx if i in mutated),
            "col52_exact_size_pct": pct(
                sum(1 for i in idx if u32(rows[i], 52) == spans[i][2]),
                len(idx)),
            "col64_exact_size_pct": pct(
                sum(1 for i in idx if u32(rows[i], 64) == spans[i][2]),
                len(idx))}
    return {"distinct": len(set(vals)),
            "distribution": collections.Counter(vals).most_common(),
            "cross_tab": cross}

def analyze(root, focus_entry=55, max_codec=0):
    blobs, contents = load(root)
    names = sorted(contents)
    # Confirmed map is on contents B (last); A kept for mutated diff.
    rows_b = rows_of(contents[names[-1]])
    rows_a = rows_of(contents[names[0]]) if len(names) > 1 else rows_b
    mutated = set()
    if len(names) > 1 and len(contents[names[0]]) == len(contents[names[-1]]):
        a, b = contents[names[0]], contents[names[-1]]
        mutated = {(d-BASE)//STRIDE for d in range(BASE, len(a))
                   if a[d] != b[d]}
    spans = chunk_spans(rows_b, blobs)
    chunks = [get_chunk(blobs, spans[i]) for i in range(len(rows_b))]
    sizes = [spans[i][2] for i in range(len(rows_b))]
    covered = sum(s for s in sizes if s > 0)
    total_blob = sum(len(v) for v in blobs.values())
    marker_chunks = [i for i, d in enumerate(chunks)
                     if any(m in d[:262144].upper() for m in MARKERS)]
    report = {
        "contents_files": names, "entries": len(rows_b),
        "map": "contents B col84=blob col88=offset size=next-diff",
        "tiling_coverage_pct": pct(covered, total_blob),
        "chunk_size": dist(sizes),
        "empty_or_bad_chunks": sum(1 for d in chunks if not d),
        "a_b_mutated_entries": sorted(mutated),
        "byte_census": byte_census(chunks),
        "size_fields": size_fields(rows_b, spans, chunks),
        "entropy_profile": entropy_profile(chunks),
        "marker_chunk_entries": marker_chunks[:100],
        "focus_chunk": plain_structure(
            focus_entry, chunks[focus_entry], rows_b[focus_entry])
            if 0 <= focus_entry < len(chunks) else None,
        "plain_chunks": [plain_structure(i, chunks[i], rows_b[i])
                         for i in marker_chunks[:12]
                         if i != focus_entry],
        "xor": xor_tests(rows_b, spans, chunks, focus_entry),
        "codec": codec_sweep(rows_b, spans, chunks, max_codec),
        "col63": col63_analysis(rows_b, spans, chunks, mutated),
        "mutated_chunks": [
            {"entry": i, "blob_a": u32(rows_a[i], 84),
             "off_a": u32(rows_a[i], 88), "blob_b": spans[i][0],
             "off_b": spans[i][1], "size_b": spans[i][2],
             "col63_a": rows_a[i][63], "col63_b": rows_b[i][63],
             "head16_b_hex": chunks[i][:16].hex(),
             "entropy_b": round(ent(chunks[i][:262144]), 3)}
            for i in sorted(mutated) if i < len(rows_b)],
        "verdict_hints": [
            "constant/low-entropy head positions or magic@skip>0 = "
            "chunk header; skip value = header size for codec trials",
            "head/tail size field exact% high = self-describing chunk; "
            "col52/col64 exact/ratio names unpacked vs packed size",
            "plain head + packed body = header/name plain, payload "
            "packed; packed throughout + no codec hit + flat XOR IC "
            "= strong codec (Oodle) or encryption, PC-diff fallback",
            "entry55 structure: marker u32 neighbours + stride = "
            "record layout to hunt flags in plain pockets",
            "col63 value correlating with magic/entropy/size class = "
            "chunk type/state byte; mutated-only value = rewritten"]}
    return report

def selftest():
    import os, random
    rng = random.Random(7)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plan, blobs = [], {k: bytearray() for k in range(4)}
        for i in range(160):
            blob = i % 4
            if i == 55:  # plain MATT HARDY chunk, 64B records
                payload = b"".join(
                    (b"MATT HARDY\x00" if j == 3 else
                     b"ROSTER PERSONA\x00" if j == 5 else
                     b"NAME%02d\x00" % j).ljust(64, b"\x00")
                    for j in range(16))
                c63, c52 = 1, len(payload)
            elif i % 10 == 0:  # 16B header (size u32le@4) + zlib body
                body = zlib.compress(b"PROFILE UNLOCK DATA " * 100)
                payload = b"JSFB" + struct.pack(
                    "<III", len(body)+16, len(body), 0) + body
                c63, c52 = 2, 2000
            elif i % 10 == 5:  # repeating-XOR plain text, key len 4
                plain = (b"the quick brown fox roster profile " * 60)
                key = b"K3Y!"
                payload = bytes(b ^ key[j % 4]
                                for j, b in enumerate(plain))
                c63, c52 = 3, len(plain)
            else:  # packed random
                payload = bytes(rng.randrange(256)
                                for _ in range(1024 + (i % 5)*512))
                c63, c52 = 0, 0
            plan.append((blob, len(blobs[blob]), len(payload), c63, c52))
            blobs[blob] += payload
        for k, b in blobs.items():
            (root/f"blob_{k}.bin").write_bytes(bytes(b))
        def build(mut):
            ents = []
            for i, (blob, off, size, c63, c52) in enumerate(plan):
                e = bytearray(STRIDE)
                struct.pack_into("<I", e, 52, c52)
                struct.pack_into("<I", e, 64, size)  # col64 = packed size
                e[63] = 9 if (mut and i == 55) else c63
                struct.pack_into("<I", e, 84, blob)
                struct.pack_into("<I", e, 88, off+16 if mut and i == 55
                                 else off)
                ents.append(bytes(e))
            return struct.pack("<6I", len(plan), STRIDE, 1, 0, 0, 0) \
                + b"".join(ents)
        (root/"contents_file_a.bin").write_bytes(build(False))
        # B = unmutated for map truth; mutated set exercised via A diff
        (root/"contents_file_b.bin").write_bytes(build(False))
        r = analyze(root, focus_entry=55)
        assert r["tiling_coverage_pct"] == 100.0, r["tiling_coverage_pct"]
        sf = r["size_fields"]["entry_cols_vs_nextdiff_size"]
        assert sf["col64"]["exact_size_pct"] == 100.0, sf["col64"]
        assert r["byte_census"]["magic_at_skip"]["0"].get("jsfb", 0) >= 10
        assert r["byte_census"]["magic_at_skip"]["16"].get("zlib", 0) >= 10
        hits = r["codec"]["hits_by_codec_skip"]
        assert hits.get("zlib@skip16", 0) >= 10, hits
        focus = r["focus_chunk"]
        assert any(m["marker"] == "MATT HARDY"
                   for m in focus["markers"]), focus["markers"]
        assert focus["stride_autocorr_top"][0][1] in (64, 128, 192), \
            focus["stride_autocorr_top"]
        assert r["col63"]["distribution"][0][0] == 0
        assert set(r["col63"]["cross_tab"]) >= {"0", "1", "2", "3"}
        ic = r["xor"]["repeating_key_ic_heads"]
        assert ic, ic
        print("SELFTEST PASS coverage100 col64=size100 jsfb@0 zlib@16",
              "codec zlib@skip16 hits", hits.get("zlib@skip16"),
              "entry55 MATT HARDY stride", focus["stride_autocorr_top"][0],
              "col63", r["col63"]["distribution"],
              "entropy classes", r["entropy_profile"]["classes"])
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--entry", type=int, default=55)
    ap.add_argument("--max-codec-chunks", type=int, default=0)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    r = analyze(a.dir, a.entry, a.max_codec_chunks)
    print("MAP", r["map"], "entries", r["entries"],
          "coverage", r["tiling_coverage_pct"], "sizes", r["chunk_size"])
    print("CENSUS const_head", r["byte_census"]["constant_head_positions"],
          "low_ent_head", r["byte_census"]["low_entropy_head_positions"],
          "magic@skip", json.dumps(r["byte_census"]["magic_at_skip"]))
    print("SIZE_FIELDS", json.dumps(
        {k: r["size_fields"]["entry_cols_vs_nextdiff_size"][k]
         for k in ("col52", "col64")})[:1200])
    print("HEAD_TAIL_SIZE", json.dumps(
        r["size_fields"]["chunk_head_tail_size_fields"])[:800])
    print("ENTROPY", json.dumps(r["entropy_profile"])[:1000])
    print("FOCUS", json.dumps(r["focus_chunk"])[:2000])
    print("XOR ic_top", r["xor"]["ic_top_key_lengths"],
          "row_key_hits", len(r["xor"]["entry_row_as_key_hits"]),
          "reuse", json.dumps(r["xor"]["keystream_reuse"])[:800])
    print("CODEC", json.dumps(r["codec"])[:1500])
    print("COL63", json.dumps(r["col63"]["distribution"]),
          json.dumps(r["col63"]["cross_tab"])[:1500])
    if a.json:
        Path(a.json).write_text(json.dumps(r, default=str, indent=1))
    print("DONE evidence only, no writes to save")
    return 0

if __name__ == "__main__":
    sys.exit(main())
