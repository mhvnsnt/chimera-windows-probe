#!/usr/bin/env python3
"""WWE 2K26 per-type codec attack - EVIDENCE ONLY, no save writes.

Confirmed inputs (2026-12-17 real evidence, parent handoff):
 chunk = 16B header + payload; header u32le@+8 = payload size
 (= entry col64 in 97.5%); entry col52 = type enum, 22 values;
 entry col63 = A/B slot byte; entry55 payload raw-deflate@16;
 only 41/7,536 chunks raw-deflate hit. Contents B map: col84=blob,
 col88=offset, chunk size=next sorted offset (last=blob end),
 col4=u32 timestamp, 7,536 entries x 96B after 24B header.

Question: codec is per col52 type, not global. Group by type and
attack each family separately:
 1. Per type: count/blobs/size, col63 A/B split, mutated A/B count,
    timestamp recency (col4 rank), entropy (head16/payload/tail),
    size ratios (payload/chunk, header fields vs payload).
 2. Header fields per type: bytes 0..15 census (distinct/entropy/
    top), u16/u32 LE/BE at +0/+4/+8/+12 distributions, +12..15
    deep-dive (is +12 decompressed size? ratio +12/payload, exact
    multiples, correlation with payload, constant per type?),
    entry cols 48/56/60/68/72/76/80/92 vs payload (decompressed
    size candidates), header+8 vs col64 vs chunk-16 exact%.
 3. Codec trials PER TYPE at skip16 (and skip0 control), stratified
    sample (smallest/largest/recent/mutated/entry55 first):
    raw-deflate, zlib, gzip, bz2, xz, lz4 frame, lz4 block,
    zstd frame, Oodle LZ (Kraken/Mermaid/Selkie family - one
    OodleLZ_Decompress entry point, stream self-describes; needs
    oo2core DLL via $OODLE_DLL or cwd, absence reported, never
    downloaded), Bink/BK2 magic detection (no decoder).
    Decompressed-size guesses for block codecs (lz4block/oodle):
    header+12, entry cols, payload x2/x4/x8/x16, 64K/128K/256K/
    1M block sizes - each guess tried, winning guess recorded.
    Strict hit: output >=64B AND (markers OR entropy<7.0 OR
    printable+zero>55%) AND (expands>1.02x OR markers); raw-deflate
    also records consumed fraction (unused_data) so partial-stream
    false hits are visible.
 4. Plain markers per type: ASCII + UTF-16LE known markers, string
    runs, zero/printable %, plain pockets inside packed types.
 5. Profile/unlock candidates: types scored on small median size,
    recent timestamps, A/B mutated entries, marker hits, codec
    hits, small count. Candidate entries listed (entry/type/size/
    col63/mutated/marker/codec) - no GUIDs/identifiers/secrets,
    <=16B head hex only on named candidates.
Usage: wwe_per_type_codec.py <sealed-dir> [--json out.json]
       [--per-type-cap 200] [--entry 55]
       wwe_per_type_codec.py --selftest"""
import argparse, bz2, collections, ctypes, gzip, json, lzma, math
import os, re, statistics, struct, sys, tempfile, zlib
from pathlib import Path

BASE, STRIDE, HDR = 24, 96, 16
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY",
           b"HARDY", b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER",
           b"MYFACTION", b"MY FACTION", b"UNIVERSE", b"CHAMPION",
           b"SETTINGS", b"OPTIONS", b"SAVE", b"CAW", b"ENTRANCE"]
MAGICS = [(b"\x78\x01", "zlib-lo"), (b"\x78\x9c", "zlib"),
          (b"\x78\xda", "zlib-hi"), (b"\x1f\x8b", "gzip"),
          (b"\x28\xb5\x2f\xfd", "zstd"), (b"\x04\x22\x4d\x18", "lz4frame"),
          (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "xz"),
          (b"BK2", "bink2"), (b"BIK", "bink1"), (b"CAK", "cak"),
          (b"JSFB", "jsfb"), (b"\x89PNG", "png"), (b"DDS ", "dds"),
          (b"OggS", "ogg"), (b"RIFF", "riff"),
          (b"SQLite format 3\x00", "sqlite")]
ENTRY_COLS = (48, 56, 60, 68, 72, 76, 80, 92)
BLOCK_SIZES = (65536, 131072, 262144, 524288, 1048576, 4194304)
MAX_OUT = 64 << 20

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
    den = math.sqrt(sum((x-mx)**2 for x in xs) *
                    sum((y-my)**2 for y in ys))
    return round(sum((x-mx)*(y-my) for x, y in zip(xs, ys))/den, 4) \
        if den else None

def load(root):
    blobs, contents = {}, {}
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file()):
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

# ---------- decompressed-size guesses ----------
def size_guesses(row, chunk):
    """Plausible decompressed sizes for block codecs, labelled."""
    payload = max(0, len(chunk)-HDR)
    cand = []
    if len(chunk) >= HDR:
        cand.append(("hdr+12", struct.unpack_from("<I", chunk, 12)[0]))
        cand.append(("hdr+0", struct.unpack_from("<I", chunk, 0)[0]))
        cand.append(("hdr+4", struct.unpack_from("<I", chunk, 4)[0]))
    for c in ENTRY_COLS + (52, 64):
        cand.append((f"col{c}", u32(row, c)))
    for k in (2, 3, 4, 6, 8, 12, 16, 24, 32):
        cand.append((f"payloadx{k}", payload*k))
    for bs in BLOCK_SIZES:
        cand.append((f"block{bs}", bs))
        if payload > bs:
            cand.append((f"block{bs}x{math.ceil(payload/bs)}",
                         bs*math.ceil(payload/bs)))
    seen, out = set(), []
    for label, v in cand:
        if payload < v <= MAX_OUT and v not in seen:
            seen.add(v); out.append((label, v))
    return out[:24]

# ---------- codec trials ----------
_oodle = {"tried": False, "fn": None, "note": "not tried"}
def oodle_fn():
    if _oodle["tried"]: return _oodle["fn"]
    _oodle["tried"] = True
    paths = [os.environ.get("OODLE_DLL", "")]
    paths += [str(p) for p in Path(".").glob("oo2core*.dll")]
    paths += [str(p) for p in Path(".").glob("liboo2core*.so")]
    for path in paths:
        if not path or not Path(path).exists(): continue
        try:
            lib = ctypes.CDLL(path)
            fn = lib.OodleLZ_Decompress
            fn.restype = ctypes.c_ssize_t
            fn.argtypes = [ctypes.c_void_p, ctypes.c_ssize_t,
                           ctypes.c_void_p, ctypes.c_ssize_t,
                           ctypes.c_int, ctypes.c_int, ctypes.c_int,
                           ctypes.c_void_p, ctypes.c_ssize_t,
                           ctypes.c_void_p, ctypes.c_void_p,
                           ctypes.c_void_p, ctypes.c_ssize_t,
                           ctypes.c_int]
            _oodle.update(fn=fn, note=f"loaded {Path(path).name}")
            return fn
        except Exception as e:
            _oodle["note"] = f"{Path(path).name}: {type(e).__name__}"
    _oodle["note"] = "no oo2core DLL ($OODLE_DLL/cwd); Oodle " \
                     "Kraken/Mermaid/Selkie trial unavailable, " \
                     "not downloaded (proprietary)"
    return None

def oodle_decompress(seg, out_size):
    fn = oodle_fn()
    if fn is None: return None
    src = ctypes.create_string_buffer(seg, len(seg))
    dst = ctypes.create_string_buffer(out_size)
    # fuzzSafe=1, checkCRC=0, verbosity=0, threadPhase=3 (all)
    n = fn(src, len(seg), dst, out_size, 1, 0, 0,
           None, 0, None, None, None, 0, 3)
    if n <= 0: raise ValueError(f"oodle ret {n}")
    return dst.raw[:n]

def score_out(seg, out):
    if out is None or len(out) < 64: return None
    up = out.upper()
    markers = [m.decode() for m in MARKERS if m in up]
    e = ent(out[:65536])
    printable = pct(sum(1 for b in out[:65536] if 32 <= b < 127),
                    min(len(out), 65536))
    zero = pct(out[:65536].count(0), min(len(out), 65536))
    expands = len(out) > len(seg)*1.02
    if markers or (expands and (e < 7.0 or printable+zero > 55)):
        return {"out_bytes": len(out),
                "ratio": round(len(out)/max(1, len(seg)), 3),
                "out_entropy": round(e, 3), "markers": markers,
                "printable_pct": printable, "zero_pct": zero,
                "out_head16_hex": out[:16].hex()}
    return None

def try_codecs(row, chunk):
    """Trials at skip16 (payload) + skip0 control. Returns hits."""
    hits = []
    for skip in (HDR, 0):
        seg = chunk[skip:skip+(8 << 20)]
        if len(seg) < 16: continue
        trials = []
        # raw deflate with consumed-fraction evidence
        def raw_deflate(d):
            o = zlib.decompressobj(-15)
            out = o.decompress(d, MAX_OUT)
            raw_deflate.consumed = len(d)-len(o.unused_data)
            raw_deflate.eof = o.eof
            return out
        trials.append(("raw-deflate", raw_deflate, None))
        if seg[:1] == b"\x78":
            trials.append(("zlib", zlib.decompress, None))
        if seg.startswith(b"\x1f\x8b"):
            trials.append(("gzip", gzip.decompress, None))
        if seg.startswith(b"BZh"):
            trials.append(("bz2", bz2.decompress, None))
        if seg.startswith(b"\xfd7zXZ\x00"):
            trials.append(("xz", lzma.decompress, None))
        try:
            import zstandard
            if seg.startswith(b"\x28\xb5\x2f\xfd"):
                trials.append(("zstd", lambda d: zstandard
                               .ZstdDecompressor().decompress(
                                   d, max_output_size=MAX_OUT), None))
        except Exception:
            pass
        lz4_block = None
        try:
            import lz4.frame, lz4.block
            if seg.startswith(b"\x04\x22\x4d\x18"):
                trials.append(("lz4frame", lz4.frame.decompress, None))
            lz4_block = lz4.block.decompress
        except Exception:
            pass
        guesses = size_guesses(row, chunk) if skip == HDR else []
        if lz4_block:
            for label, gs in guesses:
                trials.append(("lz4block",
                               lambda d, gs=gs: lz4_block(
                                   d, uncompressed_size=gs), label))
        if oodle_fn() is not None:
            for label, gs in guesses:
                trials.append(("oodle-lz(kraken/mermaid/selkie)",
                               lambda d, gs=gs: oodle_decompress(d, gs),
                               label))
        seen_codec = set()
        for name, fn, guess in trials:
            if name in seen_codec: continue  # first winning guess wins
            try:
                out = fn(seg)
            except Exception:
                continue
            s = score_out(seg, out)
            if not s: continue
            seen_codec.add(name)
            hit = {"skip": skip, "codec": name, "in_bytes": len(seg),
                   **s}
            if guess: hit["size_guess"] = guess
            if name == "raw-deflate":
                hit["consumed_pct"] = pct(
                    getattr(raw_deflate, "consumed", 0), len(seg))
                hit["stream_eof"] = bool(
                    getattr(raw_deflate, "eof", False))
            hits.append(hit)
    return hits

def plain_markers(data):
    up = data.upper()
    found = {}
    for m in MARKERS:
        n = up.count(m)
        n16 = up.count(b"".join(bytes([c, 0]) for c in m))
        if n or n16:
            found[m.decode()] = {"ascii": n, "utf16le": n16}
    strings = [len(m.group()) for m in
               re.finditer(rb"[\x20-\x7e]{4,}", data[:262144])]
    return {"markers": found, "string_runs_256k": len(strings),
            "string_bytes_256k": sum(strings),
            "zero_pct": pct(data.count(0), len(data)),
            "printable_pct": pct(sum(1 for b in data[:262144]
                                     if 32 <= b < 127),
                                 min(len(data), 262144))}

# ---------- per-type analysis ----------
def header_fields(rows, idx, chunks, spans):
    heads = [chunks[i][:HDR] for i in idx if len(chunks[i]) >= HDR]
    byte_census = {}
    for pos in range(HDR):
        vals = [h[pos] for h in heads]
        if not vals: continue
        top = collections.Counter(vals).most_common(3)
        byte_census[f"+{pos}"] = {
            "distinct": len(set(vals)),
            "entropy": round(ent(bytes(vals)), 3),
            "top": [[hex(v), n, pct(n, len(vals))] for v, n in top],
            "constant": len(set(vals)) == 1}
    fields = {}
    payloads = [max(0, spans[i][2]-HDR) for i in idx]
    for off in (0, 4, 8, 12):
        for fmt, nm in (("<I", "u32le"), (">I", "u32be")):
            vals = [struct.unpack_from(fmt, chunks[i], off)[0]
                    for i in idx if len(chunks[i]) >= HDR]
            if not vals: continue
            fields[f"+{off}:{nm}"] = {
                "distinct": len(set(vals)),
                "constant": len(set(vals)) == 1,
                "value_if_constant": vals[0]
                    if len(set(vals)) == 1 else None,
                "dist": dist(vals),
                "eq_payload_pct": pct(
                    sum(1 for v, p in zip(vals, payloads) if v == p),
                    len(vals)),
                "eq_chunk_pct": pct(
                    sum(1 for v, i in zip(vals, idx)
                        if v == spans[i][2]), len(vals)),
                "ratio_to_payload": dist(
                    [v/p for v, p in zip(vals, payloads)
                     if p > 0 and 0 < v <= MAX_OUT]),
                "corr_payload": corr(vals, payloads)}
    # +12..15 deep-dive: decompressed-size hypothesis
    v12 = [struct.unpack_from("<I", chunks[i], 12)[0]
           for i in idx if len(chunks[i]) >= HDR]
    ratios = [v/p for v, p in zip(v12, payloads)
              if p > 0 and 0 < v <= MAX_OUT]
    plus12 = {
        "u32le": fields.get("+12:u32le", {}),
        "bytes12_15_top": [[k.hex(), n] for k, n in
                           collections.Counter(
                               chunks[i][12:16] for i in idx
                               if len(chunks[i]) >= HDR).most_common(5)],
        "gt_payload_pct": pct(sum(1 for v, p in zip(v12, payloads)
                                  if v > p), len(v12)),
        "ratio_band_1_32_pct": pct(
            sum(1 for r in ratios if 1 < r <= 32), len(ratios)),
        "exact_block_multiple_pct": pct(
            sum(1 for v in v12 if v and any(v % bs == 0
                                            for bs in BLOCK_SIZES)),
            len(v12)),
        "verdict": "decompressed-size candidate" if ratios and
            pct(sum(1 for r in ratios if 1 < r <= 32),
                len(ratios)) > 80 else
            "not a plain decompressed size (constant/flags/hash?)"}
    entry_cols = {}
    for c in ENTRY_COLS:
        vals = [u32(rows[i], c) for i in idx]
        entry_cols[f"col{c}"] = {
            "distinct": len(set(vals)),
            "nonzero_pct": pct(sum(1 for v in vals if v), len(vals)),
            "eq_payload_pct": pct(
                sum(1 for v, p in zip(vals, payloads) if v == p),
                len(vals)),
            "ratio_to_payload": dist(
                [v/p for v, p in zip(vals, payloads)
                 if p > 0 and 0 < v <= MAX_OUT]),
            "corr_payload": corr(vals, payloads)}
    hdr8 = [struct.unpack_from("<I", chunks[i], 8)[0]
            for i in idx if len(chunks[i]) >= HDR]
    return {
        "byte_census": byte_census,
        "constant_positions": [k for k, v in byte_census.items()
                               if v["constant"]],
        "u32_fields": fields, "plus12_15": plus12,
        "entry_cols_vs_payload": entry_cols,
        "hdr8_eq_col64_pct": pct(
            sum(1 for v, i in zip(hdr8, idx)
                if v == u32(rows[i], 64)), len(hdr8)),
        "hdr8_eq_chunk_minus16_pct": pct(
            sum(1 for v, p in zip(hdr8, payloads) if v == p),
            len(hdr8)),
        "col64_eq_chunk_minus16_pct": pct(
            sum(1 for i, p in zip(idx, payloads)
                if u32(rows[i], 64) == p), len(idx))}

def stratified(idx, rows, spans, mutated, focus, cap):
    """Smallest/largest/recent/mutated/focus first, then stride."""
    if len(idx) <= cap: return list(idx)
    by_size = sorted(idx, key=lambda i: spans[i][2])
    by_ts = sorted(idx, key=lambda i: -u32(rows[i], 4))
    picked, seen = [], set()
    pools = [by_size[:cap//4], by_size[-cap//4:], by_ts[:cap//4],
             [i for i in idx if i in mutated], [focus]]
    for pool in pools:
        for i in pool:
            if i in idx and i not in seen and len(picked) < cap:
                seen.add(i); picked.append(i)
    step = len(idx)/max(1, cap)
    for j in range(cap):
        i = idx[int(j*step)]
        if i not in seen and len(picked) < cap:
            seen.add(i); picked.append(i)
    return picked

def analyze(root, focus=55, per_type_cap=200):
    blobs, contents = load(root)
    names = sorted(contents)
    rows = rows_of(contents[names[-1]])          # contents B
    rows_a = rows_of(contents[names[0]]) if len(names) > 1 else rows
    mutated = set()
    if len(names) > 1 and len(contents[names[0]]) == \
            len(contents[names[-1]]):
        a, b = contents[names[0]], contents[names[-1]]
        mutated = {(d-BASE)//STRIDE for d in range(BASE, len(a))
                   if a[d] != b[d]}
    spans = chunk_spans(rows, blobs)
    chunks = [get_chunk(blobs, spans[i]) for i in range(len(rows))]
    types = collections.defaultdict(list)
    for i, r in enumerate(rows):
        types[u32(r, 52)].append(i)
    ts_sorted = sorted(u32(r, 4) for r in rows)
    def ts_pct(v):
        import bisect
        return pct(bisect.bisect_left(ts_sorted, v), len(ts_sorted))
    per_type, candidates = {}, []
    total_codec_hits = collections.Counter()
    for t in sorted(types):
        idx = types[t]
        sizes = [spans[i][2] for i in idx]
        payloads = [max(0, s-HDR) for s in sizes]
        ents_pay = [ent(chunks[i][HDR:HDR+65536]) for i in idx
                    if len(chunks[i]) > HDR]
        ents_head = [ent(chunks[i][:HDR]) for i in idx
                     if len(chunks[i]) >= HDR]
        magic_at = {str(sk): dict(collections.Counter(
            name for i in idx for sig, name in MAGICS
            if chunks[i][sk:sk+16].startswith(sig)).most_common())
            for sk in (0, HDR)}
        sample = stratified(idx, rows, spans, mutated, focus,
                            per_type_cap)
        codec_hits, hit_entries = collections.Counter(), []
        for i in sample:
            for h in try_codecs(rows[i], chunks[i]):
                codec_hits[f"{h['codec']}@skip{h['skip']}"] += 1
                total_codec_hits[f"type{t}:{h['codec']}@skip"
                                 f"{h['skip']}"] += 1
                if len(hit_entries) < 30:
                    hit_entries.append({"entry": i, **h})
        plain = [plain_markers(chunks[i][HDR:]) for i in sample]
        marker_tot = collections.Counter()
        for p in plain:
            for m, c in p["markers"].items():
                marker_tot[m] += c["ascii"] + c["utf16le"]
        mut_idx = [i for i in idx if i in mutated]
        rec = {
            "type_col52": t, "count": len(idx),
            "pct_of_entries": pct(len(idx), len(rows)),
            "blobs": len({spans[i][0] for i in idx}),
            "chunk_size": dist(sizes), "payload_size": dist(payloads),
            "payload_over_chunk": dist(
                [p/s for p, s in zip(payloads, sizes) if s]),
            "entropy_head16": dist(ents_head),
            "entropy_payload_sample": dist(ents_pay),
            "entropy_payload_gt795_pct": pct(
                sum(1 for e in ents_pay if e > 7.95), len(ents_pay)),
            "col63_ab_split": dict(collections.Counter(
                rows[i][63] for i in idx).most_common()),
            "col63_a_vs_b": {
                "a": dict(collections.Counter(
                    rows_a[i][63] for i in idx).most_common()),
                "b": dict(collections.Counter(
                    rows[i][63] for i in idx).most_common())},
            "mutated_entries": mut_idx[:50],
            "mutated_count": len(mut_idx),
            "timestamp_col4": {
                "dist": dist([u32(rows[i], 4) for i in idx]),
                "max_ts_percentile": ts_pct(
                    max(u32(rows[i], 4) for i in idx)),
                "recent_top_decile_count": sum(
                    1 for i in idx
                    if ts_pct(u32(rows[i], 4)) >= 90)},
            "magic_at_skip": magic_at,
            "header": header_fields(rows, idx, chunks, spans),
            "codec_sampled": len(sample),
            "codec_hits": dict(codec_hits.most_common()),
            "codec_hit_rate_pct": pct(
                len({h["entry"] for h in hit_entries}), len(sample)),
            "codec_hit_entries": hit_entries,
            "plain_sample": {
                "marker_totals": dict(marker_tot.most_common()),
                "chunks_with_markers": sum(
                    1 for p in plain if p["markers"]),
                "zero_pct": dist([p["zero_pct"] for p in plain]),
                "printable_pct": dist(
                    [p["printable_pct"] for p in plain]),
                "string_runs_256k": dist(
                    [p["string_runs_256k"] for p in plain])},
            "focus_entry_in_type": focus in idx}
        # profile/unlock candidate score (transparent, additive)
        score, why = 0, []
        med = rec["chunk_size"].get("median", 1 << 30)
        if med <= 8192: score += 3; why.append(f"small median {med}B")
        elif med <= 65536: score += 1; why.append(f"median {med}B")
        if mut_idx:
            score += 3; why.append(f"{len(mut_idx)} A/B mutated")
        if rec["timestamp_col4"]["recent_top_decile_count"]:
            score += 2; why.append(
                f"{rec['timestamp_col4']['recent_top_decile_count']}"
                " recent (top-decile ts)")
        if marker_tot:
            score += 3; why.append(f"markers {dict(marker_tot)}")
        if codec_hits:
            score += 2; why.append(f"codec hits {dict(codec_hits)}")
        if len(idx) <= 64:
            score += 1; why.append(f"small family n={len(idx)}")
        if rec["entropy_payload_gt795_pct"] < 50:
            score += 1; why.append("payload not packed throughout")
        rec["candidate_score"] = score
        rec["candidate_why"] = why
        per_type[str(t)] = rec
        if score >= 4:
            cand_entries = sorted(
                set(mut_idx + [h["entry"] for h in hit_entries] +
                    sorted(idx, key=lambda i: spans[i][2])[:5] +
                    sorted(idx, key=lambda i: -u32(rows[i], 4))[:5]))
            candidates.append({
                "type_col52": t, "score": score, "why": why,
                "entries": [{
                    "entry": i, "size": spans[i][2],
                    "col63": rows[i][63],
                    "col63_a": rows_a[i][63],
                    "mutated": i in mutated,
                    "ts_percentile": ts_pct(u32(rows[i], 4)),
                    "head16_hex": chunks[i][:16].hex(),
                    "payload_entropy": round(
                        ent(chunks[i][HDR:HDR+65536]), 3),
                    "markers": plain_markers(
                        chunks[i][HDR:])["markers"]}
                    for i in cand_entries[:20]]})
    candidates.sort(key=lambda c: -c["score"])
    return {
        "contents_files": names, "entries": len(rows),
        "map": "contents B col84=blob col88=offset size=next-diff; "
               "chunk=16B header+payload, hdr u32le@+8=payload="
               "col64 (97.5% prior), col52=type, col63=A/B slot",
        "types_distinct": len(types),
        "type_counts": {str(t): len(types[t]) for t in sorted(types)},
        "a_b_mutated_entries": sorted(mutated),
        "focus_entry": focus,
        "focus_type": u32(rows[focus], 52)
            if 0 <= focus < len(rows) else None,
        "oodle_status": _oodle["note"],
        "codec_hits_by_type": dict(total_codec_hits.most_common()),
        "per_type": per_type,
        "profile_unlock_candidates": candidates,
        "verdict_hints": [
            "codec hits concentrated in few types = per-type codec; "
            "41 deflate hits prior should map to entry55's type "
            "family - check focus_type codec_hits vs count",
            "type with no stdlib/lz4/zstd hit + packed entropy + "
            "hdr+12 ratio 1..32 = Oodle (Kraken/Mermaid/Selkie) or "
            "encryption; +12 then is the decompressed-size guess "
            "to feed OodleLZ_Decompress when oo2core is available",
            "hdr+12 constant per type = type/flags field, not size; "
            "hdr+0/+4 constant per type = magic/version per family",
            "small+recent+mutated+marker type = profile/unlock "
            "family; its candidate entries are the diff targets "
            "for A/B and PC-trainer comparison",
            "Bink magic per type = video chunks, exclude from "
            "unlock hunt; plain-marker types parse in clear"]}

def selftest():
    import os, random
    rng = random.Random(11)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plan, blobs = [], {k: bytearray() for k in range(4)}
        # 22 types like real enum; type 7 = profile (small, recent,
        # mutated, deflate, MATT HARDY), type 3 = zlib, type 5 =
        # plain, type 9 = BK2, rest packed random w/ +12 = 4x guess
        for i in range(440):
            blob = i % 4
            t = i % 22
            ts = 1700000000 + i
            if i == 55 or t == 7:
                t = 7
                plain = (b"PROFILE UNLOCK MATT HARDY KING BOOKER "
                         b"PERSONA ROSTER " * 8)
                payload = zlib.compress(plain)[2:-4]  # raw deflate
                plus12, ts = len(plain), 1799999000 + i
            elif t == 3:
                plain = b"UNIVERSE CHAMPION DATA " * 100
                payload, plus12 = zlib.compress(plain), len(plain)
            elif t == 5:
                payload = (b"ROSTER PERSONA plain records\x00" * 40)
                plus12 = len(payload)
            elif t == 9:
                payload = b"BK2" + bytes(rng.randrange(256)
                                          for _ in range(4093))
                plus12 = 0
            else:
                payload = bytes(rng.randrange(256)
                                for _ in range(1024 + (i % 5)*512))
                plus12 = len(payload)*4
            hdr = struct.pack("<IIII", 0x57454532, t, len(payload),
                              plus12)
            chunk = hdr + payload
            plan.append((blob, len(blobs[blob]), len(chunk), t, ts,
                         len(payload)))
            blobs[blob] += chunk
        for k, b in blobs.items():
            (root/f"blob_{k}.bin").write_bytes(bytes(b))
        def build(mut):
            ents = []
            for i, (blob, off, size, t, ts, pay) in enumerate(plan):
                e = bytearray(STRIDE)
                struct.pack_into("<I", e, 4, ts)
                struct.pack_into("<I", e, 52, t)
                struct.pack_into("<I", e, 64, pay)
                e[63] = 1 if (mut and t == 7 and i % 3 == 0) else 0
                struct.pack_into("<I", e, 84, blob)
                struct.pack_into("<I", e, 88, off)
                ents.append(bytes(e))
            return struct.pack("<6I", len(plan), STRIDE, 1, 0, 0, 0) \
                + b"".join(ents)
        (root/"contents_file_a.bin").write_bytes(build(False))
        (root/"contents_file_b.bin").write_bytes(build(True))
        r = analyze(root, focus=55, per_type_cap=60)
        assert r["types_distinct"] == 22, r["type_counts"]
        assert r["focus_type"] == 7, r["focus_type"]
        t7 = r["per_type"]["7"]
        assert t7["header"]["hdr8_eq_col64_pct"] == 100.0
        assert t7["header"]["hdr8_eq_chunk_minus16_pct"] == 100.0
        assert t7["codec_hits"].get("raw-deflate@skip16", 0) >= 10, \
            t7["codec_hits"]
        assert "MATT HARDY" in t7["plain_sample"]["marker_totals"] or \
            any("MATT HARDY" in h.get("markers", [])
                for h in t7["codec_hit_entries"]), t7["plain_sample"]
        assert t7["mutated_count"] > 0
        assert t7["header"]["plus12_15"]["verdict"].startswith(
            "decompressed"), t7["header"]["plus12_15"]
        assert r["per_type"]["3"]["codec_hits"].get(
            "zlib@skip16", 0) >= 5
        assert r["per_type"]["9"]["magic_at_skip"]["16"].get(
            "bink2", 0) >= 5
        top = r["profile_unlock_candidates"][0]
        assert top["type_col52"] == 7, top
        print("SELFTEST PASS types22 focus55=type7 hdr8=col64=chunk-16"
              " 100% type7 raw-deflate@16 hits",
              t7["codec_hits"].get("raw-deflate@skip16"),
              "mutated", t7["mutated_count"],
              "candidate#1 type", top["type_col52"], "score",
              top["score"], "| oodle:", r["oodle_status"][:60])
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--entry", type=int, default=55)
    ap.add_argument("--per-type-cap", type=int, default=200)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    r = analyze(a.dir, a.entry, a.per_type_cap)
    print("MAP", r["map"], "entries", r["entries"],
          "types", r["types_distinct"], r["type_counts"],
          "focus", r["focus_entry"], "type", r["focus_type"],
          "mutated", r["a_b_mutated_entries"])
    print("OODLE", r["oodle_status"])
    print("CODEC_BY_TYPE", json.dumps(r["codec_hits_by_type"]))
    for t, rec in r["per_type"].items():
        print(f"TYPE {t} n={rec['count']} size_med="
              f"{rec['chunk_size'].get('median')} ent_pay_med="
              f"{rec['entropy_payload_sample'].get('median')} "
              f"col63={rec['col63_ab_split']} mut="
              f"{rec['mutated_count']} codec={rec['codec_hits']} "
              f"markers={rec['plain_sample']['marker_totals']} "
              f"hdr8=col64 {rec['header']['hdr8_eq_col64_pct']}% "
              f"+12:{rec['header']['plus12_15']['verdict']} "
              f"score={rec['candidate_score']} {rec['candidate_why']}")
    print("CANDIDATES", json.dumps(
        [{k: c[k] for k in ("type_col52", "score", "why")}
         for c in r["profile_unlock_candidates"]])[:2000])
    if a.json:
        Path(a.json).write_text(json.dumps(r, default=str, indent=1))
    print("DONE evidence only, no writes to save")
    return 0

if __name__ == "__main__":
    sys.exit(main())
