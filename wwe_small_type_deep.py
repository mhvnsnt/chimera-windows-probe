#!/usr/bin/env python3
"""WWE 2K26 small-type deep inspect - EVIDENCE ONLY, no save writes.

Per-type real evidence (2026-12-17 parent handoff): 202-slot parallel
families; type14391 small 280B n=1994 entropy~6; type12336 n=10
profile candidate; type26165 mutated 4/4; singletons present;
header+12 = decompressed-size candidate in main families; ZERO
strict codec hits; oo2core DLL absent.

This lane dumps STRUCTURE for focus types 12336/14391/26165/13113 +
every singleton type, and relaxes codec validation:
 1. Strings (ASCII/UTF-16LE, offsets, GUID/email redacted), zero/
    printable runs, repeated substrings, common prefix/suffix,
    per-offset byte census for fixed-size families (constant/
    entropy/top per column), record-stride guesses (size factors,
    autocorrelation of byte-equality at lags 4..128).
 2. u32 tables: LE/BE word-position census across family (distinct,
    constant, class: zero/small/enum/timestamp/size/float-like/
    packed), full word table for sampled entries (smallest/recent/
    mutated/first), u16/u8 census summary.
 3. A/B pairs col63: contents A vs B col63 flips, mutated row diffs
    (which entry cols changed, old->new u32), chunk pairing within
    type (opposite col63, same size/header, nearest index/offset)
    with payload byte-diff ranges + u32 word diffs.
 4. Oodle via pip package kraken-decompressor if importable
    (decompress(src,dst_len); pure pip, no proprietary download;
    oo2core DLL only if already present). Size guesses hdr+12
    first, then hdr+0/+4, entry cols, payload x2..x32, blocks.
    Skips 16 and 0. Import/API/error evidence recorded.
 5. Deflate RELAXED partial validation: skips 0..32, raw+zlib,
    incremental feed; record ANY output >=16B with consumed %,
    stream EOF, error, entropy/printable/markers - tiered
    strict/partial/weak so truncated/embedded streams that the
    strict >=64B+expand rule rejected become visible.
No GUIDs/identifiers/secrets; head64/tail32 hex on samples only.
Usage: wwe_small_type_deep.py <sealed-dir> [--json out.json]
       [--types 12336,14391,26165,13113] [--sample 24]
       wwe_small_type_deep.py --selftest"""
import argparse, collections, ctypes, hashlib, json, math, os, re
import statistics, struct, sys, tempfile, zlib
from pathlib import Path

BASE, STRIDE, HDR = 24, 96, 16
FOCUS = (12336, 14391, 26165, 13113)
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY",
           b"HARDY", b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER",
           b"MYFACTION", b"UNIVERSE", b"CHAMPION", b"SETTINGS"]
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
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
            "median": round(statistics.median(s), 3),
            "max": round(s[-1], 3),
            "mean": round(statistics.mean(s), 3)}
def redact(s):
    return EMAIL_RE.sub("<email>", GUID_RE.sub("<guid>", s))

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

# ---------- structure ----------
def strings_of(data, cap=40):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        out.append({"off": m.start(), "len": len(m.group()),
                    "enc": "ascii",
                    "text": redact(m.group().decode())[:80]})
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        out.append({"off": m.start(), "len": len(m.group())//2,
                    "enc": "utf16le",
                    "text": redact(m.group().decode(
                        "utf-16le", "ignore"))[:80]})
    out.sort(key=lambda s: -s["len"])
    return out[:cap]

def runs_of(data):
    def runs(pred):
        res, start = [], None
        for i, b in enumerate(data + b"\xff"):
            if pred(b) and start is None: start = i
            elif not pred(b) and start is not None:
                if i-start >= 8: res.append([start, i-start])
                start = None
        return sorted(res, key=lambda r: -r[1])[:10]
    return {"zero_runs_ge8": runs(lambda b: b == 0),
            "ff_runs_ge8": runs(lambda b: b == 0xff),
            "zero_pct": pct(data.count(0), len(data)),
            "printable_pct": pct(sum(1 for b in data
                                     if 32 <= b < 127), len(data))}

def word_class(v):
    if v == 0: return "zero"
    if v < 256: return "u8"
    if v < 65536: return "u16/enum"
    if 1577836800 < v < 1798761600: return "timestamp"
    if v < (1 << 24): return "size/offset-like"
    f = struct.unpack("<f", struct.pack("<I", v))[0]
    if math.isfinite(f) and 0.001 < abs(f) < 1e6: return "float-like"
    return "packed/hash"

def u32_table(payload):
    words = []
    for off in range(0, len(payload)-3, 4):
        v = struct.unpack_from("<I", payload, off)[0]
        words.append({"off": off, "le": v, "hex": f"{v:08x}",
                      "be": struct.unpack_from(">I", payload, off)[0],
                      "class": word_class(v)})
    return words

def column_census(payloads, cap_cols=512):
    """Per-offset byte census for fixed-size families."""
    if not payloads: return {}
    size = min(len(p) for p in payloads)
    cols = []
    for off in range(min(size, cap_cols)):
        vals = [p[off] for p in payloads if len(p) > off]
        top = collections.Counter(vals).most_common(2)
        cols.append({"off": off, "distinct": len(set(vals)),
                     "entropy": round(ent(bytes(vals)), 3),
                     "top": [[hex(v), pct(n, len(vals))]
                             for v, n in top],
                     "constant": len(set(vals)) == 1})
    return {"size_censused": min(size, cap_cols),
            "n_payloads": len(payloads),
            "constant_offsets": [c["off"] for c in cols
                                 if c["constant"]],
            "low_entropy_offsets": [c for c in cols
                                    if c["entropy"] < 1.0][:60],
            "mean_col_entropy": round(statistics.mean(
                c["entropy"] for c in cols), 3) if cols else None,
            "cols": cols if size <= 320 else cols[:64]}

def word_census(payloads):
    if not payloads: return {}
    nwords = min(len(p)//4 for p in payloads)
    out = []
    for w in range(min(nwords, 128)):
        vals = [struct.unpack_from("<I", p, w*4)[0]
                for p in payloads if len(p) >= w*4+4]
        classes = collections.Counter(word_class(v) for v in vals)
        out.append({"word": w, "off": w*4,
                    "distinct": len(set(vals)),
                    "distinct_pct": pct(len(set(vals)), len(vals)),
                    "constant": len(set(vals)) == 1,
                    "value_if_constant": vals[0]
                        if len(set(vals)) == 1 else None,
                    "classes": dict(classes.most_common()),
                    "dist": dist(vals)})
    return {"words_censused": len(out), "words": out}

def stride_guesses(payload):
    n = len(payload)
    factors = [d for d in range(4, min(n, 1024)+1) if n % d == 0]
    lags = []
    for lag in range(4, min(n//2, 256)+1, 4):
        eq = sum(1 for i in range(n-lag)
                 if payload[i] == payload[i+lag])
        lags.append((pct(eq, n-lag), lag))
    lags.sort(reverse=True)
    reps = collections.Counter(
        payload[i:i+8] for i in range(0, max(0, n-8), 4))
    return {"size": n, "divisors_4_1024": factors[:24],
            "best_lags_eq_pct": [[lag, p] for p, lag in lags[:8]],
            "repeated_8B_at_4align_top": [
                [k.hex(), c] for k, c in reps.most_common(5) if c > 1]}

def common_affix(payloads):
    if not payloads: return {}
    pre = 0
    while all(len(p) > pre for p in payloads) and \
            len({p[pre] for p in payloads}) == 1:
        pre += 1
    suf = 0
    while all(len(p) > suf for p in payloads) and \
            len({p[-1-suf] for p in payloads}) == 1:
        suf += 1
    return {"common_prefix_bytes": pre,
            "common_prefix_hex": payloads[0][:min(pre, 32)].hex(),
            "common_suffix_bytes": suf,
            "common_suffix_hex": payloads[0][len(payloads[0])-suf:
                                             ][:32].hex() if suf else ""}

# ---------- relaxed deflate ----------
def deflate_relaxed(chunk):
    """Any partial output counts as evidence, tiered."""
    best = []
    for skip in range(0, 33):
        seg = chunk[skip:skip+(2 << 20)]
        if len(seg) < 8: continue
        for name, wbits in (("raw-deflate", -15), ("zlib", 15)):
            if name == "zlib" and seg[:1] != b"\x78": continue
            o = zlib.decompressobj(wbits)
            out, err = b"", None
            try:
                out = o.decompress(seg, MAX_OUT)
                out += o.flush()
            except zlib.error as e:
                err = str(e)[:80]
                # bytewise salvage: longest valid prefix output
                o2 = zlib.decompressobj(wbits)
                salv = b""
                try:
                    for i in range(len(seg)):
                        salv += o2.decompress(seg[i:i+1], MAX_OUT)
                        if o2.eof: break
                except zlib.error:
                    pass
                if len(salv) > len(out): out = salv
            if len(out) < 16: continue
            consumed = len(seg)-len(o.unused_data) \
                if not err else None
            up = out.upper()
            markers = [m.decode() for m in MARKERS if m in up]
            e = ent(out[:65536])
            pz = pct(sum(1 for b in out[:65536]
                         if 32 <= b < 127 or b == 0),
                     min(len(out), 65536))
            tier = "strict" if (len(out) >= 64 and o.eof and
                                (markers or e < 7.0 or pz > 55)) \
                else "partial" if (len(out) >= 32 and
                                   (markers or e < 7.5 or pz > 40)) \
                else "weak"
            best.append({"skip": skip, "codec": name, "tier": tier,
                         "out_bytes": len(out),
                         "in_bytes": len(seg),
                         "consumed_pct": pct(consumed, len(seg))
                             if consumed is not None else None,
                         "stream_eof": bool(o.eof), "error": err,
                         "out_entropy": round(e, 3),
                         "printable_zero_pct": pz,
                         "markers": markers,
                         "out_head32_hex": out[:32].hex(),
                         "out_strings": strings_of(out, 10)})
    rank = {"strict": 0, "partial": 1, "weak": 2}
    best.sort(key=lambda h: (rank[h["tier"]], -h["out_bytes"]))
    return best[:6]

# ---------- oodle via kraken-decompressor pip ----------
_kraken = {"tried": False, "fn": None, "note": "not tried"}
def kraken_fn():
    if _kraken["tried"]: return _kraken["fn"]
    _kraken["tried"] = True
    for modname in ("kraken_decompressor", "kraken"):
        try:
            mod = __import__(modname)
            fn = getattr(mod, "decompress", None)
            if callable(fn):
                ver = getattr(mod, "__version__", "?")
                _kraken.update(fn=fn, note=f"{modname} {ver} "
                               "decompress(src,dst_len) importable")
                return fn
            _kraken["note"] = f"{modname} importable, no decompress()"
        except Exception as e:
            _kraken["note"] = (f"kraken-decompressor unavailable: "
                               f"{type(e).__name__} {str(e)[:100]}")
    # oo2core only if already present, never downloaded
    for path in [os.environ.get("OODLE_DLL", "")] + \
            [str(p) for p in Path(".").glob("oo2core*.dll")]:
        if not path or not Path(path).exists(): continue
        try:
            lib = ctypes.CDLL(path)
            raw = lib.OodleLZ_Decompress
            raw.restype = ctypes.c_ssize_t
            raw.argtypes = [ctypes.c_void_p, ctypes.c_ssize_t,
                            ctypes.c_void_p, ctypes.c_ssize_t,
                            ctypes.c_int, ctypes.c_int, ctypes.c_int,
                            ctypes.c_void_p, ctypes.c_ssize_t,
                            ctypes.c_void_p, ctypes.c_void_p,
                            ctypes.c_void_p, ctypes.c_ssize_t,
                            ctypes.c_int]
            def fn(seg, dst_len, _raw=raw):
                src = ctypes.create_string_buffer(seg, len(seg))
                dst = ctypes.create_string_buffer(dst_len)
                n = _raw(src, len(seg), dst, dst_len, 1, 0, 0,
                         None, 0, None, None, None, 0, 3)
                if n <= 0: raise ValueError(f"oodle ret {n}")
                return dst.raw[:n]
            _kraken.update(fn=fn, note=f"oo2core present "
                           f"{Path(path).name} (not downloaded)")
            return fn
        except Exception as e:
            _kraken["note"] += f"; oo2core {type(e).__name__}"
    return None

def size_guesses(row, chunk):
    payload = max(0, len(chunk)-HDR)
    cand = []
    if len(chunk) >= HDR:
        for off in (12, 0, 4):
            cand.append((f"hdr+{off}",
                         struct.unpack_from("<I", chunk, off)[0]))
    for c in (48, 56, 60, 68, 72, 76, 80, 92, 64):
        cand.append((f"col{c}", u32(row, c)))
    for k in (2, 3, 4, 6, 8, 12, 16, 24, 32):
        cand.append((f"payloadx{k}", payload*k))
    for bs in (65536, 131072, 262144, 1048576):
        cand.append((f"block{bs}", bs))
    seen, out = set(), []
    for label, v in cand:
        if payload < v <= MAX_OUT and v not in seen:
            seen.add(v); out.append((label, v))
    return out[:20]

def oodle_trials(row, chunk):
    fn = kraken_fn()
    if fn is None:
        return {"status": _kraken["note"], "hits": [],
                "errors": {}}
    hits, errors = [], collections.Counter()
    for skip in (HDR, 0):
        seg = chunk[skip:skip+(4 << 20)]
        if len(seg) < 16: continue
        for label, gs in size_guesses(row, chunk):
            try:
                out = fn(seg, gs)
            except Exception as e:
                errors[f"skip{skip}:{label}:{type(e).__name__}"] += 1
                continue
            if not out or len(out) < 16:
                errors[f"skip{skip}:{label}:short{len(out or b'')}"] += 1
                continue
            up = out.upper()
            markers = [m.decode() for m in MARKERS if m in up]
            e = ent(out[:65536])
            pz = pct(sum(1 for b in out[:65536]
                         if 32 <= b < 127 or b == 0),
                     min(len(out), 65536))
            hits.append({"skip": skip, "size_guess": label,
                         "guess_bytes": gs, "out_bytes": len(out),
                         "exact_guess": len(out) == gs,
                         "out_entropy": round(e, 3),
                         "printable_zero_pct": pz,
                         "markers": markers,
                         "tier": "strict" if (len(out) >= 64 and
                                              (markers or e < 7.0
                                               or pz > 55))
                                 else "partial",
                         "out_head32_hex": out[:32].hex(),
                         "out_strings": strings_of(out, 10)})
            break  # first producing guess per skip is the evidence
    return {"status": _kraken["note"], "hits": hits,
            "error_kinds": dict(errors.most_common(12))}

# ---------- A/B pairing + mutated diffs ----------
def diff_ranges(a, b, cap=20):
    ranges, start = [], None
    n = max(len(a), len(b))
    for i in range(n+1):
        same = i < n and i < len(a) and i < len(b) and a[i] == b[i]
        if not same and start is None: start = i
        elif same and start is not None:
            ranges.append([start, i-start]); start = None
    return ranges[:cap], len(ranges)

def pair_ab(idx, rows, rows_a, spans, chunks, mutated):
    """Pair opposite-col63 same-type entries (same size/header,
    nearest index); report payload diffs. Plus A/B contents flips
    and mutated row-col diffs."""
    flips = [i for i in idx if rows_a[i][63] != rows[i][63]]
    row_diffs = []
    for i in sorted(set(idx) & mutated)[:20]:
        cols = []
        for c in range(0, STRIDE, 4):
            va, vb = u32(rows_a[i], c), u32(rows[i], c)
            if va != vb:
                cols.append({"col": c, "a": va, "b": vb})
        byte_cols = [c for c in range(STRIDE)
                     if rows_a[i][c] != rows[i][c]]
        row_diffs.append({"entry": i, "col63_a": rows_a[i][63],
                          "col63_b": rows[i][63],
                          "u32_cols_changed": cols,
                          "byte_cols_changed": byte_cols})
    by_key = collections.defaultdict(list)
    for i in idx:
        hdr = chunks[i][:HDR]
        key = (spans[i][2],
               struct.unpack_from("<I", hdr, 0)[0]
               if len(hdr) >= 4 else None,
               struct.unpack_from("<I", hdr, 12)[0]
               if len(hdr) >= HDR else None)
        by_key[key].append(i)
    pairs, used = [], set()
    for i in idx:
        if i in used: continue
        hdr = chunks[i][:HDR]
        key = (spans[i][2],
               struct.unpack_from("<I", hdr, 0)[0]
               if len(hdr) >= 4 else None,
               struct.unpack_from("<I", hdr, 12)[0]
               if len(hdr) >= HDR else None)
        cands = [j for j in by_key[key]
                 if j != i and j not in used
                 and rows[j][63] != rows[i][63]]
        if not cands: continue
        j = min(cands, key=lambda j: (abs(j-i),
                                      abs(spans[j][1]-spans[i][1])))
        used.update((i, j))
        pa, pb = chunks[i][HDR:], chunks[j][HDR:]
        ranges, nranges = diff_ranges(pa, pb)
        word_diffs = []
        for off in range(0, min(len(pa), len(pb))-3, 4):
            va = struct.unpack_from("<I", pa, off)[0]
            vb = struct.unpack_from("<I", pb, off)[0]
            if va != vb and len(word_diffs) < 24:
                word_diffs.append({"off": off, "a": va, "b": vb})
        pairs.append({
            "entries": [i, j], "col63": [rows[i][63], rows[j][63]],
            "size": spans[i][2], "index_gap": abs(j-i),
            "payload_same_pct": pct(
                sum(1 for x, y in zip(pa, pb) if x == y),
                max(len(pa), len(pb))),
            "diff_ranges": ranges, "diff_range_count": nranges,
            "u32_word_diffs": word_diffs,
            "identical_payload": pa == pb})
        if len(pairs) >= 24: break
    return {"col63_a": dict(collections.Counter(
                rows_a[i][63] for i in idx).most_common()),
            "col63_b": dict(collections.Counter(
                rows[i][63] for i in idx).most_common()),
            "col63_flips_a_to_b": flips[:50],
            "col63_flip_count": len(flips),
            "mutated_row_diffs": row_diffs,
            "chunk_pairs_opposite_col63": pairs,
            "chunk_pair_count_capped24": len(pairs)}

# ---------- per focus type ----------
def analyze(root, focus=FOCUS, sample_cap=24):
    blobs, contents = load(root)
    names = sorted(contents)
    rows = rows_of(contents[names[-1]])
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
    singletons = sorted(t for t, v in types.items() if len(v) == 1)
    ts_sorted = sorted(u32(r, 4) for r in rows)
    import bisect
    def ts_pct(v):
        return pct(bisect.bisect_left(ts_sorted, v), len(ts_sorted))
    targets = list(focus) + [t for t in singletons
                             if t not in focus]
    per_type = {}
    for t in targets:
        idx = types.get(t, [])
        if not idx:
            per_type[str(t)] = {"type_col52": t, "count": 0,
                                "note": "absent in this save"}
            continue
        payloads = [chunks[i][HDR:] for i in idx]
        sizes = [spans[i][2] for i in idx]
        # stratified sample: mutated/recent/smallest/largest/first
        sample, seen = [], set()
        pools = [[i for i in idx if i in mutated],
                 sorted(idx, key=lambda i: -u32(rows[i], 4))[:6],
                 sorted(idx, key=lambda i: spans[i][2])[:4],
                 sorted(idx, key=lambda i: -spans[i][2])[:4],
                 idx[:6]]
        for pool in pools:
            for i in pool:
                if i not in seen and len(sample) < sample_cap:
                    seen.add(i); sample.append(i)
        census_payloads = payloads if len(payloads) <= 400 else \
            [payloads[j] for j in range(0, len(payloads),
                                        max(1, len(payloads)//400))][:400]
        all_strings = collections.Counter()
        for p in census_payloads:
            for s in strings_of(p, 20):
                all_strings[s["text"]] += 1
        hdr12 = [struct.unpack_from("<I", chunks[i], 12)[0]
                 for i in idx if len(chunks[i]) >= HDR]
        rec = {
            "type_col52": t, "count": len(idx),
            "singleton": len(idx) == 1,
            "chunk_size": dist(sizes),
            "payload_size": dist([len(p) for p in payloads]),
            "fixed_size": len(set(sizes)) == 1,
            "entropy_payload": dist([ent(p[:65536])
                                     for p in census_payloads]),
            "header": {
                f"+{off}": {"distinct": len({
                    struct.unpack_from("<I", chunks[i], off)[0]
                    for i in idx if len(chunks[i]) >= HDR}),
                    "dist": dist([struct.unpack_from(
                        "<I", chunks[i], off)[0]
                        for i in idx if len(chunks[i]) >= HDR])}
                for off in (0, 4, 8, 12)},
            "hdr12_over_payload": dist(
                [v/len(payloads[k]) for k, v in enumerate(hdr12)
                 if payloads[k] and 0 < v <= MAX_OUT]),
            "timestamp_col4": {
                "dist": dist([u32(rows[i], 4) for i in idx]),
                "max_ts_percentile": ts_pct(
                    max(u32(rows[i], 4) for i in idx))},
            "mutated_count": sum(1 for i in idx if i in mutated),
            "mutated_entries": [i for i in idx
                                if i in mutated][:50],
            "common_affix": common_affix(census_payloads),
            "column_census": column_census(census_payloads),
            "word_census": word_census(census_payloads),
            "family_strings_top": [
                {"text": s, "chunks": c}
                for s, c in all_strings.most_common(40)],
            "ab": pair_ab(idx, rows, rows_a, spans, chunks, mutated),
            "samples": []}
        for i in sample:
            chunk, payload = chunks[i], chunks[i][HDR:]
            rec["samples"].append({
                "entry": i, "size": spans[i][2],
                "payload_bytes": len(payload),
                "col63_a": rows_a[i][63], "col63_b": rows[i][63],
                "mutated": i in mutated,
                "ts_percentile": ts_pct(u32(rows[i], 4)),
                "header_u32le": [struct.unpack_from(
                    "<I", chunk, off)[0] if len(chunk) >= HDR
                    else None for off in (0, 4, 8, 12)],
                "head64_hex": chunk[:64].hex(),
                "tail32_hex": chunk[-32:].hex(),
                "payload_entropy": round(ent(payload[:65536]), 3),
                "sha256_12": hashlib.sha256(chunk).hexdigest()[:12],
                "strings": strings_of(payload),
                "runs": runs_of(payload),
                "stride": stride_guesses(payload),
                "u32_table": u32_table(payload)
                    if len(payload) <= 1024 else
                    u32_table(payload[:256]),
                "deflate_relaxed": deflate_relaxed(chunk),
                "oodle_kraken": oodle_trials(rows[i], chunk)})
        rec["codec_summary"] = {
            "deflate_tiers": dict(collections.Counter(
                h["tier"] for s in rec["samples"]
                for h in s["deflate_relaxed"]).most_common()),
            "oodle_status": _kraken["note"],
            "oodle_hits": sum(len(s["oodle_kraken"]["hits"])
                              for s in rec["samples"]),
            "oodle_error_kinds": dict(collections.Counter(
                k for s in rec["samples"]
                for k in s["oodle_kraken"].get(
                    "error_kinds", {})).most_common(12))}
        per_type[str(t)] = rec
    return {
        "contents_files": names, "entries": len(rows),
        "types_distinct": len(types),
        "type_counts": {str(t): len(types[t])
                        for t in sorted(types)},
        "families_n202": sorted(t for t, v in types.items()
                                if len(v) == 202),
        "singleton_types": singletons,
        "focus_types": list(focus),
        "a_b_mutated_entries": sorted(mutated),
        "oodle_kraken_status": _kraken["note"],
        "per_type": per_type,
        "verdict_hints": [
            "14391 fixed 280B + column census: constant/low-entropy "
            "columns = record header/flags, high distinct u32 words "
            "= id/hash/value fields; family strings name the record",
            "12336 n=10: strings/u32 tables + A/B diffs are the "
            "profile-candidate evidence; mutated/recent words are "
            "unlock-flag candidates, never blind-write",
            "26165 mutated 4/4: row-col + chunk-pair word diffs show "
            "exactly what a save-to-save change touches",
            "deflate partial tier with markers/low entropy at a "
            "consistent skip = embedded/truncated stream, strict "
            "rule was hiding it; weak-only = noise",
            "kraken hit at hdr+12 guess = Oodle family confirmed "
            "without proprietary DLL; import failure in workflow "
            "pip = sdist build evidence, next route oo2core from "
            "legit game install"]}

def selftest():
    import random, types as _types
    rng = random.Random(7)
    # stub kraken-decompressor: only 'decodes' KRAK-tagged payloads
    stub = _types.ModuleType("kraken_decompressor")
    stub.__version__ = "stub"
    def stub_decompress(src, dst_len):
        if not src.startswith(b"KRAK"):
            raise ValueError("bad kraken stream")
        plain = (b"PROFILE UNLOCK PERSONA KING BOOKER " * 20)
        return plain[:dst_len]
    stub.decompress = stub_decompress
    sys.modules["kraken_decompressor"] = stub
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plan, blobs = [], {0: bytearray(), 1: bytearray()}
        def add(t, payload, ts, col63=0, plus12=None):
            blob = len(plan) % 2
            hdr = struct.pack("<IIII", 0x57454532, t, len(payload),
                              len(payload)*3 if plus12 is None
                              else plus12)
            chunk = hdr + payload
            plan.append((blob, len(blobs[blob]), t, ts,
                         len(payload), col63))
            blobs[blob] += chunk
        for i in range(60):  # 14391: fixed 280B records
            p = bytearray(280)
            struct.pack_into("<III", p, 0, 14391, i, 1700000000+i)
            p[16:16+12] = b"ROSTER_ENTRY"
            for w in range(8, 70):
                struct.pack_into("<I", p, w*4, (i*7+w) % 1000)
            add(14391, bytes(p), 1700000000+i, col63=i % 2)
        for i in range(10):  # 12336 profile candidate, kraken
            add(12336, b"KRAK" + bytes(rng.randrange(256)
                                       for _ in range(200)),
                1799999000+i, plus12=700)
        for i in range(4):   # 26165 mutated A/B pairs
            p = bytearray(128)
            struct.pack_into("<II", p, 0, 26165, i//2)
            struct.pack_into("<I", p, 8, 1 if i % 2 else 0)
            p[16:24] = b"SETTINGS"
            add(26165, bytes(p), 1799999500+i, col63=i % 2)
        # 13113 truncated deflate: strict fails, partial hits
        plain = b"".join(b"UNLOCK PERSONA MATT HARDY PROFILE "
                         b"record %04d value %d; " % (i, i*37 % 991)
                         for i in range(60))
        comp = zlib.compress(plain)[2:-4]
        add(13113, comp[:len(comp)*7//10], 1799999600,
            plus12=len(plain))
        add(99999, b"SINGLETON RECORD\x00" * 8, 1799999700)
        for i in range(202):  # 202-slot parallel family
            add(50000, bytes(rng.randrange(256) for _ in range(64)),
                1700000000+i)
        for k, b in blobs.items():
            (root/f"blob_{k}.bin").write_bytes(bytes(b))
        def build(mut):
            ents = []
            for i, (blob, off, t, ts, pay, c63) in enumerate(plan):
                e = bytearray(STRIDE)
                struct.pack_into("<I", e, 4, ts)
                struct.pack_into("<I", e, 52, t)
                struct.pack_into("<I", e, 64, pay)
                e[63] = c63
                if mut and t == 26165:
                    e[63] = 1-c63
                    struct.pack_into("<I", e, 68, 42)
                struct.pack_into("<I", e, 84, blob)
                struct.pack_into("<I", e, 88, off)
                ents.append(bytes(e))
            return struct.pack("<6I", len(plan), STRIDE, 1, 0, 0, 0) \
                + b"".join(ents)
        (root/"contents_file_a.bin").write_bytes(build(False))
        (root/"contents_file_b.bin").write_bytes(build(True))
        r = analyze(root)
        assert r["families_n202"] == [50000], r["families_n202"]
        assert 99999 in r["singleton_types"]
        t14 = r["per_type"]["14391"]
        assert t14["fixed_size"] and t14["count"] == 60
        assert any(s["text"] == "ROSTER_ENTRY"
                   for s in t14["family_strings_top"]), \
            t14["family_strings_top"]
        assert t14["samples"][0]["u32_table"][0]["le"] == 14391
        assert t14["column_census"]["constant_offsets"], \
            "record header columns must census constant"
        t12 = r["per_type"]["12336"]
        assert t12["codec_summary"]["oodle_hits"] >= 1, \
            t12["codec_summary"]
        assert "stub" in r["oodle_kraken_status"]
        t26 = r["per_type"]["26165"]
        assert t26["mutated_count"] == 4, t26["mutated_count"]
        assert t26["ab"]["col63_flip_count"] == 4
        assert t26["ab"]["mutated_row_diffs"][0][
            "u32_cols_changed"], t26["ab"]
        assert t26["ab"]["chunk_pairs_opposite_col63"], t26["ab"]
        t13 = r["per_type"]["13113"]
        tiers = t13["codec_summary"]["deflate_tiers"]
        assert tiers.get("partial", 0) + tiers.get("strict", 0) >= 1, \
            tiers
        assert r["per_type"]["99999"]["singleton"]
        print("SELFTEST PASS 14391 fixed280 strings+u32+columns, "
              "12336 kraken-stub hits",
              t12["codec_summary"]["oodle_hits"],
              "26165 mut4/4 flips+pairs, 13113 deflate tiers", tiers,
              "singleton+202-family found |", r["oodle_kraken_status"])
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--types", default=",".join(map(str, FOCUS)))
    ap.add_argument("--sample", type=int, default=24)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    focus = tuple(int(x) for x in a.types.split(",") if x.strip())
    r = analyze(a.dir, focus, a.sample)
    print("ENTRIES", r["entries"], "types", r["types_distinct"],
          "n202", r["families_n202"], "singletons",
          r["singleton_types"], "mutated",
          r["a_b_mutated_entries"])
    print("OODLE_KRAKEN", r["oodle_kraken_status"])
    for t, rec in r["per_type"].items():
        if not rec.get("count"):
            print(f"TYPE {t} ABSENT"); continue
        print(f"TYPE {t} n={rec['count']} size_med="
              f"{rec['chunk_size'].get('median')} fixed="
              f"{rec['fixed_size']} ent_med="
              f"{rec['entropy_payload'].get('median')} mut="
              f"{rec['mutated_count']} col63="
              f"{rec['ab']['col63_b']} flips="
              f"{rec['ab']['col63_flip_count']} pairs="
              f"{rec['ab']['chunk_pair_count_capped24']} "
              f"hdr12/pay_med={rec['hdr12_over_payload'].get('median')} "
              f"strings={[s['text'] for s in rec['family_strings_top'][:5]]} "
              f"codec={rec['codec_summary']}")
    if a.json:
        Path(a.json).write_text(json.dumps(r, default=str, indent=1))
    print("DONE evidence only, no writes to save")
    return 0

if __name__ == "__main__":
    sys.exit(main())
