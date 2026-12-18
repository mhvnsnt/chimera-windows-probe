#!/usr/bin/env python3
"""WWE 2K26 SBOS subchunk parser - EVIDENCE ONLY, no save writes.

New real evidence (2026-12-17 parent handoff): SBOS recurs as a
payload magic; Oodle trials 0 hits; type14391 = tiny records;
type12336 = event lists (not profile). Prior confirmed: chunk =
16B header + payload, hdr u32le@+8 = payload size (=entry col64),
entry col52 = type, col63 = A/B slot, col84=blob col88=offset,
size = next-offset diff in blob (contents B primary).

This lane treats SBOS as a subchunk magic and asks, per chunk/type:
 1. LOCATE: every SBOS occurrence in every chunk of every type
    (also reversed/case/UTF-16 variants as controls): offsets in
    chunk + payload, offset-from-end, alignment, occurrences per
    chunk, spacing between successive SBOS, first-offset mode.
 2. HEADER FIELDS AFTER SBOS: u16/u32/u64 LE+BE at +4..+36 and
    bytes -16..-1 before it, censused per type + global: distinct,
    constant, top values, class (zero/enum/timestamp/size/float/
    packed), and exact relations: ==dist-to-next-SBOS,
    ==dist-to-chunk-end, ==either minus k (k=0..64), ==payload/
    chunk size, ratio bands. A field that equals a distance is a
    size field - that is the subchunk tiling key.
 3. TILING: for every candidate rule (field offset/width/endian,
    header size H, pad align 1/4/8/16) walk SBOS->SBOS: does
    off+H+field land exactly on next SBOS or chunk end? Chain
    length, coverage %, exact-landing % per type + global. Also
    pure spacing census (mode/GCD/min) and 4-char tag census at
    aligned offsets inside SBOS segments (sibling TLV tags).
 4. CODEC AT SBOS+SKIP: skips 4..64 from each sampled SBOS (and
    from first SBOS per chunk): raw-deflate relaxed, zlib, gzip,
    bz2, lzma, lz4 frame/block + zstd if importable, Oodle via
    pip kraken-decompressor if importable (size guesses from SBOS
    header fields first). Tiered strict/partial/weak, markers,
    entropy. Oodle=0 before; SBOS-relative offsets are new ground.
 5. STRINGS/RECORDS INSIDE: per SBOS segment (SBOS..next SBOS/end)
    size, entropy, strings with segment-relative offsets, marker
    hits; per type ordered string lists (12336 event lists: exact
    sequence census across its chunks), segment-size census.
 6. TYPE14391 RECORD FIELD CENSUS: tiny records aligned three ways
    (payload start, first SBOS, each SBOS segment): per-offset byte
    columns (constant/low-entropy/top), u16/u32 word census
    (distinct%, class, monotonic-in-entry-order, duplicates),
    field-boundary guess from constant-column runs, strings at
    fixed offsets, value correlation with entry index/timestamp.
No GUIDs/identifiers/secrets; hex context capped. Evidence JSON.
Usage: wwe_sbos_subchunk.py <sealed-dir> [--json out.json]
       [--sample 24] [--codec-sample 8]
       wwe_sbos_subchunk.py --selftest"""
import argparse, bz2, collections, hashlib, json, lzma, math, re
import statistics, struct, sys, tempfile, zlib
from pathlib import Path

BASE, STRIDE, HDR = 24, 96, 16
MAGIC = b"SBOS"
VARIANTS = {b"SBOS": "SBOS", b"SOBS": "SOBS_rev", b"sbos": "sbos_lc",
            "SBOS".encode("utf-16-le"): "SBOS_utf16le"}
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY",
           b"HARDY", b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER",
           b"MYFACTION", b"ROYAL RUMBLE", b"WRESTLEMANIA",
           b"SUMMERSLAM", b"SURVIVOR", b"CHAMPION"]
EVENTS = [b"ROYAL RUMBLE", b"WRESTLEMANIA", b"BATTLEGROUND",
          b"MONEY IN THE BANK", b"SUMMERSLAM", b"SURVIVOR SERIES",
          b"ELIMINATION CHAMBER", b"HELL IN A CELL", b"BACKLASH",
          b"EXTREME RULES", b"NXT", b"RAW", b"SMACKDOWN"]
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
MAX_OUT = 64 << 20
FIELD_OFFS = list(range(4, 40, 4))          # u32 slots after SBOS
SKIPS = [4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 64]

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
def top(counter, k=8):
    return [{"value": v, "n": n} for v, n in counter.most_common(k)]
def redact(s):
    return EMAIL_RE.sub("<email>", GUID_RE.sub("<guid>", s))

# ---------- sealed-dir loading (same conventions as prior lanes) ----------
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
                        "utf-16-le", "replace"))[:80]})
    return sorted(out, key=lambda s: s["off"])[:cap]

def word_class(v):
    if v == 0: return "zero"
    if v < 256: return "u8"
    if v < 65536: return "enum16"
    if 1500000000 <= v <= 2000000000: return "timestamp"
    if v < (1 << 24): return "size_or_id24"
    f = struct.unpack("<f", struct.pack("<I", v))[0]
    if math.isfinite(f) and 0.001 < abs(f) < 1e6 and \
            abs(f - round(f, 3)) < 1e-6:
        return "float_like"
    return "packed_or_hash"

# ---------- 1. locate SBOS ----------
def find_all(data, magic):
    out, i = [], data.find(magic)
    while i >= 0:
        out.append(i); i = data.find(magic, i+1)
    return out

def locate(chunks, types):
    """Per type + global SBOS offset census. chunks: list[bytes]."""
    per, glob = {}, {"variant_hits": collections.Counter(),
                     "chunks_with_sbos": 0, "occurrences": 0}
    occ_by_entry = {}
    for t, idx in sorted(types.items()):
        first_off, all_off, from_end, spacings = [], [], [], []
        per_chunk, align = collections.Counter(), collections.Counter()
        with_sbos = 0
        for i in idx:
            chunk = chunks[i]
            for magic, name in VARIANTS.items():
                n = len(find_all(chunk, magic))
                if n: glob["variant_hits"][name] += n
            occ = find_all(chunk, MAGIC)
            occ_by_entry[i] = occ
            per_chunk[len(occ)] += 1
            if not occ: continue
            with_sbos += 1
            glob["chunks_with_sbos"] += 1
            glob["occurrences"] += len(occ)
            first_off.append(occ[0])
            for j, o in enumerate(occ):
                all_off.append(o); from_end.append(len(chunk)-o)
                align[o % 16] += 1
                if j: spacings.append(o-occ[j-1])
        per[str(t)] = {
            "type_col52": t, "chunks": len(idx),
            "chunks_with_sbos": with_sbos,
            "sbos_chunk_pct": pct(with_sbos, len(idx)),
            "occurrences": len(all_off),
            "occ_per_chunk": {str(k): v for k, v in
                              sorted(per_chunk.items())},
            "first_offset_chunk": dist(first_off),
            "first_offset_payload": dist([o-HDR for o in first_off]),
            "first_offset_mode": top(collections.Counter(first_off), 5),
            "all_offsets_chunk": dist(all_off),
            "offset_from_chunk_end": dist(from_end),
            "alignment_mod16": {str(k): v for k, v in
                                sorted(align.items())},
            "spacing_next_sbos": dist(spacings),
            "spacing_mode": top(collections.Counter(spacings), 8),
            "spacing_gcd": (math.gcd(*spacings) if spacings else None)}
    glob["variant_hits"] = dict(glob["variant_hits"])
    return per, glob, occ_by_entry

# ---------- 2. header fields after / bytes before SBOS ----------
def field_census(chunks, types, occ_by_entry):
    """For every SBOS occurrence, census following fields and exact
    distance relations. Returns global + per-type (types w/ SBOS)."""
    def blank():
        return {"occ": 0,
                "fields": {f"+{o}": {"vals": collections.Counter(),
                                     "rel_next": collections.Counter(),
                                     "rel_end": collections.Counter(),
                                     "classes": collections.Counter()}
                           for o in FIELD_OFFS},
                "u16": {f"+{o}": collections.Counter()
                        for o in range(4, 20, 2)},
                "before16": [collections.Counter() for _ in range(16)],
                "after_bytes": [collections.Counter()
                                for _ in range(36)]}
    glob, per = blank(), {}
    for t, idx in sorted(types.items()):
        rec = blank(); any_sbos = False
        for i in idx:
            chunk, occ = chunks[i], occ_by_entry.get(i, [])
            for j, o in enumerate(occ):
                any_sbos = True
                nxt = occ[j+1] if j+1 < len(occ) else None
                d_next = (nxt-o) if nxt is not None else None
                d_end = len(chunk)-o
                for tgt in (glob, rec):
                    tgt["occ"] += 1
                    for fo in FIELD_OFFS:
                        if o+fo+4 > len(chunk): continue
                        v = struct.unpack_from("<I", chunk, o+fo)[0]
                        f = tgt["fields"][f"+{fo}"]
                        f["vals"][v] += 1
                        f["classes"][word_class(v)] += 1
                        if d_next is not None and 0 <= d_next-v <= 64:
                            f["rel_next"][d_next-v] += 1
                        if 0 <= d_end-v <= 64:
                            f["rel_end"][d_end-v] += 1
                    for fo in range(4, 20, 2):
                        if o+fo+2 <= len(chunk):
                            tgt["u16"][f"+{fo}"][
                                struct.unpack_from(
                                    "<H", chunk, o+fo)[0]] += 1
                    for k in range(16):
                        if o-16+k >= 0:
                            tgt["before16"][k][chunk[o-16+k]] += 1
                    for k in range(36):
                        if o+4+k < len(chunk):
                            tgt["after_bytes"][k][chunk[o+4+k]] += 1
        if any_sbos: per[str(t)] = rec
    def finish(rec):
        out = {"occurrences": rec["occ"], "fields_u32le": {},
               "fields_u16le": {}, "bytes_before_sbos": [],
               "bytes_after_sbos_plus4": []}
        for name, f in rec["fields"].items():
            vals = f["vals"]; n = sum(vals.values())
            out["fields_u32le"][name] = {
                "n": n, "distinct": len(vals),
                "constant": (next(iter(vals)) if len(vals) == 1
                             else None),
                "top": top(vals), "classes": dict(f["classes"]),
                "dist": dist([v for v, c in vals.items()
                              for _ in range(min(c, 50))]),
                # rel k means field == distance - k (k=0: exact size)
                "eq_next_sbos_dist_minus_k": {
                    str(k): {"n": c, "pct_of_nonlast": pct(
                        c, rec["occ"])}
                    for k, c in sorted(f["rel_next"].items())
                    if c >= max(2, rec["occ"]//100)},
                "eq_chunk_end_dist_minus_k": {
                    str(k): {"n": c, "pct": pct(c, rec["occ"])}
                    for k, c in sorted(f["rel_end"].items())
                    if c >= max(2, rec["occ"]//100)}}
        for name, vals in rec["u16"].items():
            out["fields_u16le"][name] = {
                "distinct": len(vals),
                "constant": (next(iter(vals)) if len(vals) == 1
                             else None), "top": top(vals, 5)}
        for label, cols in (("bytes_before_sbos", rec["before16"]),
                            ("bytes_after_sbos_plus4",
                             rec["after_bytes"])):
            for k, c in enumerate(cols):
                n = sum(c.values())
                if not n: continue
                out[label].append({
                    "rel": (k-16 if label.endswith("before_sbos")
                            else k+4),
                    "distinct": len(c),
                    "constant": (next(iter(c)) if len(c) == 1
                                 else None),
                    "top": [{"byte": b, "pct": pct(v, n)}
                            for b, v in c.most_common(3)]})
        return out
    return finish(glob), {t: finish(r) for t, r in per.items()}

# ---------- 3. subchunk tiling rules ----------
def tiling(chunks, types, occ_by_entry):
    """Score every (field, header H, align) rule: walk from each
    SBOS, land = off + H + field; exact if land == next SBOS or
    chunk end (after align pad). Also H-only fixed-stride rules."""
    rules = []
    for fo in FIELD_OFFS:
        for hdr in (0, 4, 8, 12, 16, 20, 24, 32):
            for align in (1, 4, 8, 16):
                rules.append((f"u32le+{fo}", fo, hdr, align))
    results = []
    # precollect (chunk_len, occ, fieldvals per occ)
    occ_data = []
    for i, occ in occ_by_entry.items():
        if not occ: continue
        chunk = chunks[i]
        fv = [{fo: (struct.unpack_from("<I", chunk, o+fo)[0]
                    if o+fo+4 <= len(chunk) else None)
               for fo in FIELD_OFFS} for o in occ]
        occ_data.append((i, len(chunk), occ, fv))
    total_occ = sum(len(o) for _, _, o, _ in occ_data)
    sampled = False
    if total_occ > 30000:  # score rules on stratified chunk sample
        stride = max(1, len(occ_data)//4000)
        occ_data = occ_data[::stride][:4000]; sampled = True
    for name, fo, hdr, align in rules:
        exact = tried = chain_steps = chain_chunks = 0
        for i, clen, occ, fv in occ_data:
            occset = set(occ)
            for j, o in enumerate(occ):
                v = fv[j][fo]
                if v is None or v > MAX_OUT: continue
                tried += 1
                land = o + hdr + v
                if align > 1:
                    land = (land + align-1)//align*align
                if land in occset or land == clen:
                    exact += 1
            # chain walk from first SBOS
            pos, steps, seen = occ[0], 0, set()
            pos_idx = {o: j for j, o in enumerate(occ)}
            while pos in occset and pos not in seen and steps < 10000:
                seen.add(pos)
                v = fv[pos_idx[pos]][fo]
                if v is None or v > MAX_OUT: break
                land = pos + hdr + v
                if align > 1:
                    land = (land + align-1)//align*align
                steps += 1
                if land == clen:
                    chain_steps += steps; chain_chunks += 1; break
                if land not in occset: break
                pos = land
        if tried and exact:
            results.append({"rule": f"land=sbos+{hdr}+{name}"
                            + (f" align{align}" if align > 1 else ""),
                            "tried": tried, "exact_landings": exact,
                            "exact_pct": pct(exact, tried),
                            "full_chain_chunks": chain_chunks,
                            "chain_steps": chain_steps})
    results.sort(key=lambda r: (-r["exact_pct"],
                                -r["full_chain_chunks"]))
    # per-type best rule (same scoring, type scope) for SBOS types
    type_of = {}
    for t, idx in types.items():
        for i in idx: type_of[i] = t
    per_type_best = {}
    for t in sorted({type_of[i] for i, _, _, _ in occ_data}):
        sub = [d for d in occ_data if type_of[d[0]] == t]
        best = None
        for name, fo, hdr, align in rules:
            exact = tried = 0
            for i, clen, occ, fv in sub:
                occset = set(occ)
                for j, o in enumerate(occ):
                    v = fv[j][fo]
                    if v is None or v > MAX_OUT: continue
                    tried += 1
                    land = o + hdr + v
                    if align > 1:
                        land = (land + align-1)//align*align
                    if land in occset or land == clen: exact += 1
            if tried and exact and (best is None or
                                    pct(exact, tried) >
                                    best["exact_pct"]):
                best = {"rule": f"land=sbos+{hdr}+{name}"
                        + (f" align{align}" if align > 1 else ""),
                        "tried": tried, "exact_landings": exact,
                        "exact_pct": pct(exact, tried)}
        if best: per_type_best[str(t)] = best
    return {"occurrences_total": total_occ, "rule_scoring_sampled": sampled,
            "rules_tried": len(rules),
            "best_rules_global": results[:15],
            "best_rule_per_type": per_type_best}

def tag_census(chunks, types, occ_by_entry):
    """4-char printable tags at 4-aligned offsets inside SBOS
    segments: sibling TLV magics next to SBOS."""
    per = {}
    for t, idx in sorted(types.items()):
        tags = collections.Counter(); segs = 0
        census_idx = idx[::max(1, len(idx)//400)][:400]
        for i in census_idx:
            chunk, occ = chunks[i], occ_by_entry.get(i, [])
            for j, o in enumerate(occ):
                end = occ[j+1] if j+1 < len(occ) else len(chunk)
                segs += 1
                for p in range(o, max(o, end-3), 4):
                    w = chunk[p:p+4]
                    if all(65 <= b <= 90 or 48 <= b <= 57 or b == 95
                           for b in w):
                        tags[w.decode()] += 1
        if segs:
            per[str(t)] = {"segments": segs,
                           "tags_top": top(tags, 20)}
    return per

# ---------- 4. codec trials at SBOS+skip ----------
_kraken = {"fn": None, "note": "not tried"}
def kraken_fn():
    if _kraken["note"] != "not tried": return _kraken["fn"]
    try:
        import kraken_decompressor as kd
        _kraken.update(fn=kd.decompress,
                       note=f"kraken_decompressor importable "
                            f"{getattr(kd, '__version__', '?')}")
    except Exception as e:
        _kraken["note"] = f"kraken_decompressor absent: {type(e).__name__}"
    return _kraken["fn"]

def _quality(out):
    if not out: return {}
    pz = sum(1 for b in out if b == 0 or 32 <= b < 127)
    return {"out_len": len(out), "entropy": round(ent(out[:65536]), 3),
            "printable_zero_pct": pct(pz, len(out)),
            "markers": [m.decode() for m in MARKERS
                        if m in out.upper()],
            "strings": strings_of(out, 12)}

def _tier(q, eof):
    if q.get("out_len", 0) >= 64 and eof and \
            (q["markers"] or q["entropy"] < 7.0 or
             q["printable_zero_pct"] > 55):
        return "strict"
    if q.get("out_len", 0) >= 32 and \
            (q["markers"] or q["entropy"] < 7.5 or
             q["printable_zero_pct"] > 40):
        return "partial"
    return "weak" if q.get("out_len", 0) >= 16 else None

def codec_at(data, size_guesses):
    """All codecs at one start offset. Returns hits >=16B out."""
    hits = []
    if len(data) < 8: return hits
    # deflate family (incremental, salvage partial output)
    for name, wbits in (("raw-deflate", -15), ("zlib", 15),
                        ("gzip", 31)):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(data, MAX_OUT)
            eof = d.eof
        except Exception:
            out, eof = b"", False
            # bytewise salvage for truncated/embedded streams
            try:
                d = zlib.decompressobj(wbits); buf = bytearray()
                for k in range(min(len(data), 8192)):
                    buf += d.decompress(data[k:k+1], MAX_OUT)
                    if d.eof: break
                out, eof = bytes(buf), d.eof
            except Exception:
                pass
        q = _quality(out); tier = _tier(q, eof)
        if tier:
            hits.append({"codec": name, "tier": tier, "eof": eof,
                         **q})
    for name, fn in (("bz2", bz2.decompress),
                     ("lzma", lzma.decompress)):
        try:
            out = fn(data[:1 << 20])[:MAX_OUT]
            q = _quality(out); tier = _tier(q, True)
            if tier: hits.append({"codec": name, "tier": tier,
                                  "eof": True, **q})
        except Exception:
            pass
    try:
        import lz4.frame, lz4.block
        for name, fn in (("lz4-frame", lambda d: lz4.frame.decompress(d)),
                         ("lz4-block", lambda d: lz4.block.decompress(
                             d, uncompressed_size=1 << 20))):
            try:
                out = fn(data[:1 << 20])[:MAX_OUT]
                q = _quality(out); tier = _tier(q, True)
                if tier: hits.append({"codec": name, "tier": tier,
                                      "eof": True, **q})
            except Exception:
                pass
    except Exception:
        pass
    try:
        import zstandard
        try:
            out = zstandard.ZstdDecompressor().decompress(
                data[:1 << 20], max_output_size=MAX_OUT)
            q = _quality(out); tier = _tier(q, True)
            if tier: hits.append({"codec": "zstd", "tier": tier,
                                  "eof": True, **q})
        except Exception:
            pass
    except Exception:
        pass
    fn = kraken_fn()
    if fn:
        for guess in size_guesses:
            if not (16 <= guess <= MAX_OUT): continue
            try:
                out = bytes(fn(data, guess))
            except Exception:
                continue
            q = _quality(out); tier = _tier(q, True)
            if tier:
                hits.append({"codec": "oodle-kraken-pip",
                             "tier": tier, "eof": True,
                             "size_guess": guess, **q})
                break
    return hits

def codec_trials(chunks, rows, types, occ_by_entry, cap):
    """Sampled chunks per SBOS type; trials at SBOS+skip for first
    SBOS and (capped) every SBOS. Size guesses from header fields."""
    per, summary = {}, collections.Counter()
    for t, idx in sorted(types.items()):
        sbos_idx = [i for i in idx if occ_by_entry.get(i)]
        if not sbos_idx: continue
        sample = sbos_idx[::max(1, len(sbos_idx)//cap)][:cap]
        hits, tried = [], 0
        for i in sample:
            chunk, occ = chunks[i], occ_by_entry[i]
            for j, o in enumerate(occ[:4]):
                seg_end = occ[j+1] if j+1 < len(occ) else len(chunk)
                guesses = []
                for fo in FIELD_OFFS:
                    if o+fo+4 <= len(chunk):
                        guesses.append(struct.unpack_from(
                            "<I", chunk, o+fo)[0])
                guesses += [len(chunk)*k for k in (2, 4, 8)]
                for skip in SKIPS:
                    if o+skip >= len(chunk): continue
                    tried += 1
                    for h in codec_at(chunk[o+skip:min(seg_end, o+skip+(512<<10))], guesses):
                        hits.append({"entry": i, "sbos_off": o,
                                     "skip": skip, **h})
                        summary[(h["codec"], h["tier"])] += 1
        per[str(t)] = {"sampled_chunks": len(sample),
                       "trials": tried, "hits": hits[:40],
                       "hit_count": len(hits),
                       "tiers": dict(collections.Counter(
                           h["tier"] for h in hits)),
                       "codecs": dict(collections.Counter(
                           h["codec"] for h in hits))}
    return per, {f"{c}/{tier}": n for (c, tier), n in
                 summary.most_common()}

# ---------- 5. strings/records inside SBOS segments ----------
def segments(chunks, types, occ_by_entry, sample_cap):
    per = {}
    for t, idx in sorted(types.items()):
        sbos_idx = [i for i in idx if occ_by_entry.get(i)]
        if not sbos_idx: continue
        seg_sizes, seg_ent, str_counter = [], [], collections.Counter()
        marker_hits, event_hits = collections.Counter(), \
            collections.Counter()
        sequences = collections.Counter()
        samples = []
        census_idx = sbos_idx[::max(1, len(sbos_idx)//400)][:400]
        for i in census_idx:
            chunk, occ = chunks[i], occ_by_entry[i]
            chunk_strings = []
            for j, o in enumerate(occ):
                end = occ[j+1] if j+1 < len(occ) else len(chunk)
                seg = chunk[o:end]
                seg_sizes.append(len(seg))
                seg_ent.append(ent(seg[:65536]))
                for s in strings_of(seg, 60):
                    str_counter[s["text"]] += 1
                    chunk_strings.append(s["text"])
                up = seg.upper()
                for m in MARKERS:
                    if m in up: marker_hits[m.decode()] += 1
                for m in EVENTS:
                    if m in up: event_hits[m.decode()] += 1
            if chunk_strings:
                sequences[" | ".join(chunk_strings[:20])] += 1
        for i in sbos_idx[:sample_cap]:
            chunk, occ = chunks[i], occ_by_entry[i]
            segs = []
            for j, o in enumerate(occ[:8]):
                end = occ[j+1] if j+1 < len(occ) else len(chunk)
                seg = chunk[o:end]
                segs.append({
                    "sbos_off": o, "seg_size": len(seg),
                    "entropy": round(ent(seg[:65536]), 3),
                    "head48_hex": seg[:48].hex(),
                    "u32le_after": [
                        struct.unpack_from("<I", seg, fo)[0]
                        if fo+4 <= len(seg) else None
                        for fo in FIELD_OFFS],
                    "strings": strings_of(seg, 30)})
            samples.append({"entry": i, "chunk_size": len(chunk),
                            "sbos_count": len(occ), "segments": segs})
        per[str(t)] = {
            "chunks_with_sbos": len(sbos_idx),
            "segment_size": dist(seg_sizes),
            "segment_size_mode": top(collections.Counter(seg_sizes)),
            "segment_entropy": dist(seg_ent),
            "strings_top": [{"text": s, "segments": c}
                            for s, c in str_counter.most_common(40)],
            "marker_segment_hits": dict(marker_hits.most_common()),
            "event_segment_hits": dict(event_hits.most_common()),
            "ordered_string_sequences_top": [
                {"sequence": s[:400], "chunks": c}
                for s, c in sequences.most_common(10)],
            "samples": samples}
    return per

# ---------- 6. type14391 tiny-record field census ----------
def record_census(chunks, rows, idx, occ_by_entry):
    """Align 14391 records payload-start / first-SBOS / per-segment;
    byte + u16/u32 column census, monotonicity, boundaries."""
    if not idx: return {"count": 0, "note": "absent"}
    census_idx = idx[::max(1, len(idx)//800)][:800]
    def census(records, label):
        if not records: return {"label": label, "records": 0}
        width = collections.Counter(len(r) for r in records)
        modal = width.most_common(1)[0][0]
        fixed = [r for r in records if len(r) == modal]
        byte_cols, const_offs, low_offs = [], [], []
        for c in range(min(modal, 512)):
            vals = collections.Counter(r[c] for r in fixed)
            e = ent(bytes(r[c] for r in fixed))
            if len(vals) == 1: const_offs.append(c)
            if e < 1.0: low_offs.append(c)
            byte_cols.append({"off": c, "distinct": len(vals),
                              "entropy": round(e, 3),
                              "constant": (next(iter(vals))
                                           if len(vals) == 1
                                           else None),
                              "top": [{"byte": b, "pct": pct(
                                  n, len(fixed))}
                                  for b, n in vals.most_common(3)]})
        words = []
        for c in range(0, min(modal-3, 512), 4):
            vals = [struct.unpack_from("<I", r, c)[0] for r in fixed]
            ctr = collections.Counter(vals)
            mono = sum(1 for a, b in zip(vals, vals[1:]) if b >= a)
            words.append({
                "off": c, "distinct": len(ctr),
                "distinct_pct": pct(len(ctr), len(vals)),
                "constant": (vals[0] if len(ctr) == 1 else None),
                "classes": dict(collections.Counter(
                    word_class(v) for v in vals).most_common()),
                "dist": dist(vals), "top": top(ctr, 5),
                "monotonic_nondecr_pct_in_census_order":
                    pct(mono, max(1, len(vals)-1)),
                "duplicates": len(vals)-len(ctr)})
        # field boundaries: runs where byte entropy class changes
        bounds, prev = [], None
        for col in byte_cols:
            cls = ("const" if col["constant"] is not None else
                   "low" if col["entropy"] < 1.0 else
                   "mid" if col["entropy"] < 4.0 else "high")
            if cls != prev:
                bounds.append({"off": col["off"], "class": cls})
                prev = cls
        str_offs = collections.Counter()
        for r in fixed[:200]:
            for s in strings_of(r, 20):
                str_offs[(s["off"], s["text"])] += 1
        return {"label": label, "records": len(records),
                "size_mode": modal, "size_dist": dist(
                    [len(r) for r in records]),
                "fixed_size_records": len(fixed),
                "constant_byte_offsets": const_offs,
                "low_entropy_byte_offsets": low_offs,
                "byte_columns": byte_cols, "u32_words": words,
                "field_boundary_guess": bounds,
                "strings_at_offsets_top": [
                    {"off": o, "text": s, "records": c}
                    for (o, s), c in str_offs.most_common(30)]}
    payloads = [chunks[i][HDR:] for i in census_idx]
    first_seg, all_seg = [], []
    for i in census_idx:
        chunk, occ = chunks[i], occ_by_entry.get(i, [])
        for j, o in enumerate(occ):
            end = occ[j+1] if j+1 < len(occ) else len(chunk)
            all_seg.append(chunk[o:end])
            if j == 0: first_seg.append(chunk[o:end])
    return {"count": len(idx),
            "chunk_size": dist([len(chunks[i]) for i in idx]),
            "sbos_per_chunk": dict(collections.Counter(
                len(occ_by_entry.get(i, [])) for i in idx)),
            "align_payload": census(payloads, "payload_start"),
            "align_first_sbos": census(first_seg, "first_sbos"),
            "align_each_segment": census(all_seg, "each_sbos_segment"),
            "samples": [{"entry": i, "chunk_size": len(chunks[i]),
                         "sbos_offsets": occ_by_entry.get(i, []),
                         "head64_hex": chunks[i][:64].hex(),
                         "strings": strings_of(chunks[i][HDR:], 20)}
                        for i in idx[:12]]}

# ---------- analyze ----------
def analyze(root, sample_cap=6, codec_cap=8):
    blobs, contents = load(root)
    names = sorted(contents)
    rows = rows_of(contents[names[-1]])
    spans = chunk_spans(rows, blobs)
    chunks = [get_chunk(blobs, spans[i]) for i in range(len(rows))]
    types = collections.defaultdict(list)
    for i, r in enumerate(rows):
        types[u32(r, 52)].append(i)
    loc_per, loc_glob, occ = locate(chunks, types)
    hdr_glob, hdr_per = field_census(chunks, types, occ)
    tile = tiling(chunks, types, occ)
    tags = tag_census(chunks, types, occ)
    codec_per, codec_sum = codec_trials(chunks, rows, types, occ,
                                        codec_cap)
    segs = segments(chunks, types, occ, sample_cap)
    return {
        "contents_files": names, "entries": len(rows),
        "types_distinct": len(types),
        "type_counts": {str(t): len(types[t]) for t in sorted(types)},
        "sbos_global": loc_glob,
        "sbos_locate_per_type": loc_per,
        "sbos_header_fields_global": hdr_glob,
        "sbos_header_fields_per_type": hdr_per,
        "sbos_tiling": tile,
        "sbos_segment_tags_per_type": tags,
        "sbos_codec_trials_per_type": codec_per,
        "sbos_codec_summary": codec_sum,
        "oodle_kraken_status": _kraken["note"],
        "sbos_segments_per_type": segs,
        "type14391_record_census": record_census(
            chunks, rows, types.get(14391, []), occ),
        "type12336_focus": {
            "locate": loc_per.get("12336"),
            "segments": segs.get("12336"),
            "header_fields": hdr_per.get("12336"),
            "best_tiling_rule": tile["best_rule_per_type"].get(
                "12336")},
        "verdict_hints": [
            "field with eq_next/eq_end minus-k ~100% at one k = "
            "subchunk size field; tiling rule exact_pct ~100 + full "
            "chains = SBOS subchunk format cracked, parse segments "
            "as records",
            "no size field + fixed spacing mode/GCD = fixed-stride "
            "records headed by SBOS; stride = spacing mode",
            "codec strict/partial at one consistent SBOS+skip = "
            "segment body codec; weak-only everywhere + oodle 0 = "
            "plain/packed records, structure census carries it",
            "14391 constant/low byte columns + word classes = "
            "record field map; high-distinct monotonic word = id/"
            "index, enum word = flag candidate (evidence only)",
            "12336 ordered sequences = event lists; if SBOS "
            "segments tile, each segment is one event record"]}

# ---------- synthetic selftest ----------
def selftest():
    import random
    rng = random.Random(11)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plan, blobs = [], {0: bytearray(), 1: bytearray()}
        def add(t, payload, ts, col63=0):
            blob = len(plan) % 2
            hdr = struct.pack("<IIII", 0x57454532, t, len(payload),
                              len(payload)*3)
            plan.append((blob, len(blobs[blob]), t, ts,
                         len(payload), col63))
            blobs[blob] += hdr + payload
        def sbos_seg(body, kind):
            # SBOS + u32 seg_total(+4) + u32 kind(+8) + u32 0 + body
            total = 16 + len(body)
            return MAGIC + struct.pack("<III", total, kind, 0) + body
        # 14391: tiny fixed records, 2 tiling SBOS segments each
        for i in range(80):
            rec = bytearray(64)
            struct.pack_into("<III", rec, 0, i, 7, 1700000000+i)
            rec[16:27] = b"TINY_RECORD"
            struct.pack_into("<I", rec, 32, i % 3)      # enum flag
            struct.pack_into("<I", rec, 36, 1000+i)     # monotonic id
            payload = sbos_seg(bytes(rec), 14391) + \
                sbos_seg(b"\x01\x00\x00\x00" * 8, 99)
            add(14391, payload, 1700000000+i, col63=i % 2)
        # 12336: event lists, 3 SBOS segments with event strings
        events = [b"ROYAL RUMBLE", b"WRESTLEMANIA", b"SUMMERSLAM"]
        for i in range(10):
            payload = b"".join(
                sbos_seg(ev + b"\x00" * (32-len(ev)), 500+j)
                for j, ev in enumerate(events))
            add(12336, payload, 1799999000+i)
        # 7777: SBOS +16 raw-deflate body (codec-at-skip proof)
        plain = b"UNLOCK PERSONA MATT HARDY PROFILE " * 30
        comp = zlib.compress(plain)[2:-4]
        for i in range(6):
            add(7777, sbos_seg(comp, 7777), 1799999500+i)
        # 8888: no SBOS control (random)
        for i in range(20):
            add(8888, bytes(rng.randrange(256) for _ in range(128)),
                1700001000+i)
        for k, b in blobs.items():
            (root/f"blob_{k}.bin").write_bytes(bytes(b))
        ents = []
        for i, (blob, off, t, ts, pay, c63) in enumerate(plan):
            e = bytearray(STRIDE)
            struct.pack_into("<I", e, 4, ts)
            struct.pack_into("<I", e, 52, t)
            struct.pack_into("<I", e, 64, pay)
            e[63] = c63
            struct.pack_into("<I", e, 84, blob)
            struct.pack_into("<I", e, 88, off)
            ents.append(bytes(e))
        (root/"contents_file_a.bin").write_bytes(
            struct.pack("<6I", len(plan), STRIDE, 1, 0, 0, 0)
            + b"".join(ents))
        (root/"contents_file_b.bin").write_bytes(
            struct.pack("<6I", len(plan), STRIDE, 1, 0, 0, 0)
            + b"".join(ents))
        r = analyze(root)
        loc = r["sbos_locate_per_type"]
        assert loc["14391"]["sbos_chunk_pct"] == 100.0, loc["14391"]
        assert loc["14391"]["occ_per_chunk"] == {"2": 80}
        assert loc["12336"]["occ_per_chunk"] == {"3": 10}
        assert loc["8888"]["chunks_with_sbos"] == 0
        assert loc["14391"]["first_offset_payload"]["median"] == 0
        # header field +4 == segment total: rel_next k=0, rel_end
        hf = r["sbos_header_fields_per_type"]["14391"]["fields_u32le"]
        assert hf["+4"]["eq_next_sbos_dist_minus_k"]["0"]["n"] == 80, hf["+4"]
        assert hf["+8"]["top"][0]["value"] in (14391, 99)
        # tiling: land = sbos+0+u32le+4 exact ~100, full chains
        best = r["sbos_tiling"]["best_rules_global"][0]
        assert best["exact_pct"] >= 99.0, best
        assert "u32le+4" in best["rule"], best
        assert best["full_chain_chunks"] >= 90, best
        assert r["sbos_tiling"]["best_rule_per_type"]["12336"][
            "exact_pct"] == 100.0
        # codec at SBOS+16 raw-deflate strict/partial
        c7 = r["sbos_codec_trials_per_type"]["7777"]
        assert c7["hit_count"] >= 1 and any(
            h["skip"] == 16 and h["codec"] == "raw-deflate"
            for h in c7["hits"]), c7
        # 12336 event sequences
        seq = r["type12336_focus"]["segments"][
            "ordered_string_sequences_top"][0]["sequence"]
        assert "ROYAL RUMBLE" in seq and "WRESTLEMANIA" in seq, seq
        assert r["type12336_focus"]["segments"][
            "event_segment_hits"]["ROYAL RUMBLE"] >= 10
        # 14391 record census: constant kind word, monotonic id
        rc = r["type14391_record_census"]
        seg = rc["align_first_sbos"]
        words = {w["off"]: w for w in seg["u32_words"]}
        assert words[8]["constant"] == 14391, words[8]     # kind
        # body rec at seg+16: enum flag +32 -> seg off 48; id 52
        assert words[48]["distinct"] == 3, words[48]
        assert words[52]["monotonic_nondecr_pct_in_census_order"] \
            >= 95.0, words[52]
        assert seg["constant_byte_offsets"], seg
        assert any(s["text"] == "TINY_RECORD"
                   for s in seg["strings_at_offsets_top"])
        print("SELFTEST PASS SBOS locate 14391x2/12336x3/8888x0, "
              "+4=size field, tiling", best["rule"],
              best["exact_pct"], "% chains", best["full_chain_chunks"],
              "| codec7777 hits", c7["hit_count"],
              "| 12336 events seq ok | 14391 kind/enum/monotonic-id"
              " census ok |", r["oodle_kraken_status"])
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--sample", type=int, default=6)
    ap.add_argument("--codec-sample", type=int, default=8)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    r = analyze(a.dir, a.sample, a.codec_sample)
    print("ENTRIES", r["entries"], "types", r["types_distinct"],
          "SBOS", r["sbos_global"])
    print("OODLE_KRAKEN", r["oodle_kraken_status"],
          "codec_summary", r["sbos_codec_summary"])
    print("TILING_BEST", r["sbos_tiling"]["best_rules_global"][:3])
    for t, rec in sorted(r["sbos_locate_per_type"].items(),
                         key=lambda kv: -kv[1]["occurrences"]):
        if not rec["occurrences"]: continue
        print(f"TYPE {t} chunks={rec['chunks']} "
              f"sbos_chunks={rec['chunks_with_sbos']} "
              f"({rec['sbos_chunk_pct']}%) occ={rec['occurrences']} "
              f"first_off_mode={rec['first_offset_mode'][:2]} "
              f"spacing_mode={rec['spacing_mode'][:3]} "
              f"best_rule={r['sbos_tiling']['best_rule_per_type'].get(t)}")
    rc = r["type14391_record_census"]
    print("14391", rc.get("count"), "chunk_size", rc.get("chunk_size"),
          "sbos_per_chunk", rc.get("sbos_per_chunk"))
    if a.json:
        Path(a.json).write_text(json.dumps(r, default=str, indent=1))
    print("DONE evidence only, no writes to save")
    return 0

if __name__ == "__main__":
    sys.exit(main())
