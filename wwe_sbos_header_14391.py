#!/usr/bin/env python3
"""WWE 2K26 SBOS header + type14391 record census - EVIDENCE ONLY.

Real evidence (2026-12-17 parent handoff): SBOS at chunk+24
(payload+8) in 99.8% of chunks; type14391 fixed 280B chunk =
16B chunk header + 8B pre-SBOS + 256B SBOS subchunk; no SBOS
tiling, no codec. So SBOS is a single fixed-position subchunk
header, and 14391 is a fixed 256B record. This lane censuses:

 1. PRE-SBOS bytes payload0..7 (chunk+16..23): byte columns,
    u32le/be @0/@4, u64le, per type + global; exact relations
    (==256, ==payload-8=subchunk size, ==payload, ==type,
    ==entry timestamp col4, ==chunk-24, best minus-k).
 2. SBOS HEADER SBOS+4..63: byte columns + u32le/be slots
    +4..+60 step4 + u16le slots, per type + global: distinct,
    constant, top, class, zero%; relations as above; exceptions
    (SBOS not at chunk+24, 0.2%) censused separately.
 3. TYPE14391 256B RECORD (SBOS..SBOS+255, conforming only):
    full 256 byte-column census, 64 u32-word census, exact
    duplicates (full record / record+pre8 / body SBOS+64.. /
    suffixes), duplicate groups + sizes.
 4. A/B PAIRS, two ways: (a) contents A vs B same entry index
    (equal %, diff byte columns, col63 flips, ts delta);
    (b) within primary contents, opposite col63 slot pairs:
    exact cross-slot duplicates + near pairs by 64B-block
    blocking, Hamming distance, diff-column census.
 5. FLAG-LIKE columns: byte cols (2..8 distinct small values),
    bit columns (prevalence 0.5..99.5%), u32 enum words,
    ranked; constant/low-entropy columns listed separately.
 6. CORRELATION: each pre8/header u32 field vs entry type
    (eta^2 = variance explained by type; within-type constant
    %) and vs entry timestamp col4 (Pearson + Spearman,
    global + per type where n>=30; field-ts delta census).
    14391 record byte/u32 columns vs timestamp + col63 slot
    (point-biserial-ish mean split) for flag candidates.

Prior confirmed: chunk=16B header+payload, hdr+8=payload size,
entry col52=type, col63=A/B slot, col4=timestamp, contents B
col84=blob/col88=offset, size=next-offset diff.
No GUIDs/identifiers/secrets; hex capped. No save writes.
Usage: wwe_sbos_header_14391.py <sealed-dir> [--json out.json]
       wwe_sbos_header_14391.py --selftest"""
import argparse, collections, hashlib, json, math, re, statistics
import struct, sys, tempfile
from pathlib import Path

BASE, STRIDE, HDR, SBOS_OFF, PRE = 24, 96, 16, 24, 8
MAGIC = b"SBOS"
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")

def ent(vals):
    if not vals: return 0.0
    c = collections.Counter(vals); n = len(vals)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def pct(a, b): return round(100*a/b, 2) if b else 0.0
def u32(row, c): return struct.unpack_from("<I", row, c)[0]
def dist(vals):
    if not vals: return {}
    s = sorted(vals)
    return {"n": len(s), "min": s[0], "median": statistics.median(s),
            "max": s[-1], "mean": round(statistics.mean(s), 3)}
def top(ctr, k=6):
    return [{"value": v, "n": n, "pct": pct(n, sum(ctr.values()))}
            for v, n in ctr.most_common(k)]
def redact(s):
    return EMAIL_RE.sub("<email>", GUID_RE.sub("<guid>", s))
def word_class(v):
    if v == 0: return "zero"
    if v < 256: return "u8"
    if v < 65536: return "enum16"
    if 1500000000 <= v <= 2000000000: return "timestamp"
    if v < (1 << 24): return "size_or_id24"
    f = struct.unpack("<f", struct.pack("<I", v))[0]
    if math.isfinite(f) and 0.001 < abs(f) < 1e6:
        return "float_like"
    return "packed_or_hash"

# ---------- sealed loading (prior-lane conventions) ----------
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

def chunks_of(rows, blobs):
    groups = collections.defaultdict(list)
    for i, r in enumerate(rows):
        groups[u32(r, 84)].append((u32(r, 88), i))
    out = [b""] * len(rows)
    for blob, items in groups.items():
        srt = sorted(items)
        for j, (off, i) in enumerate(srt):
            nxt = srt[j+1][0] if j+1 < len(srt) else \
                len(blobs.get(blob, b""))
            size = nxt - off
            if blob in blobs and 0 <= off and 0 < size and \
                    off+size <= len(blobs[blob]):
                out[i] = blobs[blob][off:off+size]
    return out

# ---------- correlation helpers ----------
def pearson(xs, ys):
    n = len(xs)
    if n < 3: return None
    mx, my = statistics.mean(xs), statistics.mean(ys)
    num = sum((x-mx)*(y-my) for x, y in zip(xs, ys))
    den = math.sqrt(sum((x-mx)**2 for x in xs) *
                    sum((y-my)**2 for y in ys))
    return round(num/den, 4) if den else None

def ranks(vals):
    order = sorted(range(len(vals)), key=lambda i: vals[i])
    r = [0.0]*len(vals); i = 0
    while i < len(order):
        j = i
        while j+1 < len(order) and vals[order[j+1]] == vals[order[i]]:
            j += 1
        for k in range(i, j+1): r[order[k]] = (i+j)/2
        i = j+1
    return r

def spearman(xs, ys):
    if len(xs) < 3: return None
    return pearson(ranks(xs), ranks(ys))

def eta2_by_group(vals, groups):
    """Variance explained by group (type): 1.0 = field is a
    pure function of type, 0 = type tells nothing."""
    if len(vals) < 3: return None
    grand = statistics.mean(vals)
    ss_tot = sum((v-grand)**2 for v in vals)
    if not ss_tot: return 1.0
    by = collections.defaultdict(list)
    for v, g in zip(vals, groups): by[g].append(v)
    ss_within = sum(sum((v-statistics.mean(vs))**2 for v in vs)
                    for vs in by.values())
    return round(1 - ss_within/ss_tot, 4)

# ---------- generic column/field census ----------
def byte_columns(records, base_label):
    cols = []
    if not records: return cols
    width = min(len(r) for r in records)
    for c in range(width):
        vals = [r[c] for r in records]
        ctr = collections.Counter(vals)
        cols.append({
            "off": c, "rel": f"{base_label}+{c}",
            "distinct": len(ctr), "entropy": round(ent(vals), 3),
            "constant": vals[0] if len(ctr) == 1 else None,
            "zero_pct": pct(ctr.get(0, 0), len(vals)),
            "top": [{"byte": b, "pct": pct(n, len(vals))}
                    for b, n in ctr.most_common(4)]})
    return cols

def field_census(samples, offsets, endian="<", width=4):
    """samples: list of bytes (field read at offset)."""
    out = {}
    fmt = endian + ("I" if width == 4 else "H")
    for off in offsets:
        vals = [struct.unpack_from(fmt, s, off)[0] for s in samples
                if len(s) >= off+width]
        if not vals: continue
        ctr = collections.Counter(vals)
        out[f"+{off}"] = {
            "n": len(vals), "distinct": len(ctr),
            "distinct_pct": pct(len(ctr), len(vals)),
            "constant": vals[0] if len(ctr) == 1 else None,
            "zero_pct": pct(ctr.get(0, 0), len(vals)),
            "classes": dict(collections.Counter(
                word_class(v) for v in vals).most_common()),
            "dist": dist(vals), "top": top(ctr, 5)}
    return out

def relations(entries, get_field):
    """entries: dicts w/ type, ts, chunk_len, payload_len.
    get_field(entry)->int|None. Exact-relation hit rates."""
    targets = {
        "eq_256": lambda e: 256,
        "eq_subchunk_size_payload-8": lambda e: e["payload_len"]-8,
        "eq_payload_len": lambda e: e["payload_len"],
        "eq_chunk_len": lambda e: e["chunk_len"],
        "eq_chunk-24": lambda e: e["chunk_len"]-24,
        "eq_type": lambda e: e["type"],
        "eq_timestamp_col4": lambda e: e["ts"],
    }
    out = {}
    usable = [e for e in entries if get_field(e) is not None]
    for name, fn in targets.items():
        hit = sum(1 for e in usable if get_field(e) == fn(e))
        if hit: out[name] = {"n": hit, "pct": pct(hit, len(usable))}
    # best minus-k vs subchunk size
    deltas = collections.Counter(
        (e["payload_len"]-8) - get_field(e) for e in usable)
    if deltas:
        k, n = deltas.most_common(1)[0]
        if n > 1:
            out["subchunk_size_minus_field_mode"] = {
                "k": k, "n": n, "pct": pct(n, len(usable))}
    tsd = [get_field(e)-e["ts"] for e in usable]
    if tsd and any(abs(d) < 10**7 for d in tsd):
        out["field_minus_ts_dist"] = dist(
            [d for d in tsd if abs(d) < 10**7])
    return out

def correlate(entries, get_field):
    usable = [e for e in entries if get_field(e) is not None]
    vals = [get_field(e) for e in usable]
    if len(vals) < 3:
        return {"n": len(vals)}
    per_type_const = {}
    by = collections.defaultdict(list)
    for e in usable: by[e["type"]].append(get_field(e))
    const_types = sum(1 for vs in by.values()
                      if len(set(vs)) == 1)
    ts_r = {}
    for t, idxs in collections.defaultdict(list, {
            t: [e for e in usable if e["type"] == t]
            for t in by}).items():
        if len(idxs) >= 30:
            r = pearson([get_field(e) for e in idxs],
                        [e["ts"] for e in idxs])
            if r is not None and abs(r) >= 0.3:
                ts_r[str(t)] = r
    return {
        "n": len(vals),
        "eta2_by_type": eta2_by_group(
            vals, [e["type"] for e in usable]),
        "types_constant": f"{const_types}/{len(by)}",
        "pearson_vs_ts_global": pearson(
            vals, [e["ts"] for e in usable]),
        "spearman_vs_ts_global": spearman(
            vals, [e["ts"] for e in usable]),
        "pearson_vs_ts_per_type_|r|>=0.3": ts_r}

# ---------- main analyze ----------
def analyze(root):
    blobs, contents = load(root)
    names = sorted(contents)
    rows_b = rows_of(contents[names[-1]])
    chunks_b = chunks_of(rows_b, blobs)
    rows_a = rows_of(contents[names[0]]) if len(names) > 1 else None
    chunks_a = chunks_of(rows_a, blobs) if rows_a else None

    entries = []
    for i, (r, ch) in enumerate(zip(rows_b, chunks_b)):
        occ, j = [], ch.find(MAGIC)
        while j >= 0:
            occ.append(j); j = ch.find(MAGIC, j+1)
        entries.append({
            "i": i, "type": u32(r, 52), "ts": u32(r, 4),
            "col63": r[63], "chunk": ch, "chunk_len": len(ch),
            "payload_len": max(0, len(ch)-HDR), "sbos_occ": occ,
            "sbos_at_24": len(ch) >= 28 and ch[24:28] == MAGIC})
    types = collections.defaultdict(list)
    for e in entries: types[e["type"]].append(e)
    conforming = [e for e in entries if e["sbos_at_24"]]
    exceptions = [e for e in entries if not e["sbos_at_24"]]

    # ---- 1. pre-SBOS payload0..7 ----
    def pre8(e): return e["chunk"][HDR:SBOS_OFF]
    def hdr60(e): return e["chunk"][SBOS_OFF:SBOS_OFF+64]
    pre_global = {
        "byte_columns": byte_columns(
            [pre8(e) for e in conforming], "payload"),
        "u32le": field_census([pre8(e) for e in conforming], [0, 4]),
        "u32be": field_census([pre8(e) for e in conforming],
                              [0, 4], endian=">"),
        "u64le_distinct": len({pre8(e) for e in conforming}),
        "top_u64_hex": [{"hex": h.hex(), "n": n} for h, n in
                        collections.Counter(
                            pre8(e) for e in conforming
                        ).most_common(8)]}
    pre_per_type, hdr_per_type = {}, {}
    for t in sorted(types):
        conf_t = [e for e in types[t] if e["sbos_at_24"]]
        if not conf_t: continue
        pre_per_type[str(t)] = {
            "n": len(conf_t),
            "u32le": field_census([pre8(e) for e in conf_t], [0, 4]),
            "byte_columns": byte_columns(
                [pre8(e) for e in conf_t], "payload"),
            "top_u64_hex": [{"hex": h.hex(), "n": n} for h, n in
                            collections.Counter(
                                pre8(e) for e in conf_t
                            ).most_common(4)]}
        hdr_per_type[str(t)] = {
            "n": len(conf_t),
            "chunk_len": dist([e["chunk_len"] for e in conf_t]),
            "u32le": field_census([hdr60(e) for e in conf_t],
                                  list(range(4, 64, 4))),
            "byte_columns_sbos+4..63": byte_columns(
                [hdr60(e)[4:64] for e in conf_t
                 if len(hdr60(e)) >= 64], "sbos+4")}

    # field relations + correlation, pre8 and header slots
    def slot_getter(region, off, endian="<"):
        def get(e):
            data = pre8(e) if region == "pre8" else hdr60(e)
            if len(data) < off+4: return None
            return struct.unpack_from(endian+"I", data, off)[0]
        return get
    field_analysis = {}
    for region, offs in (("pre8_payload", [0, 4]),
                         ("sbos_header", list(range(4, 64, 4)))):
        for off in offs:
            g = slot_getter("pre8" if region == "pre8_payload"
                            else "hdr", off)
            field_analysis[f"{region}+{off}_u32le"] = {
                "relations": relations(conforming, g),
                "correlation": correlate(conforming, g)}

    hdr_global = {
        "byte_columns_sbos+4..63": byte_columns(
            [hdr60(e)[4:64] for e in conforming
             if len(hdr60(e)) >= 64], "sbos+4"),
        "u32le": field_census([hdr60(e) for e in conforming],
                              list(range(4, 64, 4))),
        "u32be": field_census([hdr60(e) for e in conforming],
                              list(range(4, 64, 4)), endian=">"),
        "u16le": field_census([hdr60(e) for e in conforming],
                              list(range(4, 64, 2)), width=2)}

    exc = {
        "count": len(exceptions),
        "pct": pct(len(exceptions), len(entries)),
        "by_type": dict(collections.Counter(
            e["type"] for e in exceptions).most_common()),
        "sbos_occ_offsets_top": top(collections.Counter(
            o for e in exceptions for o in e["sbos_occ"]), 10),
        "no_sbos_at_all": sum(1 for e in exceptions
                              if not e["sbos_occ"]),
        "chunk_len": dist([e["chunk_len"] for e in exceptions]),
        "samples": [{"entry": e["i"], "type": e["type"],
                     "chunk_len": e["chunk_len"],
                     "sbos_occ": e["sbos_occ"][:8],
                     "head32_hex": e["chunk"][:32].hex()}
                    for e in exceptions[:12]]}

    # ---- 3/4/5. type14391 256B record ----
    t14_all = types.get(14391, [])
    t14 = [e for e in t14_all if e["sbos_at_24"]
           and e["chunk_len"] == 280]
    records = [e["chunk"][SBOS_OFF:SBOS_OFF+256] for e in t14]
    rec_report = {"count_type14391": len(t14_all),
                  "conforming_280B_sbos24": len(t14),
                  "nonconforming": len(t14_all)-len(t14),
                  "chunk_len_dist": dist(
                      [e["chunk_len"] for e in t14_all]),
                  "col63_dist": dict(collections.Counter(
                      e["col63"] for e in t14).most_common()),
                  "ts_dist": dist([e["ts"] for e in t14])}
    if records:
        cols = byte_columns(records, "rec")
        words = field_census(records, list(range(0, 256, 4)))
        # duplicates at several widths
        dup = {}
        for label, keyfn in (
                ("full_record_256", lambda e, r: r),
                ("pre8_plus_record_264",
                 lambda e, r: pre8(e)+r),
                ("body_sbos+64..255", lambda e, r: r[64:]),
                ("suffix_sbos+128..255", lambda e, r: r[128:])):
            groups = collections.defaultdict(list)
            for e, r in zip(t14, records):
                groups[hashlib.sha256(keyfn(e, r)).hexdigest()
                       ].append(e["i"])
            sizes = collections.Counter(len(v)
                                        for v in groups.values())
            dup[label] = {
                "distinct": len(groups), "records": len(records),
                "duplicate_records": len(records)-len(groups),
                "group_size_dist": dict(sorted(sizes.items())),
                "largest_groups_entry_idx": [
                    v[:12] for v in sorted(
                        groups.values(), key=len,
                        reverse=True)[:6] if len(v) > 1]}
        # flag-like: bytes, bits, u32 enums
        flag_bytes = []
        for c in cols:
            if 2 <= c["distinct"] <= 8 and \
                    all(t["byte"] < 16 for t in c["top"]):
                flag_bytes.append({
                    "off": c["off"], "distinct": c["distinct"],
                    "entropy": c["entropy"], "top": c["top"],
                    "score": round(c["entropy"], 3)})
        flag_bytes.sort(key=lambda x: -x["score"])
        flag_bits = []
        for c in range(256):
            for bit in range(8):
                ones = sum(1 for r in records
                           if r[c] >> bit & 1)
                p = pct(ones, len(records))
                if 0.5 <= p <= 99.5:
                    # balance near 50% = most flag-like
                    flag_bits.append({
                        "off": c, "bit": bit, "ones_pct": p,
                        "balance": round(1-abs(p-50)/50, 3)})
        flag_bits.sort(key=lambda x: -x["balance"])
        flag_words = []
        for off_s, w in words.items():
            if 2 <= w["distinct"] <= 64 and \
                    set(w["classes"]) <= {"zero", "u8", "enum16"}:
                flag_words.append({"off": off_s,
                                   "distinct": w["distinct"],
                                   "top": w["top"]})
        # column vs timestamp / col63 (flag candidates only,
        # plus every u32 word for ts correlation)
        col_corr = {}
        ts_vals = [e["ts"] for e in t14]
        slot_vals = [e["col63"] for e in t14]
        for off in range(0, 256, 4):
            vals = [struct.unpack_from("<I", r, off)[0]
                    for r in records]
            r_ts = pearson(vals, ts_vals)
            if r_ts is not None and abs(r_ts) >= 0.3:
                col_corr[f"u32+{off}_vs_ts"] = r_ts
        for fb in flag_bytes[:40]:
            vals = [r[fb["off"]] for r in records]
            col_corr[f"byte+{fb['off']}"] = {
                "pearson_vs_ts": pearson(vals, ts_vals),
                "pearson_vs_col63": pearson(vals, slot_vals),
                "mean_by_col63": {
                    str(s): round(statistics.mean(
                        [v for v, e in zip(vals, t14)
                         if e["col63"] == s]), 3)
                    for s in sorted(set(slot_vals))}}
        rec_report.update({
            "byte_columns_256": cols,
            "constant_byte_offsets": [c["off"] for c in cols
                                      if c["constant"] is not None],
            "low_entropy_byte_offsets": [
                c["off"] for c in cols if c["entropy"] < 1.0],
            "u32_words_64": words,
            "duplicates": dup,
            "flag_like_bytes_ranked": flag_bytes[:60],
            "flag_like_bits_top60": flag_bits[:60],
            "flag_like_u32_enums": flag_words,
            "column_correlations": col_corr,
            "samples_head64_hex": [
                {"entry": e["i"], "col63": e["col63"],
                 "ts": e["ts"],
                 "pre8_hex": pre8(e).hex(),
                 "rec_head64_hex": r[:64].hex()}
                for e, r in list(zip(t14, records))[:8]]})

        # A/B (a): contents A vs B same index
        ab_contents = {"available": bool(chunks_a)}
        if chunks_a and rows_a and len(rows_a) == len(rows_b):
            same = diff_cols = flips = 0
            diff_ctr, ts_deltas, examples = \
                collections.Counter(), [], []
            n14 = 0
            for e, r in zip(t14, records):
                i = e["i"]; ca = chunks_a[i]
                if len(ca) != 280 or ca[24:28] != MAGIC:
                    continue
                n14 += 1
                ra = ca[SBOS_OFF:SBOS_OFF+256]
                if ra == r: same += 1
                else:
                    ds = [c for c in range(256) if ra[c] != r[c]]
                    diff_cols += len(ds)
                    diff_ctr.update(ds)
                    if len(examples) < 8:
                        examples.append(
                            {"entry": i, "diff_bytes": len(ds),
                             "diff_offs": ds[:32]})
                if rows_a[i][63] != rows_b[i][63]: flips += 1
                ts_deltas.append(u32(rows_b[i], 4)
                                 - u32(rows_a[i], 4))
            ab_contents.update({
                "type14391_pairs": n14, "record_identical": same,
                "record_identical_pct": pct(same, n14),
                "mean_diff_bytes_when_diff": (
                    round(diff_cols/max(1, n14-same), 2)),
                "diff_column_top": [
                    {"off": o, "pairs": n}
                    for o, n in diff_ctr.most_common(40)],
                "col63_flips": flips,
                "ts_delta_b_minus_a": dist(ts_deltas),
                "examples": examples})
        # A/B (b): opposite col63 slot near-pairs, block blocking
        slot_pair = {"method": "64B-block blocking, greedy "
                               "Hamming<=32, opposite col63"}
        modal_slots = [s for s, _ in collections.Counter(
            e["col63"] for e in t14).most_common(2)]
        if len(modal_slots) == 2:
            by_block = collections.defaultdict(list)
            for idx, (e, r) in enumerate(zip(t14, records)):
                for b in range(4):
                    by_block[(b, hashlib.sha256(
                        r[b*64:(b+1)*64]).digest())].append(idx)
            cand = {}
            for idxs in by_block.values():
                for a in idxs:
                    for b in idxs:
                        if a < b and t14[a]["col63"] != \
                                t14[b]["col63"]:
                            cand[(a, b)] = None
            scored = []
            for a, b in cand:
                d = sum(1 for x, y in zip(records[a], records[b])
                        if x != y)
                if d <= 32: scored.append((d, a, b))
            scored.sort()
            used, pairs, pair_diff = set(), [], collections.Counter()
            for d, a, b in scored:
                if a in used or b in used: continue
                used |= {a, b}
                ds = [c for c in range(256)
                      if records[a][c] != records[b][c]]
                pair_diff.update(ds)
                pairs.append({"entry_a": t14[a]["i"],
                              "entry_b": t14[b]["i"],
                              "col63": [t14[a]["col63"],
                                        t14[b]["col63"]],
                              "hamming_bytes": d,
                              "diff_offs": ds[:32],
                              "ts_delta": t14[b]["ts"]
                              - t14[a]["ts"]})
            slot_pair.update({
                "slots": modal_slots,
                "candidate_pairs_sharing_block": len(cand),
                "greedy_pairs_hamming<=32": len(pairs),
                "exact_pairs": sum(1 for p in pairs
                                   if p["hamming_bytes"] == 0),
                "hamming_dist": dist(
                    [p["hamming_bytes"] for p in pairs]),
                "diff_column_top": [
                    {"off": o, "pairs": n}
                    for o, n in pair_diff.most_common(40)],
                "pairs_sample": pairs[:20]})
        rec_report["ab_contents_a_vs_b"] = ab_contents
        rec_report["ab_slot_pairs"] = slot_pair

    return {
        "contents_files": names, "entries": len(entries),
        "types_distinct": len(types),
        "type_counts": {str(t): len(types[t])
                        for t in sorted(types)},
        "sbos_at_chunk24": {"n": len(conforming),
                            "pct": pct(len(conforming),
                                       len(entries))},
        "sbos_exceptions": exc,
        "pre_sbos_payload0_7_global": pre_global,
        "pre_sbos_per_type": pre_per_type,
        "sbos_header_plus4_63_global": hdr_global,
        "sbos_header_per_type": hdr_per_type,
        "field_relations_correlation": field_analysis,
        "type14391_record": rec_report,
        "verdict_hints": [
            "pre8/header field eq_subchunk_size ~100% = size "
            "field; eq_type or eta2_by_type~1 = type/kind field; "
            "pearson_vs_ts~1 = timestamp copy",
            "14391 constant columns = record header; flag-like "
            "byte/bit/enum columns with A/B diff concentration "
            "= unlock-flag candidates (evidence only)",
            "A/B identical% high + diff cols concentrated = "
            "those cols are the mutable state; slot pairs exact/"
            "near = same record in both slots",
            "duplicates full-record = repeated records; body-"
            "only duplicates = header carries the identity"]}

# ---------- synthetic selftest ----------
def selftest():
    import random
    rng = random.Random(23)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plan, blobs = [], {0: bytearray(), 1: bytearray()}
        def add(t, payload, ts, col63=0):
            blob = len(plan) % 2
            hdr = struct.pack("<IIII", 0x57454532, 0,
                              len(payload), 0)
            plan.append((blob, len(blobs[blob]), t, ts, col63))
            blobs[blob] += hdr + payload
        def sbos_payload(t, ts, body_len, flag=0, ident=0):
            # pre8: u32 subchunk_size, u32 type; SBOS header:
            # +4 size, +8 type, +12 ts, +16 flag enum, +20 id
            sub = body_len  # SBOS subchunk total
            pre = struct.pack("<II", sub, t)
            head = MAGIC + struct.pack(
                "<IIIII", sub, t, ts, flag, ident) \
                + bytes(64-24)
            body = bytes(rng.randrange(256)
                         for _ in range(body_len-64)) \
                if body_len > 64 else b""
            return pre + head + body
        # 14391: 120 records, 280B chunk; flag byte at rec+100
        # (inside body), duplicates: first 10 repeated; A/B slot
        # pairs: col63 0/1 twins differing only at rec+100
        base_recs = []
        for i in range(60):
            ts = 1700000000 + i*10
            pay = bytearray(sbos_payload(14391, ts, 256,
                                         flag=i % 2, ident=i))
            pay[8+100] = i % 2          # flag-like byte rec+100
            pay[8+101] = 7              # constant byte
            base_recs.append(bytes(pay))
            add(14391, bytes(pay), ts, col63=0)
            twin = bytearray(pay); twin[8+100] = 1 - (i % 2)
            add(14391, bytes(twin), ts+5, col63=1)
        for i in range(10):             # exact duplicates
            add(14391, base_recs[i], 1700000000+i*10, col63=0)
        # other types: SBOS at payload+8, variable size
        for i in range(30):
            add(12336, sbos_payload(12336, 1700001000+i, 512),
                1700001000+i, col63=i % 2)
        for i in range(20):
            add(9999, sbos_payload(9999, 1700002000+i, 128),
                1700002000+i)
        # exception: no SBOS at +24
        add(9999, bytes(rng.randrange(256) for _ in range(120)),
            1700003000)
        for k, b in blobs.items():
            (root/f"blob_{k}.bin").write_bytes(bytes(b))
        def contents(mutate=False):
            ents = []
            for i, (blob, off, t, ts, c63) in enumerate(plan):
                e = bytearray(STRIDE)
                struct.pack_into("<I", e, 4, ts)
                struct.pack_into("<I", e, 52, t)
                e[63] = c63
                struct.pack_into("<I", e, 84, blob)
                struct.pack_into("<I", e, 88, off)
                ents.append(bytes(e))
            return struct.pack("<6I", len(plan), STRIDE, 1, 0, 0, 0) \
                + b"".join(ents)
        (root/"contents_file_a.bin").write_bytes(contents())
        (root/"contents_file_b.bin").write_bytes(contents())
        r = analyze(root)
        assert r["sbos_at_chunk24"]["pct"] > 99.0, \
            r["sbos_at_chunk24"]
        assert r["sbos_exceptions"]["count"] == 1
        fa = r["field_relations_correlation"]
        assert fa["pre8_payload+0_u32le"]["relations"][
            "eq_subchunk_size_payload-8"]["pct"] == 100.0
        assert fa["pre8_payload+4_u32le"]["relations"][
            "eq_type"]["pct"] == 100.0
        assert fa["pre8_payload+4_u32le"]["correlation"][
            "eta2_by_type"] == 1.0
        assert fa["sbos_header+12_u32le"]["correlation"][
            "pearson_vs_ts_global"] > 0.99
        rec = r["type14391_record"]
        assert rec["conforming_280B_sbos24"] == 130, rec
        assert 101 in rec["constant_byte_offsets"]
        assert any(f["off"] == 100 for f in
                   rec["flag_like_bytes_ranked"]), \
            rec["flag_like_bytes_ranked"][:5]
        assert rec["duplicates"]["full_record_256"][
            "duplicate_records"] == 10, rec["duplicates"]
        sp = rec["ab_slot_pairs"]
        assert sp["greedy_pairs_hamming<=32"] >= 50, sp
        assert sp["diff_column_top"][0]["off"] == 100, sp
        assert rec["ab_contents_a_vs_b"][
            "record_identical_pct"] == 100.0
        print("SELFTEST PASS sbos@24", r["sbos_at_chunk24"],
              "exc1 | pre8+0=size pre8+4=type eta2=1 | hdr+12"
              "~ts | 14391 n130 const101 flag100 dup10 | slot"
              " pairs", sp["greedy_pairs_hamming<=32"],
              "diff@100 | A/B identical 100%")
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    r = analyze(a.dir)
    print("ENTRIES", r["entries"], "types", r["types_distinct"],
          "SBOS@chunk+24", r["sbos_at_chunk24"],
          "exceptions", r["sbos_exceptions"]["count"],
          r["sbos_exceptions"]["by_type"])
    for name, fa in r["field_relations_correlation"].items():
        rel = {k: v.get("pct") for k, v in fa["relations"].items()
               if isinstance(v, dict) and "pct" in v}
        cor = fa["correlation"]
        print(name, "rel", rel, "eta2_type",
              cor.get("eta2_by_type"), "r_ts",
              cor.get("pearson_vs_ts_global"))
    rec = r["type14391_record"]
    print("14391", rec["count_type14391"], "conforming",
          rec["conforming_280B_sbos24"], "col63",
          rec.get("col63_dist"))
    if "duplicates" in rec:
        print("14391 dup", {k: v["duplicate_records"] for k, v
                            in rec["duplicates"].items()})
        print("14391 const cols", rec["constant_byte_offsets"])
        print("14391 flag bytes", rec["flag_like_bytes_ranked"][:15])
        print("14391 flag words", rec["flag_like_u32_enums"][:15])
        print("14391 A/B contents", {
            k: rec["ab_contents_a_vs_b"].get(k) for k in
            ("type14391_pairs", "record_identical_pct",
             "col63_flips")},
            "diff_top", rec["ab_contents_a_vs_b"].get(
                "diff_column_top", [])[:10])
        print("14391 slot pairs", {
            k: rec["ab_slot_pairs"].get(k) for k in
            ("greedy_pairs_hamming<=32", "exact_pairs")},
            "diff_top", rec["ab_slot_pairs"].get(
                "diff_column_top", [])[:10])
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1,
                                           default=str))
        print("JSON", a.json)
    return 0

if __name__ == "__main__":
    sys.exit(main())
