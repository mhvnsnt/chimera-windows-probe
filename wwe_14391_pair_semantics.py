#!/usr/bin/env python3
"""WWE 2K26 type14391 pair-diff / record semantics - EVIDENCE ONLY.

Real evidence (2026-12-17 parent handoff, SBOS header census):
14391: SBOS+4 = type id, records unique, flag byte at record
offset 141 with 6 distinct values, 687 near pairs differing at
offset 70, header constant offsets 0..23. Record = 256B SBOS
subchunk at chunk+24 in fixed 280B chunk. Offsets below are
record-relative (SBOS start); chunk offset = record+24.

This lane answers what those pairs/flags MEAN, evidence only:
 1. PAIRS exact: all-pairs Hamming (big-int XOR, n~1994 fine),
    counts <=1/2/4/8/16/32, same vs opposite col63, mutual
    nearest neighbours, greedy opposite-col63 <=32 matching
    (reproduces the 687), exact diff columns AND value
    transitions (ordered by col63, by entry index, by ts),
    diff-offset-set census, only-70 / only-141 / 70+141 /
    neither split, off70 delta/xor/bit-flip census.
 2. OFF70 x OFF141 joint: marginals, full contingency table,
    conditionals, mutual information, Cramer V, numeric
    correlation, bit-level cross-tabs, per-col63 and per-ts-
    quartile splits, containing u16/u32 words (68/69/70,
    140/141) to test field alignment.
 3. CLUSTERING by body fields (body = rec+24..255): exact
    body masked 70/141, segment-hash clusters (24-63/64-127/
    128-191/192-255), categorical byte columns (distinct
    2..16) and enum u32 words as cluster keys, near-pair
    graph connected components at Hamming <=1/2/4/8/16,
    cluster purity vs off70/off141/col63.
 4. COUNT vs ROSTER/PERSONA: every named count (records,
    unique, pairs, components, clusters, off141 subgroups,
    joint combos, col63 split) vs 123 personas and 202 slots:
    diff, ratio, exact/near flags, n as multiple of 123/202.
 5. TIMESTAMP/TYPE: entry ts col4 vs off70/off141 (Pearson,
    Spearman, eta2, mean/median ts per value), pair ts-delta
    vs off70 delta, index/ts monotonicity, id-like u32 words
    vs ts/index, SBOS+4 == entry type across ALL types
    (type-id semantics), 14391 header const 0..23 verify.
 6. A/B contents same-index pairs: exact diff columns/values,
    off70/off141 A->B transitions, ts delta.

No GUIDs/identifiers/secrets; hex capped. No save writes.
Usage: wwe_14391_pair_semantics.py <sealed-dir> [--json out]
       wwe_14391_pair_semantics.py --selftest"""
import argparse, collections, hashlib, json, math, re, statistics
import struct, sys, tempfile
from pathlib import Path

BASE, STRIDE, HDR, SBOS_OFF = 24, 96, 16, 24
MAGIC = b"SBOS"
OFF_A, OFF_B = 70, 141          # near-pair diff col, flag byte
TARGETS = {"personas_123": 123, "slots_202": 202}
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
def top(ctr, k=10):
    return [{"value": v, "n": n, "pct": pct(n, sum(ctr.values()))}
            for v, n in ctr.most_common(k)]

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

# ---------- stats helpers ----------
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
    return pearson(ranks(xs), ranks(ys)) if len(xs) >= 3 else None

def eta2(vals, groups):
    if len(vals) < 3: return None
    grand = statistics.mean(vals)
    ss = sum((v-grand)**2 for v in vals)
    if not ss: return 1.0
    by = collections.defaultdict(list)
    for v, g in zip(vals, groups): by[g].append(v)
    within = sum(sum((v-statistics.mean(vs))**2 for v in vs)
                 for vs in by.values())
    return round(1-within/ss, 4)

def joint_stats(xs, ys):
    """Contingency + MI + Cramer V for two categorical cols."""
    n = len(xs)
    cx, cy = collections.Counter(xs), collections.Counter(ys)
    joint = collections.Counter(zip(xs, ys))
    mi = sum((c/n)*math.log2((c/n)/((cx[x]/n)*(cy[y]/n)))
             for (x, y), c in joint.items())
    chi2 = sum((c - cx[x]*cy[y]/n)**2/(cx[x]*cy[y]/n)
               for (x, y), c in joint.items()) \
        + sum(cx[x]*cy[y]/n for x in cx for y in cy
              if (x, y) not in joint)
    k = min(len(cx), len(cy)) - 1
    return {
        "x_distinct": len(cx), "y_distinct": len(cy),
        "joint_combos": len(joint),
        "joint_of_possible": f"{len(joint)}/{len(cx)*len(cy)}",
        "mutual_info_bits": round(mi, 4),
        "x_entropy_bits": round(ent(xs), 4),
        "y_entropy_bits": round(ent(ys), 4),
        "mi_over_min_entropy": round(
            mi/min(ent(xs), ent(ys)), 4) if ent(xs) and ent(ys)
            else None,
        "chi2": round(chi2, 2),
        "cramer_v": round(math.sqrt(chi2/(n*k)), 4) if k > 0
                    else None,
        "table_x_rows_y_cols": {
            str(x): {str(y): joint.get((x, y), 0)
                     for y in sorted(cy)} for x in sorted(cx)},
        "p_y_given_x_top": {
            str(x): top(collections.Counter(
                y for xx, y in zip(xs, ys) if xx == x), 4)
            for x in sorted(cx)},
        "p_x_given_y_top": {
            str(y): top(collections.Counter(
                x for x, yy in zip(xs, ys) if yy == y), 4)
            for y in sorted(cy)}}

def cluster_report(keys, labels):
    """keys: hashable per record; labels: dict name->per-record
    categorical for purity (modal share per cluster, weighted)."""
    groups = collections.defaultdict(list)
    for i, k in enumerate(keys): groups[k].append(i)
    sizes = collections.Counter(len(v) for v in groups.values())
    out = {"clusters": len(groups),
           "size_dist": dict(sorted(sizes.items())[:20]),
           "largest_sizes": sorted((len(v) for v in
                                    groups.values()),
                                   reverse=True)[:10],
           "singletons": sizes.get(1, 0),
           "records_in_multi": sum(len(v) for v in groups.values()
                                   if len(v) > 1)}
    for name, vals in labels.items():
        pure = sum(collections.Counter(vals[i] for i in v)
                   .most_common(1)[0][1] for v in groups.values())
        out[f"purity_{name}_pct"] = pct(pure, len(keys))
    return out

class DSU:
    def __init__(self, n): self.p = list(range(n))
    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]; x = self.p[x]
        return x
    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb: self.p[rb] = ra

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
        entries.append({
            "i": i, "type": u32(r, 52), "ts": u32(r, 4),
            "col63": r[63], "chunk": ch,
            "sbos24": len(ch) >= 28 and ch[24:28] == MAGIC})

    # SBOS+4 type-id semantics across ALL types
    type_id = {}
    by_type = collections.defaultdict(list)
    for e in entries:
        if e["sbos24"] and len(e["chunk"]) >= 32:
            by_type[e["type"]].append(
                u32(e["chunk"], SBOS_OFF+4) == e["type"])
    for t in sorted(by_type):
        hits = by_type[t]
        type_id[str(t)] = {"n": len(hits), "sbos+4_eq_type_pct":
                           pct(sum(hits), len(hits))}
    all_hits = [h for v in by_type.values() for h in v]

    t14 = [e for e in entries if e["type"] == 14391 and e["sbos24"]
           and len(e["chunk"]) == 280]
    records = [e["chunk"][SBOS_OFF:SBOS_OFF+256] for e in t14]
    n = len(records)
    report = {
        "contents_files": names, "entries": len(entries),
        "sbos+4_type_id_by_type": type_id,
        "sbos+4_eq_type_global_pct": pct(sum(all_hits),
                                         len(all_hits)),
        "type14391": {"records": n,
                      "unique_full": len(set(records)),
                      "unique_body24": len({r[24:]
                                            for r in records}),
                      "col63": dict(collections.Counter(
                          e["col63"] for e in t14).most_common()),
                      "ts": dist([e["ts"] for e in t14])}}
    if not n:
        report["verdict_hints"] = ["no conforming 14391 records"]
        return report

    col = lambda c: [r[c] for r in records]
    va, vb = col(OFF_A), col(OFF_B)
    slots = [e["col63"] for e in t14]
    ts = [e["ts"] for e in t14]
    idx = [e["i"] for e in t14]
    const_offs = [c for c in range(256)
                  if len(set(col(c))) == 1]
    report["type14391"].update({
        "constant_offsets": const_offs,
        "header_0_23_all_constant":
            all(c in const_offs for c in range(24)),
        "header_0_23_hex": records[0][:24].hex(),
        "sbos+4_values": top(collections.Counter(
            u32(r, 4) for r in records), 4),
        f"off{OFF_A}_dist": top(collections.Counter(va), 20),
        f"off{OFF_A}_distinct": len(set(va)),
        f"off{OFF_B}_dist": top(collections.Counter(vb), 20),
        f"off{OFF_B}_distinct": len(set(vb))})

    # ---- 1. all-pairs Hamming via big-int XOR ----
    ints = [int.from_bytes(r, "little") for r in records]
    ones = int.from_bytes(b"\x01"*256, "little")
    highs = int.from_bytes(b"\x80"*256, "little")
    pairs32 = []            # (hamming, a, b) hamming<=32
    nearest = [(999, -1)]*n
    for a in range(n):
        ia = ints[a]
        for b in range(a+1, n):
            x = ia ^ ints[b]
            if not x:
                d = 0
            else:
                zero_bytes = ((x-ones) & ~x & highs).bit_count()
                d = 256-zero_bytes
            if d < nearest[a][0]: nearest[a] = (d, b)
            if d < nearest[b][0]: nearest[b] = (d, a)
            if d <= 32: pairs32.append((d, a, b))
    pairs32.sort()

    def pair_semantics(pairs, label):
        diff_ctr = collections.Counter()
        diff_sets = collections.Counter()
        trans = collections.defaultdict(collections.Counter)
        trans_ts = collections.defaultdict(collections.Counter)
        split = collections.Counter()
        a_delta, a_xor, a_bits = (collections.Counter(),
                                  collections.Counter(),
                                  collections.Counter())
        ts_deltas, idx_gaps = [], []
        for d, a, b in pairs:
            ds = tuple(c for c in range(256)
                       if records[a][c] != records[b][c])
            diff_ctr.update(ds); diff_sets[ds] += 1
            # orient by col63 then index; and by ts
            lo, hi = (a, b) if (slots[a], idx[a]) <= \
                (slots[b], idx[b]) else (b, a)
            for c in ds:
                trans[c][(records[lo][c], records[hi][c])] += 1
            elo, ehi = (a, b) if ts[a] <= ts[b] else (b, a)
            for c in (OFF_A, OFF_B):
                if records[a][c] != records[b][c]:
                    trans_ts[c][(records[elo][c],
                                 records[ehi][c])] += 1
            has_a, has_b = OFF_A in ds, OFF_B in ds
            split[("only70" if has_a and not has_b else
                   "only141" if has_b and not has_a else
                   "70+141" if has_a and has_b else
                   "neither")] += 1
            if has_a:
                dv = records[hi][OFF_A]-records[lo][OFF_A]
                a_delta[dv] += 1
                a_xor[records[a][OFF_A] ^ records[b][OFF_A]] += 1
                for bit in range(8):
                    if (records[a][OFF_A] ^ records[b][OFF_A]) \
                            >> bit & 1:
                        a_bits[bit] += 1
            ts_deltas.append(ts[hi]-ts[lo])
            idx_gaps.append(abs(idx[a]-idx[b]))
        return {
            "label": label, "pairs": len(pairs),
            "hamming_dist": dict(sorted(collections.Counter(
                d for d, _, _ in pairs).items())),
            "diff_column_top": [{"off": o, "pairs": c,
                                 "pct_of_pairs": pct(c, len(pairs))}
                                for o, c in diff_ctr.most_common(30)],
            "diff_offset_sets_top": [
                {"offs": list(s), "pairs": c}
                for s, c in diff_sets.most_common(15)],
            "split_70_141": dict(split),
            "value_transitions_by_col63_top_cols": {
                str(c): [{"from": f, "to": t, "pairs": k}
                         for (f, t), k in trans[c].most_common(12)]
                for c, _ in diff_ctr.most_common(10)},
            "value_transitions_by_ts_70_141": {
                str(c): [{"from_earlier": f, "to_later": t,
                          "pairs": k}
                         for (f, t), k in trans_ts[c].most_common(12)]
                for c in (OFF_A, OFF_B)},
            "off70_delta_hi_minus_lo": top(a_delta, 15),
            "off70_xor_mask": top(a_xor, 15),
            "off70_bit_flips": {str(k): v for k, v in
                                sorted(a_bits.items())},
            "ts_delta_hi_minus_lo": dist(ts_deltas),
            "entry_index_gap": dist(idx_gaps)}

    thresh = {}
    for t in (0, 1, 2, 4, 8, 16, 32):
        ps = [p for p in pairs32 if p[0] <= t]
        thresh[f"<={t}"] = {
            "pairs": len(ps),
            "opposite_col63": sum(1 for _, a, b in ps
                                  if slots[a] != slots[b]),
            "same_col63": sum(1 for _, a, b in ps
                              if slots[a] == slots[b]),
            "records_involved": len({a for _, a, b in ps}
                                    | {b for _, a, b in ps})}
    # greedy opposite-col63 <=32 (reproduce prior 687)
    used, greedy = set(), []
    for d, a, b in pairs32:
        if slots[a] == slots[b] or a in used or b in used:
            continue
        used |= {a, b}; greedy.append((d, a, b))
    mutual = sum(1 for a in range(n)
                 if nearest[a][1] >= 0
                 and nearest[nearest[a][1]][1] == a)
    report["pairs"] = {
        "method": "all-pairs Hamming, record 256B",
        "thresholds": thresh,
        "nearest_neighbour_hamming": dist([d for d, _ in nearest]),
        "mutual_nearest_records": mutual,
        "greedy_opposite_col63_le32_pairs": len(greedy),
        "greedy_semantics": pair_semantics(greedy, "greedy<=32"),
        "le8_semantics": pair_semantics(
            [p for p in pairs32 if p[0] <= 8], "all<=8"),
        "le2_semantics": pair_semantics(
            [p for p in pairs32 if p[0] <= 2], "all<=2"),
        "greedy_pairs_sample": [
            {"entry": [idx[a], idx[b]], "col63": [slots[a],
             slots[b]], "hamming": d,
             "diff_offs": [c for c in range(256)
                           if records[a][c] != records[b][c]][:32],
             "off70": [va[a], va[b]], "off141": [vb[a], vb[b]],
             "ts_delta": ts[b]-ts[a]}
            for d, a, b in greedy[:20]]}

    # ---- 2. off70 x off141 joint ----
    def word_dist(off, width):
        fmt = "<H" if width == 2 else "<I"
        vals = [struct.unpack_from(fmt, r, off)[0]
                for r in records]
        return {"distinct": len(set(vals)),
                "top": top(collections.Counter(vals), 8)}
    quart = sorted(ts)[n//4], sorted(ts)[n//2], \
        sorted(ts)[3*n//4]
    def q_of(v): return sum(v > q for q in quart)
    report["off70_x_off141"] = {
        "joint": joint_stats(va, vb),
        "numeric_pearson": pearson(va, vb),
        "numeric_spearman": spearman(va, vb),
        "off70_bits_vs_off141": {
            f"bit{bit}": joint_stats(
                [(v >> bit) & 1 for v in va], vb)["cramer_v"]
            for bit in range(8)},
        "off141_bits_vs_off70": {
            f"bit{bit}": joint_stats(
                [(v >> bit) & 1 for v in vb], va)["cramer_v"]
            for bit in range(8)},
        "per_col63": {str(s): joint_stats(
            [va[i] for i in range(n) if slots[i] == s],
            [vb[i] for i in range(n) if slots[i] == s])
            for s in sorted(set(slots))},
        "per_ts_quartile_cramer_v": {
            str(q): joint_stats(
                [va[i] for i in range(n) if q_of(ts[i]) == q],
                [vb[i] for i in range(n) if q_of(ts[i]) == q])
            ["cramer_v"] for q in range(4)},
        "neighbour_bytes": {
            str(c): {"distinct": len(set(col(c))),
                     "top": top(collections.Counter(col(c)), 6)}
            for c in list(range(66, 75)) + list(range(137, 146))},
        "containing_words": {
            "u16@68": word_dist(68, 2), "u16@69": word_dist(69, 2),
            "u16@70": word_dist(70, 2), "u32@68": word_dist(68, 4),
            "u16@140": word_dist(140, 2),
            "u16@141": word_dist(141, 2),
            "u32@140": word_dist(140, 4)}}

    # ---- 3. clustering by body fields ----
    labels = {"off70": va, "off141": vb, "col63": slots}
    def masked(r, offs):
        b = bytearray(r)
        for o in offs: b[o] = 0
        return hashlib.sha256(bytes(b)).digest()
    cat_cols = [c for c in range(24, 256)
                if c not in (OFF_A, OFF_B)
                and 2 <= len(set(col(c))) <= 16]
    enum_words = []
    for off in range(24, 253, 4):
        vals = [u32(r, off) for r in records]
        if 2 <= len(set(vals)) <= 64 and max(vals) < 65536:
            enum_words.append(off)
    clusters = {
        "body_exact_24_255": cluster_report(
            [hashlib.sha256(r[24:]).digest() for r in records],
            labels),
        "body_masked_70": cluster_report(
            [masked(r, [OFF_A]) for r in records], labels),
        "body_masked_141": cluster_report(
            [masked(r, [OFF_B]) for r in records], labels),
        "body_masked_70_141": cluster_report(
            [masked(r, [OFF_A, OFF_B]) for r in records], labels),
        "categorical_byte_cols": cat_cols,
        "categorical_tuple_cluster": cluster_report(
            [tuple(r[c] for c in cat_cols) for r in records],
            labels) if cat_cols else {},
        "per_categorical_col": {
            str(c): {"distinct": len(set(col(c))),
                     "subgroup_sizes": sorted(
                         collections.Counter(col(c)).values(),
                         reverse=True),
                     "top": top(collections.Counter(col(c)), 8)}
            for c in cat_cols},
        "enum_u32_word_offsets": enum_words,
        "enum_word_tuple_cluster": cluster_report(
            [tuple(u32(r, o) for o in enum_words)
             for r in records], labels) if enum_words else {}}
    for seg in ((24, 64), (64, 128), (128, 192), (192, 256)):
        clusters[f"segment_{seg[0]}_{seg[1]-1}"] = cluster_report(
            [hashlib.sha256(r[seg[0]:seg[1]]).digest()
             for r in records], labels)
    components = {}
    for t in (1, 2, 4, 8, 16):
        dsu = DSU(n)
        for d, a, b in pairs32:
            if d <= t: dsu.union(a, b)
        keys = [dsu.find(i) for i in range(n)]
        components[f"hamming<={t}"] = cluster_report(keys, labels)
    clusters["near_pair_components"] = components
    report["clustering"] = clusters

    # ---- 4. count vs 123 personas / 202 slots ----
    named = {
        "records": n, "unique_full": len(set(records)),
        "greedy_pairs": len(greedy),
        "pairs_le8": thresh["<=8"]["pairs"],
        "pairs_le2": thresh["<=2"]["pairs"],
        "off141_distinct": len(set(vb)),
        "off70_distinct": len(set(va)),
        "joint_combos_70_141": len(set(zip(va, vb))),
        "components_le2": components["hamming<=2"]["clusters"],
        "components_le8": components["hamming<=8"]["clusters"],
        "body_masked_70_141_clusters":
            clusters["body_masked_70_141"]["clusters"],
        "categorical_tuple_clusters":
            clusters.get("categorical_tuple_cluster", {})
            .get("clusters")}
    for s in sorted(set(slots)):
        named[f"col63_{s}_records"] = slots.count(s)
    for v in sorted(set(vb)):
        named[f"off141_{v}_records"] = vb.count(v)
    for v in sorted(set(va)):
        if va.count(v) >= 20:
            named[f"off70_{v}_records"] = va.count(v)
    def vs_targets(count):
        if count is None: return None
        return {name: {"diff": count-t,
                       "ratio": round(count/t, 3),
                       "exact": count == t,
                       "near_pm2": abs(count-t) <= 2,
                       "near_pm10pct": abs(count-t) <= 0.1*t}
                for name, t in TARGETS.items()}
    report["count_vs_roster_persona"] = {
        "targets": TARGETS,
        "named_counts": {k: {"count": v, "vs": vs_targets(v)}
                         for k, v in named.items() if v is not None},
        "exact_or_near_hits": [
            k for k, v in named.items() if v is not None and any(
                x["near_pm10pct"] for x in vs_targets(v).values())],
        "records_as_multiple": {
            name: {"ratio": round(n/t, 3),
                   "nearest_multiple": round(n/t),
                   "remainder": n - round(n/t)*t}
            for name, t in TARGETS.items()}}

    # ---- 5. timestamp / type correlations ----
    def per_value(vals):
        return {str(v): {"n": vals.count(v),
                         "ts_mean": round(statistics.mean(
                             [ts[i] for i in range(n)
                              if vals[i] == v]), 1),
                         "ts_median": statistics.median(
                             [ts[i] for i in range(n)
                              if vals[i] == v]),
                         "index_mean": round(statistics.mean(
                             [idx[i] for i in range(n)
                              if vals[i] == v]), 1)}
                for v in sorted(set(vals))}
    id_words = {}
    for off in range(0, 253, 4):
        vals = [u32(r, off) for r in records]
        if len(set(vals)) >= 0.9*n:
            id_words[f"u32+{off}"] = {
                "distinct": len(set(vals)),
                "pearson_vs_ts": pearson(vals, ts),
                "spearman_vs_index": spearman(vals, idx),
                "monotonic_with_index_pct": pct(
                    sum(1 for i in range(n-1)
                        if vals[i] < vals[i+1]), max(1, n-1))}
    pair_ts = [(ts[b]-ts[a], va[b]-va[a]) for _, a, b in greedy]
    report["timestamp_type"] = {
        "off70_vs_ts": {"pearson": pearson(va, ts),
                        "spearman": spearman(va, ts),
                        "eta2_ts_by_off70_value": eta2(ts, va),
                        "per_value": per_value(va)
                        if len(set(va)) <= 32 else "too many"},
        "off141_vs_ts": {"pearson": pearson(vb, ts),
                         "spearman": spearman(vb, ts),
                         "eta2_ts_by_off141_value": eta2(ts, vb),
                         "per_value": per_value(vb)},
        "col63_vs_ts": {"pearson": pearson(slots, ts),
                        "per_value": per_value(slots)},
        "index_vs_ts_spearman": spearman(idx, ts),
        "greedy_pair_ts_delta_vs_off70_delta_pearson":
            pearson([x for x, _ in pair_ts],
                    [y for _, y in pair_ts]) if pair_ts else None,
        "id_like_u32_words": id_words,
        "sbos+4_eq_type_global_pct":
            report["sbos+4_eq_type_global_pct"]}

    # ---- 6. A/B contents same-index ----
    ab = {"available": bool(chunks_a)}
    if chunks_a and rows_a and len(rows_a) == len(rows_b):
        diff_ctr = collections.Counter()
        trans = collections.defaultdict(collections.Counter)
        same = pairs_ab = 0
        ts_d = []
        for e, r in zip(t14, records):
            ca = chunks_a[e["i"]]
            if len(ca) != 280 or ca[24:28] != MAGIC:
                continue
            pairs_ab += 1
            ra = ca[SBOS_OFF:SBOS_OFF+256]
            if ra == r: same += 1
            for c in range(256):
                if ra[c] != r[c]:
                    diff_ctr[c] += 1
                    trans[c][(ra[c], r[c])] += 1
            ts_d.append(e["ts"]-u32(rows_a[e["i"]], 4))
        ab.update({
            "pairs": pairs_ab, "identical": same,
            "identical_pct": pct(same, pairs_ab),
            "diff_column_top": [{"off": o, "pairs": c}
                                for o, c in diff_ctr.most_common(30)],
            "transitions_top_cols": {
                str(c): [{"from_a": f, "to_b": t, "pairs": k}
                         for (f, t), k in trans[c].most_common(12)]
                for c, _ in diff_ctr.most_common(10)},
            "off70_transitions": [
                {"from_a": f, "to_b": t, "pairs": k}
                for (f, t), k in trans[OFF_A].most_common(15)],
            "off141_transitions": [
                {"from_a": f, "to_b": t, "pairs": k}
                for (f, t), k in trans[OFF_B].most_common(15)],
            "ts_delta_b_minus_a": dist(ts_d)})
    report["ab_contents"] = ab
    report["verdict_hints"] = [
        "greedy pairs diff concentrated only-70 with fixed "
        "value transition = off70 is the A/B-slot state byte; "
        "transition direction by col63/ts says which is newer",
        "off141 6 values + high MI/Cramer vs off70 = same "
        "state machine; low MI = independent flag (class/"
        "unlock candidate), check per-value ts + subgroup "
        "count vs 123/202",
        "components/clusters near 202 = slot catalogue; near "
        "123 = persona catalogue; subgroup exact 123/202 = "
        "that value IS the roster/persona partition",
        "categorical tuple clusters pure in off141 = body "
        "fields carry the class; impure = off141 is state, "
        "not identity",
        "A/B diff cols = mutable state between saves; if "
        "70/141 never move A/B they are catalogue, not state"]
    return report

# ---------- synthetic selftest ----------
def selftest():
    import random
    rng = random.Random(70)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        plan, blobs = [], {0: bytearray(), 1: bytearray()}
        def add(t, payload, ts, col63=0):
            blob = len(plan) % 2
            hdr = struct.pack("<IIII", 0x57454532, 0,
                              len(payload), 0)
            plan.append((blob, len(blobs[blob]), t, ts, col63))
            blobs[blob] += hdr + payload
        def record(t, ts, ident, off70, off141, cat):
            # pre8 + 256B record: header const 0..23 except
            # SBOS+4=type; body random-ish unique, planted cols
            rec = bytearray(256)
            rec[0:4] = MAGIC
            struct.pack_into("<I", rec, 4, t)
            for c in range(8, 24): rec[c] = 0xA0+c
            body = bytearray(rng.randrange(256) for _ in range(232))
            rec[24:256] = body
            struct.pack_into("<I", rec, 24, ident)   # id word
            rec[OFF_A] = off70
            rec[OFF_B] = off141
            rec[200] = cat                            # categorical
            rec[201] = cat % 2
            return struct.pack("<II", 256, t) + bytes(rec)
        # 202 templates x twin pair differing ONLY off70,
        # opposite col63; off141 = template%6 (6 values),
        # off70 twin flips 0->1 correlated with ts order;
        # first 123 templates cat=1 (persona-count subgroup)
        for i in range(202):
            ts = 1700000000 + i*100
            cat = 1 if i < 123 else 2
            base = record(14391, ts, 1000+i, 0, i % 6, cat)
            # twin: identical except off70=1 (rebuild from base)
            twin = bytearray(base); twin[8+OFF_A] = 1
            add(14391, base, ts, col63=0)
            add(14391, bytes(twin), ts+50, col63=1)
        for i in range(10):   # other type, SBOS+4=type too
            add(12336, record(12336, 1700100000+i, i, 0, 0, 0),
                1700100000+i)
        for k, b in blobs.items():
            (root/f"blob_{k}.bin").write_bytes(bytes(b))
        def contents():
            ents = []
            for blob, off, t, ts, c63 in plan:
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
        assert r["sbos+4_eq_type_global_pct"] == 100.0
        t = r["type14391"]
        assert t["records"] == 404 and t["unique_full"] == 404, t
        assert t["header_0_23_all_constant"], t["constant_offsets"]
        assert t["off141_distinct"] == 6, t
        g = r["pairs"]["greedy_semantics"]
        assert r["pairs"]["greedy_opposite_col63_le32_pairs"] \
            == 202, r["pairs"]["thresholds"]
        assert g["split_70_141"] == {"only70": 202}, g
        assert g["diff_column_top"][0]["off"] == OFF_A
        assert g["value_transitions_by_col63_top_cols"]["70"] \
            == [{"from": 0, "to": 1, "pairs": 202}], g
        comp = r["clustering"]["near_pair_components"]["hamming<=2"]
        assert comp["clusters"] == 202, comp
        assert comp["purity_off141_pct"] == 100.0
        named = r["count_vs_roster_persona"]["named_counts"]
        assert named["greedy_pairs"]["vs"]["slots_202"]["exact"]
        assert named["components_le2"]["vs"]["slots_202"]["exact"]
        # planted 123-template subgroup: cat col200 value1 =
        # 246 records (twins); per-col census must show it
        assert r["clustering"]["per_categorical_col"]["200"][
            "subgroup_sizes"] == [246, 158]
        j = r["off70_x_off141"]["joint"]
        assert j["y_distinct"] == 6 and j["joint_combos"] == 12, j
        assert r["ab_contents"]["identical_pct"] == 100.0
        assert r["timestamp_type"]["off70_vs_ts"]["pearson"] \
            is not None
        print("SELFTEST PASS sbos+4=type100% n404 unique404 "
              "hdr0-23const off141distinct6 | greedy202 "
              "only70 trans0->1 | components202 purity141=100 "
              "| counts hit 202 exact | joint12 | A/B 100%")
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    r = analyze(a.dir)
    t = r["type14391"]
    print("14391 records", t["records"], "unique", t.get("unique_full"),
          "hdr0-23const", t.get("header_0_23_all_constant"),
          "SBOS+4=type%", r["sbos+4_eq_type_global_pct"])
    print("off70 distinct", t.get("off70_distinct"),
          t.get("off70_dist"), "| off141 distinct",
          t.get("off141_distinct"), t.get("off141_dist"))
    if "pairs" in r:
        print("pair thresholds", r["pairs"]["thresholds"])
        print("greedy pairs",
              r["pairs"]["greedy_opposite_col63_le32_pairs"],
              "split", r["pairs"]["greedy_semantics"]["split_70_141"],
              "diff_top",
              r["pairs"]["greedy_semantics"]["diff_column_top"][:10])
        print("greedy transitions",
              r["pairs"]["greedy_semantics"]
              ["value_transitions_by_col63_top_cols"])
        print("joint70x141", {k: r["off70_x_off141"]["joint"][k]
                              for k in ("joint_combos",
                                        "mutual_info_bits",
                                        "cramer_v")})
        print("components", {k: v["clusters"] for k, v in
                             r["clustering"]
                             ["near_pair_components"].items()})
        print("count hits 123/202",
              r["count_vs_roster_persona"]["exact_or_near_hits"],
              r["count_vs_roster_persona"]["records_as_multiple"])
        print("ts off70", r["timestamp_type"]["off70_vs_ts"]
              ["pearson"], "off141",
              r["timestamp_type"]["off141_vs_ts"]["pearson"],
              "eta2_141", r["timestamp_type"]["off141_vs_ts"]
              ["eta2_ts_by_off141_value"])
        print("A/B", {k: r["ab_contents"].get(k) for k in
                      ("pairs", "identical_pct")},
              r["ab_contents"].get("diff_column_top", [])[:10])
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1, default=str))
        print("JSON", a.json)
    return 0

if __name__ == "__main__":
    sys.exit(main())
