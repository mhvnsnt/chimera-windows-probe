#!/usr/bin/env python3
"""WWE 2K26 codec ID v2 - EVIDENCE ONLY, no save writes.

Boss order 2026-12-18 keep cracking. Known: contents B map
24+7536x96, col52 type(22), col63 A/B, col84 blob, col88 offset,
tiling 99.13%; chunk 16B hdr, payload size u32@+8; SBOS@chunk+24
99.8%, SBOS+4=type; entry55 type12341 raw-deflate@16 -> MATT HARDY;
only 41 deflate hits; Oodle 0; 14391/26165 ruled out.
Next attack:
 1. Type12341 FULL census: deflate variants skip16/20/24/32,
    wbits -15/15/31, dictionary=entry55 output tail + marker dict,
    consumed%, hdr+12 vs actual output validation.
 2. All types sampled: brotli, snappy, lz4 block/frame, zstd,
    lzo (if libs), deflate variants; size guesses hdr+12, col64,
    payload x2..x32, blocks. Strict hit criteria.
 3. SBOS payload structure: pre8 fields, SBOS+8.. fields vs sizes.
 4. AES hints: payload%16, ECB 16B block repeats, entropy.
 5. Decompressed hunt: strings/markers, flag byte columns across
    decompressed 12341 chunks, profile candidates.
Usage: wwe_codec_id_v2.py <sealed-dir> [--json out] [--cap 60]
       wwe_codec_id_v2.py --selftest"""
import argparse, collections, json, math, re, statistics, struct
import sys, tempfile, zlib
from pathlib import Path
BASE, STRIDE = 24, 96
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY",
           b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER",
           b"MYFACTION", b"CAW", b"CAS", b"ENTRANCE", b"CHAMPION"]
def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def u32(r, c): return struct.unpack_from("<I", r, c)[0] if c+4 <= len(r) else 0
def pct(a, b): return round(100*a/b, 2) if b else 0.0
def load(root):
    blobs, contents = {}, {}
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file()):
        m = re.search(r"blob_(\d+)", p.name)
        if m: blobs[int(m.group(1))] = p.read_bytes()
        if "contents_file" in p.name: contents[p.name] = p.read_bytes()
    if not contents or not blobs: raise SystemExit("need sealed dir")
    return blobs, contents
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
    b, o, s = sp; return blobs.get(b, b"")[o:o+s]
def strings_of(data, cap=40):
    out = [m.group().decode() for m in
           re.finditer(rb"[\x20-\x7e]{5,}", data)]
    out += [m.group().decode("utf-16le", "ignore") for m in
            re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", data)]
    return sorted(set(out), key=len, reverse=True)[:cap], len(out)
def markers_of(data):
    up = data.upper()
    return {m.decode(): up.count(m) for m in MARKERS if up.count(m)}
def good(out, src_len):
    if len(out) < 64: return False
    pr = sum(1 for c in out if 32 <= c < 127 or c in (0, 9, 10, 13))
    return bool(markers_of(out)) or (ent(out) < 7.2 and
                pr/len(out) > 0.55 and len(out) > src_len*1.02)
def try_deflate(data, skip, wbits, zdict=None):
    try:
        d = zlib.decompressobj(wbits, zdict=zdict) if zdict else \
            zlib.decompressobj(wbits)
        out = d.decompress(data[skip:], 64 << 20)
        consumed = len(data) - skip - len(d.unused_data)
        return out, consumed, d.eof
    except Exception:
        return None, 0, False
def codec_trials(data, guesses):
    """Return list of (codec, out) strict hits."""
    hits = []
    payload = data[16:]
    for skip in (16, 20, 24, 32):
        if skip >= len(data): continue
        for wb in (-15, 15, 31):
            out, cons, eof = try_deflate(data, skip, wb)
            if out and good(out, len(data)-skip) and cons > 32:
                hits.append((f"deflate@{skip}/wb{wb}", out, cons, eof))
    try:
        import brotli
        for skip in (16, 24, 32):
            try:
                out = brotli.decompress(data[skip:])
                if good(out, len(data)-skip):
                    hits.append((f"brotli@{skip}", out, len(data)-skip, True))
            except Exception: pass
    except ImportError: pass
    try:
        import snappy
        for skip in (16, 24):
            try:
                out = snappy.decompress(data[skip:])
                if good(out, len(data)-skip):
                    hits.append((f"snappy@{skip}", out, len(data)-skip, True))
            except Exception: pass
    except ImportError: pass
    try:
        import lz4.block, lz4.frame
        for skip in (16, 24, 32):
            try:
                out = lz4.frame.decompress(data[skip:])
                if good(out, len(data)-skip):
                    hits.append((f"lz4frame@{skip}", out, len(data)-skip, True))
            except Exception: pass
            for g in guesses:
                if g <= 0 or g > (64 << 20): continue
                try:
                    out = lz4.block.decompress(data[skip:],
                                               uncompressed_size=g)
                    if good(out, len(data)-skip):
                        hits.append((f"lz4block@{skip}/g{g}", out,
                                     len(data)-skip, True)); break
                except Exception: pass
    except ImportError: pass
    try:
        import zstandard
        for skip in (16, 24, 32):
            try:
                out = zstandard.ZstdDecompressor().decompress(
                    data[skip:], max_output_size=64 << 20)
                if good(out, len(data)-skip):
                    hits.append((f"zstd@{skip}", out, len(data)-skip, True))
            except Exception: pass
    except ImportError: pass
    try:
        import lzo
        for skip in (16, 24):
            for g in guesses:
                try:
                    out = lzo.decompress(data[skip:], False, g)
                    if good(out, len(data)-skip):
                        hits.append((f"lzo@{skip}/g{g}", out,
                                     len(data)-skip, True)); break
                except Exception: pass
    except ImportError: pass
    return hits
def guesses_for(row, data):
    pay = max(1, len(data)-16)
    gs = [u32(data, 12), u32(row, 64), pay*2, pay*4, pay*8, pay*16,
          65536, 131072, 262144, 1048576]
    return sorted(set(g for g in gs if 0 < g <= (64 << 20)))
def analyze(root, cap=60, focus_type=12341, focus_entry=55):
    blobs, contents = load(root)
    name = sorted(contents)[-1]  # contents B = live tiling
    rows = rows_of(contents[name]); sp = spans(rows, blobs)
    types = collections.defaultdict(list)
    for i, r in enumerate(rows): types[u32(r, 52)].append(i)
    # entry55 dictionary
    zdict = None; focus_out = None
    if focus_entry < len(rows):
        d = chunk(blobs, sp[focus_entry])
        out, cons, eof = try_deflate(d, 16, -15)
        if out: focus_out, zdict = out, out[-32768:]
    rep = {"contents": name, "entries": len(rows),
           "types": {str(t): len(v) for t, v in sorted(types.items())},
           "focus_entry": focus_entry,
           "focus_out_len": len(focus_out) if focus_out else 0,
           "focus_markers": markers_of(focus_out) if focus_out else {}}
    # 1. focus type full census
    census = collections.Counter(); hdr12 = []
    decompressed = {}  # entry -> out (focus type hits, capped store)
    for i in types.get(focus_type, []):
        data = chunk(blobs, sp[i])
        if len(data) < 32: census["tiny"] += 1; continue
        best = None
        for skip in (16, 20, 24, 32):
            for wb in (-15, 15, 31):
                for dic, dn in ((None, ""), (zdict, "+dict")):
                    if dic is None and dn: continue
                    out, cons, eof = try_deflate(data, skip, wb, dic)
                    if out and len(out) >= 64 and cons > 32 and \
                       (eof or cons > 0.8*(len(data)-skip)):
                        key = f"deflate@{skip}/wb{wb}{dn}"
                        if best is None or len(out) > len(best[1]):
                            best = (key, out, cons, eof)
        if best:
            census[best[0]] += 1
            hdr12.append((u32(data, 12), len(best[1])))
            if len(decompressed) < 400: decompressed[i] = best[1]
        else:
            census["no_deflate"] += 1
    rep["focus_type"] = focus_type
    rep["focus_census"] = dict(census)
    if hdr12:
        rep["hdr12_vs_out"] = {
            "n": len(hdr12),
            "exact_pct": pct(sum(1 for a, b in hdr12 if a == b), len(hdr12)),
            "ratio_med": round(statistics.median(
                [a/b for a, b in hdr12 if b]), 3)}
    # decompressed hunt
    allstr = collections.Counter(); allmark = collections.Counter()
    for i, out in decompressed.items():
        ss, _ = strings_of(out, 20)
        for s in ss: allstr[s] += 1
        for k, v in markers_of(out).items(): allmark[k] += v
    rep["decomp_markers"] = dict(allmark)
    rep["decomp_top_strings"] = allstr.most_common(40)
    # flag columns across decompressed (aligned start, first 4k)
    if len(decompressed) >= 8:
        outs = list(decompressed.values())
        flags = []
        for c in range(min(4096, min(len(o) for o in outs))):
            vals = collections.Counter(o[c] for o in outs)
            if 2 <= len(vals) <= 8:
                flags.append((c, dict(vals.most_common())))
        rep["decomp_flag_cols"] = flags[:60]
    # 2. all types sampled codec trials + AES hints
    per_type = {}
    for t, idxs in sorted(types.items()):
        sample = idxs[::max(1, len(idxs)//cap)][:cap]
        hits = collections.Counter(); aes = {"mod16": 0, "ecb_rep": 0,
                                             "n": 0, "ent": []}
        sbos_fields = collections.Counter()
        for i in sample:
            data = chunk(blobs, sp[i])
            if len(data) < 48: continue
            aes["n"] += 1; aes["ent"].append(ent(data[16:]))
            if (len(data)-16) % 16 == 0: aes["mod16"] += 1
            blocks = [data[16+j:16+j+16]
                      for j in range(0, min(len(data)-32, 65536), 16)]
            if len(blocks) != len(set(blocks)): aes["ecb_rep"] += 1
            if data[24:28] == b"SBOS":
                sbos_fields[u32(data, 28)] += 1
            for codec, out, cons, eof in codec_trials(
                    data, guesses_for(rows[i], data)):
                hits[codec] += 1
        per_type[str(t)] = {
            "n": len(idxs), "sampled": aes["n"],
            "codec_hits": dict(hits),
            "payload_mod16_pct": pct(aes["mod16"], aes["n"]),
            "ecb_repeat_pct": pct(aes["ecb_rep"], aes["n"]),
            "ent_med": round(statistics.median(aes["ent"]), 3)
                       if aes["ent"] else 0,
            "sbos_plus4_top": sbos_fields.most_common(3)}
    rep["per_type"] = per_type
    libs = {}
    for m in ("brotli", "snappy", "lz4", "zstandard", "lzo"):
        try:
            __import__(m); libs[m] = True
        except ImportError: libs[m] = False
    rep["libs"] = libs
    return rep
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); rows = []; blob = bytearray()
        def add(t, payload, sbos=True):
            off = len(blob)
            hdr = struct.pack("<IIII", 1, 0, len(payload), 999999)
            pre = struct.pack("<II", 0, 1)
            body = pre + (b"SBOS" + struct.pack("<I", t) + payload[12:]
                          if sbos and len(payload) >= 12 else payload)
            data = hdr + body
            blob.extend(data)
            r = bytearray(96)
            struct.pack_into("<I", r, 4, 1700000000)
            struct.pack_into("<I", r, 52, t); r[63] = 66
            struct.pack_into("<I", r, 64, len(data))
            struct.pack_into("<I", r, 84, 0)
            struct.pack_into("<I", r, 88, off)
            rows.append(bytes(r)); return len(rows)-1
        plain = (b"MATT HARDY PROFILE UNLOCK " * 40) + bytes(200)
        comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = comp.compress(plain) + comp.flush()
        # entry55 focus: payload after pre8+SBOS+type = deflate stream
        # our skip16 = hdr16, so payload starts pre8... adjust: put
        # deflate right after 16B hdr for focus, SBOS inside plain
        for k in range(60):
            if k == 55:
                off = len(blob)
                data = struct.pack("<IIII", 1, 0, len(packed),
                                   len(plain)) + packed
                blob.extend(data); r = bytearray(96)
                struct.pack_into("<I", r, 52, 12341); r[63] = 66
                struct.pack_into("<I", r, 64, len(data))
                struct.pack_into("<I", r, 88, off); rows.append(bytes(r))
            else:
                off=len(blob); data=struct.pack("<IIII",1,0,len(packed),len(plain))+packed
                blob.extend(data); r=bytearray(96)
                struct.pack_into("<I",r,52,12341); r[63]=66
                struct.pack_into("<I",r,64,len(data)); struct.pack_into("<I",r,88,off)
                rows.append(bytes(r))
        for k in range(20): add(9999, bytes([k])*300)
        (root/"x_blob_0_00.bin").write_bytes(bytes(blob))
        (root/"x_contents_file_b.bin").write_bytes(
            bytes(24) + b"".join(rows))
        rep = analyze(root, cap=20)
        assert rep["focus_out_len"] == len(plain), rep["focus_out_len"]
        assert rep["focus_markers"].get("MATT HARDY"), rep
        assert sum(v for k, v in rep["focus_census"].items()
                   if k != "no_deflate") >= 1, rep["focus_census"]
        print("SELFTEST PASS", rep["focus_census"], rep["libs"])
    return 0
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?"); ap.add_argument("--json")
    ap.add_argument("--cap", type=int, default=60)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: return selftest()
    rep = analyze(a.dir, cap=a.cap)
    print("CONTENTS", rep["contents"], "entries", rep["entries"])
    print("TYPES", json.dumps(rep["types"]))
    print("FOCUS", rep["focus_entry"], "out", rep["focus_out_len"],
          rep["focus_markers"])
    print("FOCUS_TYPE", rep["focus_type"], "CENSUS",
          json.dumps(rep["focus_census"]))
    print("HDR12", json.dumps(rep.get("hdr12_vs_out", {})))
    print("DECOMP_MARKERS", json.dumps(rep["decomp_markers"]))
    print("DECOMP_STRINGS", json.dumps(rep["decomp_top_strings"][:20]))
    print("DECOMP_FLAG_COLS", json.dumps(rep.get("decomp_flag_cols", [])[:20]))
    print("LIBS", json.dumps(rep["libs"]))
    for t, v in rep["per_type"].items():
        print("TYPE", t, json.dumps(v))
    if a.json: Path(a.json).write_text(json.dumps(rep, default=str, indent=1))
    print("DONE evidence only, no writes to save")
    return 0
if __name__ == "__main__":
    sys.exit(main())
