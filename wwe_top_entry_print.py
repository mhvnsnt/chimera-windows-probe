#!/usr/bin/env python3
"""WWE 2K26 top-entry print: candidate-rank census was log-only, details in
artifact. This prints the TOP entries straight to the run LOG as evidence:
  type 26165 (mutated 4/4): entries 919, 2471, 5451, 7234
  singletons (n=1 types):    entries 4559, 549, 986, 341
Per entry: contents-row fields, chunk span, strings ASCII+UTF16 w/ offsets,
marker hits, SBOS fields (every SBOS offset + u32 fields after it),
entropy windows (256B + 4K), u32 table (head + nonzero/small census),
byte histogram, A/B same-index chunk diff ranges. Group level: 26165
flag columns (byte cols 2-16 distinct across its 4 chunks) + u32 column
census; singletons get within-chunk flag-like byte census (n=1, no
cross-chunk columns exist). EVIDENCE ONLY, no save writes, no sign-in.
GUID/email redacted, hex capped. Usage: <sealed-dir> | --selftest"""
import argparse, collections, math, re, struct, sys, tempfile
from pathlib import Path
BASE, STRIDE = 24, 96
TOP_26165 = [919, 2471, 5451, 7234]
SINGLETONS = [4559, 549, 986, 341]
MARKERS = [b"KING BOOKER", b"BOOKER", b"MATT HARDY", b"JEFF HARDY", b"HARDY",
           b"PERSONA", b"UNLOCK", b"PROFILE", b"ROSTER", b"MYFACTION",
           b"UNIVERSE", b"CHAMPION", b"SETTINGS", b"SHOWCASE", b"MYRISE",
           b"MYGM", b"SBOS"]
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def pct(a, b): return round(100*a/b, 2) if b else 0.0
def u32(r, c): return struct.unpack_from("<I", r, c)[0] if c+4 <= len(r) else None
def redact(s): return EMAIL_RE.sub("<email>", GUID_RE.sub("<guid>", s))
def load(root):
    blobs, contents = {}, {}
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file()):
        m = re.search(r"blob_(\d+)", p.name)
        if m: blobs[int(m.group(1))] = p.read_bytes()
        if "contents_file" in p.name: contents[p.name] = p.read_bytes()
    if not contents or not blobs: raise SystemExit("need contents+blobs")
    return blobs, contents
def rows_of(d):
    if (len(d)-BASE) % STRIDE: raise SystemExit("contents stride mismatch")
    return [d[o:o+STRIDE] for o in range(BASE, len(d), STRIDE)]
def spans(rows, blobs):
    g = collections.defaultdict(list)
    for i, r in enumerate(rows): g[u32(r, 84)].append((u32(r, 88), i))
    out = {}
    for blob, items in g.items():
        s = sorted(items)
        for j, (off, i) in enumerate(s):
            nxt = s[j+1][0] if j+1 < len(s) else len(blobs.get(blob, b""))
            out[i] = (blob, off, nxt-off)
    return out
def chunk(blobs, sp):
    blob, off, size = sp
    if blob not in blobs or off < 0 or size <= 0 or off+size > len(blobs[blob]): return b""
    return blobs[blob][off:off+size]
def strings_of(data, cap=80):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        out.append((m.start(), len(m.group()), "ascii", redact(m.group().decode())[:120]))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        out.append((m.start(), len(m.group())//2, "utf16le",
                    redact(m.group().decode("utf-16le", "ignore"))[:120]))
    return sorted(out, key=lambda s: -s[1])[:cap], len(out)
def entropy_windows(data, win):
    return [(o, round(ent(data[o:o+win]), 3), pct(data[o:o+win].count(0), len(data[o:o+win])))
            for o in range(0, len(data), win)]
def diff_ranges(a, b, cap=60):
    n = min(len(a), len(b)); ranges = []; s = None
    for i in range(n):
        if a[i] != b[i] and s is None: s = i
        if a[i] == b[i] and s is not None: ranges.append((s, i-s)); s = None
    if s is not None: ranges.append((s, n-s))
    same = sum(x == y for x, y in zip(a, b))
    return same, pct(same, n), ranges[:cap], len(ranges)
def print_entry(i, label, A, B, spA, spB, blobs, out):
    r, rb = A[i], B[i]
    ca, cb = chunk(blobs, spA[i]), chunk(blobs, spB[i])
    if len(cb) > len(ca): ca, cb = cb, ca  # contents B is live tiling
    p = out.append
    p(f"=== ENTRY {i} [{label}] type={u32(r,52)} ts_col4={u32(r,4)} "
      f"slot_col63={r[63]} blob_col84={u32(r,84)} off_col88={u32(r,88)} "
      f"col64={u32(r,64)} spanA={spA[i]} spanB={spB[i]} "
      f"chunkA_len={len(ca)} chunkB_len={len(cb)} row_mutated={r != rb} "
      f"entropy={round(ent(ca),3)}")
    p(f"  rowA_u32: " + " ".join(f"@{c}={u32(r,c)}" for c in range(0, 96, 4)))
    if r != rb:
        p(f"  rowB_u32: " + " ".join(f"@{c}={u32(rb,c)}" for c in range(0, 96, 4)))
        p(f"  row_diff_cols: {[c for c in range(96) if r[c] != rb[c]]}")
    p(f"  head_hex64: {ca[:64].hex()}")
    p(f"  header_u32: " + " ".join(f"+{c}={u32(ca,c)}" for c in range(0, min(32, len(ca)-3), 4)))
    hits = {m.decode(): ca.upper().count(m) for m in MARKERS if ca.upper().count(m)}
    p(f"  marker_hits: {hits}")
    ss, total = strings_of(ca)
    p(f"  strings_top{len(ss)}_of_{total} (off,len,enc,text):")
    for s in ss: p(f"    {s}")
    offs = [m.start() for m in re.finditer(rb"SBOS", ca)]
    p(f"  SBOS count={len(offs)} offsets_head={offs[:40]} "
      f"spacing_top={collections.Counter(b-a for a,b in zip(offs,offs[1:])).most_common(8)}")
    for o in offs[:20]:
        p(f"    SBOS@{o} u32: " + " ".join(
            f"+{c}={u32(ca,o+c)}" for c in range(4, 36, 4) if o+c+4 <= len(ca))
          + f" hex32={ca[o:o+32].hex()}")
    for win in (256, 4096):
        ew = entropy_windows(ca, win)
        p(f"  entropy_windows_{win}B (off,entropy,zero_pct) n={len(ew)}: {ew[:64]}")
    words = [u32(ca, o) for o in range(0, len(ca)-3, 4)]
    p(f"  u32_table head64: {words[:64]}")
    nz = [(o*4, v) for o, v in enumerate(words) if v]
    p(f"  u32 nonzero={len(nz)}/{len(words)} small(<256)={sum(v<256 for v in words)} "
      f"distinct={len(set(words))} top={collections.Counter(words).most_common(8)}")
    p(f"  u32 nonzero_head64 (off,val): {nz[:64]}")
    hist = collections.Counter(ca)
    p(f"  byte_hist distinct={len(hist)} zero_pct={pct(hist[0],len(ca))} "
      f"top={[(hex(v),n) for v,n in hist.most_common(12)]}")
    same, same_pct, ranges, rc = diff_ranges(ca, cb)
    p(f"  AB_chunk_diff same={same} same_pct={same_pct} diff_bytes={min(len(ca),len(cb))-same} "
      f"range_count={rc} ranges_head(off,len)={ranges}")
    if ranges:
        for o, ln in ranges[:12]:
            p(f"    diff@{o} len={ln} A={ca[o:o+min(ln,32)].hex()} B={cb[o:o+min(ln,32)].hex()}")
    return ca
def flag_columns(payloads, label, out, cap_off=4096):
    p = out.append
    if len(payloads) < 2:
        d = payloads[0] if payloads else b""
        # n=1: no cross-chunk columns; report flag-like bytes in-chunk instead
        hist = collections.Counter(d)
        p(f"--- FLAG COLUMNS [{label}] n=1: no cross-chunk census possible; "
          f"in-chunk byte distinct={len(hist)} "
          f"flag_value_offsets(0x00/0x01 head): "
          f"zeros={d.count(0)} ones={d.count(1)} "
          f"one_offsets_head={[i for i,b in enumerate(d) if b==1][:64]}")
        return
    size = min(len(x) for x in payloads); flags = []
    for off in range(min(size, cap_off)):
        vals = [x[off] for x in payloads]; d = len(set(vals))
        if 2 <= d <= 16:
            flags.append((off, d, [(hex(v), pct(n, len(vals)))
                                    for v, n in collections.Counter(vals).most_common(6)],
                          [hex(v) for v in vals]))
    p(f"--- FLAG COLUMNS [{label}] n={len(payloads)} scanned_off<={min(size,cap_off)} "
      f"byte_cols_2_16distinct={len(flags)}")
    for f in flags[:160]: p(f"    flag_col off={f[0]} distinct={f[1]} top={f[2]} values={f[3]}")
    # u32 column census across the group
    nw = min(len(x)//4 for x in payloads)
    p(f"--- U32 COLUMNS [{label}] words={nw}")
    for i in range(min(nw, 256)):
        vals = [u32(x, i*4) for x in payloads]
        p(f"    u32col off={i*4} distinct={len(set(vals))} values={vals} "
          f"constant={len(set(vals))==1} small={sum(v<256 for v in vals)}/{len(vals)}")
def analyse(root):
    blobs, contents = load(root)
    names = sorted(contents)
    A = rows_of(contents[names[0]])
    B = rows_of(contents[names[-1]]) if len(names) > 1 else A
    spA, spB = spans(A, blobs), spans(B, blobs)
    types = collections.defaultdict(list)
    for i, r in enumerate(A): types[u32(r, 52)].append(i)
    mutated = [i for i in range(min(len(A), len(B))) if A[i] != B[i]]
    out = [f"TOP-ENTRY PRINT entries={len(A)} types={len(types)} "
           f"mutated={mutated} contents={names}"]
    group = []
    for i in TOP_26165:
        if i >= len(A): out.append(f"=== ENTRY {i} MISSING (entries={len(A)})"); continue
        group.append(print_entry(i, "26165", A, B, spA, spB, blobs, out))
    flag_columns([c[16:] for c in group], "26165 entries 919/2471/5451/7234 payload+16", out)
    flag_columns(group, "26165 entries 919/2471/5451/7234 whole-chunk", out)
    for i in SINGLETONS:
        if i >= len(A): out.append(f"=== ENTRY {i} MISSING (entries={len(A)})"); continue
        t = u32(A[i], 52)
        c = print_entry(i, f"singleton type={t} n={len(types[t])}", A, B, spA, spB, blobs, out)
        flag_columns([c], f"singleton entry {i} type={t}", out)
    out.append("TOP-ENTRY PRINT DONE")
    return "\n".join(out)
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); rows = []; blob = bytearray()
        want = {919: 26165, 2471: 26165, 5451: 26165, 7234: 26165,
                4559: 71001, 549: 71002, 986: 71003, 341: 71004}
        for i in range(7235):
            t = want.get(i, 14391)
            if t == 26165:
                payload = (b"SBOS" + struct.pack("<II", 26165, 128)
                           + b"PROFILE UNLOCK KING BOOKER MATT HARDY "
                           + bytes([i % 4, 1, 0, 1]) + b"\x00" * 64)
            elif t > 70000:
                payload = (b"SBOS" + struct.pack("<II", t, 96)
                           + b"SETTINGS PROFILE PERSONA " + b"\x01\x00" * 24)
            else:
                payload = b"SBOS" + struct.pack("<II", t, 32) + b"\x00" * 20
            off = len(blob)
            data = b"\x00"*8 + struct.pack("<I", len(payload)) + b"\x00"*4 + payload
            blob.extend(data); r = bytearray(96)
            struct.pack_into("<I", r, 4, 1700000000 + i)
            struct.pack_into("<I", r, 52, t); r[63] = 0
            struct.pack_into("<I", r, 64, len(payload))
            struct.pack_into("<I", r, 84, 0); struct.pack_into("<I", r, 88, off)
            rows.append(bytes(r))
        (root/"blob_0.bin").write_bytes(bytes(blob))
        a = b"\x00"*24 + b"".join(rows); b = bytearray(a)
        for i in TOP_26165: b[24+i*96+63] ^= 1  # A/B mutated, as in real save
        (root/"contents_file_a.bin").write_bytes(a)
        (root/"contents_file_b.bin").write_bytes(bytes(b))
        txt = analyse(root)
        for i in TOP_26165 + SINGLETONS:
            assert f"=== ENTRY {i} " in txt, i
        assert "KING BOOKER" in txt and "MATT HARDY" in txt
        assert "SBOS count=1" in txt and "entropy_windows_256B" in txt
        assert "u32_table head64" in txt and "AB_chunk_diff" in txt
        assert "FLAG COLUMNS [26165" in txt and "U32 COLUMNS [26165" in txt
        assert "n=1: no cross-chunk census" in txt
        assert txt.rstrip().endswith("TOP-ENTRY PRINT DONE")
        print(txt[:6000])
        print(f"SELFTEST PASS lines={txt.count(chr(10))+1} chars={len(txt)}")
def main():
    ap = argparse.ArgumentParser(); ap.add_argument("root", nargs="?")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest: selftest(); return
    print(analyse(a.root))
if __name__ == "__main__": main()
