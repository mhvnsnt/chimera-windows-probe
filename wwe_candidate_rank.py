#!/usr/bin/env python3
"""WWE 2K26 next inspect: rank profile/unlock candidates after 14391 ruled out.
EVIDENCE ONLY, no save writes. 14391 = ID/hash records (493 clusters,
off141 enum) NOT unlock table. Targets: 26165 (mutated 4/4), 12336 n10,
singleton types, all A/B-mutated entries, 202-slot families (control).
Per candidate chunk: strings ASCII/UTF16 w/ offsets, SBOS subrecord map,
u32/u16 word census, flag-like byte/bit columns, record-stride guess,
bitfield-density scan, A/B same-index diff + opposite-col63 pair diff.
GUID/email redacted, hex capped. Usage: <sealed-dir> [--json out] | --selftest"""
import argparse, collections, json, math, re, statistics, struct, sys, tempfile
from pathlib import Path
BASE, STRIDE = 24, 96
MARKERS = [b"KING BOOKER",b"BOOKER",b"MATT HARDY",b"JEFF HARDY",b"HARDY",
 b"PERSONA",b"UNLOCK",b"PROFILE",b"ROSTER",b"MYFACTION",b"UNIVERSE",
 b"CHAMPION",b"SETTINGS",b"SHOWCASE",b"MYRISE",b"MYGM"]
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
def ent(b):
    if not b: return 0.0
    c=collections.Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def pct(a,b): return round(100*a/b,2) if b else 0.0
def u32(r,c): return struct.unpack_from("<I",r,c)[0]
def redact(s): return EMAIL_RE.sub("<email>",GUID_RE.sub("<guid>",s))
def load(root):
    blobs,contents={},{}
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file()):
        m=re.search(r"blob_(\d+)",p.name)
        if m: blobs[int(m.group(1))]=p.read_bytes()
        if "contents_file" in p.name: contents[p.name]=p.read_bytes()
    if not contents or not blobs: raise SystemExit("need contents+blobs")
    return blobs,contents
def rows_of(d):
    if (len(d)-BASE)%STRIDE: raise SystemExit("contents stride mismatch")
    return [d[o:o+STRIDE] for o in range(BASE,len(d),STRIDE)]
def spans(rows,blobs):
    g=collections.defaultdict(list)
    for i,r in enumerate(rows): g[u32(r,84)].append((u32(r,88),i))
    out={}
    for blob,items in g.items():
        s=sorted(items)
        for j,(off,i) in enumerate(s):
            nxt=s[j+1][0] if j+1<len(s) else len(blobs.get(blob,b""))
            out[i]=(blob,off,nxt-off)
    return out
def chunk(blobs,sp):
    blob,off,size=sp
    if blob not in blobs or off<0 or size<=0 or off+size>len(blobs[blob]): return b""
    return blobs[blob][off:off+size]
def strings_of(data,cap=60):
    out=[]
    for m in re.finditer(rb"[\x20-\x7e]{4,}",data):
        out.append({"off":m.start(),"len":len(m.group()),"enc":"ascii","text":redact(m.group().decode())[:100]})
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}",data):
        out.append({"off":m.start(),"len":len(m.group())//2,"enc":"utf16le","text":redact(m.group().decode("utf-16le","ignore"))[:100]})
    return sorted(out,key=lambda s:-s["len"])[:cap]
def sbos_map(data):
    offs=[m.start() for m in re.finditer(rb"SBOS",data)]
    return {"count":len(offs),"offsets_head":offs[:40],
      "spacing_top":collections.Counter(b-a for a,b in zip(offs,offs[1:])).most_common(8),
      "u32_after_head":[[o,u32(data,o+4) if o+8<=len(data) else None,
        u32(data,o+8) if o+12<=len(data) else None] for o in offs[:20]]}
def word_census(payloads,fmt="<I",w=4,cap=160):
    if not payloads: return {}
    nw=min(len(p)//w for p in payloads); out=[]
    for i in range(min(nw,cap)):
        vals=[struct.unpack_from(fmt,p,i*w)[0] for p in payloads if len(p)>=(i+1)*w]
        out.append({"off":i*w,"distinct":len(set(vals)),
          "distinct_pct":pct(len(set(vals)),len(vals)),
          "constant":len(set(vals))==1,
          "value":vals[0] if len(set(vals))==1 else None,
          "small_pct":pct(sum(v<256 for v in vals),len(vals)),
          "zero_pct":pct(sum(v==0 for v in vals),len(vals)),
          "top":collections.Counter(vals).most_common(3)})
    return {"words":out}
def flag_cols(payloads):
    if len(payloads)<2: return {"note":"n<2, no column census"}
    size=min(len(p) for p in payloads); flags=[]
    for off in range(min(size,2048)):
        vals=[p[off] for p in payloads]
        d=len(set(vals))
        if 2<=d<=16:
            flags.append({"off":off,"distinct":d,
              "top":[[hex(v),pct(n,len(vals))] for v,n in collections.Counter(vals).most_common(6)]})
    return {"byte_flag_cols_2_16distinct":flags[:120],"count":len(flags)}
def bitfield_scan(data):
    # windows where set-bit density is roster-like (not 0, not packed-random ~50% everywhere is noted)
    out=[]
    for off in range(0,max(0,len(data)-64),16):
        w=data[off:off+64]; bits=sum(bin(b).count("1") for b in w)
        if 8<=bits<=200: out.append({"off":off,"set_bits_64B":bits,"zero_bytes":w.count(0)})
    return {"windows_64B_sparse":out[:40],"count":len(out)}
def diff_ranges(a,b):
    n=min(len(a),len(b)); ranges=[]; s=None
    for i in range(n):
        if a[i]!=b[i] and s is None: s=i
        if a[i]==b[i] and s is not None: ranges.append([s,i-s]); s=None
    if s is not None: ranges.append([s,n-s])
    return {"len_a":len(a),"len_b":len(b),"same_pct":pct(sum(x==y for x,y in zip(a,b)),n),
      "diff_bytes":sum(x!=y for x,y in zip(a,b)),"ranges_head":ranges[:40],"range_count":len(ranges)}
def analyse(root):
    blobs,contents=load(root)
    names=sorted(contents); A=rows_of(contents[names[0]])
    B=rows_of(contents[names[-1]]) if len(names)>1 else A
    spA,spB=spans(A,blobs),spans(B,blobs)
    mutated=[i for i in range(min(len(A),len(B))) if A[i]!=B[i]]
    types=collections.defaultdict(list)
    for i,r in enumerate(A): types[u32(r,52)].append(i)
    ts_all=sorted(u32(r,4) for r in A); ts90=ts_all[int(.9*len(ts_all))] if ts_all else 0
    census=[]
    for t,idx in types.items():
        sizes=[spA[i][2] for i in idx]; mut=sum(i in mutated for i in idx)
        recent=sum(u32(A[i],4)>=ts90 for i in idx)
        med=statistics.median(sizes)
        score=(40*mut/max(1,len(idx)) + (25 if len(idx)==1 else 15 if len(idx)<=12 else 0)
          + (15 if med<=65536 else 5 if med<=262144 else 0)
          + 10*recent/len(idx) + (20 if t==26165 else 10 if t==12336 else 0)
          - (30 if t==14391 else 0) - (10 if len(idx)==202 else 0))
        census.append({"type":t,"n":len(idx),"mutated":mut,"recent90":recent,
          "size_min":min(sizes),"size_med":med,"size_max":max(sizes),
          "score":round(score,2),"entries_head":idx[:20]})
    census.sort(key=lambda c:-c["score"])
    focus=[]
    seen=set()
    for c in census:
        if c["type"] in (26165,12336) or c["n"]==1 or c["mutated"] or c["n"]==202:
            if c["type"] not in seen: focus.append(c); seen.add(c["type"])
    deep={}
    for c in focus[:30]:
        idx=types[c["type"]]
        sample=sorted(idx,key=lambda i:(i not in mutated,-u32(A[i],4)))[:12]
        payloads=[chunk(blobs,spA[i])[16:] for i in idx]
        deep[str(c["type"])]={**c,
          "strings_top":strings_of(b"\n".join(chunk(blobs,spA[i]) for i in sample)),
          "marker_hits":{m.decode():sum(chunk(blobs,spA[i]).upper().count(m) for i in idx) for m in MARKERS},
          "sbos_sample":[sbos_map(chunk(blobs,spA[i])) for i in sample[:4]],
          "u32_census":word_census(payloads), "u16_census":word_census(payloads,"<H",2,80),
          "flag_cols":flag_cols(payloads),
          "bitfield_sample":[bitfield_scan(chunk(blobs,spA[i])[16:]) for i in sample[:3]],
          "ab_same_index":{str(i):diff_ranges(chunk(blobs,spA[i]),chunk(blobs,spB[i])) for i in idx if i in mutated},
          "head_hex":{str(i):chunk(blobs,spA[i])[:32].hex() for i in sample[:4]},
          "entropy_sample":[round(ent(chunk(blobs,spA[i])),3) for i in sample[:6]]}
    return {"entries":len(A),"types":len(types),"mutated_entries":mutated,
      "mutated_types":dict(collections.Counter(u32(A[i],52) for i in mutated)),
      "census_ranked":census,"deep":deep,
      "counts_vs":{"personas123":[c for c in census if abs(c["n"]-123)<=3],
        "slots202":[c for c in census if c["n"]==202],
        "roster400":[c for c in census if abs(c["n"]-400)<=10]}}
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td); rows=[]; blob=bytearray()
        def add(t,payload,slot=0,ts=1700000000):
            off=len(blob); data=b"\x00"*8+struct.pack("<I",len(payload))+b"\x00"*4+payload
            blob.extend(data); r=bytearray(96)
            struct.pack_into("<I",r,4,ts); struct.pack_into("<I",r,52,t)
            r[63]=slot; struct.pack_into("<I",r,84,0); struct.pack_into("<I",r,88,off)
            rows.append(bytes(r)); return len(rows)-1
        for k in range(4): add(26165,b"SBOS"+struct.pack("<II",26165,64)+b"PROFILE UNLOCK KING BOOKER "+bytes([k])*32)
        for k in range(10): add(12336,b"SBOS"+struct.pack("<II",12336,64)+b"ROYAL RUMBLE EVENT "+bytes([k])*32)
        add(99999,b"SBOS"+struct.pack("<II",99999,32)+b"SETTINGS PROFILE "+b"\x01"*16)
        for k in range(202): add(55555,b"SBOS"+struct.pack("<II",55555,32)+b"CAS"+bytes([k%251])*29)
        (root/"blob_0.bin").write_bytes(bytes(blob))
        a=b"\x00"*24+b"".join(rows); b=bytearray(a)
        # mutate all 26165 rows in B (col63 flip)
        for i in range(4): b[24+i*96+63]^=1
        (root/"contents_file_a.bin").write_bytes(a)
        (root/"contents_file_b.bin").write_bytes(bytes(b))
        rep=analyse(root)
        assert rep["mutated_types"]=={26165:4}, rep["mutated_types"]
        assert rep["census_ranked"][0]["type"]==26165
        assert rep["deep"]["12336"]["marker_hits"]["PROFILE"]==0
        assert rep["deep"]["26165"]["marker_hits"]["KING BOOKER"]==4
        assert rep["counts_vs"]["slots202"][0]["type"]==55555
        print("SELFTEST PASS", rep["census_ranked"][:3])
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("root",nargs="?")
    ap.add_argument("--json"); ap.add_argument("--selftest",action="store_true")
    a=ap.parse_args()
    if a.selftest: selftest(); return
    rep=analyse(a.root); txt=json.dumps(rep,indent=1,default=str)
    if a.json: Path(a.json).write_text(txt)
    print(txt[:12000])
if __name__=="__main__": main()
