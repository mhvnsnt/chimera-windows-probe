#!/usr/bin/env python3
"""Evidence-only inspector for WWE2K26 Xbox save blobs. No writes to save,
no raw bytes dumped beyond 32B magic, no identifiers/secrets printed.
Usage: wwe_inspect_blobs.py <dir-with-atoms> [--json out.json]
Atoms expected: *blob_0..93*, *contents_file_a.bin*, *contents_file_b.bin*
(any prefix/suffix tolerated)."""
import argparse, collections, hashlib, json, math, re, struct, sys, zlib, bz2, lzma
from pathlib import Path

MARKERS = ["MyFACTION","Persona","King Booker","Booker","Matt Hardy","Hardy",
           "unlock","Unlock","roster","Roster","Superstar","CAW","Universe",
           "MyRISE","Showcase","arena","championship"]
MAGICS = {b"\x78\x9c":"zlib",b"\x78\x01":"zlib-lo",b"\x78\xda":"zlib-hi",
 b"\x1f\x8b":"gzip",b"BZh":"bzip2",b"\xfd7zXZ":"xz",b"\x28\xb5\x2f\xfd":"zstd",
 b"\x04\x22\x4d\x18":"lz4frame",b"PK\x03\x04":"zip",b"7z\xbc\xaf":"7z",
 b"Rar!":"rar",b"\x89PNG":"png",b"\xff\xd8\xff":"jpeg",b"DDS ":"dds",
 b"RIFF":"riff",b"OggS":"ogg",b"GVAS":"gvas",b"{":"json?",b"<?xml":"xml",
 b"SQLite":"sqlite",b"\x8c\x0a":"oodle?",b"\x86\x0c":"oodle?"}

def entropy(b):
    if not b: return 0.0
    c=collections.Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def strings(b, minlen=6, cap=40):
    out=[]
    for m in re.finditer(rb"[\x20-\x7e]{%d,}"%minlen, b):
        s=m.group().decode()
        if any(k.lower() in s.lower() for k in MARKERS) or len(s)>=24:
            out.append((m.start(),s[:120]))
        if len(out)>=cap: break
    return out

def try_decomp(b):
    hits=[]
    for off in range(0, min(4096,len(b))):
        seg=b[off:off+200000]
        for name,fn in (("zlib",lambda x:zlib.decompress(x)),
                        ("rawdeflate",lambda x:zlib.decompress(x,-15)),
                        ("gzip",lambda x:zlib.decompress(x,31)),
                        ("bz2",bz2.decompress),("lzma",lzma.decompress)):
            try:
                d=fn(seg)
                # random data yields short raw-deflate false hits; require
                # real expansion + structured (lower-entropy) output
                if len(d)>8192 and entropy(d[:65536])<7.2:
                    hits.append((off,name,len(d),d[:16].hex()))
            except Exception: pass
        if hits: break
    return hits[:5]

def xor_hint(b):
    """Repeating-key XOR leaves period in index-of-coincidence; encrypted/
    compressed data does not. Report best periods 1..64 vs random ~0.0039."""
    sample=b[:262144]; res=[]
    for p in range(1,65):
        same=sum(1 for i in range(len(sample)-p) if sample[i]==sample[i+p])
        res.append((same/max(1,len(sample)-p),p))
    res.sort(reverse=True)
    return [(p,round(v,5)) for v,p in res[:5]]

def analyze(path):
    b=path.read_bytes()
    head,mid,tail=b[:65536],b[len(b)//2:len(b)//2+65536],b[-65536:]
    counts={}
    for m in MARKERS:
        counts[m]=b.count(m.encode())+b.count(m.encode("utf-16-le"))
    return {"file":path.name,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
      "magic_hex":b[:32].hex(),"magic_guess":[v for k,v in MAGICS.items() if b.startswith(k)],
      "tail_hex":b[-32:].hex(),"entropy_head":round(entropy(head),3),
      "entropy_mid":round(entropy(mid),3),"entropy_tail":round(entropy(tail),3),
      "zero_pct":round(100*b.count(0)/max(1,len(b)),2),
      "crc32":hex(zlib.crc32(b)&0xffffffff),
      "marker_counts":{k:v for k,v in counts.items() if v},
      "strings_sample":strings(b),"decomp_hits":try_decomp(b),
      "xor_periods":xor_hint(b)}

def contents_parse(a,b):
    """contents_file_a/b: same size 723,480. A/B double-buffer index likely.
    Report identity, diff ranges, u32 table plausibility, embedded blob
    sizes/hashes references, GUID-ish runs. Evidence only."""
    out={"a_bytes":len(a),"b_bytes":len(b),"identical":a==b}
    if len(a)==len(b):
        diffs=[i for i in range(len(a)) if a[i]!=b[i]]
        out["diff_bytes"]=len(diffs)
        out["diff_first_last"]=[diffs[0],diffs[-1]] if diffs else []
        ranges=[]
        for i in diffs:
            if ranges and i-ranges[-1][1]<=16: ranges[-1][1]=i
            else: ranges.append([i,i])
        out["diff_ranges"]=ranges[:50]; out["diff_range_count"]=len(ranges)
    for label,data in (("a",a),("b",b)):
        u32=struct.unpack("<%dI"%(len(data)//4),data[:len(data)//4*4])
        plausible=[v for v in u32 if 1000<=v<=20000000]
        out[label+"_u32_in_blobsize_range"]=len(plausible)
        out[label+"_u32_sample"]=list(u32[:32])
        out[label+"_entropy"]=round(entropy(data[:65536]),3)
        out[label+"_strings"]=strings(data)
        out[label+"_decomp"]=try_decomp(data)
    return out

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("dir"); ap.add_argument("--json")
    args=ap.parse_args(); root=Path(args.dir)
    files=sorted(p for p in root.rglob("*") if p.is_file())
    print("FILES",len(files),flush=True)
    blobs=[p for p in files if "blob_" in p.name]
    cont={p.name:p for p in files if "contents_file" in p.name}
    report={"blobs":[],"contents":None,"blob_size_groups":{}}
    sizes=collections.Counter()
    for p in blobs:
        r=analyze(p); report["blobs"].append(r); sizes[r["bytes"]]+=1
        print("BLOB",r["file"],r["bytes"],"ent",r["entropy_head"],r["entropy_mid"],
              "zero%",r["zero_pct"],"magic",r["magic_hex"][:32],r["magic_guess"],
              "markers",r["marker_counts"],"decomp",r["decomp_hits"],
              "xor",r["xor_periods"][:2],flush=True)
        for off,s in r["strings_sample"][:5]: print("  STR",off,s,flush=True)
    report["blob_size_groups"]={str(k):v for k,v in sizes.most_common()}
    print("SIZE_GROUPS",report["blob_size_groups"],flush=True)
    # cross-blob header/trailer equality = shared format vs per-slot data
    if report["blobs"]:
        print("HEADERS_UNIQUE",len({r["magic_hex"] for r in report["blobs"]}),
              "TAILERS_UNIQUE",len({r["tail_hex"] for r in report["blobs"]}),flush=True)
    ca=next((p for n,p in cont.items() if "_a" in n),None)
    cb=next((p for n,p in cont.items() if "_b" in n),None)
    if ca and cb:
        report["contents"]=contents_parse(ca.read_bytes(),cb.read_bytes())
        print("CONTENTS",json.dumps(report["contents"],default=str)[:4000],flush=True)
    else:
        print("CONTENTS_MISSING",list(cont),flush=True)
    # verdict heuristics, plain
    ents=[r["entropy_head"] for r in report["blobs"]]
    if ents and min(ents)>7.5:
        print("VERDICT high-entropy blobs: compressed and/or encrypted; "
              "plain markers 0 expected. contents_file is the map; "
              "decomp_hits/xor_periods decide next step.",flush=True)
    if args.json: Path(args.json).write_text(json.dumps(report,indent=1,default=str))
    return 0
if __name__=="__main__": sys.exit(main())
