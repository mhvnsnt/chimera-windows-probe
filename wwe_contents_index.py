#!/usr/bin/env python3
"""WWE 2K26 contents_file index deep inspect - EVIDENCE ONLY.
No writes. GUIDs hashed, identifiers/secrets never printed.
Usage: wwe_contents_index.py <sealed-dir> [--json out.json]
Finds record stride/base from data itself: autocorrelation, column
entropy/zero profile, GUID version/variant plausibility per column,
u32/u64 field plausibility (sizes/timestamps/small enums), repeated
blocks, A/B diff alignment. Contents entropy ~4.3 = structured index,
not encrypted bulk; this maps its fields before any edit is considered."""
import argparse, collections, hashlib, json, math, struct
from pathlib import Path

def ent(b):
    if not b: return 0.0
    c=collections.Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def h16(b): return hashlib.sha256(b).hexdigest()[:16]

def stride_scores(data, lo=16, hi=512):
    """Autocorrelation: fraction equal bytes at lag L. True record
    stride spikes (same field layout repeats). Sampled for speed."""
    out=[]
    sample=data[:262144]
    for lag in range(lo,hi+1):
        n=len(sample)-lag
        eq=sum(1 for i in range(0,n,7) if sample[i]==sample[i+lag])
        out.append((round(eq/max(1,len(range(0,n,7))),4),lag))
    return sorted(out,reverse=True)[:20]

def column_profile(data,stride,base=0):
    """Per-column zero%/entropy: GUID columns high entropy, padding
    columns zero, enum columns low-cardinality. Reveals field map."""
    rows=[data[o:o+stride] for o in range(base,len(data)-stride+1,stride)]
    cols=[]
    for c in range(stride):
        col=bytes(r[c] for r in rows)
        cols.append({"col":c,"zero_pct":round(100*col.count(0)/len(col),1),
          "entropy":round(ent(col),2),"distinct":len(set(col)),
          "top":collections.Counter(col).most_common(3)})
    return {"stride":stride,"base":base,"rows":len(rows),
      "remainder":(len(data)-base)%stride,"cols":cols}

def guid_columns(data,stride,base=0):
    """For each start col, % rows where 16B looks like GUID
    (version nibble 1-5, variant 10xx). Real GUID field ~100%."""
    rows=[data[o:o+stride] for o in range(base,len(data)-stride+1,stride)]
    res=[]
    for c in range(0,stride-15):
        ok=sum(1 for r in rows if (r[c+6]>>4 in (1,2,3,4,5) or
             r[c+7]>>4 in (1,2,3,4,5)) and r[c+8]>>6==2)
        pct=round(100*ok/max(1,len(rows)),1)
        if pct>40:
            guids=[r[c:c+16] for r in rows]
            res.append({"col":c,"guid_pct":pct,"unique":len(set(guids)),
              "repeated":len(guids)-len(set(guids)),
              "sample_hashes":[h16(g) for g in guids[:5]]})
    return res

def u32_fields(data,stride,base,blob_sizes):
    """Per 4B-aligned col: value distribution class - blob-size match,
    timestamp-like (2020-2027 epoch), small enum, offset-like (<file
    size), zero-mostly. Names the non-GUID fields."""
    rows=[data[o:o+stride] for o in range(base,len(data)-stride+1,stride)]
    res=[]
    for c in range(0,stride-3,4):
        vals=[struct.unpack_from("<I",r,c)[0] for r in rows]
        nz=[v for v in vals if v]
        if not nz: continue
        res.append({"col":c,"nonzero_pct":round(100*len(nz)/len(vals),1),
          "distinct":len(set(vals)),"min":min(nz),"max":max(nz),
          "blob_size_hits":sum(1 for v in vals if v in blob_sizes),
          "timestamp_hits":sum(1 for v in vals if 1577836800<v<1798761600),
          "small_enum_pct":round(100*sum(1 for v in vals if v<256)/len(vals),1),
          "offset_like_pct":round(100*sum(1 for v in vals if v<len(data))/len(vals),1),
          "top":collections.Counter(vals).most_common(5)})
    return res

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("dir"); ap.add_argument("--json")
    a=ap.parse_args(); root=Path(a.dir)
    paths=sorted(p for p in root.rglob("*") if p.is_file()
                 and ("blob_" in p.name or "contents_file" in p.name))
    blobs={p.name:p.stat().st_size for p in paths if "blob_" in p.name}
    contents={p.name:p.read_bytes() for p in paths if "contents_file" in p.name}
    report={"blob_count":len(blobs),"blob_sizes":sorted(set(blobs.values()))[:20],
            "contents":{}}
    for name,data in contents.items():
        top=stride_scores(data)
        entry={"bytes":len(data),"entropy":round(ent(data),3),
          "zero_pct":round(100*data.count(0)/len(data),2),
          "byte_top":collections.Counter(data).most_common(10),
          "stride_autocorr_top":top,"hypotheses":[]}
        # test top strides + divisors near GUID-candidate math (~200)
        cands=sorted({lag for _,lag in top[:8]} |
                     {128,160,176,192,200,208,224,256})
        for stride in cands:
            if stride>len(data)//50: continue
            prof=column_profile(data,stride)
            entry["hypotheses"].append({
              "stride":stride,"rows":prof["rows"],"remainder":prof["remainder"],
              "guid_cols":guid_columns(data,stride),
              "zero_cols":[c["col"] for c in prof["cols"] if c["zero_pct"]>90],
              "u32_fields":u32_fields(data,stride,0,set(blobs.values()))})
        report["contents"][name]=entry
        print("CONTENTS",name,"bytes",len(data),"ent",entry["entropy"],
              "zero%",entry["zero_pct"],"stride_top",top[:5],flush=True)
        for hyp in entry["hypotheses"]:
            if hyp["guid_cols"]:
                print(" HYP stride",hyp["stride"],"rows",hyp["rows"],
                      "rem",hyp["remainder"],"guid_cols",hyp["guid_cols"],
                      "zero_cols",len(hyp["zero_cols"]),flush=True)
    if len(contents)>=2:
        x,y=list(contents.values())[:2]
        if len(x)==len(y):
            diffs=[i for i in range(len(x)) if x[i]!=y[i]]
            report["a_b"]={"diff_bytes":len(diffs),
              "diff_offsets_head":diffs[:50],
              "diff_mod": {str(m):collections.Counter(d%m for d in diffs).most_common(5)
                           for m in (16,32,64,128,192,200,256)}}
            print("A_B",json.dumps(report["a_b"])[:1500],flush=True)
    if a.json: Path(a.json).write_text(json.dumps(report,default=str,indent=1))
    print("DONE evidence only, no writes")

if __name__=="__main__": main()
