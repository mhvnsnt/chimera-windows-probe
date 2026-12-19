#!/usr/bin/env python3
"""WWE 2K26 type12341 template-diff. EVIDENCE ONLY, no save writes.
Context: entry2727 packed no stride; 12341 entries 595/6445 name
windows byte-identical, 55 same template, name ~2.4-2.7K in.
Question: are small (<20K) 12341 chunks per-character/persona records
on one template? Align all name-bearing small 12341 chunks by name
start; byte columns constant / low-distinct (flag candidates) /
high-distinct (ID/hash); u16/u32 ID fields near name; BOOKER vs
MATT vs others group-discriminating offsets; chunk count by size.
Usage: wwe_template_diff.py <sealed-dir> [--json out] | --selftest"""
import argparse, collections, json, re, struct, sys, tempfile
from pathlib import Path
BASE, STRIDE, TYPE, MAXSIZE = 24, 96, 12341, 20000
NAMES = ["KING BOOKER","BOOKER T","MATT HARDY","JEFF HARDY","HARDY BOYZ",
 "LITA","ROMAN REIGNS","SETH ROLLINS","SHAWN MICHAELS","KANE","GOLDBERG",
 "UNDERTAKER","JOHN CENA","CM PUNK","RHEA RIPLEY","BIANCA BELAIR",
 "CODY RHODES","JEY USO","LIV MORGAN","TIFFANY STRATTON","PERSONA",
 "UNLOCK","MYFACTION"]
def u32(r,c): return struct.unpack_from("<I",r,c)[0] if c+4<=len(r) else 0
def load(root):
    blobs,contents={},{}
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file()):
        m=re.search(r"blob_(\d+)",p.name)
        if m: blobs[int(m.group(1))]=p.read_bytes()
        if "contents_file" in p.name: contents[p.name]=p.read_bytes()
    if not contents or not blobs: raise SystemExit("need sealed dir")
    return blobs,contents
def rows_of(d): return [d[o:o+STRIDE] for o in range(BASE,len(d)-STRIDE+1,STRIDE)]
def spans(rows,blobs):
    g=collections.defaultdict(list)
    for i,r in enumerate(rows): g[u32(r,84)].append((u32(r,88),i))
    out={}
    for blob,items in g.items():
        s=sorted(items)
        for j,(off,i) in enumerate(s):
            nxt=s[j+1][0] if j+1<len(s) else len(blobs.get(blob,b""))
            out[i]=(blob,off,max(0,nxt-off))
    return out
def name_hits(data):
    up=data.upper(); hits=[]
    for n in NAMES:
        pat=n.encode(); start=0
        while True:
            k=up.find(pat,start)
            if k<0: break
            hits.append((k,n)); start=k+1
    hits.sort(key=lambda h:(h[0],-len(h[1]))); kept=[]
    for h in hits:
        if not any(k[0]<=h[0] and h[0]+len(h[1])<=k[0]+len(k[1]) for k in kept):
            kept.append(h)
    return kept
def group_of(name):
    if "BOOKER" in name: return "BOOKER"
    if "MATT" in name: return "MATT"
    return "OTHER"
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("sealed",nargs="?")
    ap.add_argument("--json"); ap.add_argument("--selftest",action="store_true")
    ap.add_argument("--max-size",type=int,default=MAXSIZE)
    a=ap.parse_args()
    if a.selftest: return selftest()
    blobs,contents=load(a.sealed)
    bname=next((n for n in sorted(contents) if "_b" in n.lower()),sorted(contents)[-1])
    rows=rows_of(contents[bname]); sp=spans(rows,blobs)
    chunks=[]  # all type12341
    for i,r in enumerate(rows):
        if u32(r,52)!=TYPE: continue
        blob,off,size=sp[i]
        data=blobs.get(blob,b"")[off:off+size]
        chunks.append({"entry":i,"size":size,"col64":u32(r,64),
                       "data":data,"hits":name_hits(data)})
    # chunk count by size
    buckets=collections.Counter()
    for c in chunks:
        s=c["size"]
        buckets["<1k" if s<1000 else "1-5k" if s<5000 else "5-10k" if s<10000
                else "10-20k" if s<20000 else "20-50k" if s<50000
                else "50-100k" if s<100000 else ">=100k"]+=1
    exact=collections.Counter(c["size"] for c in chunks)
    small=[c for c in chunks if c["size"]<a.max_size]
    named=[c for c in small if c["hits"]]
    # one alignment record per chunk: first hit
    recs=[]
    for c in named:
        off,name=c["hits"][0]
        recs.append({"entry":c["entry"],"size":c["size"],"name":name,
                     "group":group_of(name),"name_off":off,
                     "all_hits":c["hits"],"data":c["data"]})
    print(f"TYPE12341 total={len(chunks)} small<{a.max_size}={len(small)} "
          f"named_small={len(recs)}")
    print("SIZE_BUCKETS",json.dumps(dict(buckets)))
    print("SIZE_EXACT_TOP",json.dumps(exact.most_common(20)))
    print("NAMED",json.dumps([{k:r[k] for k in
          ("entry","size","name","group","name_off")} for r in recs]))
    print("NAME_OFF_DIST",json.dumps(collections.Counter(
          r["name_off"] for r in recs).most_common(20)))
    print("GROUPS",json.dumps(collections.Counter(r["group"] for r in recs)))
    # aligned byte columns rel to name start, window -1024..+1024
    LO,HI=-1024,1024
    cols={}
    for rel in range(LO,HI):
        vals=[]; by_group=collections.defaultdict(list)
        for r in recs:
            p=r["name_off"]+rel
            if 0<=p<len(r["data"]):
                vals.append(r["data"][p]); by_group[r["group"]].append(r["data"][p])
        if len(vals)<max(3,len(recs)//2): continue
        cnt=collections.Counter(vals)
        cols[rel]={"rel":rel,"n":len(vals),"distinct":len(cnt),
                   "top":cnt.most_common(6),
                   "groups":{g:sorted(set(v))[:12] for g,v in by_group.items()}}
    const_cols=[c for c in cols.values() if c["distinct"]==1]
    low_cols=[c for c in cols.values() if 2<=c["distinct"]<=8]
    # compress constant runs
    runs=[]
    for c in sorted(const_cols,key=lambda x:x["rel"]):
        if runs and c["rel"]==runs[-1][1]+1: runs[-1][1]=c["rel"]
        else: runs.append([c["rel"],c["rel"]])
    print("ALIGNED_COLS covered",len(cols),"const",len(const_cols),
          "low2-8",len(low_cols))
    print("CONST_RUNS",json.dumps(sorted(runs,key=lambda r:r[0]-r[1])[:30]))
    print("LOW_COLS",json.dumps(sorted(low_cols,
          key=lambda x:(x["distinct"],abs(x["rel"])))[:80]))
    # group-discriminating: constant within >=1 group, differs across groups
    disc=[]
    for c in cols.values():
        gs={g:tuple(v) for g,v in c["groups"].items() if v}
        if len(gs)>=2 and any(len(v)==1 for v in gs.values()) \
           and len(set(gs.values()))>=2 and c["distinct"]<=16:
            disc.append({"rel":c["rel"],"distinct":c["distinct"],
                         "groups":{g:list(v) for g,v in gs.items()}})
    print("GROUP_DISCRIMINATING",json.dumps(
          sorted(disc,key=lambda x:abs(x["rel"]))[:80]))
    # u16/u32 ID fields near name: distinct ratio
    id_fields=[]
    for width,fmt in ((2,"<H"),(4,"<I")):
        for rel in range(-512,512):
            vals=[]
            for r in recs:
                p=r["name_off"]+rel
                if 0<=p and p+width<=len(r["data"]):
                    vals.append(struct.unpack_from(fmt,r["data"],p)[0])
            if len(vals)>=max(3,len(recs)//2) and len(set(vals))>=max(3,len(vals)*0.8):
                id_fields.append({"width":width,"rel":rel,"n":len(vals),
                    "distinct":len(set(vals)),"sample":vals[:10]})
    # dedupe overlapping u32 (keep local distinct maxima, prefer rel%4==0)
    id_fields.sort(key=lambda x:(-x["distinct"],x["rel"]%4,abs(x["rel"])))
    kept=[]
    for f in id_fields:
        if any(f["width"]==k["width"] and abs(f["rel"]-k["rel"])<f["width"]
               for k in kept): continue
        kept.append(f)
        if len(kept)>=40: break
    print("ID_FIELDS",json.dumps(kept))
    # template similarity vs entry595 (or first BOOKER) in name window
    ref=next((r for r in recs if r["entry"]==595),recs[0] if recs else None)
    sims=[]
    if ref:
        for r in recs:
            same=tot=0
            for rel in range(-512,512):
                p,q=ref["name_off"]+rel,r["name_off"]+rel
                if 0<=p<len(ref["data"]) and 0<=q<len(r["data"]):
                    tot+=1; same+=ref["data"][p]==r["data"][q]
            sims.append({"entry":r["entry"],"name":r["name"],
                         "sim_pct":round(100*same/max(1,tot),1),"n":tot})
    print("SIM_VS_REF",ref["entry"] if ref else None,json.dumps(sims))
    # absolute-offset columns too (name_off may vary; template may be abs)
    abs_cols=[]
    for p in range(0,min(a.max_size,4096)):
        vals=[c["data"][p] for c in small if p<len(c["data"])]
        if len(vals)>=max(3,min(20,len(small))):
            d=len(set(vals))
            if d<=8: abs_cols.append({"off":p,"n":len(vals),"distinct":d,
                "top":collections.Counter(vals).most_common(6)})
    print("ABS_LOW_COLS_SMALL_ALL",json.dumps(abs_cols[:80]),
          "count",len(abs_cols))
    rep={"contents_b":bname,"total":len(chunks),"small":len(small),
         "buckets":dict(buckets),"size_exact_top":exact.most_common(20),
         "named":[{k:r[k] for k in ("entry","size","name","group","name_off")}
                  for r in recs],
         "const_runs":runs,"low_cols":low_cols,"discriminating":disc,
         "id_fields":kept,"sims":sims,"abs_low_cols":abs_cols}
    if a.json: Path(a.json).write_text(json.dumps(rep,indent=1))
    print("DONE evidence only, no writes to save")
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td); blob=b""; rows=[]
        names=[b"BOOKER T",b"BOOKER T",b"MATT HARDY",b"KANE",b"LITA",b"CM PUNK"]
        for j,nm in enumerate(names):
            d=bytearray(8000)
            d[0:4]=b"\x01\x00\x00\x00"; d[24:28]=b"SBOS"
            struct.pack_into("<I",d,100,1000+j)      # ID field abs
            d[200]=1 if b"BOOKER" in nm else 0        # group flag abs
            off=2450+j*7                              # varying name_off
            struct.pack_into("<I",d,off-64,5000+j)    # ID rel to name
            d[off-32]=j%2                             # low-distinct rel col
            d[off:off+len(nm)]=nm
            rows.append((len(blob),len(d))); blob+=bytes(d)
        (root/"WWE2K26_savedgame__blob_0.bin").write_bytes(blob)
        rr=[]
        for off,size in rows:
            r=bytearray(96); struct.pack_into("<I",r,52,TYPE)
            struct.pack_into("<I",r,64,size); struct.pack_into("<I",r,84,0)
            struct.pack_into("<I",r,88,off); rr.append(bytes(r))
        for suf in ("a","b"):
            (root/f"WWE2K26_savedgame__contents_file_{suf}.bin").write_bytes(
                b"\x00"*24+b"".join(rr))
        sys.argv=["x",td,"--json",str(root/"r.json")]; main()
        rep=json.loads((root/"r.json").read_text())
        assert rep["total"]==6 and len(rep["named"])==6,rep["named"]
        assert any(c["rel"]==-32 and c["distinct"]==2 for c in rep["low_cols"])
        assert any(f["rel"]==-64 and f["width"]==4 for f in rep["id_fields"]),rep["id_fields"]
        assert any(c["off"]==200 for c in rep["abs_low_cols"])
        print("SELFTEST PASS named6 low@-32 id@-64 absflag@200")
if __name__=="__main__": main()
