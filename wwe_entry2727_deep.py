#!/usr/bin/env python3
"""WWE 2K26 entry2727 (type12643 singleton, 187216B, roster names plain)
deep dump + compare small type12341 name chunks 55/595/6445.
EVIDENCE ONLY, no save writes.
Questions: is 2727 a roster/profile record table? repeating record
size? flag bytes per record (unlock candidates)? How do 55/595/6445
differ (per-character chunks vs table)?
Method: all strings+offsets, name hits, SBOS offsets, entropy/string
density per 4K block, record-stride detection 3 ways (name-hit deltas,
string-start deltas, byte autocorrelation peaks), flag columns for
top strides (low-distinct byte cols), hex windows around names.
Usage: wwe_entry2727_deep.py <sealed-dir> [--json out] | --selftest"""
import argparse, collections, json, math, re, struct, sys, tempfile
from pathlib import Path
BASE, STRIDE = 24, 96
FOCUS = [2727, 55, 595, 6445]
NAMES = ["KING BOOKER","BOOKER T","BOOKER","MATT HARDY","JEFF HARDY",
 "HARDY BOYZ","PERSONA","UNLOCK","MYFACTION","ROSTER","PROFILE",
 "LITA","ROMAN REIGNS","SETH ROLLINS","SHAWN MICHAELS","KANE",
 "GOLDBERG","UNDERTAKER","JOHN CENA","CM PUNK","RHEA RIPLEY",
 "BIANCA BELAIR","CODY RHODES","JEY USO","LIV MORGAN","TIFFANY STRATTON"]
ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
U16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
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
def strings_of(data):
    out=[]
    for m in ASCII_RE.finditer(data):
        s=m.group().decode("ascii","replace")
        if sum(c.isalpha() for c in s)>=3: out.append((m.start(),"ascii",s))
    for m in U16LE_RE.finditer(data):
        s=m.group().decode("utf-16-le","replace")
        if sum(c.isalpha() for c in s)>=3: out.append((m.start(),"utf-16-le",s))
    return sorted(out)
def name_hits(data):
    up=data.upper(); hits=[]
    for n in NAMES:
        for enc in ("ascii","utf-16-le"):
            pat=n.encode(enc); start=0
            while True:
                k=up.find(pat.upper() if enc=="ascii" else pat,start)
                if k<0: break
                hits.append((k,n,enc,len(pat))); start=k+1
    # drop hits fully inside a longer hit (BOOKER inside BOOKER T)
    hits.sort(key=lambda h:(h[0],-h[3])); kept=[]
    for h in hits:
        if not any(k[0]<=h[0] and h[0]+h[3]<=k[0]+k[3] for k in kept):
            kept.append(h)
    return sorted(kept)
def entropy(b):
    if not b: return 0.0
    c=collections.Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def deltas(offs):
    return collections.Counter(b-a for a,b in zip(offs,offs[1:]) if b>a)
def autocorr_strides(data, lo=16, hi=8192, sample=20000):
    """byte-match fraction at each lag, sampled; peaks = record size"""
    n=len(data); scores=[]
    step=max(1,(n-hi)//sample) if n>hi else 1
    idx=list(range(0,max(0,n-hi),step))[:sample]
    if len(idx)<100: return []
    for lag in range(lo,min(hi,n//2)):
        m=sum(1 for i in idx if data[i]==data[i+lag])
        scores.append((m/len(idx),lag))
    scores.sort(reverse=True)
    # dedupe harmonics: keep lag if no kept divisor/multiple near-equal
    kept=[]
    for s,lag in scores:
        if any(lag%k==0 or k%lag==0 for _,k in kept): continue
        kept.append((round(s,4),lag))
        if len(kept)>=10: break
    return kept
def flag_columns(data, stride, phase=0, min_records=8):
    """low-distinct byte columns within records of given stride"""
    starts=list(range(phase,len(data)-stride+1,stride))
    if len(starts)<min_records: return []
    out=[]
    for col in range(stride):
        c=collections.Counter(data[s+col] for s in starts)
        if 2<=len(c)<=8:
            out.append({"col":col,"distinct":len(c),
                        "top":c.most_common(6),"n":len(starts)})
    return sorted(out,key=lambda x:(x["distinct"],x["col"]))[:60]
def analyze(data, label):
    st=strings_of(data); hits=name_hits(data)
    sbos=[m.start() for m in re.finditer(rb"SBOS",data)]
    blocks=[]
    for o in range(0,len(data),4096):
        blk=data[o:o+4096]
        blocks.append({"off":o,"ent":round(entropy(blk),3),
            "zero_pct":round(100*blk.count(0)/max(1,len(blk)),1),
            "strings":sum(1 for s,_,_ in st if o<=s<o+4096)})
    name_offs=[h[0] for h in hits]
    strides=autocorr_strides(data)
    rep={"label":label,"size":len(data),"entropy":round(entropy(data),3),
        "zero_pct":round(100*data.count(0)/max(1,len(data)),2),
        "head_hex":data[:64].hex(),"sbos_offsets":sbos[:200],
        "n_sbos":len(sbos),"n_strings":len(st),
        "strings":[[o,e,s] for o,e,s in st],
        "name_hits":[[o,n,e] for o,n,e,_ in hits],
        "name_deltas":deltas(name_offs).most_common(20),
        "string_start_deltas":deltas([s for s,_,_ in st]).most_common(20),
        "sbos_deltas":deltas(sbos).most_common(20),
        "autocorr_top_strides":strides,"blocks4k":blocks,
        "name_windows":{str(o):data[max(0,o-64):o+ln+64].hex()
                        for o,_,_,ln in hits[:40]}}
    # flag columns for top autocorr strides + name-delta stride
    cand=[lag for _,lag in strides[:3]]
    nd=deltas(name_offs).most_common(1)
    if nd and nd[0][1]>=3: cand.append(nd[0][0])
    rep["flag_cols_by_stride"]={}
    for s in dict.fromkeys(cand):
        # phase: align so name hits share a column if possible
        phases=collections.Counter(o%s for o in name_offs)
        phase=phases.most_common(1)[0][0] if phases else 0
        rep["flag_cols_by_stride"][str(s)]={
            "phase_from_names":phase,
            "name_cols":sorted(set(o%s for o in name_offs))[:20],
            "cols":flag_columns(data,s,0)}
    return rep
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("sealed",nargs="?")
    ap.add_argument("--json"); ap.add_argument("--selftest",action="store_true")
    ap.add_argument("--entries",default=",".join(map(str,FOCUS)))
    a=ap.parse_args()
    if a.selftest: return selftest()
    blobs,contents=load(a.sealed)
    bname=next((n for n in sorted(contents) if "_b" in n.lower()),sorted(contents)[-1])
    rows=rows_of(contents[bname]); sp=spans(rows,blobs)
    rep={"contents_b":bname,"entries":{}}
    for i in [int(x) for x in a.entries.split(",") if x.strip()]:
        r=rows[i]; blob,off,size=sp[i]
        data=blobs.get(blob,b"")[off:off+size]
        e=analyze(data,f"entry{i}")
        e.update({"entry":i,"type":u32(r,52),"col64":u32(r,64),
                  "blob":blob,"blob_off":off,"slot63":r[63] if len(r)>63 else None,
                  "hdr16_hex":data[:16].hex(),
                  "hdr_u32":[u32(data,c) for c in (0,4,8,12)]})
        rep["entries"][str(i)]=e
        print(f"ENTRY {i} type={e['type']} size={size} ent={e['entropy']} "
              f"strings={e['n_strings']} sbos={e['n_sbos']} hits={e['name_hits']}")
        print(f"ENTRY{i}_NAME_DELTAS",json.dumps(e["name_deltas"]))
        print(f"ENTRY{i}_STR_DELTAS",json.dumps(e["string_start_deltas"][:10]))
        print(f"ENTRY{i}_AUTOCORR",json.dumps(e["autocorr_top_strides"]))
        print(f"ENTRY{i}_FLAG_COLS",json.dumps(
            {k:{"phase":v["phase_from_names"],"name_cols":v["name_cols"],
                "cols":v["cols"][:25]}
             for k,v in e["flag_cols_by_stride"].items()}))
        print(f"ENTRY{i}_BLOCKS",json.dumps(e["blocks4k"]))
        print(f"ENTRY{i}_STRINGS_HEAD",json.dumps(e["strings"][:80]))
        print(f"ENTRY{i}_NAME_WINDOWS",json.dumps(e["name_windows"]))
    if a.json: Path(a.json).write_text(json.dumps(rep,indent=1))
    print("DONE evidence only, no writes to save")
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        # entry2727-like: 60 records stride128, name@+32, flag@+16 in {0,1}
        names=[b"UNDERTAKER",b"KANE",b"CM PUNK",b"BOOKER T",b"LITA"]
        recs=b""
        for j in range(60):
            r=bytearray(128); r[0:4]=b"SBOS"; r[16]=j%2; r[17]=1
            nm=names[j%len(names)]; r[32:32+len(nm)]=nm
            struct.pack_into("<I",r,64,j)  # id col, high distinct
            recs+=bytes(r)
        small=b"\x01\x00\x00\x00"+b"x"*100+b"MATT HARDY\x00"+b"y"*100
        blob=recs+small
        (root/"WWE2K26_savedgame__blob_0.bin").write_bytes(blob)
        rows=[]
        for typ,off,size in ((12643,0,len(recs)),(12341,len(recs),len(small))):
            r=bytearray(96); struct.pack_into("<I",r,52,typ)
            struct.pack_into("<I",r,64,size); struct.pack_into("<I",r,84,0)
            struct.pack_into("<I",r,88,off); rows.append(bytes(r))
        # pad rows so focus indices 0,1 exist; use --entries 0,1
        for suf in ("a","b"):
            (root/f"WWE2K26_savedgame__contents_file_{suf}.bin").write_bytes(
                b"\x00"*24+b"".join(rows))
        sys.argv=["x",td,"--entries","0,1","--json",str(root/"r.json")]
        main()
        rep=json.loads((root/"r.json").read_text())
        e=rep["entries"]["0"]
        assert len(e["name_hits"])>=50,e["name_hits"][:5]
        assert e["name_deltas"][0][0]==128,e["name_deltas"]
        fc=e["flag_cols_by_stride"].get("128",{}).get("cols",[])
        assert any(c["col"]==16 and c["distinct"]==2 for c in fc),fc
        assert rep["entries"]["1"]["name_hits"][0][1]=="MATT HARDY"
        print("SELFTEST PASS stride128 flag@16 hits",len(e["name_hits"]))
if __name__=="__main__": main()
