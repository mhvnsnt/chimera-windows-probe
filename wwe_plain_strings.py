#!/usr/bin/env python3
"""WWE 2K26 plain-string census - EVIDENCE ONLY, no save writes.
V3 result: entry55 A=B same chunk, MATT HARDY plain in chunk (not
decompressed), 2187/2196 type12341 no deflate, SBOS+4=1 version.
So names live PLAIN inside chunks. Census every chunk (contents B):
 UTF-8/ASCII + UTF-16LE/BE strings >=4, roster/persona name hits,
 chunk types containing names, bytes around name strings (flag
 candidates at fixed offsets rel. to name start/end), flag byte
 columns in name chunks (low distinct count), singleton chunks'
 plain strings in full.
Usage: wwe_plain_strings.py <sealed-dir> [--json out] | --selftest"""
import argparse, collections, json, re, struct, sys, tempfile
from pathlib import Path
BASE, STRIDE = 24, 96
NAMES = ["KING BOOKER","BOOKER T","BOOKER","MATT HARDY","JEFF HARDY",
 "HARDY BOYZ","PERSONA","UNLOCK","MYFACTION","ROSTER","PROFILE",
 "LITA","ROMAN REIGNS","SETH ROLLINS","SHAWN MICHAELS","KANE",
 "GOLDBERG","UNDERTAKER","JOHN CENA","CM PUNK","RHEA RIPLEY",
 "BIANCA BELAIR","CODY RHODES","JEY USO","LIV MORGAN","TIFFANY STRATTON"]
ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
U16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
U16BE_RE = re.compile(rb"(?:\x00[\x20-\x7e]){4,}")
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
    for enc,rx in (("utf-16-le",U16LE_RE),("utf-16-be",U16BE_RE)):
        for m in rx.finditer(data):
            s=m.group().decode(enc,"replace")
            if sum(c.isalpha() for c in s)>=3: out.append((m.start(),enc,s))
    return sorted(out)
def name_hits(data):
    up=data.upper(); hits=[]
    for n in NAMES:
        for enc in ("ascii","utf-16-le","utf-16-be"):
            pat=n.encode(enc); start=0
            while True:
                k=up.find(pat.upper() if enc=="ascii" else pat,start)
                if k<0: break
                hits.append((k,n,enc,len(pat))); start=k+1
    return sorted(hits)
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("sealed",nargs="?")
    ap.add_argument("--json"); ap.add_argument("--selftest",action="store_true")
    a=ap.parse_args()
    if a.selftest: return selftest()
    blobs,contents=load(a.sealed)
    bname=next((n for n in sorted(contents) if "_b" in n.lower()),sorted(contents)[-1])
    rows=rows_of(contents[bname]); sp=spans(rows,blobs)
    types=collections.Counter(u32(r,52) for r in rows)
    rep={"contents_b":bname,"entries":len(rows),
         "types":{str(k):v for k,v in sorted(types.items())}}
    str_by_type=collections.defaultdict(lambda:{"chunks":0,"with_strings":0,
        "strings":0,"name_chunks":0,"name_hits":0})
    name_chunks=[]; around=collections.defaultdict(collections.Counter)
    flag_cols=collections.defaultdict(collections.Counter)
    top_strings=collections.Counter(); singleton_strings={}
    for i,r in enumerate(rows):
        t=u32(r,52); blob,off,size=sp[i]
        data=blobs.get(blob,b"")[off:off+size]
        st=strings_of(data); hits=name_hits(data)
        d=str_by_type[t]; d["chunks"]+=1
        if st: d["with_strings"]+=1; d["strings"]+=len(st)
        for _,_,s in st: top_strings[s]+=1
        if types[t]==1:
            singleton_strings[str(i)]={"type":t,"size":size,
                "strings":[s for _,_,s in st][:200],
                "name_hits":[[k,n,e] for k,n,e,_ in hits]}
        if hits:
            d["name_chunks"]+=1; d["name_hits"]+=len(hits)
            name_chunks.append({"entry":i,"type":t,"size":size,
                "hits":[[k,n,e] for k,n,e,_ in hits][:20],
                "strings":[s for _,_,s in st][:30]})
            for k,n,e,ln in hits:
                for rel in range(-16,17):
                    for anchor,idx in (("start",k+rel),("end",k+ln+rel)):
                        if 0<=idx<len(data):
                            around[f"{anchor}{rel:+d}"][data[idx]]+=1
            # flag columns: byte offsets from chunk start, low distinct
            for col in range(min(len(data),512)):
                flag_cols[(t,col)][data[col]]+=1
    rep["strings_by_type"]={str(k):v for k,v in sorted(str_by_type.items())}
    rep["name_chunks_total"]=len(name_chunks)
    rep["name_chunks"]=name_chunks[:300]
    rep["top_strings"]=top_strings.most_common(100)
    rep["singleton_strings"]=singleton_strings
    # around-name bytes: low distinct = flag candidate
    rep["around_name_flag_candidates"]={
        k:{"distinct":len(v),"top":v.most_common(6)}
        for k,v in sorted(around.items()) if len(v)<=8}
    rep["around_name_distinct"]={k:len(v) for k,v in sorted(around.items())}
    fc=[]
    for (t,col),v in flag_cols.items():
        tot=sum(v.values())
        if tot>=20 and 2<=len(v)<=8:
            fc.append({"type":t,"col":col,"n":tot,"distinct":len(v),
                       "top":v.most_common(6)})
    rep["name_chunk_flag_cols"]=sorted(fc,key=lambda x:(x["distinct"],-x["n"]))[:100]
    print("ENTRIES",len(rows),"NAME_CHUNKS",len(name_chunks))
    print("STRINGS_BY_TYPE",json.dumps(rep["strings_by_type"]))
    print("TOP_STRINGS",json.dumps(rep["top_strings"][:40]))
    print("AROUND_FLAG",json.dumps(rep["around_name_flag_candidates"]))
    print("FLAG_COLS",json.dumps(rep["name_chunk_flag_cols"][:40]))
    print("SINGLETONS",json.dumps({k:{"type":v["type"],"size":v["size"],
        "n_strings":len(v["strings"]),"name_hits":v["name_hits"]}
        for k,v in singleton_strings.items()}))
    for nc in name_chunks[:60]: print("NAME_CHUNK",json.dumps(nc))
    if a.json: Path(a.json).write_text(json.dumps(rep,indent=1))
    print("DONE evidence only, no writes to save")
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        # blob0: chunk0 type12341 MATT HARDY plain + flag byte 1 at name-4;
        # chunk1 type999 singleton utf16 KING BOOKER; chunk2 noise
        c0=b"\x01\x00\x00\x00"+b"x"*20+b"\x01\x00\x00\x00"+b"MATT HARDY\x00"+b"y"*40
        c1="KING BOOKER".encode("utf-16-le")+b"\x00"*30
        c2=bytes(range(256))*2
        blob=c0+c1+c2
        (root/"WWE2K26_savedgame__blob_0.bin").write_bytes(blob)
        rows=[]
        for typ,off,size in ((12341,0,len(c0)),(999,len(c0),len(c1)),
                             (12341,len(c0)+len(c1),len(c2))):
            r=bytearray(96); struct.pack_into("<I",r,52,typ)
            struct.pack_into("<I",r,64,size); struct.pack_into("<I",r,84,0)
            struct.pack_into("<I",r,88,off); rows.append(bytes(r))
        for suf in ("a","b"):
            (root/f"WWE2K26_savedgame__contents_file_{suf}.bin").write_bytes(
                b"\x00"*24+b"".join(rows))
        sys.argv=["x",td,"--json",str(root/"r.json")]; main()
        rep=json.loads((root/"r.json").read_text())
        assert rep["name_chunks_total"]==2,rep["name_chunks_total"]
        names=[h[1] for nc in rep["name_chunks"] for h in nc["hits"]]
        assert "MATT HARDY" in names and "KING BOOKER" in names,names
        assert rep["singleton_strings"]["1"]["name_hits"],rep["singleton_strings"]
        print("SELFTEST PASS",names)
if __name__=="__main__": main()
