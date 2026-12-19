#!/usr/bin/env python3
"""WWE 2K26 mutated-singleton A/B diff + profile hunt + SBOS semantics.
EVIDENCE ONLY, no save writes.
Context: codec/plain/template attacks demoted (12341 per-wrestler asset,
2727 packed card data, no deflate family). Next best: entries that
CHANGED between contents A and B are what the game rewrote last --
profile/unlock state must be among them. Singletons (type n<=4) that
mutated are prime profile candidates. SBOS field semantics: which
header fields are size/type/enum vs hash, per type, correlated with
chunk size/col64 -- needed before any edit can fix checksums/sizes.
Usage: wwe_mutated_singletons.py <sealed-dir> [--json out] | --selftest"""
import argparse, collections, hashlib, json, math, re, struct, sys, tempfile
from pathlib import Path
BASE, STRIDE = 24, 96
NAMES = ["KING BOOKER","BOOKER T","MATT HARDY","JEFF HARDY","PERSONA",
 "UNLOCK","MYFACTION","PROFILE","SETTINGS","UNIVERSE","ROSTER","CAW"]
def u32(r,c): return struct.unpack_from("<I",r,c)[0] if c+4<=len(r) else 0
def load(root):
    blobs,contents={},{}
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file()):
        m=re.search(r"blob_(\d+)",p.name)
        if m: blobs[int(m.group(1))]=p.read_bytes()
        if "contents_file" in p.name: contents[p.name]=p.read_bytes()
    if len(contents)<2 or not blobs: raise SystemExit("need sealed dir A+B")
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
def chunk(blobs,sp,i):
    blob,off,size=sp[i]; return blobs.get(blob,b"")[off:off+size]
def strings(data,minlen=5):
    return [m.group().decode() for m in
            re.finditer(rb"[\x20-\x7e]{%d,}"%minlen,data)]
def entropy(data):
    if not data: return 0.0
    c=collections.Counter(data); n=len(data)
    return -sum(v/n*math.log2(v/n) for v in c.values())
def diff_runs(a,b,cap=40):
    runs=[]; i=0; n=min(len(a),len(b))
    while i<n:
        if a[i]!=b[i]:
            j=i
            while j<n and a[j]!=b[j]: j+=1
            runs.append([i,j-i]); i=j
        else: i+=1
    return runs[:cap],len(runs),sum(r[1] for r in runs)
def sbos_fields(data):
    k=data.find(b"SBOS")
    if k<0: return None
    return {"off":k,"count":data.count(b"SBOS"),
            "f":{f"+{d}":u32(data,k+d) for d in (4,8,12,16,20,24,28,32)}}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("sealed",nargs="?")
    ap.add_argument("--json"); ap.add_argument("--selftest",action="store_true")
    a=ap.parse_args()
    if a.selftest: return selftest()
    blobs,contents=load(a.sealed)
    an=next(n for n in sorted(contents) if "_a" in n.lower())
    bn=next(n for n in sorted(contents) if "_b" in n.lower())
    ra,rb=rows_of(contents[an]),rows_of(contents[bn])
    sa,sb=spans(ra,blobs),spans(rb,blobs)
    n=min(len(ra),len(rb))
    types=collections.Counter(u32(r,52) for r in rb)
    mutated=[]
    for i in range(n):
        ca,cb=chunk(blobs,sa,i),chunk(blobs,sb,i)
        if ra[i]!=rb[i] or ca!=cb:
            mutated.append(i)
    print(f"ENTRIES {n} MUTATED {len(mutated)} {mutated}")
    print("MUTATED_BY_TYPE",json.dumps(collections.Counter(
        u32(rb[i],52) for i in mutated)))
    # --- mutated singletons / rare types deep diff ---
    focus=[i for i in mutated if types[u32(rb[i],52)]<=4]
    print("FOCUS_RARE_MUTATED",json.dumps(
        [{"entry":i,"type":u32(rb[i],52),"type_n":types[u32(rb[i],52)]}
         for i in focus]))
    details=[]
    for i in focus:
        ca,cb=chunk(blobs,sa,i),chunk(blobs,sb,i)
        rowdiff=[{"col":c,"a":ra[i][c],"b":rb[i][c]}
                 for c in range(STRIDE) if ra[i][c]!=rb[i][c]]
        runs,nruns,ndiff=diff_runs(ca,cb)
        sta,stb=set(strings(ca)),set(strings(cb))
        blocks=[]
        for o in range(0,max(len(ca),len(cb)),4096):
            x,y=ca[o:o+4096],cb[o:o+4096]
            d=sum(1 for p,q in zip(x,y) if p!=q)+abs(len(x)-len(y))
            if d: blocks.append({"off":o,"diff":d})
        d={"entry":i,"type":u32(rb[i],52),"size_a":len(ca),"size_b":len(cb),
           "sha_a":hashlib.sha256(ca).hexdigest()[:12],
           "sha_b":hashlib.sha256(cb).hexdigest()[:12],
           "row_diff":rowdiff,"byte_diff":ndiff,"diff_runs_n":nruns,
           "diff_runs":runs,"diff_blocks":blocks[:60],
           "ent_a":round(entropy(ca),3),"ent_b":round(entropy(cb),3),
           "strings_only_a":sorted(sta-stb)[:40],
           "strings_only_b":sorted(stb-sta)[:40],
           "sbos_a":sbos_fields(ca),"sbos_b":sbos_fields(cb),
           "name_hits_b":[nm for nm in NAMES if nm.encode() in cb.upper()]}
        details.append(d)
        print("RARE_DIFF",json.dumps(d))
    # --- profile hunt: score every B chunk ---
    scored=[]
    for i in range(n):
        t=u32(rb[i],52); cb=chunk(blobs,sb,i)
        if not cb: continue
        st=strings(cb); hits=[nm for nm in NAMES if nm.encode() in cb.upper()]
        score=0; why=[]
        if types[t]<=4: score+=30; why.append("rare_type")
        if i in mutated: score+=30; why.append("mutated")
        if hits: score+=10*len(hits); why.append("names")
        dens=len(st)/max(1,len(cb)/1024)
        if dens>2: score+=15; why.append("string_dense")
        if entropy(cb)<6.5: score+=15; why.append("low_entropy")
        if 100<=len(cb)<=300000: score+=10; why.append("profile_size")
        scored.append({"entry":i,"type":t,"type_n":types[t],"size":len(cb),
            "score":score,"why":why,"hits":hits,"n_strings":len(st),
            "ent":round(entropy(cb),3),"mutated":i in mutated})
    scored.sort(key=lambda x:-x["score"])
    print("PROFILE_TOP",json.dumps(scored[:40]))
    # --- SBOS field semantics per type ---
    sem={}
    by_type=collections.defaultdict(list)
    for i in range(n):
        cb=chunk(blobs,sb,i); sf=sbos_fields(cb)
        if sf and sf["off"]<=64:
            by_type[u32(rb[i],52)].append((i,len(cb),u32(rb[i],64),sf))
    for t,items in sorted(by_type.items()):
        fields={}
        for d in (4,8,12,16,20,24,28,32):
            vals=[sf["f"][f"+{d}"] for _,_,_,sf in items]
            cnt=collections.Counter(vals)
            fields[f"+{d}"]={
              "distinct":len(cnt),"top":cnt.most_common(4),
              "eq_size":sum(1 for (_,sz,_,sf) in items if sf["f"][f"+{d}"]==sz),
              "eq_size_m16":sum(1 for (_,sz,_,sf) in items
                                if sf["f"][f"+{d}"]==sz-16),
              "eq_col64":sum(1 for (_,_,c,sf) in items if sf["f"][f"+{d}"]==c),
              "small_lt4096":sum(1 for v in vals if v<4096)}
        sem[str(t)]={"n":len(items),
          "sbos_off":collections.Counter(sf["off"] for *_,sf in items).most_common(4),
          "sbos_count_top":collections.Counter(sf["count"] for *_,sf in items).most_common(4),
          "fields":fields}
        print("SBOS_SEM",t,json.dumps(sem[str(t)]))
    rep={"entries":n,"mutated":mutated,"focus":focus,"rare_diffs":details,
         "profile_top":scored[:40],"sbos_semantics":sem}
    if a.json: Path(a.json).write_text(json.dumps(rep,indent=1))
    print("DONE evidence only, no writes to save")
def selftest():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        # entry0: rare mutated singleton, flag byte flips, SBOS+12=size
        def mk(size,flag,name=b""):
            d=bytearray(size); d[0]=1; d[24:28]=b"SBOS"
            struct.pack_into("<I",d,28,1)            # +4 version
            struct.pack_into("<I",d,36,size)         # +12 = size
            d[200]=flag; d[300:300+len(name)]=name
            return bytes(d)
        a_chunks=[mk(8000,0,b"KING BOOKER"),mk(5000,0),mk(5000,0)]
        b_chunks=[mk(8000,1,b"KING BOOKER"),mk(5000,0),mk(5000,0)]
        (root/"WWE2K26_savedgame__blob_0.bin").write_bytes(b"".join(b_chunks))
        (root/"WWE2K26_savedgame__blob_1.bin").write_bytes(a_chunks[0])
        def rows(first_off):
            rr=[]; off=0
            for j,sz in enumerate((8000,5000,5000)):
                r=bytearray(96)
                struct.pack_into("<I",r,52,12643 if j==0 else 12341)
                struct.pack_into("<I",r,64,sz)
                struct.pack_into("<I",r,84,first_off if j==0 else 0)
                struct.pack_into("<I",r,88,0 if j==0 else off)
                rr.append(bytes(r)); off+=sz
            return b"\x00"*24+b"".join(rr)
        (root/"WWE2K26_savedgame__contents_file_a.bin").write_bytes(rows(1))
        (root/"WWE2K26_savedgame__contents_file_b.bin").write_bytes(rows(0))
        sys.argv=["x",td,"--json",str(root/"r.json")]; main()
        rep=json.loads((root/"r.json").read_text())
        assert rep["mutated"]==[0],rep["mutated"]
        d=rep["rare_diffs"][0]
        assert d["byte_diff"]==1 and d["diff_runs"]==[[200,1]],d
        assert rep["profile_top"][0]["entry"]==0
        sem=rep["sbos_semantics"]["12643"]["fields"]
        assert sem["+12"]["eq_size"]==1 and sem["+4"]["top"]==[[1,1]],sem
        print("SELFTEST PASS mutated0 flag@200 profile0 sbos+12=size")
if __name__=="__main__": main()
