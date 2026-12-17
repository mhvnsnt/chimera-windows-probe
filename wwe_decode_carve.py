#!/usr/bin/env python3
"""WWE 2K26 deeper decode carve - EVIDENCE ONLY. No save writes, no raw
dump beyond 32B magic, GUIDs hashed, identifiers/secrets never printed.
Usage: wwe_decode_carve.py <sealed-dir> [--inspect inspect-report.json]
       [--json decode-report.json] [--max-carve-attempts N]
Inputs: blob_0..93 + contents_file_a/b.bin (any prefix tolerated).
Optional libs if present: lz4, zstandard, kraken_decompressor (Oodle).
Absent lib = header-count evidence only, never a crash."""
import argparse, collections, hashlib, json, math, re, struct, sys, zlib, bz2, lzma
from pathlib import Path

try:
    import lz4.frame as lz4frame, lz4.block as lz4block
except Exception: lz4frame = lz4block = None
try:
    import zstandard
except Exception: zstandard = None
try:
    import kraken_decompressor
except Exception: kraken_decompressor = None

MARKERS = ["JEFF HARDY","MATT HARDY","KING BOOKER","BOOKER","HARDY","PERSONA",
 "MYFACTION","UNLOCK","ROSTER","SUPERSTAR","PROFILE","CAW","UNIVERSE","MYRISE",
 "SHOWCASE","CHAMPIONSHIP","ARENA","ENTRANCE","MOVESET"]
MAGICS = [(b"\x1f\x8b\x08","gzip"),(b"\x28\xb5\x2f\xfd","zstd"),
 (b"\x04\x22\x4d\x18","lz4frame"),(b"\xfd7zXZ\x00","xz"),(b"BZh","bzip2"),
 (b"PK\x03\x04","zip"),(b"7z\xbc\xaf\x27\x1c","7z"),(b"\x89PNG","png"),
 (b"\xff\xd8\xff","jpeg"),(b"DDS ","dds"),(b"RIFF","riff"),(b"OggS","ogg"),
 (b"BK2","bink2?"),(b"KB2","bink2-rev?"),(b"BIK","bink?"),
 (b"CAK","cak?"),(b"JSFB","jsfb"),(b"TCAW","tcaw"),(b"SDB","sdb?"),
 (b"BPE","bpe?"),(b"PAC","pac?"),(b"SHDC","shdc"),(b"HSPC","hspc"),
 (b"SQLite format 3","sqlite"),(b"GVAS","gvas")]

def ent(b):
    if not b: return 0.0
    c=collections.Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())
def h16(b): return hashlib.sha256(b).hexdigest()[:16]

def valid_out(d):
    """Real stream output: expands, structured, not random."""
    return len(d)>4096 and ent(d[:65536])<7.4

def carve(name,b,budget):
    """Scan every offset for stream headers; validate by decompressing.
    Returns hits + header counts. Budget caps attempts (false-hit storm)."""
    hits=[]; counts=collections.Counter(); attempts=0
    def tryd(off,kind,fn,seglen=2_000_000):
        nonlocal attempts
        if attempts>=budget[0]: return
        attempts+=1
        try:
            d=fn(b[off:off+seglen])
            if valid_out(d):
                hits.append({"file":name,"off":off,"kind":kind,"out_len":len(d),
                  "out_entropy":round(ent(d[:65536]),3),"out_head":d[:16].hex(),
                  "out_markers":{m:d.upper().count(m.encode()) for m in MARKERS
                                 if m.encode() in d.upper()}})
        except Exception: pass
    # zlib: CMF/FLG check bits, common levels
    for m in re.finditer(rb"[\x78][\x01\x5e\x9c\xda]",b):
        o=m.start(); counts["zlib_hdr"]+=1
        if (b[o]*256+b[o+1])%31==0:
            tryd(o,"zlib",lambda x:zlib.decompressobj().decompress(x,8_000_000))
    for magic,kind in MAGICS:
        offs=[m.start() for m in re.finditer(re.escape(magic),b)]
        if offs: counts[kind+"_hdr"]=len(offs)
        for o in offs[:200]:
            if kind=="gzip": tryd(o,kind,lambda x:zlib.decompressobj(31).decompress(x,8_000_000))
            elif kind=="bzip2": tryd(o,kind,lambda x:bz2.BZ2Decompressor().decompress(x,8_000_000))
            elif kind=="xz": tryd(o,kind,lambda x:lzma.LZMADecompressor().decompress(x,8_000_000))
            elif kind=="zstd" and zstandard:
                tryd(o,kind,lambda x:zstandard.ZstdDecompressor().stream_reader(
                    __import__("io").BytesIO(x)).read(8_000_000))
            elif kind=="lz4frame" and lz4frame:
                tryd(o,kind,lambda x:lz4frame.decompress(x))
    # raw deflate only at aligned offsets (else false-hit flood)
    for o in range(0,min(len(b),1<<20),512):
        tryd(o,"rawdeflate@align",lambda x:zlib.decompressobj(-15).decompress(x,8_000_000),262144)
    # LZ4 block: no magic; aligned offsets, plausible dst sizes
    if lz4block:
        for o in range(0,min(len(b),1<<20),4096):
            for dst in (65536,262144,1048576):
                tryd(o,"lz4block@align",lambda x,d=dst:lz4block.decompress(x,uncompressed_size=d),dst)
    # Oodle Kraken/Mermaid: no magic; first byte low bits = decoder type
    # (0x8c/0x86 seen in wild). Candidate ONLY at chunk-aligned offsets,
    # validated solely by real decompressor + structured output.
    oodle_cand=[o for o in range(0,len(b),4096) if b[o] in (0x8c,0x86,0xcc,0xc6)]
    if oodle_cand: counts["oodle_cand_aligned"]=len(oodle_cand)
    if kraken_decompressor:
        for o in oodle_cand[:64]:
            for dst in (65536,262144,1048576,4194304):
                tryd(o,"oodle-kraken",lambda x,d=dst:kraken_decompressor.decompress(x,d),1<<20)
    return hits,dict(counts),attempts

def string_windows(name,b,cap=60):
    """Plain strings + entropy windows around them: is the string inside a
    low-entropy pocket (plain chunk) or isolated in packed data (leaked
    header/name field)?"""
    out=[]
    pat=re.compile(rb"[\x20-\x7e]{6,}")
    for m in pat.finditer(b):
        s=m.group().decode(errors="ignore")
        up=s.upper()
        if not (any(k in up for k in MARKERS) or
                (len(s)>=10 and sum(c.isalpha() or c in " '.-" for c in s)==len(s))):
            continue
        o=m.start()
        out.append({"file":name,"off":o,"str":s[:80],
          "ent_4k_before":round(ent(b[max(0,o-4096):o]),3),
          "ent_4k_after":round(ent(b[o+len(s):o+len(s)+4096]),3),
          "ent_64k_around":round(ent(b[max(0,o-32768):o+32768]),3),
          "zero_run_before":len(b[max(0,o-256):o])-len(b[max(0,o-256):o].rstrip(b"\0")),
          "u32_before":[struct.unpack_from("<I",b,o-4*i)[0] for i in (1,2) if o>=4*i],
          "u32_after":struct.unpack_from("<I",b,o+len(s))[0] if o+len(s)+4<=len(b) else None})
        if len(out)>=cap: break
    return out

def guid_scan(data):
    """GUID-entry hypotheses: stride scan, version/variant plausibility,
    repeated GUIDs. GUID values hashed in report."""
    res={}
    for stride in (16,20,24,32,40,48,64,80,96,128):
        for base in range(min(stride,64)):
            n=0; plausible=0; seen=collections.Counter()
            for o in range(base,len(data)-16,stride):
                g=data[o:o+16]; n+=1; seen[g]+=1
                if (g[6]>>4 in (1,2,3,4,5) or g[7]>>4 in (1,2,3,4,5)) and g[8]>>6==2: plausible+=1
            if n>50 and plausible/max(1,n)>0.5:
                res[f"stride{stride}_base{base}"]={"entries":n,
                  "guid_plausible_pct":round(100*plausible/n,1),
                  "unique_guids":len(seen),
                  "top_repeated":[h16(g) for g,c in seen.most_common(5) if c>1]}
    return res

def contents_map(contents,blobs):
    """GUID entries -> blob mapping evidence: blob size/sha/md5/crc32 and
    GUID bytes (LE/BE field variants) searched across contents<->blobs."""
    out={"size_refs":{},"hash_refs":{},"guid_in_blob":{},"a_b_diff":None}
    for label,data in contents.items():
        for bn,bb in blobs.items():
            for fmt,tag in (("<I","u32le"),(">I","u32be"),("<Q","u64le")):
                needle=struct.pack(fmt,len(bb))
                c=data.count(needle)
                if c: out["size_refs"].setdefault(bn,[]).append([label,tag,c])
            for algo in ("sha256","md5"):
                d=getattr(hashlib,algo)(bb).digest()
                if d in data: out["hash_refs"].setdefault(bn,[]).append([label,algo])
            crc=struct.pack("<I",zlib.crc32(bb)&0xffffffff)
            if crc in data: out["hash_refs"].setdefault(bn,[]).append([label,"crc32le"])
    # GUIDs from contents (stride 16/32 best-effort) searched in blob heads/tails
    data=next(iter(contents.values()),b"")
    guids=set()
    for stride in (16,32,48,64):
        for o in range(0,len(data)-16,stride):
            g=data[o:o+16]
            if (g[6]>>4 in (1,2,3,4,5) or g[7]>>4 in (1,2,3,4,5)) and g[8]>>6==2: guids.add(g)
    for bn,bb in blobs.items():
        zone=bb[:65536]+bb[-65536:]
        found=[h16(g) for g in guids if g in zone or
               g[3::-1]+g[5:3:-1]+g[7:5:-1]+g[8:] in zone]
        if found: out["guid_in_blob"][bn]=found[:10]
    out["guid_candidates"]=len(guids)
    if len(contents)>=2:
        a,b=list(contents.values())[:2]
        if len(a)==len(b):
            diffs=[i for i in range(len(a)) if a[i]!=b[i]]
            ranges=[]
            for i in diffs:
                if ranges and i-ranges[-1][1]<=16: ranges[-1][1]=i
                else: ranges.append([i,i])
            out["a_b_diff"]={"diff_bytes":len(diffs),"ranges":ranges[:100],
              "range_count":len(ranges),
              "diff_mod16":[r[0]%16 for r in ranges[:20]],
              "diff_mod32":[r[0]%32 for r in ranges[:20]]}
    return out

def aes_hints(name,b):
    blocks=[b[i:i+16] for i in range(0,min(len(b),1<<20)-16,16)]
    rep=len(blocks)-len(set(blocks))
    return {"file":name,"size_mod16":len(b)%16,"size_mod512":len(b)%512,
      "ecb_repeat_blocks_first1mb":rep,
      "note":"size%16==0 + flat entropy + no ECB repeats = CBC/CTR/compressed; repeats = ECB/plain structure. Indicator only."}

def rank_chunks(files,strings_by_file,carve_hits,cmap):
    """Candidate profile/unlock chunk ranking. Profile data is small,
    structured, name-bearing; CAW/image chunks are MB-scale packed."""
    scored=[]
    hit_files={h["file"] for h in carve_hits}
    for name,b in files.items():
        for ci in range(0,len(b),262144):
            chunk=b[ci:ci+262144]; e=ent(chunk); z=chunk.count(0)/len(chunk)
            strs=sum(1 for s in strings_by_file.get(name,[])
                     if ci<=s["off"]<ci+262144)
            score=0; why=[]
            if e<7.0: score+=3; why.append(f"low_entropy_{e:.2f}")
            elif e<7.6: score+=1; why.append(f"mid_entropy_{e:.2f}")
            if strs: score+=min(strs,5); why.append(f"plain_strings_{strs}")
            if z>0.05: score+=2; why.append(f"zero_pct_{100*z:.1f}")
            if name in hit_files: score+=2; why.append("carve_hit_in_file")
            if name in cmap.get("size_refs",{}): score+=1; why.append("size_ref_in_contents")
            if name in cmap.get("guid_in_blob",{}): score+=2; why.append("guid_ref_match")
            if "contents" in name: score+=3; why.append("contents_index")
            if score>=3:
                scored.append({"file":name,"chunk_off":ci,"score":score,
                  "entropy":round(e,3),"zero_pct":round(100*z,2),"why":why})
    return sorted(scored,key=lambda x:-x["score"])[:40]

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("dir")
    ap.add_argument("--inspect"); ap.add_argument("--json")
    ap.add_argument("--max-carve-attempts",type=int,default=60000)
    a=ap.parse_args(); root=Path(a.dir)
    paths=sorted(p for p in root.rglob("*") if p.is_file()
                 and ("blob_" in p.name or "contents_file" in p.name))
    print("FILES",len(paths),"libs lz4",bool(lz4frame),"zstd",bool(zstandard),
          "kraken",bool(kraken_decompressor),flush=True)
    files={p.name:p.read_bytes() for p in paths}
    blobs={n:b for n,b in files.items() if "blob_" in n}
    contents={n:b for n,b in files.items() if "contents_file" in n}
    budget=[a.max_carve_attempts]; all_hits=[]; hdr={}; strings_by={}
    for n,b in files.items():
        hits,counts,att=carve(n,b,budget); budget[0]-=att
        all_hits+=hits; hdr[n]=counts
        strings_by[n]=string_windows(n,b)
        print("CARVE",n,len(b),"hits",len(hits),"hdrs",counts,
              "strings",len(strings_by[n]),"budget_left",budget[0],flush=True)
        for h in hits: print(" HIT",h,flush=True)
        for s in strings_by[n][:10]: print(" STR",s,flush=True)
    cmap=contents_map(contents,blobs)
    print("CONTENTS_MAP",json.dumps(cmap)[:3000],flush=True)
    guid={n:guid_scan(b) for n,b in contents.items()}
    print("GUID_SCAN",json.dumps(guid)[:2000],flush=True)
    ranking=rank_chunks(files,strings_by,all_hits,cmap)
    for r in ranking[:20]: print("RANK",r,flush=True)
    report={"files":{n:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
               "entropy":round(ent(b[:1<<20]),3),"magic":b[:16].hex()}
               for n,b in files.items()},
      "carve_hits":all_hits,"header_counts":hdr,
      "string_windows":strings_by,"contents_map":cmap,"guid_scan":guid,
      "aes_hints":[aes_hints(n,b) for n,b in files.items()],
      "profile_chunk_ranking":ranking,
      "inspect_report_present":bool(a.inspect and Path(a.inspect).exists())}
    if a.json: Path(a.json).write_text(json.dumps(report,indent=1,default=str))
    print("VERDICT hits",len(all_hits),
      "contents_guid_candidates",cmap.get("guid_candidates"),
      "top_rank",ranking[0] if ranking else None,flush=True)
    return 0
if __name__=="__main__": sys.exit(main())
