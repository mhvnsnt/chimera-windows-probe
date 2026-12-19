#!/usr/bin/env python3
"""Aurora Forge free Stable read-only test. Evidence only, no save edit/upload.
Stage1: fetch official auroraforge.live, resolve free Stable Windows link + SHA-256 if published.
Stage2: download, hash, Authenticode signature, Defender scan if available, PE/string inspect (CLI/help/save-format hints).
Stage3: only if hash matches published (or no hash published -> STOP, do not run), firewall-block outbound for exe,
         run --help/-h//? timeouts in empty dir (no save present).
Stage4: copy sealed contents/blob files read-only, hash before/after, invoke exe with file arg timeout, kill, re-hash.
         Any hash change = FAIL evidence. Never writes to sealed original, never uploads save.
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, urllib.request, urllib.parse, zipfile
from pathlib import Path

OFFICIAL = "https://auroraforge.live/install.html"
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}

def sha256(p): 
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

def fetch(url):
    req=urllib.request.Request(url,headers=UA)
    with urllib.request.urlopen(req,timeout=60) as r: return r.geturl(), r.read()

def parse_links(html, base):
    text=html.decode('utf-8','ignore')
    links=[]
    for m in re.finditer(r'href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',text,re.I|re.S):
        href,label=m.group(1),re.sub('<[^>]+>',' ',m.group(2)).strip()
        links.append((urllib.parse.urljoin(base,href),label))
    shas=re.findall(r'\b[a-fA-F0-9]{64}\b',text)
    return links,shas

def pick_stable(links):
    cands=[(u,l) for u,l in links if re.search(r'\.(exe|msi|zip)(\?|$)',u,re.I)
           and not re.search(r'dev|development|supporter|3-series|loader',u+' '+l,re.I)]
    win=[c for c in cands if re.search(r'win|x64|stable|2\.',c[0]+' '+c[1],re.I)]
    return (win or cands or [None])[0]

def run(cmd,timeout=30,cwd=None):
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout,cwd=cwd)
        return {"rc":p.returncode,"out":(p.stdout+p.stderr)[:4000]}
    except subprocess.TimeoutExpired as e:
        return {"rc":"timeout","out":((e.stdout or b'')+(e.stderr or b'')).decode('utf-8','ignore')[:4000] if isinstance(e.stdout,bytes) or isinstance(e.stderr,bytes) else ""}
    except Exception as e: return {"rc":"error","out":str(e)}

def strings_hints(p):
    data=Path(p).read_bytes()[:64<<20]
    txt=data.decode('latin1','ignore')
    keys=["contents_file","SBOS","persona","King Booker","Matt Hardy","MyFACTION","unlock","save","--help","usage","cli","headless","Xbox","blob_"]
    return {k:txt.lower().count(k.lower()) for k in keys}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("sealed",nargs="?"); ap.add_argument("--json",default="aurora-report.json"); ap.add_argument("--selftest",action="store_true"); a=ap.parse_args()
    if a.selftest:
        html=b'<a href="/dl/AuroraForge-Stable-2.3-Windows-x64.exe">Windows x64 Stable</a><a href="/dl/dev.exe">Development</a>'+b'a'*64
        links,shas=parse_links(html,"https://auroraforge.live/install.html")
        assert pick_stable(links)[0].endswith("AuroraForge-Stable-2.3-Windows-x64.exe"), links
        assert len(shas)==1
        print("SELFTEST PASS stable-link+sha parse"); return
    rep={"official":OFFICIAL}
    try:
        final,html=fetch(OFFICIAL); rep["install_page_final"]=final; rep["install_page_bytes"]=len(html)
        links,shas=parse_links(html,final); rep["published_sha256_candidates"]=shas[:10]
        rep["exe_links"]=[{"url":u,"label":l[:80]} for u,l in links if re.search(r'\.(exe|msi|zip)',u,re.I)][:30]
        pick=pick_stable(links)
    except Exception as e:
        rep["stage1_error"]=str(e); pick=None
    if not pick:
        rep["verdict"]="NO_FREE_STABLE_LINK_RESOLVED - parent browser lane must read auroraforge.live download buttons (firewall may block runner/crawler) and pass exact URL+sha as workflow inputs"
        Path(a.json).write_text(json.dumps(rep,indent=2)); print(json.dumps(rep,indent=2)); return
    url,label=pick; rep["download_url"]=url; rep["download_label"]=label
    work=Path("aurora_work"); work.mkdir(exist_ok=True)
    dest=work/Path(urllib.parse.urlparse(url).path).name
    req=urllib.request.Request(url,headers=UA)
    with urllib.request.urlopen(req,timeout=300) as r, open(dest,'wb') as f: shutil.copyfileobj(r,f)
    rep["file"]=dest.name; rep["size"]=dest.stat().st_size; rep["sha256"]=sha256(dest)
    rep["hash_matches_published"]=rep["sha256"] in [s.lower() for s in rep.get("published_sha256_candidates",[])]
    if os.name=='nt':
        rep["signature"]=run(["powershell","-NoProfile","-Command",f"(Get-AuthenticodeSignature '{dest}').Status.ToString() + '|' + (Get-AuthenticodeSignature '{dest}').SignerCertificate.Subject"],60)
        mp=Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Windows Defender"/"MpCmdRun.exe"
        rep["defender"]=run([str(mp),"-Scan","-ScanType","3","-File",str(dest.resolve())],300) if mp.exists() else {"rc":"absent","out":"MpCmdRun not found"}
    rep["string_hints"]=strings_hints(dest)
    if not rep["hash_matches_published"]:
        rep["verdict"]="STOP_NOT_RUN - no published SHA-256 match (unsigned installer per maker docs); inspect-only evidence above. Parent must supply maker-published sha to proceed."
        Path(a.json).write_text(json.dumps(rep,indent=2)); print(json.dumps(rep,indent=2)); return
    # hash verified: firewall-block outbound, help probe in empty dir, then read-only sealed copy probe
    exe=dest
    if dest.suffix.lower()=='.zip':
        with zipfile.ZipFile(dest) as z: z.extractall(work/"unzipped")
        exes=list((work/"unzipped").rglob("*.exe")); rep["zip_exes"]=[str(e) for e in exes][:20]
        exe=exes[0] if exes else dest
    if os.name=='nt':
        run(["powershell","-NoProfile","-Command",f"New-NetFirewallRule -DisplayName AuroraTestBlock -Direction Outbound -Program '{exe.resolve()}' -Action Block -ErrorAction SilentlyContinue | Out-Null"],60)
    empty=work/"empty"; empty.mkdir(exist_ok=True)
    rep["help_probes"]={arg:run([str(exe.resolve()),arg],20,cwd=empty) for arg in ["--help","-h","/?"]}
    if a.sealed and Path(a.sealed).exists():
        copies=[]
        for src in sorted(Path(a.sealed).rglob("*")):
            if src.is_file() and ("contents_file" in src.name or "blob_" in src.name):
                c=work/"sealed_copy"/src.name; c.parent.mkdir(exist_ok=True); shutil.copy2(src,c); os.chmod(c,0o444); copies.append(c)
                if len(copies)>=3: break
        rep["sealed_copies"]=[c.name for c in copies]
        before={c.name:sha256(c) for c in copies}
        rep["open_probes"]={c.name:run([str(exe.resolve()),str(c.resolve())],25,cwd=empty) for c in copies}
        after={c.name:sha256(c) for c in copies}
        rep["sealed_copy_hash_unchanged"]=before==after
        rep["verdict"]="RAN_HASH_VERIFIED - judge opens/persona from help/open probe output + string hints; hash_unchanged must be true"
    Path(a.json).write_text(json.dumps(rep,indent=2)); print(json.dumps(rep,indent=2))

if __name__=="__main__": main()
