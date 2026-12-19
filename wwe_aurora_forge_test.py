#!/usr/bin/env python3
"""Aurora Forge free Stable read-only test. Evidence only, no save edit/upload.
Stage1: download exact free Stable Windows URL + maker SHA256SUMS.txt supplied as inputs.
Stage2: download, hash, Authenticode signature, Defender scan if available, PE/string inspect (CLI/help/save-format hints).
Stage3: only if hash matches published (or no hash published -> STOP, do not run), firewall-block outbound for exe,
         run --help/-h//? timeouts in empty dir (no save present).
Stage4: copy sealed contents/blob files read-only, hash before/after, invoke exe with file arg timeout, kill, re-hash.
         Any hash change = FAIL evidence. Never writes to sealed original, never uploads save.
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, urllib.request, urllib.parse, zipfile
from pathlib import Path

OFFICIAL = "https://auroraforge.live/downloads/2-series/windows"
SHA256SUMS = "https://auroraforge.live/downloads/SHA256SUMS.txt"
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

def parse_sha256sums(text):
    entries=[]
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith('#'): continue
        m=re.match(r'^([a-fA-F0-9]{64})\s+\*?(.+)$',line)
        if m: entries.append((m.group(1).lower(),Path(m.group(2).strip().strip('"')).name)); continue
        m=re.match(r'^(.+?)\s+([a-fA-F0-9]{64})$',line)
        if m: entries.append((m.group(2).lower(),Path(m.group(1).strip().strip('"')).name)); continue
        if re.fullmatch(r'[a-fA-F0-9]{64}',line): entries.append((line.lower(),""))
    return entries

def verify_against_sums(downloaded_sha, filename, entries):
    exact=[h for h,n in entries if n and n.lower()==filename.lower()]
    if exact:
        return {"match":downloaded_sha.lower() in exact,"mode":"exact_filename","expected":exact}
    listed=[h for h,n in entries]
    return {"match":downloaded_sha.lower() in listed,"mode":"hash_listed_no_exact_filename","expected":[]}

def filename_from_response(final_url, disposition):
    if disposition:
        m=re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?',disposition,re.I)
        if m: return Path(urllib.parse.unquote(m.group(1).strip())).name
    name=Path(urllib.parse.urlparse(final_url).path).name
    return name if '.' in name else "AuroraForge-Stable-Windows.exe"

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
    ap=argparse.ArgumentParser(); ap.add_argument("sealed",nargs="?"); ap.add_argument("--json",default="aurora-report.json"); ap.add_argument("--selftest",action="store_true"); ap.add_argument("--download-url",default=OFFICIAL); ap.add_argument("--sha256sums-url",default=SHA256SUMS); a=ap.parse_args()
    if a.selftest:
        assert a.download_url=="https://auroraforge.live/downloads/2-series/windows"
        assert a.sha256sums_url=="https://auroraforge.live/downloads/SHA256SUMS.txt"
        good="a"*64; other="b"*64
        entries=parse_sha256sums(f"{good} *AuroraForge-Stable-Windows.exe\n{other} AuroraForge-Linux.tar.gz\n# comment\n")
        assert entries==[(good,"AuroraForge-Stable-Windows.exe"),(other,"AuroraForge-Linux.tar.gz")]
        assert verify_against_sums(good,"AuroraForge-Stable-Windows.exe",entries)["match"]
        assert not verify_against_sums(other,"AuroraForge-Stable-Windows.exe",entries)["match"]  # exact-name mismatch stops even if other entry matches
        assert verify_against_sums(good,"windows",entries)["mode"]=="hash_listed_no_exact_filename"
        assert filename_from_response(a.download_url,'attachment; filename="AuroraForge-Stable-Windows.exe"')=="AuroraForge-Stable-Windows.exe"
        assert filename_from_response(a.download_url,None)=="AuroraForge-Stable-Windows.exe"
        print("SELFTEST PASS exact-urls+sha256sums-verify+filename"); return
    rep={"download_url":a.download_url,"sha256sums_url":a.sha256sums_url}
    work=Path("aurora_work"); work.mkdir(exist_ok=True)
    try:
        sums_final,sums_raw=fetch(a.sha256sums_url)
        entries=parse_sha256sums(sums_raw.decode('utf-8','ignore'))
        rep["sha256sums_final"]=sums_final; rep["sha256sums_entries"]=[{"sha256":h,"filename":n} for h,n in entries]
        if not entries: raise ValueError("SHA256SUMS.txt contained no parseable SHA-256 entries (firewall HTML?)")
    except Exception as e:
        rep["verdict"]=f"STOP_NOT_RUN - SHA256SUMS fetch/parse failed: {e}"
        Path(a.json).write_text(json.dumps(rep,indent=2)); print(json.dumps(rep,indent=2)); return
    req=urllib.request.Request(a.download_url,headers=UA)
    with urllib.request.urlopen(req,timeout=300) as r:
        final=r.geturl(); disposition=r.headers.get("Content-Disposition")
        filename=filename_from_response(final,disposition)
        dest=work/filename
        with open(dest,'wb') as f: shutil.copyfileobj(r,f)
    rep["download_final"]=final; rep["content_disposition"]=disposition
    rep["file"]=dest.name; rep["size"]=dest.stat().st_size; rep["sha256"]=sha256(dest)
    verdict_hash=verify_against_sums(rep["sha256"],dest.name,entries)
    rep["hash_verification"]=verdict_hash
    rep["hash_matches_published"]=verdict_hash["match"]
    if os.name=='nt':
        rep["signature"]=run(["powershell","-NoProfile","-Command",f"(Get-AuthenticodeSignature '{dest}').Status.ToString() + '|' + (Get-AuthenticodeSignature '{dest}').SignerCertificate.Subject"],60)
        mp=Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Windows Defender"/"MpCmdRun.exe"
        rep["defender"]=run([str(mp),"-Scan","-ScanType","3","-File",str(dest.resolve())],300) if mp.exists() else {"rc":"absent","out":"MpCmdRun not found"}
    rep["string_hints"]=strings_hints(dest)
    if not rep["hash_matches_published"]:
        rep["verdict"]="STOP_NOT_RUN - downloaded SHA-256 does not verify against maker SHA256SUMS.txt; inspect-only evidence above."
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
