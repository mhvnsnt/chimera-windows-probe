#!/usr/bin/env python3
"""Dig Aurora Forge extracted app files. Download+hash-verify+extract only.
NO GUI run, NO save access/edit, NO pay/signup. Evidence JSON only."""
import argparse, hashlib, json, os, re, shutil, subprocess, urllib.request, urllib.parse, zipfile
from pathlib import Path
OFFICIAL="https://auroraforge.live/downloads/2-series/windows"
SHA256SUMS="https://auroraforge.live/downloads/SHA256SUMS.txt"
UA={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
KEYS=["SBOS","contents_file","contents_file_a","contents_file_b","blob_","Xbox","persona","unlock","roster","profile","MyFACTION","King Booker","Matt Hardy","savedgame","save editor","savegame","CAW","Universe","checksum","crc32","JSFB","SDB","CLIPS","WWE2K26","2K26","Steam","Epic","PlayStation","PS5","slot","attribute","moveset","entrance"]
ARCHIVE_EXT={".7z",".zip",".cab",".rar",".tar",".gz",".xz",".bz2",".zst",".msi",".nupkg",".jar"}
TEXT_EXT={".json",".xml",".ini",".toml",".yaml",".yml",".js",".html",".css",".txt",".md",".config",".csv",".lua",".py"}

def sanitize(o):
 if isinstance(o,dict): return {(k.decode('utf-8','backslashreplace') if isinstance(k,(bytes,bytearray)) else str(k)):sanitize(v) for k,v in o.items()}
 if isinstance(o,(list,tuple,set)): return [sanitize(v) for v in o]
 if isinstance(o,(bytes,bytearray)): return o.decode('utf-8','backslashreplace')
 if isinstance(o,Path): return str(o)
 return o

def dumps(o,**kw): return json.dumps(sanitize(o),**kw)

def sha256(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''): h.update(c)
 return h.hexdigest()

def parse_sums(text):
 # Exact parser from proven wwe_aurora_forge_test.py (16 entries run2):
 # hash *name | name hash | bare hash. Dig run2 sums_entries0 = narrower parser.
 out=[]
 for line in text.splitlines():
  line=line.strip()
  if not line or line.startswith('#'): continue
  m=re.match(r'^([a-fA-F0-9]{64})\s+\*?(.+)$',line)
  if m: out.append((m.group(1).lower(),Path(m.group(2).strip().strip('"')).name)); continue
  m=re.match(r'^(.+?)\s+([a-fA-F0-9]{64})$',line)
  if m: out.append((m.group(2).lower(),Path(m.group(1).strip().strip('"')).name)); continue
  if re.fullmatch(r'[a-fA-F0-9]{64}',line): out.append((line.lower(),""))
 return out

def verify(sha,name,entries):
 exact=[h for h,n in entries if n and n.lower()==name.lower()]
 if exact: return sha in exact,"exact_filename"
 return sha in [h for h,n in entries],"hash_listed"

def strings_in(data):
 # ascii + utf16le strings >=4
 res=[]
 for m in re.finditer(rb'[\x20-\x7e]{4,}',data): res.append(m.group().decode())
 for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}',data): res.append(m.group().decode('utf-16le','ignore'))
 return res

def scan_file(p,rel):
 try: data=p.read_bytes()
 except Exception as e: return {"path":rel,"error":str(e)}
 info={"path":rel,"size":len(data),"ext":p.suffix.lower(),"sha256":sha256(p)[:16],
       "magic":data[:4].hex(),"is_pe":data[:2]==b'MZ',"is_zip":data[:2]==b'PK',
       "is_dotnet_hint":b'BSJB' in data[:1<<20] or b'mscoree' in data.lower()[:1<<20]}
 strs=strings_in(data)
 info["n_strings"]=len(strs)
 hits={}
 for k in KEYS:
  kl=k.lower(); matched=[s for s in strs if kl in s.lower()]
  if matched: hits[k]={"count":len(matched),"samples":matched[:8]}
 info["keyword_hits"]=hits
 if p.suffix.lower() in TEXT_EXT and len(data)<2_000_000:
  txt=data.decode('utf-8','ignore')
  info["config_head"]=txt[:3000]
  info["config_keyword_lines"]=[l.strip()[:300] for l in txt.splitlines() if any(k.lower() in l.lower() for k in KEYS)][:40]
 # embedded archives / formats
 info["embedded"]={m.decode("utf-8","backslashreplace"):data.count(m) for m in [b'PK\x03\x04',b'SBOS',b'DDS ',b'JSFB',b'HSPC',b'SHDC'] if data.count(m)}
 return info

def extract(dest,work):
 out=work/"extracted"; out.mkdir(exist_ok=True)
 methods=[]
 # 7z handles Inno Setup on windows runners
 for tool in ["7z","7za"]:
  exe=shutil.which(tool)
  if exe:
   p=subprocess.run([exe,"x","-y",f"-o{out}",str(dest)],capture_output=True,text=True,timeout=600)
   methods.append({"tool":tool,"rc":p.returncode,"tail":(p.stdout+p.stderr)[-2000:]})
   if any(out.rglob("*")): return out,methods
 if zipfile.is_zipfile(dest):
  with zipfile.ZipFile(dest) as z: z.extractall(out)
  methods.append({"tool":"zipfile","rc":0})
  return out,methods
 # innoextract via winget/choco not assumed; report blocker
 methods.append({"tool":"none","rc":"no_extractor","tail":"7z absent and not zip; install innoextract in workflow step"})
 return out,methods

def is_archive(p):
 try:
  with open(p,'rb') as f: magic=f.read(8)
 except Exception: return False
 if p.suffix.lower() in ARCHIVE_EXT: return True
 return magic.startswith((b'7z\xbc\xaf\x27\x1c',b'PK\x03\x04',b'Rar!',b'MSCF',b'\x1f\x8b',b'\xfd7zXZ'))

def extract_one(src,out):
 out.mkdir(parents=True,exist_ok=True); methods=[]
 for tool in ["7z","7za"]:
  exe=shutil.which(tool)
  if exe:
   try:
    pr=subprocess.run([exe,"x","-y",f"-o{out}",str(src)],capture_output=True,text=True,timeout=900)
    methods.append({"tool":tool,"rc":pr.returncode,"tail":(pr.stdout+pr.stderr)[-1000:]})
    if pr.returncode==0 and any(out.rglob("*")): return methods,True
   except Exception as e: methods.append({"tool":tool,"rc":"err","tail":str(e)})
 if zipfile.is_zipfile(src):
  try:
   with zipfile.ZipFile(src) as z: z.extractall(out)
   methods.append({"tool":"zipfile","rc":0}); return methods,True
  except Exception as e: methods.append({"tool":"zipfile","rc":"err","tail":str(e)})
 return methods,False

def extract_recursive(root, max_depth=5, max_archives=50):
 """Extract nested archives (e.g. app-64.7z inside outer installer) BFS."""
 done=[]; seen=set(); queue=[(root,0)]
 while queue and len(done)<max_archives:
  cur,depth=queue.pop(0)
  if depth>=max_depth: continue
  for p in sorted([x for x in cur.rglob("*") if x.is_file()]):
   key=str(p.resolve()) if p.exists() else str(p)
   if key in seen or "__extracted" in p.parts and p.suffix.lower() in ARCHIVE_EXT and depth>0 and str(p.parent).endswith("__extracted"):
    pass
   if key in seen: continue
   if not is_archive(p): continue
   seen.add(key)
   out=p.with_name(p.name+"__extracted")
   if out.exists() and any(out.rglob("*")):
    done.append({"archive":str(p.relative_to(root)),"out":str(out.relative_to(root)),"depth":depth+1,"skipped_existing":True})
   else:
    methods,ok=extract_one(p,out)
    done.append({"archive":str(p.relative_to(root)),"out":str(out.relative_to(root)),"depth":depth+1,"ok":ok,"methods":methods,
                 "files_extracted":sum(1 for x in out.rglob("*") if x.is_file()) if out.exists() else 0})
    if not ok: continue
   queue.append((out,depth+1))
   if len(done)>=max_archives: break
 return done


def main():
 ap=argparse.ArgumentParser(); ap.add_argument("--json",default="aurora-dig-report.json")
 ap.add_argument("--selftest",action="store_true"); ap.add_argument("--download-url",default=OFFICIAL)
 ap.add_argument("--sha256sums-url",default=SHA256SUMS); a=ap.parse_args()
 if a.selftest:
  import tempfile
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/"app.json"; p.write_text('{"save":"SBOS contents_file Xbox persona unlock"}')
   info=scan_file(p,"app.json"); assert "SBOS" in info["keyword_hits"] and info["config_keyword_lines"]
   q=Path(td)/"x.exe"; q.write_bytes(b"MZ"+b"R\x00o\x00s\x00t\x00e\x00r\x00"+b" King Booker unlock ")
   info2=scan_file(q,"x.exe"); assert info2["is_pe"] and "King Booker" in info2["keyword_hits"]
   assert a.download_url=="https://auroraforge.live/downloads/2-series/windows"
   assert a.sha256sums_url=="https://auroraforge.live/downloads/SHA256SUMS.txt"
   entries=parse_sums("a"*64+" *AuroraForge-Setup.exe\n"+"AuroraForge-Linux.tar.gz "+"c"*64+"\n"+"d"*64+"\n# comment\n")
   assert len(entries)==3, entries
   assert verify("a"*64,"AuroraForge-Setup.exe",entries)[0]
   assert not verify("b"*64,"AuroraForge-Setup.exe",entries)[0]
   # nested archive: outer zip containing app-64.7z (zip-magic) containing app file
   import io
   inner_buf=io.BytesIO()
   with zipfile.ZipFile(inner_buf,'w') as z: z.writestr("AuroraForge.exe",b"MZ SBOS contents_file Xbox persona unlock roster")
   outer=Path(td)/"extracted"; outer.mkdir()
   (outer/"app-64.7z").write_bytes(inner_buf.getvalue())
   (outer/"readme.txt").write_text("outer only")
   nested=extract_recursive(outer)
   assert nested and nested[0]["ok"] and nested[0]["files_extracted"]==1, nested
   app=list(outer.rglob("AuroraForge.exe")); assert app, nested
   info3=scan_file(app[0],"app/AuroraForge.exe"); assert "SBOS" in info3["keyword_hits"]
   assert json.loads(dumps({b"SBOS":{b"PK\x03\x04":[b"x",{b"y":1}]}}))["SBOS"]
   assert json.loads(dumps(scan_file(q,"x.exe")))["embedded"] is not None
  print("SELFTEST PASS aurora-dig scan+hash+nested-app-64+bytes-keys"); return
 rep={"download_url":a.download_url,"gui_run":False,"save_accessed":False}
 work=Path("aurora_dig_work"); work.mkdir(exist_ok=True)
 rep["sha256sums_url"]=a.sha256sums_url
 req=urllib.request.Request(a.sha256sums_url,headers=UA)
 with urllib.request.urlopen(req,timeout=60) as r:
  rep["sums_final"]=r.geturl(); raw=r.read(); sums=raw.decode('utf-8','ignore')
 rep["sums_bytes"]=len(raw); rep["sums_head"]=sums[:500]
 entries=parse_sums(sums); rep["sums_entries"]=len(entries)
 rep["sums_entry_names"]=[n for h,n in entries]
 if not entries: rep["verdict"]="STOP no sums"; Path(a.json).write_text(dumps(rep,indent=2)); print(dumps(rep)); return
 req=urllib.request.Request(a.download_url,headers=UA)
 with urllib.request.urlopen(req,timeout=300) as r:
  final=r.geturl(); disp=r.headers.get("Content-Disposition") or ""
  m=re.search(r'filename="?([^";]+)"?',disp)
  name=Path(m.group(1)).name if m else Path(urllib.parse.urlparse(final).path).name
  if '.' not in name: name="AuroraForge-Stable-Windows.exe"
  dest=work/name
  with open(dest,'wb') as f: shutil.copyfileobj(r,f)
 rep.update({"final":final,"file":name,"size":dest.stat().st_size,"sha256":sha256(dest)})
 ok,mode=verify(rep["sha256"],name,entries); rep["hash_verified"]=ok; rep["hash_mode"]=mode
 if not ok:
  rep["verdict"]="STOP hash mismatch, not extracted"; Path(a.json).write_text(dumps(rep,indent=2)); print(dumps(rep)); return
 out,methods=extract(dest,work); rep["extract_methods"]=methods
 rep["outer_file_count"]=sum(1 for p in out.rglob("*") if p.is_file())
 rep["nested_archives"]=extract_recursive(out)
 rep["nested_ok"]=sum(1 for n in rep["nested_archives"] if n.get("ok") or n.get("skipped_existing"))
 files=sorted([p for p in out.rglob("*") if p.is_file()],key=lambda p:-p.stat().st_size)
 rep["file_count"]=len(files)
 rep["file_list"]=[{"path":str(p.relative_to(out)),"size":p.stat().st_size} for p in files[:300]]
 rep["ext_counts"]={}
 for p in files: rep["ext_counts"][p.suffix.lower() or "(none)"]=rep["ext_counts"].get(p.suffix.lower() or "(none)",0)+1
 # scan all files up to 200MB each, cap report
 scans=[]
 for p in files:
  if p.stat().st_size>250_000_000: continue
  scans.append(scan_file(p,str(p.relative_to(out))))
 rep["scans"]=scans
 # aggregate keyword verdict
 agg={}
 for s in scans:
  for k,v in s.get("keyword_hits",{}).items(): agg[k]=agg.get(k,0)+v["count"]
 rep["keyword_totals"]=agg
 if rep["nested_archives"] and not rep["nested_ok"]:
  rep["verdict"]="INCONCLUSIVE_NESTED_ARCHIVE_NOT_EXTRACTED"
 elif rep["file_count"]<=10:
  rep["verdict"]="INCONCLUSIVE_OUTER_INSTALLER_ONLY"
 else:
  rep["verdict"]=("SBOS_CONTENTS_XBOX_HITS_FOUND" if any(agg.get(k) for k in ["SBOS","contents_file","Xbox"])
                 else "NO_SBOS_CONTENTS_XBOX_EVIDENCE_IN_APP_FILES")
 Path(a.json).write_text(dumps(rep,indent=2))
 print("VERDICT",rep["verdict"],"files",rep["file_count"],"outer",rep.get("outer_file_count"),"nested",dumps(rep.get("nested_archives")),"keywords",dumps(agg))
 for s in scans:
  if s.get("keyword_hits"): print("HITFILE",s["path"],s["size"],list(s["keyword_hits"].keys()))
 print("FILELIST",dumps(rep["file_list"][:60]))

if __name__=="__main__": main()
