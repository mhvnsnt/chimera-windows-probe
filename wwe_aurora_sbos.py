#!/usr/bin/env python3
"""Aurora SbosContents locate + sealed read-only parse. No GUI/edit/upload/pay."""
import argparse,hashlib,json,re,shutil,struct,sys,urllib.request,urllib.parse
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
import wwe_aurora_dig as dig
KEYS=["SbosContents","contents_file","blob_","savedgame","SBOS","Xbox","persona","unlock","roster","profile"]
def sha(p):
 return dig.sha256(p)
def sealed_test(root):
 files=[p for p in Path(root).rglob('*') if p.is_file()]
 before={str(p):sha(p) for p in files}
 contents=[p for p in files if 'contents_file' in p.name.lower()]
 blobs=[p for p in files if 'blob_' in p.name.lower()]
 info={"files":len(files),"contents":[p.name for p in contents],"blobs":len(blobs)}
 for p in contents:
  d=p.read_bytes(); info[p.name]={"size":len(d),"entries":(len(d)-24)//96 if len(d)>=24 else 0,"exact":len(d)>=24 and (len(d)-24)%96==0}
 after={str(p):sha(p) for p in files}
 info["hash_unchanged"]=before==after
 return info
def main():
 a=argparse.ArgumentParser();a.add_argument('--selftest',action='store_true');a.add_argument('--sealed',default='sealed');a.add_argument('--json',default='aurora-sbos-report.json');a.add_argument('--download-url',default=dig.OFFICIAL);a.add_argument('--sha256sums-url',default=dig.SHA256SUMS);x=a.parse_args()
 if x.selftest:
  import tempfile
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'WWE2K26_savedgame__contents_file_b.bin';p.write_bytes(b'\0'*24+b'\0'*96*3)
   (Path(t)/'blob_0').write_bytes(b'SBOS')
   r=sealed_test(t);assert r['hash_unchanged'] and list(r.values())
  print('SELFTEST PASS aurora-sbos sealed-readonly');return
 # download/verify/extract via dig helpers if available
 rep={"sealed":sealed_test(x.sealed) if Path(x.sealed).exists() else {"missing":True}}
 try:
  work=Path('aurora_work');work.mkdir(exist_ok=True)
  sums=urllib.request.urlopen(urllib.request.Request(x.sha256sums_url,headers=dig.UA),timeout=60).read().decode('utf-8','ignore');entries=dig.parse_sums(sums)
  with urllib.request.urlopen(urllib.request.Request(x.download_url,headers=dig.UA),timeout=300) as r:
   name=Path(urllib.parse.urlparse(r.geturl()).path).name or 'Aurora.exe';dest=work/name
   with open(dest,'wb') as f:shutil.copyfileobj(r,f)
  ok,mode=dig.verify(dig.sha256(dest),name,entries);rep['download']={'file':name,'hash_verified':ok,'mode':mode,'sums':len(entries)}
  if not ok:dest=None
  if dest:
   out,methods=dig.extract(dest,work);dig.extract_recursive(out)
   hits=[]
   for p in out.rglob('*'):
    if p.is_file() and ('sbos' in str(p).lower() or p.suffix.lower() in dig.TEXT_EXT):
     s=dig.scan_file(p,str(p.relative_to(out)))
     if 'sbos' in str(p).lower() or s.get('keyword_hits'):hits.append(s)
   rep['sbos_hits']=hits[:200];rep['methods']=methods
 except Exception as e:rep['aurora_error']=repr(e)
 Path(x.json).write_text(dig.dumps(rep,indent=2))
 print('VERDICT', 'SBOS_HITS' if rep.get('sbos_hits') else 'NO_SBOS_HITS','sealed_unchanged',rep['sealed'].get('hash_unchanged'))
if __name__=='__main__':main()
