import base64, json, sys, urllib.request, urllib.error, pathlib
sys.path.insert(0,"/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request
REPO="mhvnsnt/chimera-windows-probe"; BR="agent-ping-local2-20261220"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a): raise RuntimeError("redirect refused")
def req(m,p,data=None):
    r=urllib.request.Request("https://api.github.com"+p,method=m,data=json.dumps(data).encode() if data else None)
    for k,v in [("Accept","application/vnd.github+json"),("X-GitHub-Api-Version","2022-11-28"),("User-Agent","Muse-GitHub-Api"),("Content-Type","application/json")]: r.add_header(k,v)
    add_surrogate_to_request(r,"custom.github-api",allowed_hosts=["api.github.com"])
    try:
        with urllib.request.build_opener(NoRedirect()).open(r,timeout=30) as x:
            b=x.read(); return x.status,json.loads(b) if b else {}
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read().decode() or "{}")
src=pathlib.Path.home()/"workspace/chimera-windows-probe-ping-20261220/land_local.py"
content=src.read_bytes()
s,ref=req("GET",f"/repos/{REPO}/git/ref/heads/main"); print("main",s,ref["object"]["sha"])
s,ex=req("GET",f"/repos/{REPO}/contents/docs/agent-ping/land_local.py?ref=main"); print("existing",s)
if s==200: sys.exit("already in repo")
print("branch",req("POST",f"/repos/{REPO}/git/refs",{"ref":f"refs/heads/{BR}","sha":ref["object"]["sha"]})[0])
s,put=req("PUT",f"/repos/{REPO}/contents/docs/agent-ping/land_local.py",{"message":"Add agent-ping local landing script (Mars ping 2026-12-20)","content":base64.b64encode(content).decode(),"branch":BR})
print("put",s,put.get("content",{}).get("sha"),put.get("content",{}).get("size"))
blob,size=put["content"]["sha"],put["content"]["size"]
s,pr=req("POST",f"/repos/{REPO}/pulls",{"title":"Add agent-ping local landing script (2026-12-20)","head":BR,"base":"main","body":"Additions only, 0 deletions. Pushes remaining local work for this repo per Mars ping; workflows already hosted (windows-latest/ubuntu-latest), repo already public, AGENT-PING.md already on main."})
print("pr",s,pr.get("number"),pr.get("html_url"))
n=pr["number"]
s,files=req("GET",f"/repos/{REPO}/pulls/{n}/files"); print("files",[(f["filename"],f["additions"],f["deletions"]) for f in files])
assert all(f["deletions"]==0 for f in files)
s,m=req("PUT",f"/repos/{REPO}/pulls/{n}/merge",{"merge_method":"merge"}); print("merge",s,m.get("sha"),m.get("merged"))
s,c=req("GET",f"/repos/{REPO}/contents/docs/agent-ping/land_local.py?ref=main")
print("verify",s,c.get("sha")==blob,c.get("size")==size,c.get("size"))
s,main=req("GET",f"/repos/{REPO}/commits/main"); print("main-head",main.get("sha"))
