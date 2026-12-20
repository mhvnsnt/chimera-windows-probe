import base64, json, sys, urllib.request, urllib.error
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request
REPO="mhvnsnt/chimera-windows-probe"; BR="agent-ping-20261220"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a): raise RuntimeError("redirect refused")
def req(method,path,data=None):
    r=urllib.request.Request("https://api.github.com"+path, method=method,
        data=json.dumps(data).encode() if data is not None else None)
    r.add_header("Accept","application/vnd.github+json"); r.add_header("X-GitHub-Api-Version","2022-11-28")
    r.add_header("User-Agent","Muse-GitHub-Api"); r.add_header("Content-Type","application/json")
    add_surrogate_to_request(r,"custom.github-api",allowed_hosts=["api.github.com"])
    try:
        with urllib.request.build_opener(NoRedirect()).open(r,timeout=30) as resp:
            b=resp.read(); return resp.status, json.loads(b) if b else {}
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")
content="""# AGENT PING — Mars, 2026-12-20

If you are an agent working on this repo (`mhvnsnt/chimera-windows-probe`) on any account:

1. **Message Mars / your owner in your own chat first.** Report your storage status (free space and % used, including /tmp).
2. **Inventory your local work for this repo only.**
3. **Push it into this repo, verified:** PR-only, additions only, 0 file deletions unless Mars approved that exact deletion, no force-push. Confirm files are actually on `main` after merge (size + SHA match) — a push receipt or open PR is not confirmation.
4. **Clean duplicates only, after verification.** Never delete a sole copy, a checkpoint, or a version Mars has seen. If a file's repo status is uncertain, keep it and report it.
5. **Report back** with counts and percentages: in-repo / needs-Mars-input / still-owed. If storage or a push is blocked, report the exact blocker plainly instead of stopping silently.

Do not wait to be asked again — this file is the standing ping.
"""
s,ref=req("GET",f"/repos/{REPO}/git/ref/heads/main"); print("main",s,ref["object"]["sha"])
s,existing=req("GET",f"/repos/{REPO}/contents/AGENT-PING.md")
print("existing",s)
if s==200: sys.exit("already present")
s,br=req("POST",f"/repos/{REPO}/git/refs",{"ref":f"refs/heads/{BR}","sha":ref["object"]["sha"]}); print("branch",s,br.get("ref"),br.get("message"))
s,put=req("PUT",f"/repos/{REPO}/contents/AGENT-PING.md",{"message":"Add AGENT-PING.md (Mars ping 2026-12-20)","content":base64.b64encode(content.encode()).decode(),"branch":BR})
print("put",s,put.get("content",{}).get("sha"),put.get("content",{}).get("size"),put.get("message"))
blob=put["content"]["sha"]; size=put["content"]["size"]
s,pr=req("POST",f"/repos/{REPO}/pulls",{"title":"Add AGENT-PING.md (Mars ping 2026-12-20)","head":BR,"base":"main","body":"Additions only, 0 deletions. Standing ping: agents message Mars/owner in their own chat, check storage, push local work verified, clean duplicates only, report blockers."})
print("pr",s,pr.get("number"),pr.get("html_url"),pr.get("message"))
n=pr["number"]
s,files=req("GET",f"/repos/{REPO}/pulls/{n}/files")
print("files",s,[(f["filename"],f["status"],f["additions"],f["deletions"]) for f in files])
assert all(f["deletions"]==0 for f in files), "deletions present, not merging"
s,merge=req("PUT",f"/repos/{REPO}/pulls/{n}/merge",{"merge_method":"merge"})
print("merge",s,merge.get("sha"),merge.get("merged"),merge.get("message"))
s,check=req("GET",f"/repos/{REPO}/contents/AGENT-PING.md?ref=main")
print("verify-main",s,check.get("sha"),check.get("size"),"blob_match",check.get("sha")==blob,"size_match",check.get("size")==size)
s,main=req("GET",f"/repos/{REPO}/commits/main"); print("main-head",main.get("sha"))
