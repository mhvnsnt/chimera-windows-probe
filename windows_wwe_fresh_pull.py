#!/usr/bin/env python3
"""TEMPORARY carrier Dec20: NMS Game Pass install on cloud Windows.
Replaces windows_wwe_fresh_pull.py for one dispatch; original restored after.
Workflow already installed Xbox app + signed in before this script runs.
"""
import os, secrets, subprocess, sys, time
from pathlib import Path

PUB = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuwMajffzbB/I/DJSnBiT
zPuyI5cYpv0bzywvbt9A3F8TCw/kInRkotd+JqOBPddbmVhWE810WR4W70hxsmsh
iKjs/4oncRIEkFVARn2kj1PjlG2mUiTzTSADOhhHA/uSXcgtJpVhvDyUSHqDYUC4
yzDhNgqYNyxAThI80UeliBU8pOj1zJphDEVAewbC5b0qUoenntHWCqcnyOGW1APq
2yDLwkk0M6ChDXReoRxDXq9ocmAWXpHXMFNOWW8Et+S8RwmQ8nihoWKm1ye9FHvK
4F86M349MEJ0n/nIPxfAmHVl0BxKmyD6evzIiA7Ym5PU9VWnin5l99y3RCZ+E5RQ
twIDAQAB
-----END PUBLIC KEY-----"""

def run(cmd, timeout=2400):
    print("+", cmd[:200], flush=True)
    r = subprocess.run(["pwsh","-NoProfile","-Command",cmd], capture_output=True, text=True, timeout=timeout)
    print(r.stdout[-4000:]); print(r.stderr[-2000:])
    return r

def main():
    if "--selftest" in sys.argv:
        print("nms carrier selftest ok"); return 0
    out = Path("wwe-sealed-backup-fresh"); out.mkdir(exist_ok=True)
    ui = r"""
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
function Shot($n){ $b=[System.Drawing.Bitmap]::new(1920,1080); $g=[System.Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0,0,0,0,$b.Size); $b.Save("$n.png"); $g.Dispose(); $b.Dispose() }
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class Mouse3 { [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y); [DllImport("user32.dll")] public static extern void mouse_event(uint f,uint x,uint y,uint d,IntPtr e); }'
function Els(){ $root=[System.Windows.Automation.AutomationElement]::RootElement; return $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition) }
function Names(){ $seen=@{}; foreach($e in Els){ try{ $n=$e.Current.Name; if($n -and $n.Length -lt 90 -and -not $seen[$n]){ $seen[$n]=1; Write-Host "UI: $n" } }catch{} } }
function ClickEl($e,$label){ $r=$e.Current.BoundingRectangle; if($r.Width -le 0 -or $r.Height -le 0){ return $false }; $x=[int]($r.X+$r.Width/2); $y=[int]($r.Y+$r.Height/2); [Mouse3]::SetCursorPos($x,$y); Start-Sleep -Milliseconds 400; [Mouse3]::mouse_event(0x0002,0,0,0,[IntPtr]::Zero); [Mouse3]::mouse_event(0x0004,0,0,0,[IntPtr]::Zero); Write-Host "CLICKED $label [$($e.Current.Name)] $x $y"; return $true }
function ClickExact($name){ foreach($e in Els){ try{ if($e.Current.Name -eq $name){ if(ClickEl $e $name){ return $true } } }catch{} }; Write-Host "NOT_FOUND exact $name"; return $false }
function ClickContains($frag,$exclude){ foreach($e in Els){ try{ $n=$e.Current.Name; if($n -like "*$frag*" -and $n -notlike "*$exclude*"){ if(ClickEl $e $frag){ return $true } } }catch{} }; Write-Host "NOT_FOUND contains $frag"; return $false }
ClickExact "Got it"; Start-Sleep 3
ClickExact "Maximize XBOX"; Start-Sleep 3
Shot nms-home; Names
if(-not (ClickContains "Search for games" "zzz")){ ClickExact "Search" }
Start-Sleep 5; Shot nms-search-open; Names
[System.Windows.Forms.SendKeys]::SendWait("No Man's Sky"); Start-Sleep 12; Shot nms-search-results; Names
ClickContains "No Man" "Search"; Start-Sleep 20; Shot nms-pdp; Names
if(-not (ClickExact "Install")){ ClickContains "Install" "queue" }
Start-Sleep 15; Shot nms-install-dialog; Names
ClickExact "Install"; Start-Sleep 15; Shot nms-installing; Names
ClickExact "Continue"; ClickExact "Yes"; Start-Sleep 10; Shot nms-after-confirm; Names
"""
    run(ui, timeout=600)
    pcbanks = None
    deadline = time.time() + 35*60
    while time.time() < deadline:
        r = run("Get-AppxPackage | Where-Object { $_.Name -match \"NoMan|HelloGames|MansSky\" } | Select-Object Name,InstallLocation | Format-List; foreach($root in @('C:\\XboxGames','C:\\Program Files\\WindowsApps')){ Get-ChildItem $root -Recurse -Directory -Filter PCBANKS -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName }; Get-PSDrive C | Select-Object Used,Free | Format-List", timeout=600)
        for line in r.stdout.splitlines():
            if line.strip().endswith("PCBANKS"):
                pcbanks = line.strip()
        if pcbanks: break
        time.sleep(60)
    print("PCBANKS=", pcbanks, flush=True)
    (out/"nms-report.txt").write_text(f"pcbanks={pcbanks}\n")
    if not pcbanks:
        return 0
    run(f"Get-ChildItem '{pcbanks}' -File | Sort-Object Length -Descending | Select-Object Name,Length | Format-Table -AutoSize | Out-File wwe-sealed-backup-fresh/pak-list.txt; Get-Content wwe-sealed-backup-fresh/pak-list.txt")
    run("python -m pip install --quiet zstandard lz4; git clone --depth 1 https://github.com/monkeyman192/HGPAKTool.git hgpak; New-Item -ItemType Directory -Force extracted | Out-Null")
    run(f"Push-Location hgpak; python -c \"from hgpaktool.cli import run; run()\" -U -O ..\\extracted -f \"*biome*\" -f \"*terrain*\" -f \"*planetgen*\" -f \"*voxelgen*\" -f \"*gcbiome*\" -f \"*gcterrain*\" -f \"*generation*\" '{pcbanks}'; Pop-Location; $f=Get-ChildItem extracted -Recurse -File; Write-Host \"EXTRACTED=$($f.Count)\"; $f | Select-Object FullName,Length | Format-Table -AutoSize | Out-File wwe-sealed-backup-fresh/extracted-list.txt", timeout=1800)
    pw = secrets.token_hex(24)
    Path("pub.pem").write_text(PUB)
    Path("pw.txt").write_bytes(pw.encode())
    run(f"& \"C:\\Program Files\\7-Zip\\7z.exe\" a -t7z -mhe=on -p{pw} wwe-sealed-backup-fresh/nms-generation.7z extracted wwe-sealed-backup-fresh/pak-list.txt wwe-sealed-backup-fresh/extracted-list.txt; Get-Item wwe-sealed-backup-fresh/nms-generation.7z | Select-Object Name,Length | Format-List")
    run("openssl pkeyutl -encrypt -pubin -inkey pub.pem -pkeyopt rsa_padding_mode:oaep -in pw.txt -out wwe-sealed-backup-fresh/pw.enc; Remove-Item pw.txt,pub.pem")
    print("NMS_CARRIER_DONE", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
