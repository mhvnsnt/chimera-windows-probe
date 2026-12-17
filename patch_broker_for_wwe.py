#!/usr/bin/env python3
"""Patch a fresh Save Garage clone so its broker/storage accept WWE 2K26.

Upstream is GTA-VI-only by design, three gates:
1. common.require_gta6() - title_id must be GTA VI, SCID must end 7952987a.
2. native_storage_broker.ps1 - non-zero SCID must end 7952987a.
3. native_storage_broker.ps1 - titleid() lookup prefix hard-codes GTA VI id.
Patch generalizes each to 'the one target title passed in': SCID must end
with hex(title_id) (every Xbox SCID ends in its title ID), broker storage
prefix already pins exact account xuid + exact target SCID, titleid()
prefix matches any id for this account. Read-only script still never
locks/uploads. Fails loud if upstream text changed - never silently no-op.
Usage: python patch_broker_for_wwe.py <sg-clone-dir>
"""
import sys
from pathlib import Path

def sub(path, old, new):
    text = path.read_text(encoding='utf-8')
    if old not in text:
        print("PATCH_MISS", path.name, old[:70]); sys.exit(1)
    path.write_text(text.replace(old, new, 1), encoding='utf-8')
    print("PATCHED", path.name, old[:70])

sg = Path(sys.argv[1])
common = sg / "engine/xbox_cloud/common.py"
broker = sg / "engine/xbox_cloud/windows/native_storage_broker.ps1"

sub(common,
    "    if str(target.get('title_id', '')) != GTA6_TITLE_ID or not str(target.get('scid', '')).lower().endswith(GTA6_SCID_SUFFIX):",
    "    _tid = str(target.get('title_id', ''))\n"
    "    if not _tid.isdigit() or not str(target.get('scid', '')).lower().endswith('%08x' % int(_tid)):")
sub(broker,
    "    if ($scid -ne $zeroScid -and -not $scid.EndsWith($gta6ScidSuffix)) { throw 'Only GTA VI cloud storage is permitted' }",
    "    # patched: any single target SCID; storage prefix below pins exact xuid+SCID")
sub(broker,
    "$titleLookup = 'https://titlehub.xboxlive.com/users/xuid(' + $target.xuid + ')/titles/titleid(2035456122)/'",
    "$titleLookup = 'https://titlehub.xboxlive.com/users/xuid(' + $target.xuid + ')/titles/titleid('")
print("PATCH_DONE")
