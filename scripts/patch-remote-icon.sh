#!/bin/bash
# Local patch for an extracted Cloudroom Linux AppImage: threads that run on another machine get a blue laptop
# icon in the sidebar, with "Runs on <machine>" as a tooltip. The stock row shows the same dim laptop icon for
# local and remote threads.
#
# Usage: patch-remote-icon.sh <squashfs-root> [data-dir]
#   squashfs-root  folder from `Cloudroom-*.AppImage --appimage-extract`
#   data-dir       Cloudroom data folder holding cloudroom.db and host-id (default ~/.gui-cloudroom)
#
# The web UI ships inside app.asar; the server serves app.asar.unpacked/.../app/dist instead when that folder
# exists, so the patch extracts the UI there and edits the sidebar chunk. It matches minified code and fails
# loudly when a Cloudroom release changes that code. Machine names are read at patch time; a machine added
# later shows "a remote machine" until the patch runs again.
set -euo pipefail
squashfs=${1:?usage: patch-remote-icon.sh <squashfs-root> [data-dir]}
data=${2:-$HOME/.gui-cloudroom}
python3 - "$squashfs/resources/app.asar.unpacked/node_modules/room-runtime" "$data" <<'PY'
import glob, json, os, re, sqlite3, struct, sys
root, data = sys.argv[1], sys.argv[2]

asar = os.path.join(root, "../../../app.asar")
with open(asar, "rb") as f:
    _, header_size = struct.unpack("<II", f.read(8))
    buf = f.read(header_size)
    header = json.loads(buf[8:8 + struct.unpack("<I", buf[4:8])[0]])
    base = 8 + header_size
    def extract(node, dest):
        for name, entry in node["files"].items():
            path = os.path.join(dest, name)
            if "files" in entry:
                os.makedirs(path, exist_ok=True); extract(entry, path)
            elif not entry.get("unpacked"):
                f.seek(base + int(entry["offset"])); open(path, "wb").write(f.read(entry["size"]))
    node = header
    for part in "node_modules/room-runtime/app/dist".split("/"): node = node["files"][part]
    dist = f"{root}/app/dist"
    os.makedirs(dist, exist_ok=True); extract(node, dist)

local = open(os.path.join(data, "host-id")).read().strip()
db = os.path.join(data, "cloudroom.db")
names = dict(sqlite3.connect(f"file:{db}?mode=ro", uri=True).execute("select id, name from hosts where id != ?", (local,)).fetchall())

row = [p for p in glob.glob(f"{dist}/assets/index-*.js") if "cloud-icon-sidebar" in open(p).read()]
if len(row) != 1: sys.exit("patch anchor not found (sidebar chunk): Cloudroom changed this code")
source = open(row[0]).read()
pattern = r'(\(0,([\w$]+)\.jsx\)\(([\w$]+),\{name:([\w$]+)\?`Cloud`:`Laptop`,"aria-label":([\w$]+)\.executionTarget===`cloud`\?`Cloud thread`:`Local thread`,className:([\w$]+)\(`pointer-events-none size-3\.5 shrink-0`,\4\?`cloud-icon-sidebar`:`text-muted-foreground opacity-50`\)\}\))'
def remote_icon(m):
    return (f'(!{m[4]}&&{m[5]}.environmentHostId&&{m[5]}.environmentHostId!=={json.dumps(local)}'
            f'?(0,{m[2]}.jsx)(`span`,{{title:`Runs on `+({json.dumps(names)}[{m[5]}.environmentHostId]??`a remote machine`),"aria-label":`Remote thread`,className:`flex shrink-0`,style:{{color:`#38bdf8`}},'
            f'children:(0,{m[2]}.jsx)({m[3]},{{name:`Laptop`,"aria-hidden":!0,className:`pointer-events-none size-3.5 shrink-0`}})}})'
            f':{m[1]})')
patched, count = re.subn(pattern, remote_icon, source)
if count != 1: sys.exit("patch anchor not found (sidebar icon): Cloudroom changed this code")
open(row[0], "w").write(patched)
for ext in (".br", ".gz"):
    if os.path.exists(row[0] + ext): os.remove(row[0] + ext)  # precompressed copies would be served instead
print(f"patched {row[0]}")
PY
