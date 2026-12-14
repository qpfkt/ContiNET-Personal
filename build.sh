#!/bin/sh
# Rebuild setup.sh and paste-into-server.txt from src/. Run this after changing anything in src/.
set -eu
cd "$(dirname "$0")"
python3 - <<'PY'
src = open("src/setup.sh.in", encoding="utf-8").read()
py = open("src/vpn.py", encoding="utf-8").read().rstrip("\n")
assert src.count("@@VPN_PY@@") == 1 and "VPN_PY_EOF" not in py and "\t" not in src + py
out = src.replace("@@VPN_PY@@", py)
open("setup.sh", "w", encoding="utf-8").write(out)
paste = "cat > /root/setup.sh <<'VPN_SETUP_EOF'\n" + out + "VPN_SETUP_EOF\nsh /root/setup.sh\n"
assert paste.count("\nVPN_SETUP_EOF\n") == 1
open("paste-into-server.txt", "w", encoding="utf-8").write(paste)
PY
chmod 755 setup.sh
echo "Built setup.sh and paste-into-server.txt"
