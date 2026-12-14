#!/bin/sh
# ContiNET Personal setup.sh: turn a server into a VPN with subscription links and a web panel.
# By ContiNET: https://github.com/qpfkt/ContiNET-Personal (Apache License 2.0: keep the credit in NOTICE).
#   sing-box serves VLESS-Reality (TCP) and Hysteria2 (UDP): one node for the server itself,
#   plus one per SOCKS5 proxy country. Caddy serves the links and the panel over HTTPS.
#   Installs the "vpn" command for later changes.
# Run as root:  sh setup.sh      Safe to run again: keys, links and countries are kept.
# For Debian and Ubuntu.

# ---- Settings. Blank means automatic. ------------------------------------------------------
SERVER_NAME=""          # this server's name in your app (blank: the country it's in, e.g. Japan)
PANEL="yes"             # web panel for adding countries and links: yes or no
PANEL_PASSWORD=""       # blank: setup makes one up and shows it (see it again with: vpn panel)
# SOCKS5 proxies to add, one per line: host:port:user:pass  or  user:pass@host:port
# Each is named after the country it exits in: USA, or USA-1 and USA-2 for two in the same country.
# To pick a name instead, write Name=proxy. Blank: setup asks you.
# Don't share or commit a copy of this file with real proxies in it.
PROXIES='
'
PROXY_LIMIT=""          # most connections each proxy allows at once (its "threads"), e.g. 100; blank: no limit
# NordVPN SOCKS5 proxies: your service credentials (Nord Account > NordVPN > Set up NordVPN manually) and the
# places to add, from: nl se us amsterdam stockholm atlanta chicago dallas los-angeles new-york phoenix
NORD_USER=""
NORD_PASS=""
NORD_PLACES=""          # e.g. "amsterdam, stockholm, los-angeles"
REALITY_SNI="www.microsoft.com"   # the site the normal (VLESS) link looks like
HY2="yes"               # also make Hysteria2 (UDP) links: yes or no
HY2_SNI="bing.com"
VLESS_PORT=443          # TCP
HY2_PORT=443            # UDP
SUB_PORT=8443           # TCP: subscription links and panel (HTTPS)
SUB_HTTP_PORT=80        # TCP: needed for the free HTTPS certificate; keep it 80
PANEL_PORT=8099         # local only, behind Caddy; change it only if something else uses it
API_PORT=8098           # local only: how the guard sees and closes connections; change it only if it's taken
PROBE_PORT=8097         # local only: how health checks reach WireGuard countries; change it only if it's taken
SUB_DOMAIN=""           # blank: <ip>.sslip.io
PUBLIC_IP=""            # blank: detected
BBR="yes"               # faster TCP: yes or no
# --------------------------------------------------------------------------------------------

# Started with sh? Carry on in bash.
if [ -z "${BASH_VERSION:-}" ]; then
  [ -f "$0" ] || { echo "Save this script to a file first, then run: sh setup.sh"; exit 1; }
  exec bash "$0" "$@"
fi
set -euo pipefail

say() { printf '\n== %s ==\n' "$*"; }
die() { printf '\nStopped: %s\n' "$*" >&2; exit 1; }
VPN=/usr/local/bin/vpn

[ "$(id -u)" -eq 0 ] || die "Run as root first: sudo -i"
command -v apt-get >/dev/null 2>&1 && [ -d /run/systemd/system ] || die "This script is for Debian and Ubuntu."
for v in PANEL HY2 BBR; do
  case "${!v}" in yes|no) ;; *) die "$v must be yes or no." ;; esac
done
for v in VLESS_PORT HY2_PORT SUB_PORT SUB_HTTP_PORT PANEL_PORT API_PORT PROBE_PORT; do
  [[ "${!v}" =~ ^[0-9]+$ ]] && [ "${!v}" -ge 1 ] && [ "${!v}" -le 65535 ] || die "$v must be a port number (1-65535)."
  printf -v "$v" '%d' "$((10#${!v}))"
done
[ "$(printf '%s\n' "$VLESS_PORT" "$SUB_PORT" "$SUB_HTTP_PORT" "$PANEL_PORT" "$API_PORT" "$PROBE_PORT" | sort -u | wc -l)" -eq 6 ] ||
  die "VLESS_PORT, SUB_PORT, SUB_HTTP_PORT, PANEL_PORT, API_PORT and PROBE_PORT must all be different."
[ -z "$PROXY_LIMIT" ] || [[ "$PROXY_LIMIT" =~ ^[0-9]+$ ]] || die "PROXY_LIMIT must be a number, like 100, or blank."
case "$(uname -m)" in x86_64|amd64|aarch64|arm64|armv7l|armv6l|ppc64le|riscv64|s390x) ;;
  *) die "This CPU type ($(uname -m)) isn't supported." ;; esac

say "Setting up ContiNET Personal: installing what's needed"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null || die "apt-get update failed. Check the server's internet connection."
apt-get install -y -qq curl openssl tar ca-certificates python3 qrencode iproute2 >/dev/null ||
  die "Couldn't install curl, openssl, tar, ca-certificates, python3, qrencode and iproute2."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' 2>/dev/null || die "This needs Python 3.6 or newer."

say "Installing the vpn command"
mkdir -p /usr/local/bin
cat > "$VPN.new" <<'VPN_PY_EOF'
#!/usr/bin/env python3
# ContiNET Personal: the vpn command and web panel for this VPN server.
# By ContiNET: https://github.com/qpfkt/ContiNET-Personal (Apache License 2.0: keep the credit in NOTICE).
# sing-box serves VLESS-Reality (TCP) and Hysteria2 (UDP). Caddy serves the subscription links
# and the panel over HTTPS. Installed by setup.sh; everything it knows lives in /etc/vpn.
import base64
import collections
import contextlib
import datetime
import fcntl
import getpass
import grp
import hashlib
import hmac
import http.server
import io
import json
import math
import os
import pwd
import re
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

VERSION = "1.3.0"  # ContiNET Personal
D = "/etc/vpn"
S_PATH, N_PATH, SUBS_PATH = D + "/server.json", D + "/nodes.json", D + "/subs.json"
SB_CONF, CERT, KEY, LOCK = D + "/sing-box.json", D + "/cert.pem", D + "/key.pem", D + "/.lock"
FIRST_PW, USAGE_PATH = D + "/.panel-first-password", D + "/usage.json"
GUARD_STATUS = "/run/vpn-guard/status.json"  # live numbers from the guard, for the panel
WEB = "/var/www/vpn-sub"
CADDYFILE = "/etc/vpn-web/Caddyfile"
BIN = "/usr/local/bin"
SB, CADDY = BIN + "/sing-box", BIN + "/caddy"
USER, WEB_USER = "vpn", "vpn-web"
SVC_SB, SVC_CADDY, SVC_PANEL, SVC_GUARD = "vpn-sing-box", "vpn-caddy", "vpn-panel", "vpn-guard"
NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 -]{0,22}[A-Za-z0-9])?$")
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
BAD_PROXY = "That doesn't look like host:port:user:pass or user:pass@host:port."
GIB = 1024 ** 3
# The guard: near a country's thread limit (FREE_AT) it closes the connections idle longest, down to
# FREE_TO. Only connections idle IDLE_MIN seconds go (IDLE_MIN_FULL once at the limit). A device keeps
# its place on a link while it's in use; after SEAT_IDLE quiet seconds a new device can take it.
FREE_AT, FREE_TO, IDLE_MIN, IDLE_MIN_FULL, SEAT_IDLE, FLUSH_EVERY = 0.8, 0.7, 20, 5, 10, 15
RULE_USER = re.compile(r"auth_user=\[?([^\s\]]+)")
# The health watch checks each country every HEALTH_EVERY seconds, and every HEALTH_RETRY seconds once a
# check fails. PROBE_URL is what it opens through each country; DISGUISE is its name for the site the
# VLESS link looks like (a name no country can have).
HEALTH_EVERY, HEALTH_RETRY, DISGUISE = 300, 60, "@disguise"
PROBE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
TELEGRAM_API = "https://api.telegram.org"
TG_TOKEN_RE = re.compile(r"^[0-9]{5,15}:[A-Za-z0-9_-]{30,60}$")
# What a backup holds: everything in /etc/vpn except the sing-box config, which is rebuilt from it.
BACKUP_FILES = ("server.json", "nodes.json", "subs.json", "usage.json", "cert.pem", "key.pem")
NOTICE_UUID = "00000000-0000-0000-0000-000000000000"
# WireGuard countries. Keys are 32 bytes in base64. Health checks and tests reach a WireGuard country
# through a SOCKS5 entrance on 127.0.0.1:probe_port that only this server can use.
WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")
NORD_API = "https://api.nordvpn.com"
# Speed tests download from two sources that answer from near wherever a country exits: Cloudflare's speed
# test (a couple of 10 MB pieces, then it limits that IP for a while) and Netflix's fast.com (25 MB pieces from
# the nearest Netflix cache). The better result counts. Upload goes to Cloudflare. A few seconds each way.
SPEED_DOWN, SPEED_UP = "https://speed.cloudflare.com/__down?bytes=10000000", "https://speed.cloudflare.com/__up"
FAST_API = "https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=3"
SPEED_SECS, SPEED_CAP, PIECE = 6, 50 * 1000 * 1000, 10 * 1000 * 1000
NORD_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,200}$")
# NordVPN's SOCKS5 proxies (port 1080). Nord keeps each of these names pointed at a working server.
NORD_SOCKS = [dict(zip(("id", "host", "cc", "city"), x)) for x in (
    ("nl", "nl.socks.nordhold.net", "NL", ""),
    ("amsterdam", "amsterdam.nl.socks.nordhold.net", "NL", "Amsterdam"),
    ("se", "se.socks.nordhold.net", "SE", ""),
    ("stockholm", "stockholm.se.socks.nordhold.net", "SE", "Stockholm"),
    ("us", "us.socks.nordhold.net", "US", ""),
    ("atlanta", "atlanta.us.socks.nordhold.net", "US", "Atlanta"),
    ("chicago", "chicago.us.socks.nordhold.net", "US", "Chicago"),
    ("dallas", "dallas.us.socks.nordhold.net", "US", "Dallas"),
    ("los-angeles", "los-angeles.us.socks.nordhold.net", "US", "Los Angeles"),
    ("new-york", "new-york.us.socks.nordhold.net", "US", "New York"),
    ("phoenix", "phoenix.us.socks.nordhold.net", "US", "Phoenix"))]
NORD_BY_HOST = {x["host"]: x for x in NORD_SOCKS}


class Fail(Exception):
    """A problem to show the person as-is."""


# ---------------------------------------------------------------- small helpers

def run(cmd, inp=None, timeout=60):
    try:
        p = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "", "%s is not installed" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    return p.returncode, p.stdout, p.stderr


def ids(user, group=None):
    return pwd.getpwnam(user).pw_uid, grp.getgrnam(group or user).gr_gid


def load(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        if default is None:
            raise Fail("Not set up yet. Run setup.sh first.")
        return default


def write_file(path, text, mode=0o600, owner=(USER, USER)):
    """Replace a file in one step, so readers never see half of it."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, mode)
        if os.geteuid() == 0 and owner:
            os.chown(tmp, *ids(*owner))
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save_json(path, data):
    write_file(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


class FileSnapshot:
    """A transaction covers the settings, generated config and published links."""
    def __init__(self, extra):
        self.recover = None
        paths = {S_PATH, N_PATH, SUBS_PATH, USAGE_PATH, SB_CONF, *extra}
        self.files = {}
        for path in paths | self.links():
            try:
                with open(path, encoding="utf-8") as f:
                    info = os.fstat(f.fileno())
                    self.files[path] = (f.read(), info.st_mode & 0o777, info.st_uid, info.st_gid)
            except FileNotFoundError:
                self.files[path] = None
        self.had_config = self.files[SB_CONF] is not None

    @staticmethod
    def links():
        return {os.path.join(WEB, name) for name in os.listdir(WEB) if TOKEN_RE.fullmatch(name)}

    def restore(self):
        for path in self.files.keys() | self.links():
            old = self.files.get(path)
            if old is None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
            else:
                text, mode, uid, gid = old
                write_file(path, text, mode, None)
                if os.geteuid() == 0:
                    os.chown(path, uid, gid)
        if self.recover:
            self.recover()


@contextlib.contextmanager
def rollback_files(*extra):
    snapshot = FileSnapshot(extra)
    try:
        yield snapshot
    except BaseException as original:
        try:
            snapshot.restore()
        except Exception as recovery:
            raise Fail("Update failed (%s). Automatic recovery also failed (%s). Check vpn status."
                       % (original, recovery)) from original
        raise


class Locked:
    """One change at a time, whether it comes from the panel or the vpn command."""

    def __enter__(self):
        self.fd = os.open(LOCK, os.O_RDONLY | os.O_CREAT, 0o644)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def flag(cc):
    cc = cc or ""
    if not re.fullmatch(r"[A-Z]{2}", cc):
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc)


def hostport(host, port):
    return "[%s]:%s" % (host, port) if ":" in host else "%s:%s" % (host, port)


def clean_name(text):
    text = re.sub(r"\s+", " ", re.sub(r"[^A-Za-z0-9 -]", "", text or ""))
    return text.strip(" -")[:24].strip(" -")


# What countries are called in the app, by the code ipinfo.io gives for where an IP is.
COUNTRIES = dict(x.split(" ", 1) for x in (
    "AD Andorra|AE UAE|AF Afghanistan|AG Antigua|AI Anguilla|AL Albania|AM Armenia|AO Angola|AQ Antarctica|"
    "AR Argentina|AS American Samoa|AT Austria|AU Australia|AW Aruba|AX Aland Islands|AZ Azerbaijan|BA Bosnia|"
    "BB Barbados|BD Bangladesh|BE Belgium|BF Burkina Faso|BG Bulgaria|BH Bahrain|BI Burundi|BJ Benin|"
    "BL Saint Barthelemy|BM Bermuda|BN Brunei|BO Bolivia|BQ Bonaire|BR Brazil|BS Bahamas|BT Bhutan|"
    "BV Bouvet Island|BW Botswana|BY Belarus|BZ Belize|CA Canada|CC Cocos Islands|CD DR Congo|"
    "CF Central Africa|CG Congo|CH Switzerland|CI Ivory Coast|CK Cook Islands|CL Chile|CM Cameroon|CN China|"
    "CO Colombia|CR Costa Rica|CU Cuba|CV Cape Verde|CW Curacao|CX Christmas Island|CY Cyprus|CZ Czechia|"
    "DE Germany|DJ Djibouti|DK Denmark|DM Dominica|DO Dominican Republic|DZ Algeria|EC Ecuador|EE Estonia|"
    "EG Egypt|EH Western Sahara|ER Eritrea|ES Spain|ET Ethiopia|FI Finland|FJ Fiji|FK Falkland Islands|"
    "FM Micronesia|FO Faroe Islands|FR France|GA Gabon|GB UK|GD Grenada|GE Georgia|GF French Guiana|"
    "GG Guernsey|GH Ghana|GI Gibraltar|GL Greenland|GM Gambia|GN Guinea|GP Guadeloupe|GQ Equatorial Guinea|"
    "GR Greece|GS South Georgia|GT Guatemala|GU Guam|GW Guinea-Bissau|GY Guyana|HK Hong Kong|HM Heard Island|"
    "HN Honduras|HR Croatia|HT Haiti|HU Hungary|ID Indonesia|IE Ireland|IL Israel|IM Isle of Man|IN India|"
    "IO Chagos Islands|IQ Iraq|IR Iran|IS Iceland|IT Italy|JE Jersey|JM Jamaica|JO Jordan|JP Japan|KE Kenya|"
    "KG Kyrgyzstan|KH Cambodia|KI Kiribati|KM Comoros|KN Saint Kitts|KP North Korea|KR South Korea|KW Kuwait|"
    "KY Cayman Islands|KZ Kazakhstan|LA Laos|LB Lebanon|LC Saint Lucia|LI Liechtenstein|LK Sri Lanka|"
    "LR Liberia|LS Lesotho|LT Lithuania|LU Luxembourg|LV Latvia|LY Libya|MA Morocco|MC Monaco|MD Moldova|"
    "ME Montenegro|MF Saint Martin|MG Madagascar|MH Marshall Islands|MK North Macedonia|ML Mali|MM Myanmar|"
    "MN Mongolia|MO Macao|MP Northern Marianas|MQ Martinique|MR Mauritania|MS Montserrat|MT Malta|"
    "MU Mauritius|MV Maldives|MW Malawi|MX Mexico|MY Malaysia|MZ Mozambique|NA Namibia|NC New Caledonia|"
    "NE Niger|NF Norfolk Island|NG Nigeria|NI Nicaragua|NL Netherlands|NO Norway|NP Nepal|NR Nauru|NU Niue|"
    "NZ New Zealand|OM Oman|PA Panama|PE Peru|PF French Polynesia|PG Papua New Guinea|PH Philippines|"
    "PK Pakistan|PL Poland|PM Saint Pierre|PN Pitcairn|PR Puerto Rico|PS Palestine|PT Portugal|PW Palau|"
    "PY Paraguay|QA Qatar|RE Reunion|RO Romania|RS Serbia|RU Russia|RW Rwanda|SA Saudi Arabia|"
    "SB Solomon Islands|SC Seychelles|SD Sudan|SE Sweden|SG Singapore|SH Saint Helena|SI Slovenia|"
    "SJ Svalbard|SK Slovakia|SL Sierra Leone|SM San Marino|SN Senegal|SO Somalia|SR Suriname|SS South Sudan|"
    "ST Sao Tome|SV El Salvador|SX Sint Maarten|SY Syria|SZ Eswatini|TC Turks and Caicos|TD Chad|"
    "TF French Southern|TG Togo|TH Thailand|TJ Tajikistan|TK Tokelau|TL Timor-Leste|TM Turkmenistan|"
    "TN Tunisia|TO Tonga|TR Turkey|TT Trinidad and Tobago|TV Tuvalu|TW Taiwan|TZ Tanzania|UA Ukraine|"
    "UG Uganda|UM US Minor Islands|US USA|UY Uruguay|UZ Uzbekistan|VA Vatican|VC Saint Vincent|VE Venezuela|"
    "VG Virgin Islands UK|VI US Virgin Islands|VN Vietnam|VU Vanuatu|WF Wallis and Futuna|WS Samoa|XK Kosovo|"
    "YE Yemen|YT Mayotte|ZA South Africa|ZM Zambia|ZW Zimbabwe").split("|"))


def country_name(cc):
    cc = (cc or "").upper()
    return COUNTRIES.get(cc) or (cc if re.fullmatch(r"[A-Z]{2}", cc) else "")


def parse_proxy(text):
    """host:port:user:pass or user:pass@host:port (an optional socks5:// in front is fine)."""
    s = (text or "").strip()
    for pre in ("socks5h://", "socks5://", "socks://"):
        if s.lower().startswith(pre):
            s = s[len(pre):]
            break
    if "@" in s:
        cred, addr = s.rsplit("@", 1)
        user, _, pw = cred.partition(":")
        if addr.startswith("["):
            host, _, port = addr[1:].partition("]:")
        else:
            host, _, port = addr.rpartition(":")
    else:
        parts = s.split(":", 3)
        if len(parts) < 4:
            raise Fail(BAD_PROXY)
        host, port, user, pw = parts
    if not host or not port.isdigit() or not 1 <= int(port) <= 65535 or not user or not pw:
        raise Fail(BAD_PROXY)
    return {"host": host, "port": int(port), "user": user, "pass": pw}


def curl_quote(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def curl_proxy(node):
    """curl options to go out through a country (none for the server's own connection). A login goes in
    on stdin (curl_login), so it never shows up in the process list."""
    if node.get("direct"):
        return []
    return ["--socks5-hostname", hostport(node["host"], node["port"])] + (["-K", "-"] if node.get("user") else [])


def curl_login(node):
    if node.get("direct") or not node.get("user"):
        return None
    return 'proxy-user = "%s"\n' % curl_quote(node["user"] + ":" + node["pass"])


def via(s, node):
    """What curl connects through to reach the internet the way a country does: the country itself for the
    server's own connection or a SOCKS5 proxy; for a WireGuard country, sing-box's local test entrance,
    which leads into that country's tunnel."""
    if node.get("wg"):
        return {"host": "127.0.0.1", "port": int(s.get("probe_port", 8097)), "user": "probe/" + node["name"],
                "pass": s.get("probe_secret", "")}
    return node


def exit_info(node, timeout=15):
    """Where traffic through this node comes out: {'ip', 'country', 'org', ...} or None."""
    cmd = ["curl", "-s", "--max-time", str(timeout)] + curl_proxy(node)
    rc, out, _ = run(cmd + ["https://ipinfo.io/json"], curl_login(node), timeout + 5)
    try:
        info = json.loads(out)
    except ValueError:
        return None
    return info if isinstance(info, dict) and info.get("ip") else None


def socks_login_ok(host, port, user, pw, timeout=10):
    """True if a SOCKS5 proxy accepts this login, False if it refuses it, None if it can't be reached."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as c:
            c.sendall(b"\x05\x01\x02")
            if c.recv(2) != b"\x05\x02":
                return None
            u, w = user.encode(), pw.encode()
            c.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(w)]) + w)
            return c.recv(2)[1:2] == b"\x00"
    except (OSError, ValueError, IndexError):
        return None


def nord_label(place):
    country = country_name(place["cc"])
    return place["city"] or "%s, any server" % country


def fmt_exit(info):
    if not info:
        return ""
    return " ".join(x for x in (info.get("ip"), info.get("country"), info.get("org")) if x)


CURL_PROBLEMS = {5: "its proxy's address doesn't resolve", 6: "no DNS", 7: "no connection", 28: "no answer in time",
                 35: "the secure connection failed", 97: "its proxy refused (login or proxy down)"}


def probe(node, timeout=12):
    """Open a small page through a country, the way an app would: (worked, milliseconds, problem)."""
    cmd = ["curl", "-sS", "--max-time", str(timeout), "-o", "/dev/null", "-w", "%{http_code} %{time_total}"]
    rc, out, _ = run(cmd + curl_proxy(node) + [PROBE_URL], curl_login(node), timeout + 5)
    code, _, secs = out.strip().partition(" ")
    if rc == 0 and code[:1] in ("2", "3"):
        return True, int(float(secs or 0) * 1000), ""
    if rc == 0:
        return False, None, "the test page answered %s" % code
    return False, None, CURL_PROBLEMS.get(rc, "it didn't work (curl error %d)" % rc)


def check_tls(host, timeout=10):
    """Can this server open TLS 1.3 to the site the VLESS link looks like? Reality needs it to."""
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    start = time.time()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                return True, int((time.time() - start) * 1000), ""
    except ssl.SSLError:
        return False, None, "it didn't offer TLS 1.3"
    except socket.timeout:
        return False, None, "no answer in time"
    except OSError:
        return False, None, "no connection"


def telegram(token, method, data=None, timeout=15):
    """Call the Telegram Bot API. Errors never repeat the token (it's in the address)."""
    req = urllib.request.Request("%s/bot%s/%s" % (TELEGRAM_API, token, method),
                                 data=urllib.parse.urlencode(data).encode() if data else None)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            out = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            out = json.loads(e.read().decode("utf-8"))
        except ValueError:
            out = {"description": "error %d" % e.code}
    except (OSError, ValueError):
        raise Fail("Couldn't reach Telegram. Try again in a minute.")
    if not out.get("ok"):
        raise Fail("Telegram said: %s" % str(out.get("description") or "no")[:200])
    return out.get("result")


def make_backup():
    """A .tgz of /etc/vpn: keys, countries, links, settings and data used. vpn restore rebuilds the rest."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        about = {"made_by": "ContiNET Personal %s" % VERSION, "made": time.strftime("%Y-%m-%d %H:%M:%S %z")}
        for name in ("backup.json",) + BACKUP_FILES:
            if name == "backup.json":
                data = (json.dumps(about, indent=2) + "\n").encode()
            else:
                try:
                    with open(os.path.join(D, name), "rb") as f:
                        data = f.read()
                except FileNotFoundError:
                    continue
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), int(time.time()), 0o600
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def speed_test(node):
    """How fast this server reaches the internet through a country: (download bit/s, upload bit/s, problem,
    download source). Each source gets about SPEED_SECS seconds and at most SPEED_CAP bytes."""
    def measure(extra, urls, pieces, want):
        """Fetch (or send) pieces in turn; bit/s over the time data actually moved, or (0, problem)."""
        moved = spent = 0.0
        end = time.time() + SPEED_SECS
        for i in range(pieces):
            if time.time() >= end or moved >= SPEED_CAP:
                break
            left = max(2, int(end - time.time()) + 1)
            rc, out, _ = run(["curl", "-sS", "--max-time", str(left), "-o", "/dev/null", "-w",
                              "%{http_code} %{size_download} %{size_upload} %{time_pretransfer} %{time_total}"]
                             + curl_proxy(node) + extra + [urls[i % len(urls)]], curl_login(node), left + 10)
            parts = out.split()
            cut = rc == 28 and len(parts) == 5 and float(parts[1]) + float(parts[2]) > 0  # time ran out part way
            if rc not in (0, 28) or len(parts) != 5 or not (parts[0].startswith("2") or cut):
                if moved:
                    break
                return 0, (CURL_PROBLEMS.get(rc, "it didn't work (curl error %d)" % rc) if rc and rc != 28 else
                           "the speed test server answered %s" % (parts[0] if parts else "nothing"))
            size, secs = float(parts[1]) + float(parts[2]), float(parts[4]) - float(parts[3])
            if rc == 0 and size < want / 10:  # a short answer: the server is limiting this IP right now
                break
            if size > 0 and secs > 0:
                moved, spent = moved + size, spent + secs
            if rc == 28:
                break
        if moved < 100000 or not spent:
            return 0, "the speed test server is limiting this exit right now"
        return int(moved * 8 / spent), ""

    results = []
    down, problem = measure([], [SPEED_DOWN], 2, PIECE)
    results.append((down, problem, "Cloudflare"))
    rc, out, _ = run(["curl", "-s", "--max-time", "10"] + curl_proxy(node) + [FAST_API], curl_login(node), 15)
    try:
        urls = [t["url"].replace("/speedtest?", "/speedtest/range/0-26214400?", 1) for t in json.loads(out)["targets"]]
    except (ValueError, KeyError, TypeError):
        urls = []
    if urls:
        fast, problem = measure([], urls, 2, 26214400)
        results.append((fast, problem, "fast.com"))
    down, problem, source = max(results, key=lambda r: r[0])
    if not down:
        return 0, 0, problem, ""
    fd, piece = tempfile.mkstemp(dir=D, prefix=".speed.")
    try:
        os.ftruncate(fd, PIECE)  # 10 MB of zeros, without writing them
        os.close(fd)
        # No "Expect: 100-continue" wait: Cloudflare is slow to answer it.
        up, problem = measure(["-X", "POST", "-H", "Content-Type: application/octet-stream", "-H", "Expect:", "-T", piece],
                              [SPEED_UP], 5, 0)
    finally:
        os.unlink(piece)
    return down, up, problem, source


def fmt_speed(bits):
    return "%.1f Mbit/s" % (bits / 1e6) if bits < 1e9 else "%.2f Gbit/s" % (bits / 1e9)


def run_speed(s, node):
    """Speed-test one country and keep the answer in speed.json. One test at a time on this server."""
    fd = os.open(os.path.join(D, ".speed.lock"), os.O_RDONLY | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Fail("A speed test is already running. Try again in a minute.")
        down, up, problem, source = speed_test(via(s, node))
        path = os.path.join(D, "speed.json")
        results = load(path, {})
        results[node["name"]] = {"down": down, "up": up, "time": int(time.time()), "problem": problem, "source": source}
        save_json(path, results)
    finally:
        os.close(fd)
    if problem:
        return "The speed test through %s didn't work: %s." % (node["name"], problem)
    return "%s: down %s (from %s), up %s, measured from this server through %s." % (
        node["name"], fmt_speed(down), source, fmt_speed(up), node["name"])


def parse_wg(text):
    """A WireGuard config, like the .conf file a VPN provider gives for routers, as this server keeps it.
    Only the first [Peer] counts, and all traffic goes through it whatever its AllowedIPs say."""
    sec, peers, label, notes = None, 0, "", []
    conf = {"interface": {}, "peer": {}}
    for raw in str(text or "").replace("\r", "").split("\n"):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
            peers += sec == "peer"
            continue
        if line.startswith(("#", ";")):
            note = line.lstrip("#; ").strip()
            notes.append(note)
            if sec == "peer" and peers == 1 and not label:
                label = note[:60]
            continue
        if sec not in conf or (sec == "peer" and peers > 1) or "=" not in line:
            continue
        k, _, v = line.partition("=")
        conf[sec][k.strip().lower()] = v.split("#", 1)[0].strip()
    i, p = conf["interface"], conf["peer"]
    if not i or not p:
        raise Fail("That isn't a WireGuard config: it needs an [Interface] and a [Peer] part.")
    for what, key in (("PrivateKey under [Interface]", i.get("privatekey", "")), ("PublicKey under [Peer]", p.get("publickey", ""))):
        if not WG_KEY_RE.match(key):
            raise Fail("The %s is missing or isn't a WireGuard key." % what)
    psk = p.get("presharedkey", "")
    if psk and not WG_KEY_RE.match(psk):
        raise Fail("The PresharedKey isn't a WireGuard key.")
    addresses = []
    for a in (x.strip() for x in i.get("address", "").split(",") if x.strip()):
        ip, _, bits = a.partition("/")
        try:
            socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
        except OSError:
            raise Fail("The Address %s isn't an IP address." % a)
        addresses.append("%s/%s" % (ip, bits or ("128" if ":" in ip else "32")))
    if not addresses:
        raise Fail("The config has no Address under [Interface].")
    endpoint = p.get("endpoint", "")
    if endpoint.startswith("["):
        host, _, port = endpoint[1:].partition("]:")
    else:
        host, _, port = endpoint.rpartition(":")
    if not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise Fail("The Endpoint under [Peer] should look like 203.0.113.5:51820.")
    dns = ""
    for d in (x.strip() for x in i.get("dns", "").split(",") if x.strip()):
        try:
            socket.inet_pton(socket.AF_INET6 if ":" in d else socket.AF_INET, d)
        except OSError:
            continue  # a search domain, not a server
        dns = dns or d
    mtu = i.get("mtu", "")
    keep = p.get("persistentkeepalive", "")
    joined = " ".join(notes).lower()
    provider = ("Proton VPN" if "netshield" in joined or "bouncing" in joined or dns == "10.2.0.1" else
                "NordVPN" if dns.startswith("103.86.96.") or dns.startswith("103.86.99.") else "")
    return {"private_key": i["privatekey"], "address": addresses, "dns": dns,
            "mtu": int(mtu) if mtu.isdigit() and 1280 <= int(mtu) <= 9000 else 0,
            "peer": {"host": host, "port": int(port), "public_key": p["publickey"], "psk": psk,
                     "keepalive": int(keep) if keep.isdigit() and 0 < int(keep) < 3600 else 25},
            "label": label, "provider": provider}


def wg_endpoint(tag, wg):
    """A WireGuard country as a sing-box endpoint: all traffic sent to it goes through the tunnel."""
    peer = {"address": wg["peer"]["host"], "port": wg["peer"]["port"], "public_key": wg["peer"]["public_key"],
            "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keepalive_interval": wg["peer"].get("keepalive") or 25}
    if wg["peer"].get("psk"):
        peer["pre_shared_key"] = wg["peer"]["psk"]
    ep = {"type": "wireguard", "tag": tag, "address": wg["address"], "private_key": wg["private_key"], "peers": [peer]}
    if wg.get("mtu"):
        ep["mtu"] = wg["mtu"]
    return ep


def wg_resolve(users, dns_tag, wg):
    """Names are looked up through the tunnel, with the VPN's own DNS, so sites answer for that country."""
    rule = {"auth_user": users, "action": "resolve", "server": dns_tag}
    if not any(":" in a for a in wg["address"]):
        rule["strategy"] = "ipv4_only"  # the tunnel has no IPv6 address
    return rule


def wg_trial(wg, timeout=15):
    """Bring a WireGuard config up in a throwaway sing-box for a moment and see where it comes out:
    (ipinfo answer, None) or (None, the problem)."""
    probe_sock = socket.socket()
    probe_sock.bind(("127.0.0.1", 0))
    port = probe_sock.getsockname()[1]
    probe_sock.close()
    conf = {"log": {"level": "error"},
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
            "endpoints": [wg_endpoint("out-trial", wg)], "outbounds": [{"type": "direct", "tag": "direct"}],
            "dns": {"servers": [{"type": "local", "tag": "local"},
                                {"type": "udp", "tag": "dns-trial", "server": wg.get("dns") or "1.1.1.1", "detour": "out-trial"}],
                    "final": "local"},
            "route": {"rules": [{"action": "sniff"}, dict(wg_resolve([], "dns-trial", wg), inbound=["in"]),
                                {"inbound": ["in"], "outbound": "out-trial"}], "final": "direct",
                      "default_domain_resolver": "local"}}
    del conf["route"]["rules"][1]["auth_user"]
    tmp = tempfile.mkdtemp(dir=D, prefix=".wgtrial.")
    try:
        write_file(os.path.join(tmp, "c.json"), json.dumps(conf), 0o600, None)
        proc = subprocess.Popen([SB, "run", "-c", os.path.join(tmp, "c.json"), "-D", tmp],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, universal_newlines=True)
        try:
            for _ in range(50):
                if proc.poll() is not None:
                    err = re.sub(r"\x1b\[[0-9;]*m", "", proc.stderr.read() or "").strip().splitlines()
                    return None, "sing-box didn't accept it: %s" % (err[-1][:200] if err else "no reason given")
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                    break
                except OSError:
                    time.sleep(0.1)
            info = exit_info({"host": "127.0.0.1", "port": port}, timeout)
            return (info, None) if info else (None, "nothing came back through the tunnel")
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def nord_api(path, token=None, timeout=20):
    """NordVPN's API: its server list is public; the WireGuard key needs the person's access token."""
    req = urllib.request.Request(NORD_API + path, headers={"User-Agent": "ContiNET-Personal"})
    if token:
        req.add_header("Authorization", "Basic " + base64.b64encode(("token:" + token).encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if token and e.code in (401, 403):
            raise Fail("NordVPN refused that access token. Make a new one in your Nord Account (NordVPN, Set up "
                       "NordVPN manually, Access token) and paste it again.")
        raise Fail("NordVPN's server list answered with error %d. Try again in a minute." % e.code)
    except (OSError, ValueError):
        raise Fail("Couldn't reach NordVPN. Try again in a minute.")


def wg_ready(wg):
    """Try a WireGuard config before it's used: where it exits, or a Fail saying why it didn't connect."""
    info, problem = wg_trial(wg)
    if not info:
        raise Fail("That WireGuard config didn't connect (%s), so nothing changed. Check that it's complete and "
                   "that its server is up." % problem)
    return info


def nord_wg_key(token):
    """The WireGuard private key that goes with a NordVPN access token."""
    token = (token or "").strip()
    if not NORD_TOKEN_RE.match(token):
        raise Fail("That doesn't look like a NordVPN access token. Make one in your Nord Account: NordVPN, Set up "
                   "NordVPN manually, Access token.")
    creds = nord_api("/v1/users/services/credentials", token)
    key = creds.get("nordlynx_private_key", "") if isinstance(creds, dict) else ""
    if not WG_KEY_RE.match(key or ""):
        raise Fail("NordVPN accepted the token but sent no WireGuard key. Check that your plan includes NordVPN.")
    return token, key


NORD_COUNTRIES = {}  # cached for a day: {"time": ..., "list": [{"id", "code", "name"}]}


def nord_countries():
    if time.time() - NORD_COUNTRIES.get("time", 0) > 86400:
        data = nord_api("/v1/servers/countries")
        NORD_COUNTRIES.update(time=time.time(), list=sorted(
            ({"id": int(c["id"]), "code": str(c["code"]).upper(), "name": country_name(c["code"]) or str(c["name"])}
             for c in data if isinstance(c, dict) and c.get("id") and c.get("code")), key=lambda c: c["name"]))
    return NORD_COUNTRIES["list"]


def nord_wg(s, code, avoid=""):
    """A NordVPN WireGuard config for a country, on the server Nord recommends (other than avoid):
    (wg, extra node fields)."""
    nw = s.get("nord_wg") or {}
    if not nw.get("key"):
        raise Fail("Add your NordVPN access token first.")
    country = next((c for c in nord_countries() if c["code"] == str(code).upper()), None)
    if not country:
        raise Fail("NordVPN has no servers in %s. vpn wg nord list shows the countries." % code)
    servers = nord_api("/v1/servers/recommendations?filters%%5Bcountry_id%%5D=%d"
                       "&filters%%5Bservers_technologies%%5D%%5Bidentifier%%5D=wireguard_udp&limit=5" % country["id"])
    for srv in servers if isinstance(servers, list) else []:
        tech = next((t for t in srv.get("technologies") or [] if t.get("identifier") == "wireguard_udp"), {})
        key = next((m.get("value") for m in tech.get("metadata") or [] if m.get("name") == "public_key"), "")
        if srv.get("hostname") != avoid and srv.get("station") and WG_KEY_RE.match(key or ""):
            wg = {"private_key": nw["key"], "address": ["10.5.0.2/32"], "dns": "103.86.96.100", "mtu": 0,
                  "peer": {"host": srv["station"], "port": 51820, "public_key": key, "psk": "", "keepalive": 25},
                  "label": srv["hostname"], "provider": "NordVPN"}
            return wg, {"nord_wg": country["code"]}
    raise Fail("NordVPN didn't recommend a WireGuard server in %s just now. Try again in a minute." % country["name"])


def read_backup(path):
    """The files in a backup, after checking it holds only what a backup holds: ({name: bytes}, settings)."""
    try:
        t = tarfile.open(path, "r:gz")
    except (OSError, tarfile.TarError):
        raise Fail("%s isn't a ContiNET Personal backup (a .tgz from vpn backup or the panel)." % path)
    files = {}
    with t:
        for m in t.getmembers():
            if m.name == ".panel-first-password":  # Ignore the plaintext password in older archives.
                continue
            if m.name not in ("backup.json",) + BACKUP_FILES or not m.isfile() or m.size > 16 * 1024 * 1024:
                raise Fail("%s isn't a ContiNET Personal backup: it has %s in it." % (path, m.name))
            files[m.name] = t.extractfile(m).read()
    try:
        s, nodes, subs = (json.loads(files[k].decode("utf-8")) for k in ("server.json", "nodes.json", "subs.json"))
    except (KeyError, ValueError):
        raise Fail("%s is missing its settings, countries or links." % path)
    if not (isinstance(s, dict) and s.get("priv") and s.get("pub") and isinstance(nodes, list)
            and isinstance(subs, list) and any(isinstance(n, dict) and n.get("direct") for n in nodes)):
        raise Fail("%s doesn't look like a complete backup." % path)
    return files, s


def new_cred():
    return {"uuid": str(uuid.uuid4()), "hy2": secrets.token_hex(16)}


def parse_count(value, what, top):
    """None leaves a limit as it is, blank/0/off removes it, otherwise a whole number from 1 to top."""
    if value is None:
        return None
    t = str(value).strip().lower()
    if t in ("", "0", "off", "none", "no"):
        return 0
    if not t.isdigit() or not 1 <= int(t) <= top:
        raise Fail("%s is a whole number from 1 to %d (or off)." % (what, top))
    return int(t)


def parse_gb(value):
    """A monthly data amount in GB, like 50 or 0.5 (None: leave it, blank/0/off: no limit)."""
    if value is None:
        return None
    t = str(value).strip().lower().replace(" ", "")
    for unit in ("gib", "gb", "g"):
        if t.endswith(unit):
            t = t[:-len(unit)]
            break
    if t in ("", "0", "off", "none", "no"):
        return 0
    try:
        gb = float(t)
    except ValueError:
        gb = -1
    if not 0.01 <= gb <= 1000000:
        raise Fail("Data per month is a number of GB, like 50 or 0.5 (or off).")
    return round(gb, 2)


def fmt_bytes(n):
    n, units, i = float(n), ("B", "KB", "MB", "GB", "TB"), 0
    while n >= 1024 and i < len(units) - 1:
        n, i = n / 1024, i + 1
    return ("%d %s" if i == 0 else "%.1f %s") % (n, units[i])


def period_start(day, today=None):
    """The date the current monthly period began, for a reset on this day of the month (1-28)."""
    today = today or datetime.date.today()
    day = min(max(int(day or 1), 1), 28)
    if today.day >= day:
        return today.replace(day=day)
    return (today.replace(day=1) - datetime.timedelta(days=1)).replace(day=day)


def next_reset(start):
    return start.replace(year=start.year + 1, month=1) if start.month == 12 else start.replace(month=start.month + 1)


def load_usage():
    usage = load(USAGE_PATH, {})
    usage.setdefault("subs", {})
    return usage


def sub_usage(sub, usage, today=None):
    """A link's data this period ({start, up, down}); a new period starts at zero on its reset day."""
    start = period_start(sub.get("reset_day", 1), today).isoformat()
    rec = usage["subs"].setdefault(sub["id"], {})
    if rec.get("start") != start:
        rec.clear()
        rec.update(start=start, up=0, down=0)
    return rec


def over_quota(sub, usage):
    rec = sub_usage(sub, usage)
    return bool(sub.get("quota_gb")) and rec["up"] + rec["down"] >= sub["quota_gb"] * GIB


def parse_day(value):
    """A link's end date as YYYY-MM-DD (None: leave it, blank/off: no end date)."""
    if value is None:
        return None
    t = str(value).strip().lower()
    if t in ("", "0", "off", "none", "no"):
        return ""
    try:
        return datetime.datetime.strptime(t, "%Y-%m-%d").date().isoformat()
    except ValueError:
        raise Fail("An end date looks like 2027-01-31 (or off).")


def add_month(d):
    """The same day next month (the 31st becomes the last day of a shorter month)."""
    y, m = (d.year + 1, 1) if d.month == 12 else (d.year, d.month + 1)
    last = (datetime.date(y + (m == 12), m % 12 + 1, 1) - datetime.timedelta(days=1)).day
    return d.replace(year=y, month=m, day=min(d.day, last))


def ended(sub, today=None):
    """A link with an end date works through that day and stops the day after."""
    return bool(sub.get("ends")) and (today or datetime.date.today()).isoformat() > sub["ends"]


def block_reason(sub, usage):
    """Why a link's keys are out of sing-box right now: "ended", "data" (out of data) or "" (it works)."""
    return "ended" if ended(sub) else "data" if over_quota(sub, usage) else ""


def short_day(day):
    d = datetime.datetime.strptime(day, "%Y-%m-%d").date() if isinstance(day, str) else day
    return "%s %d" % (d.strftime("%b"), d.day)


# ---------------------------------------------------------------- services

def svc(action, name):
    """start, stop, restart, enable, disable or active (is it running?) for a systemd service."""
    cmd = ["systemctl", "is-active", "--quiet", name] if action == "active" else ["systemctl", action, name]
    return run(cmd)[0] == 0


def svc_logs(name):
    return run(["journalctl", "-u", name, "-n", "30", "--no-pager"])[1]


def singbox_pids():
    """sing-box processes that belong to this VPN (they run as the vpn user)."""
    try:
        uid = str(pwd.getpwnam(USER).pw_uid)
    except KeyError:
        return []
    pids = []
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            with open("/proc/%s/comm" % p) as f:
                if f.read().strip() != "sing-box":
                    continue
            with open("/proc/%s/status" % p) as f:
                for line in f:
                    if line.startswith("Uid:") and line.split()[1] == uid:
                        pids.append(int(p))
        except OSError:
            continue
    return pids


def reload_singbox(restart=False):
    pids = [] if restart else singbox_pids()
    if pids:
        # sing-box re-reads its config on SIGHUP, so the panel doesn't need root for this.
        for p in pids:
            os.kill(p, signal.SIGHUP)
        time.sleep(1.5)
        if singbox_pids():
            return "VPN updated."
    if os.geteuid() == 0:
        svc("enable", SVC_SB)
        svc("restart", SVC_SB)
        time.sleep(2)
        if svc("active", SVC_SB) and singbox_pids():
            return "VPN restarted."
        raise Fail("sing-box did not start:\n" + svc_logs(SVC_SB))
    raise Fail("The VPN service isn't running. On the server, run: vpn restart")


def sb_version():
    out = run([SB, "version"])[1].split()
    return out[2] if len(out) > 2 else "?"


# ---------------------------------------------------------------- state

def default_sub(s, nodes):
    """The first subscription. It keeps the keys an older install already handed out."""
    return {"id": "all", "name": "All countries", "token": s.get("subtok") or secrets.token_hex(16),
            "auto": True, "nodes": [n["name"] for n in nodes],
            "creds": {n["name"]: {"uuid": n.get("uuid") or str(uuid.uuid4()),
                                  "hy2": n.get("hy2") or secrets.token_hex(16)} for n in nodes}}


class State:
    def __init__(self, settings=None, nodes=None, subs=None):
        self.s = load(S_PATH) if settings is None else settings
        self.nodes = load(N_PATH) if nodes is None else nodes
        self.subs = load(SUBS_PATH, []) if subs is None else subs
        if subs is None and not os.path.exists(SUBS_PATH):
            self.subs = [default_sub(self.s, self.nodes)]

    # -- lookups
    def node(self, name):
        for n in self.nodes:
            if n["name"] == name:
                return n
        raise Fail("No country called %s." % name)

    def direct(self):
        return next((n for n in self.nodes if n.get("direct")), {})

    def sub(self, key, *, id_only=False):
        for x in self.subs:
            if key == x["id"]:
                return x
        if not id_only:
            for x in self.subs:
                if key == x["name"]:
                    return x
        raise Fail("No subscription link called %s." % key)

    def server_name(self):
        return self.s.get("name") or self.direct().get("name") or "Server"

    def label(self, n):
        f = flag(n.get("cc"))
        return "%s %s" % (f, n["name"]) if f else n["name"]

    def title(self, sub):
        """What apps call a subscription: ContiNET Personal, or ContiNET Personal plus the link's name for the others."""
        return "ContiNET Personal" if sub["id"] == "all" else "ContiNET Personal " + sub["name"]

    def sub_url(self, sub):
        return "https://%s:%s/%s" % (self.s["subdomain"], self.s.get("sub_port", 8443), sub["token"])

    def panel_url(self):
        return "https://%s:%s/%s/" % (self.s["subdomain"], self.s.get("sub_port", 8443), self.s["panel_token"])

    def check_name(self, name, old=None):
        if not NAME_RE.match(name or ""):
            raise Fail("Names can use letters, numbers, spaces and -, up to 24 characters.")
        if name != old and any(n["name"] == name for n in self.nodes):
            raise Fail("%s already exists." % name)

    # -- building blocks
    def sync_sub(self, sub, wanted):
        """Set which countries a link has (kept in country order), with fresh keys for new ones."""
        names = [n["name"] for n in self.nodes if n["name"] in wanted]
        sub["creds"] = {k: v for k, v in sub["creds"].items() if k in names}
        for k in names:
            sub["creds"].setdefault(k, new_cred())
        sub["nodes"] = names

    def rename(self, old, new):
        self.node(old)["name"] = new
        for sub in self.subs:
            sub["nodes"] = [new if x == old else x for x in sub["nodes"]]
            if old in sub["creds"]:
                sub["creds"][new] = sub["creds"].pop(old)
        if self.direct().get("name") == new:
            self.s["name"] = new

    def auto_names(self):
        """Countries with automatic names are called after where they exit: Japan, USA, and USA-1, USA-2
        (top to bottom) when several exit in the same country. Custom names stay as they are."""
        taken = {n["name"] for n in self.nodes if not n.get("auto")}
        groups = collections.OrderedDict()
        for n in self.nodes:
            if n.get("auto"):
                base = country_name(n.get("cc")) or ("Server" if n.get("direct") else "WireGuard" if n.get("wg") else "Proxy")
                groups.setdefault(base, []).append(n)
        wanted = []
        for base, group in groups.items():
            if len(group) == 1 and base not in taken:
                wanted.append((group[0], base))
                continue
            i = 0
            for n in group:
                i += 1
                while "%s-%d" % (base, i) in taken:
                    i += 1
                wanted.append((n, "%s-%d" % (base, i)))
        moves = [(n, n["name"], new) for n, new in wanted if n["name"] != new]
        for k, (n, old, new) in enumerate(moves):  # in two steps, so USA-1 and USA-2 can swap
            self.rename(old, "\x00%d" % k)
        for k, (n, old, new) in enumerate(moves):
            self.rename("\x00%d" % k, new)
        self.renamed = [(old, new) for _, old, new in moves if not old.startswith("\x00")]

    def said_renames(self):
        moved = getattr(self, "renamed", [])
        return "".join(" %s is now called %s." % (old, new) for old, new in moved)

    def config(self, usage=None):
        s = self.s
        if usage is None:
            usage = load_usage()
        users = []  # (sing-box user name, keys, country)
        for sub in sorted(self.subs, key=lambda x: x["id"]):
            if block_reason(sub, usage):  # out of data or ended: its keys stop working until that changes
                continue
            for name in sorted(sub["nodes"]):
                users.append(("%s:%s" % (sub["id"], name), sub["creds"][name], name))
        inbounds = []
        if users:
            inbounds.append({
                "type": "vless", "tag": "reality-in", "listen": "::", "listen_port": s.get("vless_port", 443),
                "users": [{"name": u, "uuid": c["uuid"], "flow": "xtls-rprx-vision"} for u, c, _ in users],
                "tls": {"enabled": True, "server_name": s["sni"],
                        "reality": {"enabled": True, "handshake": {"server": s["sni"], "server_port": 443},
                                    "private_key": s["priv"], "short_id": [s["sid"]]}}})
            if s.get("hy2", True):
                inbounds.append({
                    "type": "hysteria2", "tag": "hy2-in", "listen": "::", "listen_port": s.get("hy2_port", 443),
                    "users": [{"name": u, "password": c["hy2"]} for u, c, _ in users],
                    "tls": {"enabled": True, "alpn": ["h3"], "certificate_path": CERT, "key_path": KEY}})
        proxies = sorted((n for n in self.nodes if not n.get("direct") and not n.get("wg")), key=lambda n: n["name"])
        wgs = sorted((n for n in self.nodes if n.get("wg")), key=lambda n: n["name"])
        outbounds = [{"type": "socks", "tag": "out-" + n["name"], "server": n["host"], "server_port": n["port"],
                      "version": "5", "username": n["user"], "password": n["pass"]} for n in proxies]
        outbounds.append({"type": "direct", "tag": "direct"})
        rules = [{"action": "sniff"}, {"protocol": "quic", "action": "reject"}]
        for n in wgs:  # WireGuard countries look names up through their own tunnel
            who = [u for u, _, name in users if name == n["name"]] + ["probe/" + n["name"]]
            rules.append(wg_resolve(who, "dns-" + n["name"], n["wg"]))
        # One rule per user, so the guard can tell from a connection's rule which link it belongs to.
        for u, _, name in sorted(users, key=lambda x: (x[2], x[0])):
            rules.append({"auth_user": [u], "outbound": "direct" if self.node(name).get("direct") else "out-" + name})
        for n in wgs:
            rules.append({"auth_user": ["probe/" + n["name"]], "outbound": "out-" + n["name"]})
        if wgs:  # the health checks' way into each tunnel, for this server only
            inbounds.append({"type": "socks", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": s.get("probe_port", 8097),
                             "users": [{"username": "probe/" + n["name"], "password": s["probe_secret"]} for n in wgs]})
        conf = {"log": {"level": "warn"}, "inbounds": inbounds, "outbounds": outbounds,
                "route": {"rules": rules, "final": "direct"}}
        if wgs:
            conf["endpoints"] = [wg_endpoint("out-" + n["name"], n["wg"]) for n in wgs]
            conf["dns"] = {"servers": [{"type": "local", "tag": "local"}] +
                           [{"type": "udp", "tag": "dns-" + n["name"], "server": n["wg"].get("dns") or "1.1.1.1",
                             "detour": "out-" + n["name"]} for n in wgs], "final": "local"}
            conf["route"]["default_domain_resolver"] = "local"  # proxies' and servers' own names: as before
        if s.get("api_secret"):  # the guard reads and closes connections through this, on 127.0.0.1 only
            conf["experimental"] = {"clash_api": {"external_controller": "127.0.0.1:%d" % s.get("api_port", 8098),
                                                  "secret": s["api_secret"]}}
        return conf

    def links(self, sub, only=None):
        s = self.s
        host = "[%s]" % s["ip"] if ":" in s["ip"] else s["ip"]
        out = []
        for n in self.nodes:
            if n["name"] not in sub["nodes"] or (only and n["name"] != only):
                continue
            c, lb = sub["creds"][n["name"]], self.label(n)
            out.append("vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s"
                       "&fp=chrome&pbk=%s&sid=%s&type=tcp#%s"
                       % (c["uuid"], host, s.get("vless_port", 443), s["sni"], s["pub"], s["sid"],
                          urllib.parse.quote(lb, safe="")))
            if s.get("hy2", True):
                out.append("hysteria2://%s@%s:%s/?sni=%s&insecure=1#%s"
                           % (c["hy2"], host, s.get("hy2_port", 443), s["hy2_sni"],
                              urllib.parse.quote(lb + "-HY2", safe="")))
        return out

    def userinfo(self, sub, usage):
        """The Subscription-Userinfo header that apps like Shadowrocket show: data used, the monthly
        allowance (0: none) and an "expire" date: the link's end date if it has one, else the day its
        data resets. Only links with a data limit or an end date send it."""
        if not sub.get("quota_gb") and not sub.get("ends"):
            return ""
        rec = sub_usage(sub, usage)
        if sub.get("ends"):  # the last second of its last day
            expire = int(time.mktime(datetime.datetime.strptime(sub["ends"], "%Y-%m-%d").timetuple())) + 86399
        else:
            start = datetime.datetime.strptime(rec["start"], "%Y-%m-%d").date()
            expire = int(time.mktime(next_reset(start).timetuple()))
        return "upload=%d; download=%d; total=%d; expire=%d" % (
            rec["up"], rec["down"], int((sub.get("quota_gb") or 0) * GIB), expire)

    def notice(self, sub, reason, usage):
        """A stand-in entry at the top of a blocked link, so the app says why it stopped. It leads
        nowhere (127.0.0.1), and the link's real entries stay, ready for when it works again."""
        if reason == "ended":
            text = "\u26d4 Ended on %s" % short_day(sub["ends"])
        else:
            start = datetime.datetime.strptime(sub_usage(sub, usage)["start"], "%Y-%m-%d").date()
            text = "\u26d4 Out of data \u00b7 back %s" % short_day(next_reset(start))
        return "vless://%s@127.0.0.1:1?encryption=none&type=tcp#%s" % (NOTICE_UUID, urllib.parse.quote(text, safe=""))

    def write_subs(self, usage=None):
        usage = usage or load_usage()
        keep = set()
        for sub in self.subs:
            title, reason = self.title(sub), block_reason(sub, usage)
            lines = ([self.notice(sub, reason, usage)] if reason else []) + self.links(sub)
            # REMARKS= names the subscription in Shadowrocket; other apps read the headers below.
            text = "REMARKS=%s\n" % title + "".join(line + "\n" for line in lines)
            plain = re.fullmatch(r"[A-Za-z0-9 ._-]+", title)
            heads = [("Profile-Title", title if plain else "base64:" + base64.b64encode(title.encode()).decode()),
                     ("Content-Disposition", "attachment; filename*=UTF-8''" + urllib.parse.quote(title, safe=""))]
            info = self.userinfo(sub, usage)
            if info:
                heads.append(("Subscription-Userinfo", info))
            # Caddy serves these files as templates, so this part turns into response headers.
            head = "".join('{{.RespHeader.Set "%s" "%s"}}' % kv for kv in heads)
            write_file(os.path.join(WEB, sub["token"]), head + base64.b64encode(text.encode()).decode(), 0o640,
                       (USER, WEB_USER))
            keep.add(sub["token"])
        for f in os.listdir(WEB):  # links that were deleted or replaced
            if TOKEN_RE.match(f) and f not in keep:
                os.unlink(os.path.join(WEB, f))

    def save(self):
        save_json(S_PATH, self.s)
        save_json(N_PATH, self.nodes)
        save_json(SUBS_PATH, self.subs)
        self.write_subs()

    def checked_config(self, usage=None, cert_dir=None):
        self.auto_names()
        config = self.config(usage)
        if cert_dir:
            for inbound in config["inbounds"]:
                if inbound["type"] == "hysteria2":
                    inbound["tls"].update(certificate_path=os.path.join(cert_dir, "cert.pem"),
                                          key_path=os.path.join(cert_dir, "key.pem"))
        conf = json.dumps(config, indent=2) + "\n"
        fd, tmp = tempfile.mkstemp(dir=D, prefix=".check.", suffix=".json")
        with os.fdopen(fd, "w") as f:
            f.write(conf)
        try:
            rc, out, err = run([SB, "check", "-c", tmp])
        finally:
            os.unlink(tmp)
        if rc != 0:
            raise Fail("sing-box didn't accept the new config, so nothing changed:\n" + (err or out).strip())
        return conf

    def commit(self, restart=False, usage=None):
        """The caller holds Locked. Do not publish changes until validation succeeds."""
        conf = self.checked_config(usage)
        try:
            with open(SB_CONF, encoding="utf-8") as f:
                same = f.read() == conf
        except OSError:
            same = False
        with rollback_files() as rollback:
            if usage is not None:
                save_json(USAGE_PATH, usage)
            self.save()
            if same and not restart and singbox_pids():
                return "Saved."
            write_file(SB_CONF, conf)
            if rollback.had_config:
                rollback.recover = lambda: reload_singbox(restart)
            return reload_singbox(restart)

    # -- changes (each returns a message for the person)
    def add_node(self, name, proxy, limit=0):
        """Add a proxy country. Without a name it's named after the country it exits in."""
        name = (name or "").strip()
        if name:
            self.check_name(name)
        info = exit_info(proxy)
        node = dict(name=name or "\x00new", auto=not name, cc=(info or {}).get("country", ""), exit=fmt_exit(info),
                    **proxy)
        if limit:
            node["limit"] = limit
        self.nodes.append(node)
        for sub in self.subs:
            if sub.get("auto"):
                self.sync_sub(sub, sub["nodes"] + [node["name"]])
        self.commit()
        if info:
            return "Added %s. It exits in %s.%s" % (node["name"], country_name(info.get("country")) or "?",
                                                   self.said_renames())
        return ("Added %s, but its proxy didn't answer a test, so it has no country yet. Try Test later.%s"
                % (node["name"], self.said_renames()))

    def edit_node(self, name, new_name=None, proxy_text="", limit=None):
        """new_name: None leaves the name, "" goes back to the country's name, anything else is a custom name."""
        n, said = self.node(name), []
        limit = parse_count(limit, "A thread limit", 100000)
        if limit is not None and limit != int(n.get("limit") or 0):
            if n.get("direct"):
                raise Fail("This server's own connection has no proxy, so it has no thread limit.")
            if n.get("wg"):
                raise Fail("A WireGuard country has no thread limit.")
            if limit:
                n["limit"] = limit
            else:
                n.pop("limit", None)
            said.append("At most %d threads at once." % limit if limit else "No thread limit.")
        if new_name is not None:
            new_name = str(new_name).strip()
            if not new_name and not n.get("auto"):
                n["auto"] = True
                said.append("Named after its country again.")
            elif new_name and new_name != name:
                self.check_name(new_name, name)
                self.rename(name, new_name)
                n["auto"] = False
                said.append("Renamed to %s." % new_name)
        if proxy_text:
            if n.get("direct"):
                raise Fail("This server's own connection has no proxy.")
            if n.get("wg"):
                raise Fail("%s is a WireGuard country. Put a new config behind it under WireGuard." % name)
            n.update(parse_proxy(proxy_text))
            info = exit_info(n)
            if info:
                n["cc"], n["exit"] = info.get("country", ""), fmt_exit(info)
            said.append("New proxy saved; the links stay the same." +
                        ("" if info else " It didn't answer a test yet."))
        if not said:
            return "Nothing changed."
        self.commit()
        return " ".join(said) + self.said_renames()

    def remove_node(self, name):
        n = self.node(name)
        if n.get("direct"):
            raise Fail("This server's own connection can't be deleted. Untick it in a link instead.")
        self.nodes.remove(n)
        for sub in self.subs:
            self.sync_sub(sub, sub["nodes"])
        self.commit()
        return "Deleted %s.%s" % (name, self.said_renames())

    def reorder(self, names):
        if sorted(names) != sorted(n["name"] for n in self.nodes):
            raise Fail("The list changed meanwhile. Refresh the page and try again.")
        self.nodes.sort(key=lambda n: names.index(n["name"]))
        for sub in self.subs:
            self.sync_sub(sub, sub["nodes"])
        self.commit()
        return "Order saved. Refresh the subscription in your app to see it." + self.said_renames()

    def test_node(self, name):
        n = self.node(name)
        info = exit_info(via(self.s, n))
        if not info:
            n["exit"] = ""
            self.save()
            return "%s didn't answer. Check its proxy, or swap it with Edit." % name
        n["cc"], n["exit"] = info.get("country", ""), fmt_exit(info)
        self.commit()  # an automatic name follows the country
        return "%s exits at %s.%s" % (name, n["exit"], self.said_renames())

    def add_sub(self, name, nodes=None):
        name = (name or "").strip()
        if not 1 <= len(name) <= 40:
            raise Fail("Give the link a name of up to 40 characters.")
        if any(name in (x["name"], x["id"]) for x in self.subs):
            raise Fail("There's already a link called %s." % name)
        sid = secrets.token_hex(3)
        while sid == name or any(sid in (x["id"], x["name"]) for x in self.subs):
            sid = secrets.token_hex(3)
        sub = {"id": sid, "name": name, "token": secrets.token_hex(16), "auto": False, "nodes": [], "creds": {}}
        self.sync_sub(sub, nodes if nodes is not None else [n["name"] for n in self.nodes])
        self.subs.append(sub)
        self.commit()
        return "Created the link %s." % name

    def edit_sub(self, key, changes):
        sub = self.sub(key)
        if "name" in changes:
            name = str(changes["name"]).strip()
            if not 1 <= len(name) <= 40:
                raise Fail("Give the link a name of up to 40 characters.")
            if any(name == x["id"] or (x["name"] == name and x is not sub) for x in self.subs):
                raise Fail("There's already a link called %s." % name)
            sub["name"] = name
        if "auto" in changes:
            sub["auto"] = bool(changes["auto"])
        if "nodes" in changes:
            wanted = [str(x) for x in changes["nodes"] or []]
            for w in wanted:
                self.node(w)
            self.sync_sub(sub, wanted)
        usage = None
        ends = parse_day(changes.get("ends"))
        if ends is not None:
            if ends:
                sub["ends"] = ends
            else:
                sub.pop("ends", None)
        for key, value in (("devices", parse_count(changes.get("devices"), "Devices at once", 1000)),
                           ("quota_gb", parse_gb(changes.get("quota_gb"))),
                           ("reset_day", parse_count(changes.get("reset_day"), "The reset day", 28))):
            if value is None:
                continue
            if key == "reset_day" and (value or 1) != int(sub.get("reset_day") or 1):
                # Moving the reset day keeps what was used so far; the period just ends on the new day.
                usage = load_usage()
                if sub["id"] in usage["subs"]:
                    usage["subs"][sub["id"]]["start"] = period_start(value or 1).isoformat()
            if value and not (key == "reset_day" and value == 1):
                sub[key] = value
            else:
                sub.pop(key, None)
        self.commit(usage=usage)
        return "Saved %s." % sub["name"]

    # -- WireGuard countries. The config is tried out (wg_trial) before the lock is taken, so these get its answer.
    def wg_nodes(self):
        return [n for n in self.nodes if n.get("wg")]

    def add_wg(self, name, wg, info, extra=None):
        name = (name or "").strip()
        if name:
            self.check_name(name)
        self.s.setdefault("probe_secret", secrets.token_hex(16))
        node = dict(name=name or "\x00new", auto=not name, cc=info.get("country", ""), exit=fmt_exit(info), wg=wg,
                    **(extra or {}))
        self.nodes.append(node)
        for sub in self.subs:
            if sub.get("auto"):
                self.sync_sub(sub, sub["nodes"] + [node["name"]])
        self.commit()
        return "Added %s (WireGuard). It exits in %s.%s" % (node["name"], country_name(info.get("country")) or "?",
                                                           self.said_renames())

    def replace_wg(self, name, wg, info, extra=None):
        n = self.node(name)
        if not n.get("wg"):
            raise Fail("%s isn't a WireGuard country." % name)
        n["wg"], n["cc"], n["exit"] = wg, info.get("country", ""), fmt_exit(info)
        n.update(extra or {})
        self.commit()
        return "%s has a new WireGuard server; its links stay the same. It exits in %s.%s" % (
            name, country_name(info.get("country")) or "?", self.said_renames())

    def nord_wg_login(self, token, key):
        self.s["nord_wg"] = {"token": token, "key": key}
        self.save()
        return "NordVPN accepted the access token. Pick countries to add."

    def nord_wg_forget(self):
        self.s.pop("nord_wg", None)
        self.save()
        return "Forgot the NordVPN access token. Countries already added keep working."

    def extend_sub(self, key):
        """One more month: from the link's end date, or from today if it has none or has ended."""
        sub, today = self.sub(key), datetime.date.today()
        end = datetime.datetime.strptime(sub["ends"], "%Y-%m-%d").date() if sub.get("ends") else today
        sub["ends"] = add_month(max(end, today)).isoformat()
        self.commit()
        return "%s works until %s." % (sub["name"], short_day(sub["ends"]))

    def nord_nodes(self):
        return [n for n in self.nodes if not n.get("direct") and n.get("host") in NORD_BY_HOST]

    def nord_login(self, user, pw):
        """Save NordVPN service credentials after checking them, and use them for every Nord country."""
        user, pw = (user or "").strip(), (pw or "").strip()
        if not user or not pw or len(user) > 255 or len(pw) > 255:
            raise Fail("Paste the username and password from Service credentials in your Nord Account.")
        ok = None
        for place in NORD_SOCKS[:5:2]:  # try a few, in case one is down
            ok = socks_login_ok(place["host"], 1080, user, pw)
            if ok is not None:
                break
        if ok is False:
            raise Fail("NordVPN refused those credentials. Copy them again from Service credentials (they're not "
                       "your Nord email and password).")
        if ok is None:
            raise Fail("Couldn't reach NordVPN's proxies to check the credentials. Try again in a minute.")
        self.s["nord"] = {"user": user, "pass": pw, "active": True}
        for n in self.nord_nodes():
            n.update(user=user, **{"pass": pw})
        self.commit()
        return "NordVPN accepted the credentials. Tick the places you want."

    def nord_activate(self, on):
        nord = self.s.setdefault("nord", {})
        nord["active"] = bool(on)
        if on:
            self.save()
            return "NordVPN proxies are on." if nord.get("user") else "Now add your NordVPN service credentials."
        gone = [n["name"] for n in self.nord_nodes()]
        self.nodes = [n for n in self.nodes if n["name"] not in gone]
        for sub in self.subs:
            self.sync_sub(sub, sub["nodes"])
        self.commit()
        return "NordVPN proxies are off." + (" Removed %s." % ", ".join(gone) if gone else "") + self.said_renames()

    def nord_place(self, place_id, on):
        place = next((x for x in NORD_SOCKS if x["id"] == place_id), None)
        if not place:
            raise Fail("NordVPN has no proxy called %s. The places are: %s." % (place_id, ", ".join(x["id"] for x in NORD_SOCKS)))
        nord = self.s.get("nord") or {}
        have = next((n for n in self.nord_nodes() if n["host"] == place["host"]), None)
        if not on:
            return self.remove_node(have["name"]) if have else "%s isn't added." % nord_label(place)
        if have:
            return "%s is already added, as %s." % (nord_label(place), have["name"])
        if not nord.get("user"):
            raise Fail("Add your NordVPN service credentials first.")
        nord["active"] = True
        return self.add_node("", {"host": place["host"], "port": 1080, "user": nord["user"], "pass": nord["pass"]})

    def reset_usage(self, key):
        sub = self.sub(key)
        usage = load_usage()
        rec = sub_usage(sub, usage)
        rec.clear()
        rec.update(start=period_start(sub.get("reset_day", 1)).isoformat(), up=0, down=0,
                   generation=secrets.token_hex(8))
        self.commit(usage=usage)
        return "This month's data for %s is back to zero." % sub["name"]

    def remove_sub(self, key):
        sub = self.sub(key)
        self.subs.remove(sub)
        usage = load_usage()
        usage["subs"].pop(sub["id"], None)
        self.commit(usage=usage)
        return "Deleted the link %s. Anyone using it has lost access." % sub["name"]

    def reset_sub(self, key):
        sub = self.sub(key)
        sub["token"], sub["creds"] = secrets.token_hex(16), {}
        self.sync_sub(sub, sub["nodes"])
        self.commit()
        return "%s has a new link and new keys. The old link no longer works." % sub["name"]

    def sub_public(self, x, usage):
        rec = sub_usage(x, usage)
        start = datetime.datetime.strptime(rec["start"], "%Y-%m-%d").date()
        return {"id": x["id"], "name": x["name"], "url": self.sub_url(x), "auto": bool(x.get("auto")),
                "nodes": x["nodes"], "devices": int(x.get("devices") or 0), "quota_gb": x.get("quota_gb") or 0,
                "reset_day": int(x.get("reset_day") or 1), "ends": x.get("ends") or "",
                "blocked": block_reason(x, usage),
                "usage": {"up": rec["up"], "down": rec["down"], "used": rec["up"] + rec["down"],
                          "start": rec["start"], "reset": next_reset(start).isoformat(),
                          "over": over_quota(x, usage)}}

    def public(self):
        s = self.s
        usage = load_usage()
        speeds, now = load(os.path.join(D, "speed.json"), {}), time.time()
        return {
            "server": {"name": self.server_name(), "flag": flag(self.direct().get("cc")), "ip": s["ip"],
                       "domain": s["subdomain"], "sni": s["sni"], "vless_port": s.get("vless_port", 443),
                       "hy2": s.get("hy2", True), "hy2_port": s.get("hy2_port", 443),
                       "sub_port": s.get("sub_port", 8443), "running": bool(singbox_pids()),
                       "version": sb_version(), "continet": VERSION, "first_password": os.path.exists(FIRST_PW)},
            "nodes": [{"name": n["name"], "direct": bool(n.get("direct")), "flag": flag(n.get("cc")),
                       "auto": bool(n.get("auto")), "country": country_name(n.get("cc")),
                       "host": n.get("host", ""), "port": n.get("port", ""), "exit": n.get("exit", ""),
                       "limit": int(n.get("limit") or 0),
                       "nord": nord_label(NORD_BY_HOST[n["host"]]) if n.get("host") in NORD_BY_HOST else "",
                       "speed": dict(speeds[n["name"]], age=int(now - speeds[n["name"]]["time"])) if n["name"] in speeds else None,
                       "wg": {"endpoint": hostport(n["wg"]["peer"]["host"], n["wg"]["peer"]["port"]),
                              "provider": n["wg"].get("provider", ""), "label": n["wg"].get("label", ""),
                              "nord": n.get("nord_wg", "")} if n.get("wg") else None}
                      for n in self.nodes],
            "subs": [self.sub_public(x, usage) for x in self.subs],
            "nord": self.nord_public(), "telegram": self.tg_public(),
            "nord_wg": {"token": bool((self.s.get("nord_wg") or {}).get("key"))}}

    # -- Telegram alerts: a bot of the person's own, sending to their own chat with it
    def tg_public(self):
        tg = self.s.get("telegram") or {}
        return {"bot": tg.get("bot", ""), "to": tg.get("to", "") if tg.get("chat") else ""}

    def tg_token(self, token):
        token = (token or "").strip()
        if not TG_TOKEN_RE.match(token):
            raise Fail("That doesn't look like a bot token. BotFather gives one like 123456789:AAE-x1y2z3...")
        bot = telegram(token, "getMe") or {}
        self.s["telegram"] = {"token": token, "bot": str(bot.get("username") or "your bot")}
        self.save()
        return "Connected to @%s. Now send it any message in Telegram, then press Find me." % self.s["telegram"]["bot"]

    def tg_find(self):
        tg = self.s.get("telegram") or {}
        if not tg.get("token"):
            raise Fail("Add your bot's token first.")
        updates = telegram(tg["token"], "getUpdates", {"timeout": 0}) or []
        chats = [u["message"]["chat"] for u in updates
                 if isinstance(u, dict) and ((u.get("message") or {}).get("chat") or {}).get("type") == "private"]
        if not chats:
            raise Fail("@%s hasn't had a message yet. Send it any message in Telegram, then press Find me again." % tg["bot"])
        chat = chats[-1]
        tg["chat"], tg["to"] = chat["id"], str(chat.get("first_name") or chat.get("username") or "you")[:40]
        telegram(tg["token"], "sendMessage", {"chat_id": tg["chat"], "text": "ContiNET Personal alerts will come here."})
        self.s["telegram"] = tg
        self.save()
        return "Alerts will go to %s on Telegram. A first message is on its way." % tg["to"]

    def tg_test(self):
        tg = self.s.get("telegram") or {}
        if not tg.get("chat"):
            raise Fail("Set up Telegram alerts first.")
        telegram(tg["token"], "sendMessage", {"chat_id": tg["chat"], "text": "A test from ContiNET Personal: alerts work."})
        return "Sent a test message to %s." % tg["to"]

    def tg_off(self):
        self.s.pop("telegram", None)
        self.save()
        return "Telegram alerts are off."

    def nord_public(self):
        nord, added = self.s.get("nord") or {}, {n["host"]: n["name"] for n in self.nord_nodes()}
        return {"active": bool(nord.get("active") or added), "credentials": bool(nord.get("user")),
                "places": [{"id": x["id"], "label": nord_label(x), "flag": flag(x["cc"]), "city": x["city"],
                            "node": added.get(x["host"], "")} for x in NORD_SOCKS]}


# ---------------------------------------------------------------- guard

class ClashAPI:
    """sing-box's list of open connections (its Clash API), on 127.0.0.1 behind a secret."""

    def __init__(self, s):
        self.base = "http://127.0.0.1:%d" % int(s.get("api_port", 8098))
        self.auth = {"Authorization": "Bearer " + s.get("api_secret", "")}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def connections(self):
        req = urllib.request.Request(self.base + "/connections", headers=self.auth)
        with self.opener.open(req, timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    def close(self, cid):
        req = urllib.request.Request(self.base + "/connections/" + urllib.parse.quote(cid, safe=""),
                                     method="DELETE", headers=self.auth)
        self.opener.open(req, timeout=5).close()


def fmt_span(sec):
    sec = int(sec)
    if sec < 3600:
        return "%d min" % max(1, sec // 60)
    if sec < 86400:
        return "%d h %d min" % (sec // 3600, sec % 3600 // 60)
    return "%d days" % (sec // 86400)


class Alerts:
    """Sends alerts to the person's Telegram chat in the background, once alerts are set up in the
    panel. Every alert also goes to the guard's log. One that can't be sent is retried for 10 minutes."""

    def __init__(self, guard):
        self.guard, self.queue, self.cv = guard, collections.deque(maxlen=50), threading.Condition()

    def send(self, text):
        print("guard: alert: %s" % text, flush=True)
        tg = (self.guard.s or {}).get("telegram") or {}
        if tg.get("token") and tg.get("chat"):
            with self.cv:
                self.queue.append((time.time(), text))
                self.cv.notify()

    def run(self):
        while True:
            with self.cv:
                while not self.queue:
                    self.cv.wait()
                when, text = self.queue[0]
            tg, done = (self.guard.s or {}).get("telegram") or {}, True
            if tg.get("token") and tg.get("chat"):
                try:
                    telegram(tg["token"], "sendMessage", {"chat_id": tg["chat"], "text": text})
                except Fail as e:
                    done = time.time() - when > 600
                    if done:
                        print("guard: couldn't send an alert to Telegram: %s" % e, file=sys.stderr, flush=True)
                    else:
                        time.sleep(30)
            if done:
                with self.cv:
                    if self.queue and self.queue[0] == (when, text):
                        self.queue.popleft()


class Health:
    """The health watch, in the background of the guard. It opens a small page through every country,
    the way an app would, and checks that the site the VLESS link looks like still answers this server:
    every HEALTH_EVERY seconds while they work, every HEALTH_RETRY seconds once a check fails. Two
    failed checks in a row make one "down"; one check that works makes it "up" again. Each change
    sends an alert."""

    def __init__(self, guard):
        self.guard, self.lock, self.items = guard, threading.Lock(), {}
        # Latency history: key -> [[time, milliseconds or None for a failed check], ...] over the last 24
        # hours, kept in history.json beside the guard's status (gone after a reboot, like the status).
        self.path = os.path.join(os.path.dirname(GUARD_STATUS), "history.json")
        try:
            old = load(self.path, {}).get("checks") or {}
            self.history = {k: [x for x in v if x[0] > time.time() - 86400] for k, v in old.items()}
        except (Fail, ValueError, TypeError, IndexError, AttributeError):
            self.history = {}

    def targets(self):
        out = collections.OrderedDict((n["name"], n) for n in list(self.guard.nodes or []))
        if (self.guard.s or {}).get("sni"):
            out[DISGUISE] = {"sni": self.guard.s["sni"]}
        return out

    def run(self):
        while True:
            try:
                self.round()
            except Exception as e:  # keep watching; the details go to the service log
                print("guard: health check problem: %r" % (e,), file=sys.stderr, flush=True)
            time.sleep(10)

    def round(self):
        now, targets = time.time(), self.targets()
        with self.lock:
            for k in [k for k in self.items if k not in targets]:
                del self.items[k]
            for k in [k for k in self.history if k not in targets]:
                del self.history[k]
            due = [(k, t) for k, t in targets.items() if k not in self.items or
                   now - self.items[k]["checked"] >= (HEALTH_RETRY if self.items[k]["fails"] else HEALTH_EVERY)]
        results = {}

        def one(key, target):
            results[key] = check_tls(target["sni"]) if key == DISGUISE else probe(via(self.guard.s, target))
        threads = [threading.Thread(target=one, args=kt, daemon=True) for kt in due]
        for th in threads:
            th.start()
        for th in threads:
            th.join(40)
        for key, (ok, ms, problem) in list(results.items()):
            self.record(key, ok, ms, problem, time.time())
        if results:
            with self.lock:
                data = json.dumps({"time": int(time.time()), "every": HEALTH_EVERY, "checks": self.history})
            try:
                write_file(self.path, data, 0o640, None)
            except OSError:
                pass

    def record(self, key, ok, ms, problem, now):
        with self.lock:
            r = self.items.setdefault(key, {"ok": None, "since": now, "checked": 0, "ms": None, "problem": "",
                                            "fails": 0, "failed_at": 0})
            r["checked"] = now
            hist = self.history.setdefault(key, [])
            hist.append([int(now), ms if ok else None])
            while hist and hist[0][0] < now - 86400:
                hist.pop(0)
            if ok:
                was, r["ms"], r["fails"], r["problem"] = r["ok"], ms, 0, ""
                if was is not True:
                    if was is False:
                        self.alert(key, True, down_for=now - r["since"])
                    r["ok"], r["since"] = True, now
            else:
                if not r["fails"]:
                    r["failed_at"] = now
                r["ms"], r["fails"], r["problem"] = None, r["fails"] + 1, problem
                if r["fails"] >= 2 and r["ok"] is not False:
                    r["ok"], r["since"] = False, r["failed_at"]
                    self.alert(key, False, problem=problem)

    def alert(self, key, up, problem="", down_for=0):
        g = self.guard
        back = " (it was down for %s)" % fmt_span(down_for) if down_for else ""
        if key == DISGUISE:
            what = "%s, the site your VLESS links look like," % g.s.get("sni")
            text = ("\U0001f7e2 %s answers again%s." % (what, back) if up else
                    "\U0001f534 %s doesn't answer this server: %s. VLESS links can't connect until it does; "
                    "HY2 links still work." % (what, problem))
        elif next((n for n in g.nodes if n["name"] == key), {}).get("direct"):
            text = ("\U0001f7e2 %s (this server's own connection) works again%s." % (key, back) if up else
                    "\U0001f534 %s (this server's own connection) can't reach the internet: %s." % (key, problem))
        else:
            text = ("\U0001f7e2 %s works again%s." % (key, back) if up else
                    "\U0001f534 %s is down: %s. Apps can't connect through it until it's back." % (key, problem))
        g.alerts.send(text)

    def snapshot(self, now):
        """Each check's state, with its latency over the last 24 hours (avg, min, max) and how many failed."""
        out = {}
        with self.lock:
            for k, r in self.items.items():
                hist = self.history.get(k, [])
                ms = [x[1] for x in hist if x[1] is not None]
                out[k] = {"ok": r["ok"], "for": int(now - r["since"]), "checked": int(now - r["checked"]), "ms": r["ms"],
                          "problem": r["problem"], "fails": r["fails"], "avg": int(sum(ms) / len(ms)) if ms else None,
                          "min": min(ms) if ms else None, "max": max(ms) if ms else None,
                          "checks": len(hist), "failed": len(hist) - len(ms)}
        return out


class Guard:
    """The vpn-guard service. Once a second it looks at every connection sing-box has open and:
    - near a country's thread limit, closes the connections that have sat idle longest (apps reopen
      them when they need them), so the proxy doesn't run out of threads;
    - keeps each link to its number of devices at once (a device is an IP address);
    - counts each link's data, and takes a link's keys out of sing-box when it runs out (until it
      resets) or when the link's end date has passed;
    - sends alerts (see Alerts and Health, which run beside it).
    It writes live numbers for the panel to GUARD_STATUS. It never records where connections go."""

    def __init__(self):
        self.mtimes = self.usage = self.usage_mtime = self.totals = self.over = None
        self.conns = {}    # connection id -> [bytes up, bytes down, last active, link id]
        self.pending = {}  # link id -> [up, down] counted but not saved to usage.json yet
        self.seats = {}    # link id -> {ip: since}: the devices that have a place on the link
        self.refused = {}  # link id -> {ip: when}: devices whose connections were closed for the device limit
        self.freed = collections.defaultdict(collections.deque)  # country -> (when, idle connections closed)
        self.peaks = collections.defaultdict(collections.deque)  # country -> (minute, most open)
        self.full_at, self.written, self.last_flush, self.retry_at = {}, None, 0, 0
        self.epochs = {}   # link id -> (month start, manual reset generation)
        self.unattributed = [0, 0]  # observed aggregate gaps since guard start, never charged
        self.s, self.nodes, self.subs, self.sub_ids = {}, [], [], set()
        self.alerts, self.health = Alerts(self), Health(self)

    def reload(self):
        mt = tuple(os.stat(p).st_mtime_ns if os.path.exists(p) else 0 for p in (S_PATH, N_PATH, SUBS_PATH))
        if mt != self.mtimes:
            st = State()
            self.s, self.nodes, self.subs, self.mtimes = st.s, st.nodes, st.subs, mt
            self.api = ClashAPI(self.s)
            self.tags = {("direct" if n.get("direct") else "out-" + n["name"]): n["name"] for n in self.nodes}
            self.sub_ids = {x["id"] for x in self.subs}
        mt = os.stat(USAGE_PATH).st_mtime_ns if os.path.exists(USAGE_PATH) else 0
        if self.usage is None or mt != self.usage_mtime:  # changed by the panel, e.g. a usage reset
            self.usage, self.usage_mtime = load_usage(), mt

        self.sync_epochs(self.subs, self.usage)

    def sync_epochs(self, subs, usage):
        epochs = {}
        for sub in subs:
            sid = sub["id"]
            rec = sub_usage(sub, usage)
            epochs[sid] = (rec["start"], rec.get("generation"))
        changed = {sid for sid, epoch in self.epochs.items() if epochs.get(sid) != epoch}
        for sid in changed:
            self.pending.pop(sid, None)
        # Rebaseline open connections on the next sample after a reset.
        for rec in self.conns.values():
            if rec[3] in changed:
                rec[0] = rec[1] = None
        self.epochs = epochs

    def used(self, sub):
        rec, p = sub_usage(sub, self.usage), self.pending.get(sub["id"], (0, 0))
        return rec["up"] + p[0], rec["down"] + p[1]

    def tick(self, now):
        self.reload()
        data = self.api.connections()
        first, seen = self.totals is None, set()
        by_node, by_sub = collections.defaultdict(list), collections.defaultdict(list)
        counted = collections.defaultdict(lambda: [0, 0])  # link id -> bytes since the last look
        for c in data.get("connections") or []:
            cid = c.get("id")
            if not cid:
                continue
            seen.add(cid)
            up, down = int(c.get("upload") or 0), int(c.get("download") or 0)
            m = RULE_USER.search(c.get("rule") or "")
            sid = m.group(1).split(":", 1)[0] if m else None
            if sid not in self.sub_ids:  # e.g. a health check through a WireGuard country
                sid = None
            rec = self.conns.get(cid)
            if rec is None:  # new; on the very first look its bytes so far may be counted already
                rec = self.conns[cid] = [up, down, now, sid] if first else [0, 0, now, sid]
            if rec[0] is None or sid != rec[3] or up < rec[0] or down < rec[1]:
                rec[:] = [up, down, now, sid]
            if (up, down) != (rec[0], rec[1]):
                if sid:
                    counted[sid][0] += up - rec[0]
                    counted[sid][1] += down - rec[1]
                rec[0], rec[1], rec[2] = up, down, now
            item = (rec[2], cid, (c.get("metadata") or {}).get("sourceIP") or "?")
            node = next((self.tags[t] for t in c.get("chains") or [] if t in self.tags), None)
            if node:
                by_node[node].append(item)
            if sid:
                by_sub[sid].append(item)
        for cid in [k for k in self.conns if k not in seen]:
            del self.conns[cid]
        self.count(data, counted)
        close = set()
        nodes_out = self.limit_threads(now, by_node, close)
        subs_out = self.limit_devices(now, by_sub, close)
        over = {}  # link id -> why it's blocked
        for sub in self.subs:
            up, down = self.used(sub)
            subs_out[sub["id"]].update(up=int(up), down=int(down), used=int(up + down))
            why = "ended" if ended(sub) else "data" if sub.get("quota_gb") and up + down >= sub["quota_gb"] * GIB else ""
            if why:  # ended or out of data: close what it still has open
                over[sub["id"]] = why
                close.update(cid for _, cid, _ in by_sub.get(sub["id"], []))
        for cid in close:
            try:
                self.api.close(cid)
            except OSError:
                pass
        if (over != self.over and now >= self.retry_at) or now - self.last_flush >= FLUSH_EVERY:
            self.flush()
        return {"time": now, "ok": True, "nodes": nodes_out, "subs": subs_out,
                "unattributed": list(self.unattributed)}

    def count(self, data, counted):
        """Only charge measured connection deltas to the authenticated link.
        Aggregate gaps include probes and short-lived connections with no known owner."""
        totals = (int(data.get("uploadTotal") or 0), int(data.get("downloadTotal") or 0))
        if self.totals and totals[0] >= self.totals[0] and totals[1] >= self.totals[1]:
            for i in (0, 1):
                measured = sum(v[i] for v in counted.values())
                self.unattributed[i] += max(0, totals[i] - self.totals[i] - measured)
        self.totals = totals
        for sid, (up, down) in counted.items():
            p = self.pending.setdefault(sid, [0, 0])
            p[0], p[1] = p[0] + up, p[1] + down

    def limit_threads(self, now, by_node, close):
        out, minute = {}, int(now // 60)
        for n in self.nodes:
            name, items = n["name"], by_node.get(n["name"], [])
            lim, freed = 0 if n.get("direct") else int(n.get("limit") or 0), 0
            if lim and len(items) >= math.ceil(lim * FREE_AT):
                full = len(items) >= lim
                if full:
                    self.full_at[name] = now
                quiet = IDLE_MIN_FULL if full else IDLE_MIN
                for last, cid, _ in sorted(items):  # idle longest first
                    if len(items) - freed <= int(lim * FREE_TO) or now - last < quiet:
                        break
                    close.add(cid)
                    freed += 1
            fq, pk = self.freed[name], self.peaks[name]
            if freed:
                fq.append((now, freed))
            while fq and fq[0][0] < now - 86400:
                fq.popleft()
            open_now = len(items) - freed
            if pk and pk[-1][0] == minute:
                pk[-1] = (minute, max(pk[-1][1], open_now))
            else:
                pk.append((minute, open_now))
            while pk and pk[0][0] <= minute - 60:
                pk.popleft()
            out[name] = {"open": open_now, "limit": lim, "peak": max(c for _, c in pk),
                         "idle": sum(1 for last, cid, _ in items if cid not in close and now - last >= IDLE_MIN),
                         "freed": sum(k for _, k in fq),
                         "full_ago": int(now - self.full_at[name]) if name in self.full_at else None}
        return out

    def limit_devices(self, now, by_sub, close):
        out = {}
        for sub in self.subs:
            sid, lim = sub["id"], int(sub.get("devices") or 0)
            ips = {}  # ip -> [last active, connections]
            for last, _, ip in by_sub.get(sid, []):
                d = ips.setdefault(ip, [0, 0])
                d[0], d[1] = max(d[0], last), d[1] + 1
            seats, refused = self.seats.setdefault(sid, {}), self.refused.setdefault(sid, {})
            for ip in [ip for ip in seats if ip not in ips]:
                del seats[ip]  # that device left, so its place is free
            if lim:
                while len(seats) > lim:  # the limit went down: the quietest devices make way
                    ip = min(seats, key=lambda x: ips[x][0])
                    del seats[ip]
                    refused[ip] = now
                for ip in sorted((x for x in ips if x not in seats), key=lambda x: -ips[x][0]):
                    if len(seats) >= lim:
                        quiet = min(seats, key=lambda x: ips[x][0])
                        if now - ips[quiet][0] < SEAT_IDLE:  # everyone with a place is using it
                            refused[ip] = now
                            continue
                        del seats[quiet]  # a device that went quiet (or moved networks) makes way
                        refused[quiet] = now
                    seats[ip] = now
                close.update(cid for _, cid, ip in by_sub.get(sid, []) if ip not in seats)
            else:
                for ip in ips:
                    seats.setdefault(ip, now)
                refused.clear()
            for ip in [ip for ip, t in refused.items() if now - t > 300 or ip in seats]:
                del refused[ip]
            out[sid] = {"devices": [[ip, ips[ip][1], int(now - ips[ip][0])] for ip in seats],
                        "refused": [[ip, int(now - t)] for ip, t in refused.items()]}
        return out

    def flush(self):
        """Save the counted bytes, start new monthly periods, refresh the usage apps show, and take
        links that ran out of data or ended out of sing-box (or put them back once that changes)."""
        self.last_flush = time.time()
        with Locked():
            st, usage, warn = State(), load_usage(), []
            self.sync_epochs(st.subs, usage)  # A reset could have landed after reload().
            for sub in st.subs:
                rec, p = sub_usage(sub, usage), self.pending.get(sub["id"])
                if p:
                    rec["up"], rec["down"] = rec["up"] + int(p[0]), rec["down"] + int(p[1])
                quota = sub.get("quota_gb")
                if quota and rec.get("warned") != quota and rec["up"] + rec["down"] >= 0.8 * quota * GIB:
                    rec["warned"] = quota  # once a month (and again if the allowance changes)
                    if rec["up"] + rec["down"] < quota * GIB:
                        warn.append(sub)
            ids = {x["id"] for x in st.subs}
            usage["subs"] = {k: v for k, v in usage["subs"].items() if k in ids}
            save_json(USAGE_PATH, usage)
            self.pending = {}
            self.usage, self.usage_mtime = usage, os.stat(USAGE_PATH).st_mtime_ns
            info = {x["id"]: st.userinfo(x, usage) for x in st.subs}
            if info != self.written:
                st.write_subs(usage)
                self.written = info
            for sub in warn:
                start = datetime.datetime.strptime(sub_usage(sub, usage)["start"], "%Y-%m-%d").date()
                self.alerts.send("\u26a0\ufe0f %s has used 80%% of its %g GB this month. It resets %s."
                                 % (sub["name"], sub["quota_gb"], short_day(next_reset(start))))
            over = {x["id"]: why for x in st.subs for why in (block_reason(x, usage),) if why}
            if over != self.over:
                try:
                    msg = st.commit()  # reloads sing-box only if the config really changed
                except Fail as e:
                    print("guard: couldn't update sing-box: %s" % e, file=sys.stderr, flush=True)
                    self.retry_at = time.time() + 30
                    return
                if self.over is not None or msg != "Saved.":
                    print("guard: links blocked: %s. %s" % (", ".join("%s (%s)" % kv for kv in sorted(over.items()))
                                                            or "none", msg), flush=True)
                if self.over is not None:
                    self.link_alerts(st, self.over, over, usage)
                self.over = over

    def link_alerts(self, st, old, new, usage):
        for sub in st.subs:
            was, now = old.get(sub["id"]), new.get(sub["id"])
            if was == now:
                continue
            if now == "ended":
                text = ("\u26d4 %s ended on %s. Its devices can't connect until you give it a later date."
                        % (sub["name"], short_day(sub["ends"])))
            elif now == "data":
                start = datetime.datetime.strptime(sub_usage(sub, usage)["start"], "%Y-%m-%d").date()
                text = ("\u26d4 %s is out of data (%g GB). Its devices can't connect until %s."
                        % (sub["name"], sub["quota_gb"], short_day(next_reset(start))))
            else:
                text = "\u2705 %s works again." % sub["name"]
            self.alerts.send(text)


def guard_status():
    try:
        with open(GUARD_STATUS, encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        return {"ok": False, "error": "Live numbers aren't available: the guard isn't running. On the server, run: vpn restart"}
    if time.time() - st.get("time", 0) > 15:
        return {"ok": False, "error": "Live numbers are out of date: the guard has stopped. On the server, run: vpn restart"}
    return st


# ---------------------------------------------------------------- panel login

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000).hex()
    return "pbkdf2$200000$%s$%s" % (salt, digest)


def check_pw(pw, stored):
    try:
        _, rounds, salt, digest = stored.split("$")
        got = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(rounds)).hex()
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(got, digest)


def session_key(s):
    # Changing the password changes this key, which logs out every other session.
    return hashlib.sha256((s["panel_secret"] + s.get("panel_hash", "")).encode()).digest()


def make_session(s):
    exp = str(int(time.time()) + 12 * 3600)
    return exp + "." + hmac.new(session_key(s), exp.encode(), "sha256").hexdigest()


def valid_session(s, value):
    exp, _, sig = (value or "").partition(".")
    if not exp.isdigit() or int(exp) < time.time():
        return False
    return hmac.compare_digest(sig, hmac.new(session_key(s), exp.encode(), "sha256").hexdigest())


def cookie(value, age=12 * 3600):
    return "vpn_session=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict" % (value, age)


# ---------------------------------------------------------------- panel web app

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="theme-color" content="#c8402a">
<title>ContiNET Personal</title>
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="app.css">
</head>
<body>
<main id="app"><p class="muted">Loading...</p></main>
<script src="app.js"></script>
</body>
</html>
"""

# The ContiNET Personal mark: a globe (ks: lines in the ink colour) crossed by a vermilion link (ps, p).
LOGO_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" aria-hidden="true">'
            '<circle class="ks" cx="32" cy="32" r="23" stroke-width="4"/>'
            '<ellipse class="ks" cx="32" cy="32" rx="9.5" ry="23" stroke-width="3"/>'
            '<path class="ks" d="M9 32H55" stroke-width="3"/>'
            '<path class="ps" d="M9.5 49.5Q31 59 54.5 14.5" stroke-width="4" stroke-linecap="round"/>'
            '<circle class="p" cx="9.5" cy="49.5" r="5.5"/>'
            '<circle class="p" cx="54.5" cy="14.5" r="5.5"/></svg>')
# The tab icon has fixed colours, plus a light disc so the globe shows on dark tab bars too.
FAVICON_SVG = (LOGO_SVG.replace('aria-hidden="true">', 'aria-hidden="true"><circle cx="32" cy="32" r="25" fill="#f6f4f1"/>', 1)
               .replace('class="ks"', 'fill="none" stroke="#1d2330"').replace('class="ps"', 'fill="none" stroke="#c8402a"')
               .replace('class="p"', 'fill="#c8402a"'))

APP_CSS = """
:root { --bg: #f6f4f1; --card: #fff; --text: #1d2330; --muted: #6b7280; --line: #e6e2dc;
        --brand: #c8402a; --ink: #1d2330; --accent: #c8402a; --accent-text: #fff; --bad: #a3231a; --ok: #1b7f3b;
        --warn: #a85f00; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #121315; --card: #1b1d21; --text: #e9e7e4; --muted: #a09a93; --line: #2c2f35;
          --ink: #e9e7e4; --bad: #ff6b5e; --ok: #4caf50; --warn: #e0a43a; }
}
.logo { display: inline-block; width: 40px; height: 40px; flex: none; }
.logo svg { display: block; width: 100%; height: 100%; }
.logo .ks { fill: none; stroke: var(--ink); } .logo .ps { fill: none; stroke: var(--brand); }
.logo .p { fill: var(--brand); }
.brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
.login .logo { width: 72px; height: 72px; margin: 0 auto 2px; }
.login h1, .login p { text-align: center; margin: 0; }
footer { text-align: center; padding: 4px 0 24px; }
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin: 0; background: var(--bg); color: var(--text);
       font: 15px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
main { max-width: 880px; margin: 0 auto; padding: 16px; }
header { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin: 8px 0 16px; }
header button { white-space: nowrap; flex: none; }
h1 { font-size: 22px; margin: 0; }
h2 { font-size: 17px; margin: 0 0 12px; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 16px; margin-bottom: 16px; }
.login { max-width: 360px; margin: 15vh auto; display: grid; gap: 10px; }
.muted { color: var(--muted); font-size: 13px; }
.ok { color: var(--ok); } .bad { color: var(--bad); }
.row { display: flex; align-items: center; gap: 10px; padding: 10px 0; border-top: 1px solid var(--line); flex-wrap: wrap; }
.row:first-of-type { border-top: 0; }
.grow { flex: 1 1 220px; min-width: 0; }
.name { font-weight: 600; }
.btns { display: flex; gap: 6px; flex-wrap: wrap; }
input { font: inherit; color: var(--text); background: var(--bg); border: 1px solid var(--line);
        border-radius: 8px; padding: 8px 10px; min-width: 0; }
input[type=checkbox] { padding: 0; accent-color: var(--brand); }
button { font: inherit; border: 1px solid var(--accent); background: var(--accent); color: var(--accent-text);
         border-radius: 8px; padding: 7px 12px; cursor: pointer; }
button.ghost { background: transparent; color: var(--text); border-color: var(--line); }
button.danger { color: var(--bad); }
button:disabled { opacity: .45; cursor: default; }
form.add { display: flex; gap: 8px; flex-wrap: wrap; padding-top: 12px; border-top: 1px solid var(--line); margin-top: 4px; }
form.add input { flex: 1 1 200px; }
form.edit input { flex: 1 1 180px; }
.sub { border-top: 1px solid var(--line); padding: 6px 0 12px; }
.sub:first-of-type { border-top: 0; }
.link { display: flex; gap: 6px; margin: 4px 0 10px; }
.link input { flex: 1; font-family: ui-monospace, Menlo, monospace; font-size: 12px; }
.checks { display: flex; flex-wrap: wrap; gap: 6px 16px; margin-bottom: 8px; }
.checks label { white-space: nowrap; }
.qr { display: block; width: 220px; height: 220px; margin: 0 0 10px; background: #fff; padding: 8px; border-radius: 8px; }
.note { background: color-mix(in srgb, var(--accent) 12%, transparent); border-radius: 8px; padding: 10px 12px; margin-bottom: 16px; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0 0 12px; }
dt { color: var(--muted); } dd { margin: 0; }
.toast { position: fixed; left: 50%; bottom: 20px; transform: translateX(-50%); background: var(--text); color: var(--bg);
         padding: 10px 16px; border-radius: 10px; max-width: 90vw; white-space: pre-wrap; z-index: 9; }
.toast.bad { background: var(--bad); color: #fff; }
.meter { margin-top: 6px; max-width: 460px; }
.meter .bar { height: 6px; border-radius: 3px; background: var(--line); overflow: hidden; margin: 3px 0; }
.meter .bar i { display: block; height: 100%; width: 0; background: var(--ok); transition: width .4s; }
.meter.warn .bar i { background: var(--warn); } .meter.full .bar i { background: var(--bad); }
.meter.full .live { color: var(--bad); }
input.small { flex: 0 1 195px !important; }
form.limits { display: flex; flex-wrap: wrap; gap: 8px 10px; align-items: flex-end; margin: 4px 0 12px; padding: 10px 12px;
              border: 1px solid var(--line); border-radius: 8px; }
form.limits label { display: grid; gap: 3px; font-size: 13px; color: var(--muted); }
form.limits input { width: 150px; }
form.limits .hint { flex-basis: 100%; margin: 2px 0 0; }
.devices { margin: 0 0 8px; }
.cardhead { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.cardhead h2 { margin: 0; }
.cardhead .toggle { margin-left: auto; display: flex; align-items: center; gap: 8px; cursor: pointer; }
button.info { width: 22px; height: 22px; padding: 0; border-radius: 50%; font: italic 600 13px/20px Georgia, serif;
              background: transparent; color: var(--brand); border: 1.5px solid var(--brand); }
.info-box ol { margin: 6px 0 8px; padding-left: 20px; } .info-box li { margin: 3px 0; }
.info-box a { color: var(--brand); }
input.switch { appearance: none; -webkit-appearance: none; width: 40px; height: 22px; border-radius: 11px; padding: 0;
               background: var(--line); position: relative; cursor: pointer; transition: background .2s; border: 0; flex: none; }
input.switch::after { content: ""; position: absolute; top: 3px; left: 3px; width: 16px; height: 16px; border-radius: 50%;
                      background: #fff; transition: left .2s; box-shadow: 0 1px 2px rgba(0,0,0,.3); }
input.switch:checked { background: var(--brand); } input.switch:checked::after { left: 21px; }
.nord-places { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 6px 16px; }
.nord-places label { white-space: normal; }
button.linkish { background: none; border: 0; padding: 0; color: var(--brand); text-decoration: underline; font-size: inherit; }
.health.ok { color: var(--ok); } .health.bad { color: var(--bad); } .health.warn { color: var(--warn); }
.note.alert { background: color-mix(in srgb, var(--bad) 14%, transparent); }
a.button { display: inline-block; text-decoration: none; border: 1px solid var(--line); border-radius: 8px; padding: 7px 12px;
           color: var(--text); white-space: nowrap; }
ol.steps { margin: 6px 0 10px; padding-left: 20px; } ol.steps li { margin: 3px 0; }
.note.alert { cursor: pointer; }
nav.tabs { display: flex; gap: 2px; overflow-x: auto; margin: 0 0 16px; border-bottom: 1px solid var(--line);
           position: sticky; top: 0; z-index: 5; background: var(--bg); scrollbar-width: none; }
nav.tabs::-webkit-scrollbar { display: none; }
nav.tabs button { background: transparent; color: var(--muted); border: 0; border-bottom: 2px solid transparent;
                  border-radius: 0; padding: 10px 12px 9px; white-space: nowrap; flex: none; }
nav.tabs button.on { color: var(--text); border-bottom-color: var(--brand); font-weight: 600; }
nav.tabs .count { margin-left: 6px; font-size: 12px; font-weight: 400; color: var(--muted); background: var(--line);
                  border-radius: 9px; padding: 1px 7px; }
nav.tabs button.alert::after { content: ""; display: inline-block; width: 7px; height: 7px; border-radius: 50%;
                               background: var(--bad); margin-left: 6px; vertical-align: 2px; }
@media (max-width: 560px) {  /* phones: the tabs in a 3 x 2 grid, without the counts */
  nav.tabs { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0; }
  nav.tabs button { padding: 9px 2px 8px; font-size: 13.5px; white-space: normal; line-height: 1.25; text-align: center; }
  nav.tabs .count { display: none; }
  nav.tabs button.alert::after { margin-left: 3px; }
}
textarea { font: 12px/1.45 ui-monospace, Menlo, monospace; color: var(--text); background: var(--bg); border: 1px solid var(--line);
           border-radius: 8px; padding: 8px 10px; width: 100%; resize: vertical; }
select { font: inherit; color: var(--text); background: var(--bg); border: 1px solid var(--line); border-radius: 8px;
         padding: 8px 10px; min-width: 0; flex: 1 1 220px; }
input[type=file] { font-size: 13px; padding: 6px; }
form.wgform { display: grid; gap: 8px; margin: 4px 0; }
form.wgform .add { border-top: 0; padding-top: 0; margin-top: 0; }
h3 { font-size: 15px; margin: 16px 0 6px; }
.sparkbox { margin: 2px 0; } svg.spark { display: block; width: 180px; height: 30px; }
svg.spark .line { fill: none; stroke: var(--ok); stroke-width: 1.5; stroke-linejoin: round; }
svg.spark .base { stroke: var(--line); stroke-width: 1; } svg.spark .fail { fill: var(--bad); }
"""

APP_JS = r"""
"use strict";
const LOGO = __LOGO__;
const app = document.getElementById("app");
let state = null, live = null, polling = null;
const GIB = 1024 ** 3;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}
const enc = encodeURIComponent;

function toast(msg, bad) {
  const t = h("div", {class: "toast" + (bad ? " bad" : "")}, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), bad ? 7000 : 3500);
}

async function api(method, path, body) {
  const r = await fetch("api/" + path, {method, credentials: "same-origin",
    headers: {"Content-Type": "application/json", "X-VPN": "1"}, body: body ? JSON.stringify(body) : undefined});
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "login") { showLogin(); throw new Error("Please log in again."); }
  if (!r.ok) throw new Error(d.error || ("Error " + r.status));
  return d;
}

async function act(btn, fn) {
  if (btn) btn.disabled = true;
  try {
    const r = await fn();
    if (r && r.message) toast(r.message);
    if (r && r.state) { state = r.state; render(); }
  } catch (e) { toast(e.message, true); }
  finally { if (btn) btn.disabled = false; }
}

async function load() { state = await api("GET", "state"); render(); startLive(); }

// Live numbers from the guard, every 3 seconds while the page is open and showing the panel.
function startLive() {
  if (polling) return;
  const poll = async () => {
    if (document.hidden || !state || !app.querySelector("header")) return;
    try { live = await api("GET", "live"); } catch (e) { return; }
    paintLive();
  };
  poll();
  polling = setInterval(poll, 3000);
}

function bytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0; n = Number(n) || 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return i ? n.toFixed(1) + " " + u[i] : n + " B";
}
const day = iso => new Date(iso + "T00:00:00").toLocaleDateString(undefined, {day: "numeric", month: "short"});
const ago = sec => sec < 60 ? "just now" : sec < 3600 ? Math.round(sec / 60) + " min ago" : Math.round(sec / 3600) + " h ago";
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const span = sec => sec < 3600 ? plural(Math.max(1, Math.round(sec / 60)), "min").replace("mins", "min")
  : sec < 86400 ? `${Math.floor(sec / 3600)} h ${Math.floor(sec % 3600 / 60)} min` : plural(Math.floor(sec / 86400), "day");
const DISGUISE = "@disguise";

function healthText(x) {  // one line about a health check: [text, colour class]
  if (!x) return ["Not checked yet", ""];
  if (x.ok === false) return [`Down for ${span(x.for)}: ${x.problem}`, "bad"];
  if (x.fails) return [`Didn't answer the last check (${x.problem}); checking again`, "warn"];
  if (x.ok) return [`Working · ${x.ms} ms${x.avg != null && x.checks > 1 ? ` · avg ${x.avg} ms over 24 h` : ""} · checked ${x.checked < 60 ? "just now" : ago(x.checked)}`, "ok"];
  return ["Checking...", ""];
}

function setBar(el, value, max) {
  const f = max ? Math.min(1, value / max) : 0;
  el.querySelector(".bar i").style.width = (f * 100).toFixed(1) + "%";
  el.classList.toggle("warn", f >= 0.8 && f < 1);
  el.classList.toggle("full", f >= 1);
}

function paintLive() {
  if (!state) return;
  const ok = live && live.ok, health = live && live.health;
  if (live && tab === "countries" && Date.now() - latencyAt > 60000) loadHistory();
  for (const el of app.querySelectorAll("[data-health]")) {
    const [text, cls] = health ? healthText(health[el.dataset.health]) : ["", ""];
    el.textContent = text;
    el.className = "muted health " + cls;
  }
  const down = Object.entries(health || {}).filter(([, x]) => x.ok === false).map(([k, x]) => k === DISGUISE
    ? `${state.server.sni}, the site your VLESS links look like, doesn't answer this server (HY2 links still work)`
    : `${k} is down (for ${span(x.for)})`);
  for (const el of app.querySelectorAll("[data-health-note]")) {
    el.hidden = !down.length;
    el.textContent = down.join(". ") + ".";
  }
  // A red dot on a tab when something in it needs a look.
  const dot = (id, on) => { const b = app.querySelector(`nav.tabs [data-tab="${id}"]`); if (b) b.classList.toggle("alert", !!on); };
  dot("countries", Object.entries(health || {}).some(([k, x]) => k !== DISGUISE && x.ok === false));
  dot("wg", state.nodes.some(n => n.wg && health && health[n.name] && health[n.name].ok === false));
  dot("settings", health && health[DISGUISE] && health[DISGUISE].ok === false);
  dot("links", state.subs.some(sub => {
    const x = ok && live.subs ? live.subs[sub.id] : null, used = x ? x.used : sub.usage.used;
    return sub.blocked || (sub.quota_gb && used >= sub.quota_gb * GIB);
  }));
  for (const el of app.querySelectorAll("[data-live-error]")) {
    el.hidden = !live || ok;
    el.textContent = live && !ok ? live.error : "";
  }
  for (const el of app.querySelectorAll("[data-node]")) {
    const n = state.nodes.find(x => x.name === el.dataset.node), x = ok && live.nodes ? live.nodes[el.dataset.node] : null;
    const text = el.querySelector(".live"), bar = el.querySelector(".bar");
    if (!n) continue;
    bar.hidden = !(n.limit && x);
    if (!x) { text.textContent = n.limit ? `Thread limit: ${n.limit}` : ""; continue; }
    const parts = [n.limit ? `${x.open} of ${n.limit} threads in use` : `${plural(x.open, "connection")} open`];
    if (x.open) parts.push(`${x.idle} idle`);
    if (n.limit) parts.push(`peak ${x.peak} in the last hour`);
    if (x.freed) parts.push(`${x.freed} idle closed today`);
    if (x.full_ago != null && x.full_ago < 3600) parts.push(`hit the limit ${ago(x.full_ago)}`);
    if (!n.limit && !n.direct) parts.push("no thread limit set");
    text.textContent = parts.join(" · ");
    if (n.limit) setBar(el, x.open, n.limit);
  }
  for (const sub of state.subs) {
    const x = ok && live.subs ? live.subs[sub.id] : null, used = x ? x.used : sub.usage.used;
    const u = app.querySelector(`[data-sub-usage="${sub.id}"]`), d = app.querySelector(`[data-sub-devices="${sub.id}"]`);
    if (u) {
      const text = u.querySelector(".live");
      u.querySelector(".bar").hidden = !sub.quota_gb;
      if (sub.quota_gb) {
        const total = sub.quota_gb * GIB;
        setBar(u, used, total);
        text.textContent = used >= total
          ? `Out of data: ${bytes(used)} of ${sub.quota_gb} GB used. Its devices can't connect until ${day(sub.usage.reset)}.`
          : `${bytes(used)} of ${sub.quota_gb} GB used · ${bytes(total - used)} left · resets ${day(sub.usage.reset)}`;
      } else {
        u.classList.remove("warn", "full");
        text.textContent = `${bytes(used)} used since ${day(sub.usage.start)} · no data limit`;
      }
      if (sub.blocked === "ended") {
        u.classList.add("full");
        text.textContent = `Ended on ${day(sub.ends)}. Its devices can't connect until you set a later date or press +1 month under Limits.`;
      }
    }
    if (d) {
      if (!x) { d.textContent = ""; continue; }
      const n = x.devices.length;
      let t = n ? `${plural(n, "device")} connected now${sub.devices ? ` (limit ${sub.devices})` : ""}: ` +
        x.devices.map(([ip, c, idle]) => `${ip} (${plural(c, "connection")}${idle >= 60 ? ", idle" : ""})`).join(", ")
        : `No devices connected now${sub.devices ? ` (limit ${sub.devices})` : ""}`;
      if (x.refused.length) t += ` · turned away for the device limit: ${x.refused.map(([ip, s]) => `${ip} ${ago(s)}`).join(", ")}`;
      d.textContent = t;
    }
  }
}

// Latency over the last 24 hours, as a small line per country (gaps and red dots are failed checks).
let latency = null, latencyAt = 0;

async function loadHistory() {
  latencyAt = Date.now();
  try { latency = await api("GET", "history"); paintSparks(); } catch (e) { /* next time */ }
}

function spark(pts) {
  const NS = "http://www.w3.org/2000/svg", W = 180, H = 30, now = Date.now() / 1000;
  const el = (tag, attrs) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };
  const svg = el("svg", {viewBox: `0 0 ${W} ${H}`, class: "spark", role: "img"});
  const ok = pts.filter(p => p[1] != null).map(p => p[1]);
  if (!ok.length) return svg;
  const top = Math.max(...ok), x = t => Math.max(1, Math.min(W - 1, W - (now - t) / 86400 * W)), y = ms => H - 3 - ms / top * (H - 6);
  let d = "", pen = false;
  svg.append(el("line", {x1: 0, x2: W, y1: H - 1, y2: H - 1, class: "base"}));
  for (const [t, ms] of pts) {
    if (ms == null) { pen = false; svg.append(el("circle", {cx: x(t).toFixed(1), cy: H - 3, r: 2, class: "fail"})); continue; }
    d += (pen ? "L" : "M") + x(t).toFixed(1) + " " + y(ms).toFixed(1); pen = true;
  }
  if (d) svg.append(el("path", {d, class: "line"}));
  const title = el("title", {});
  title.textContent = `Latency over the last 24 hours: ${Math.min(...ok)} to ${top} ms`;
  svg.prepend(title);
  return svg;
}

function paintSparks() {
  for (const el of app.querySelectorAll("[data-spark]")) {
    const pts = ((latency && latency.checks) || {})[el.dataset.spark] || [];
    el.replaceChildren(spark(pts));
    el.hidden = !pts.some(p => p[1] != null);
  }
}

async function speedTest(btn, name) {
  toast(`Testing ${name}: about 20 seconds...`);
  act(btn, () => api("POST", `nodes/${enc(name)}/speed`));
}

function speedLine(n) {
  const sp = n.speed, run = h("button", {type: "button", class: "linkish", title: "Download, then upload, from this server through this country for a few seconds each (up to about 150 MB of data)",
    onclick: e => speedTest(e.target, n.name)}, sp ? "test again" : "Run a speed test");
  if (!sp) return h("div", {class: "muted"}, run);
  return h("div", {class: "muted"}, sp.problem ? `Speed test didn't work: ${sp.problem} · ` :
    `Speed: ↓ ${(sp.down / 1e6).toFixed(1)} ↑ ${(sp.up / 1e6).toFixed(1)} Mbit/s${sp.source ? ` (download from ${sp.source})` : ""} · ${ago(sp.age)} · `, run);
}

function logo() {  // the mark is fixed markup from the server, never user data
  const el = h("span", {class: "logo"});
  el.innerHTML = LOGO;
  return el;
}

function showLogin() {
  const f = h("form", {class: "card login", onsubmit: e => {
      e.preventDefault();
      act(f.querySelector("button"), async () => { await api("POST", "login", {password: f.elements.pw.value}); await load(); });
    }},
    logo(), h("h1", {}, "ContiNET Personal"), h("p", {class: "muted"}, "Log in to manage your VPN"),
    h("input", {type: "password", name: "pw", placeholder: "Password", autocomplete: "current-password", required: true}),
    h("button", {type: "submit"}, "Log in"));
  app.replaceChildren(f);
  f.elements.pw.focus();
}

// The panel is in tabs. The header and the "something is down" banner show on every tab.
const TABS = [["countries", "Countries"], ["nord", "NordVPN SOCKS5"], ["wg", "WireGuard"], ["links", "Links"],
              ["alerts", "Alerts"], ["settings", "Settings"]];
let tab = TABS.some(([id]) => "#" + id === location.hash) ? location.hash.slice(1) : "countries";

function go(id) {
  tab = id;
  history.replaceState(null, "", "#" + id);
  render();
  window.scrollTo(0, 0);
}

function tabsNav() {
  const added = state.nord.places.filter(p => p.node).length;
  const count = {countries: state.nodes.length, links: state.subs.length, nord: added || null,
                 wg: state.nodes.filter(n => n.wg).length || null, alerts: state.telegram.to ? "on" : null};
  return h("nav", {class: "tabs", "aria-label": "Sections"}, TABS.map(([id, label]) =>
    h("button", {type: "button", class: id === tab ? "on" : "", "data-tab": id, "aria-current": id === tab ? "page" : false,
      onclick: () => go(id)}, label, count[id] != null ? h("span", {class: "count"}, count[id]) : null)));
}

function render() {
  const s = state.server;
  const cards = {countries: nodesCard, nord: nordCard, wg: wgCards, links: subsCard, alerts: alertsCard, settings: settingsCard};
  app.replaceChildren(...[
    h("header", {},
      h("div", {class: "brand"}, logo(),
        h("div", {}, h("h1", {}, "ContiNET Personal"),
          h("div", {class: "muted"}, `${s.flag} ${s.name} · ${s.ip} · `.trim() + " ",
            h("span", {class: s.running ? "ok" : "bad"}, s.running ? "VPN running" : "VPN stopped")))),
      h("button", {class: "ghost", onclick: e => act(e.target, async () => { await api("POST", "logout"); showLogin(); })}, "Log out")),
    h("div", {class: "note alert", "data-health-note": "", hidden: true, title: "Show it",
      onclick: () => go(Object.entries((live && live.health) || {}).some(([k, x]) => k !== DISGUISE && x.ok === false) ? "countries" : "settings")}),
    s.first_password ? h("div", {class: "note"}, "You're using the password setup made for you. Change it under ",
      h("button", {type: "button", class: "linkish", onclick: () => go("settings")}, "Settings"), ".") : null,
    tabsNav(),
    cards[tab](),
    h("footer", {class: "muted"}, `ContiNET Personal ${s.continet} · sing-box ${s.version}`)].flat().filter(Boolean));
  paintLive();
  paintSparks();
}

function move(btn, i, d) {
  const names = state.nodes.map(n => n.name);
  [names[i], names[i + d]] = [names[i + d], names[i]];
  act(btn, () => api("POST", "nodes-order", {names}));
}

function editNode(row, n) {
  const f = h("form", {class: "row edit", onsubmit: e => {
      e.preventDefault();
      const plain = n.direct || n.wg;  // no proxy and no thread limit to change
      act(f.querySelector("button"), () => api("POST", `nodes/${enc(n.name)}`,
        {name: f.elements.nodename.value.trim(), proxy: plain ? "" : f.elements.proxy.value.trim(),
         limit: plain ? undefined : f.elements.limit.value.trim()}));
    }},
    h("input", {name: "nodename", value: n.auto ? "" : n.name, placeholder: `Name (blank: ${n.country || "its country"})`,
      pattern: "[A-Za-z0-9][A-Za-z0-9 \\-]{0,23}", title: "Letters, numbers, spaces or -, up to 24. Blank: named after its country."}),
    n.direct || n.wg ? null : h("input", {name: "proxy", type: "password", autocomplete: "off", placeholder: "New proxy (blank keeps the current one)"}),
    n.direct || n.wg ? null : h("input", {name: "limit", type: "number", min: 0, max: 100000, value: n.limit || "", class: "small",
      placeholder: "Thread limit (blank: none)", title: "The most connections the proxy allows at once (its threads)"}),
    h("button", {type: "submit"}, "Save"),
    h("button", {type: "button", class: "ghost", onclick: render}, "Cancel"));
  row.replaceWith(f);
  f.elements.nodename.focus();
}

function nodesCard() {
  const last = state.nodes.length - 1;
  const rows = state.nodes.map((n, i) => {
    const row = h("div", {class: "row"},
      h("div", {class: "grow"},
        h("div", {class: "name"}, `${n.flag} ${n.name}`.trim()),
        h("div", {class: "muted"}, (n.direct ? "This server's own connection" : n.nord ? `NordVPN SOCKS5 proxy · ${n.nord}`
          : n.wg ? ["WireGuard", n.wg.provider, n.wg.label].filter(Boolean).join(" · ") : `SOCKS5 proxy ${n.host}:${n.port}`) +
          (n.auto ? "" : " · custom name")),
        n.exit ? h("div", {class: "muted"}, `Exits at ${n.exit}`) : null,
        h("div", {class: "muted health", "data-health": n.name}),
        h("div", {class: "sparkbox", "data-spark": n.name, hidden: true}),
        speedLine(n),
        h("div", {class: "meter", "data-node": n.name}, h("div", {class: "bar", hidden: true}, h("i")), h("div", {class: "muted live"}))),
      h("div", {class: "btns"},
        h("button", {class: "ghost", title: "Move up", disabled: i === 0, onclick: e => move(e.target, i, -1)}, "↑"),
        h("button", {class: "ghost", title: "Move down", disabled: i === last, onclick: e => move(e.target, i, 1)}, "↓"),
        h("button", {class: "ghost", onclick: e => act(e.target, () => api("POST", `nodes/${enc(n.name)}/test`))}, "Test"),
        h("button", {class: "ghost", onclick: () => editNode(row, n)}, "Edit"),
        n.direct ? null : h("button", {class: "ghost danger", onclick: e => {
          if (confirm(`Delete ${n.name}? It disappears from every link.`)) act(e.target, () => api("DELETE", `nodes/${enc(n.name)}`));
        }}, "Delete")));
    return row;
  });
  const f = h("form", {class: "add", onsubmit: e => {
      e.preventDefault();
      act(f.querySelector("button"), async () => {
        const r = await api("POST", "nodes", {name: f.elements.nodename.value.trim(), proxy: f.elements.proxy.value.trim(),
                                              limit: f.elements.limit.value.trim()});
        f.reset(); return r;
      });
    }},
    h("input", {name: "nodename", placeholder: "Name (blank: its country)", pattern: "[A-Za-z0-9][A-Za-z0-9 \\-]{0,23}",
      title: "Optional. Blank names it after the country it exits in, like USA (USA-1, USA-2 for two)."}),
    h("input", {name: "proxy", type: "password", autocomplete: "off", required: true, placeholder: "host:port:user:pass or user:pass@host:port"}),
    h("input", {name: "limit", type: "number", min: 1, max: 100000, class: "small", placeholder: "Thread limit, e.g. 100",
      title: "The most connections the proxy allows at once (its threads). Optional."}),
    h("button", {type: "submit"}, "Add country"));
  return h("section", {class: "card"}, h("h2", {}, "Countries"),
    h("p", {class: "muted"}, "Every connection an app opens through a proxy uses one of its threads. Near a country's thread limit, ContiNET Personal closes the connections that have sat idle longest, and apps reopen them when they need them."),
    h("p", {class: "muted bad", "data-live-error": "", hidden: true}),
    rows, f,
    h("p", {class: "muted"}, "Speed tests measure from this server through a country, not your phone's own connection, and use up to about 150 MB of that country's data."));
}

async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied."); }
  catch (e) { window.prompt("Copy this link:", text); }
}

function subCard(sub) {
  const qr = h("img", {class: "qr", alt: "QR code for this link", hidden: true,
    onerror: () => { qr.hidden = true; toast("QR codes need qrencode installed on the server.", true); }});
  const pick = (name, on) => state.nodes.map(x => x.name).filter(x => x === name ? on : sub.nodes.includes(x));
  const lim = h("form", {class: "limits", hidden: true, onsubmit: e => {
      e.preventDefault();
      const el = lim.elements;
      act(lim.querySelector("button"), () => api("POST", `subs/${sub.id}`,
        {devices: el.devices.value.trim(), quota_gb: el.quota.value.trim(), reset_day: el.day.value.trim() || "1",
         ends: el.ends.value}));
    }},
    h("label", {}, "Devices at once", h("input", {name: "devices", type: "number", min: 0, max: 1000, value: sub.devices || "", placeholder: "No limit"})),
    h("label", {}, "Data per month (GB)", h("input", {name: "quota", type: "number", min: 0, step: "0.01", value: sub.quota_gb || "", placeholder: "No limit"})),
    h("label", {}, "Resets on day", h("input", {name: "day", type: "number", min: 1, max: 28, value: sub.reset_day, required: true})),
    h("label", {}, "Works until", h("input", {name: "ends", type: "date", value: sub.ends || "", title: "Blank: no end date"})),
    h("button", {type: "submit"}, "Save limits"),
    h("button", {type: "button", class: "ghost", title: "One more month, from the end date (or from today if it has none or has ended)",
      onclick: e => act(e.target, () => api("POST", `subs/${sub.id}/extend`))}, "+1 month"),
    h("button", {type: "button", class: "ghost", onclick: e => {
      if (confirm(`Set ${sub.name}'s data for this month back to zero?`)) act(e.target, () => api("POST", `subs/${sub.id}/usage-reset`));
    }}, "Reset data used"),
    h("p", {class: "muted hint"}, "A device is one IP address, so devices on the same Wi-Fi count as one. A device keeps its place while it's in use; once it has been quiet for 10 seconds, another can take it. After its end date a link's devices can't connect, and its app shows why. Shadowrocket shows the data used, and the end date (or else the reset day) as the expiry date, whenever it updates the subscription."));
  const summary = [`${sub.nodes.length} of ${state.nodes.length} countries`,
    sub.devices ? `${plural(sub.devices, "device")} at once` : "any number of devices",
    sub.quota_gb ? `${sub.quota_gb} GB a month` : "unlimited data",
    sub.ends ? (sub.blocked === "ended" ? `ended ${day(sub.ends)}` : `until ${day(sub.ends)}`) : null].filter(Boolean).join(" · ");
  return h("div", {class: "sub"},
    h("div", {class: "row"},
      h("div", {class: "grow"}, h("div", {class: "name"}, sub.name), h("div", {class: "muted"}, summary)),
      h("div", {class: "btns"},
        h("button", {class: "ghost", onclick: () => { lim.hidden = !lim.hidden; }}, "Limits"),
        h("button", {class: "ghost", onclick: e => {
          const name = window.prompt("New name for this link", sub.name);
          if (name && name.trim()) act(e.target, () => api("POST", `subs/${sub.id}`, {name: name.trim()}));
        }}, "Rename"),
        h("button", {class: "ghost", onclick: e => {
          if (confirm(`Make a new link and new keys for "${sub.name}"? Whoever has the old link loses access until they import the new one.`))
            act(e.target, () => api("POST", `subs/${sub.id}/reset`));
        }}, "New link"),
        h("button", {class: "ghost danger", onclick: e => {
          if (confirm(`Delete "${sub.name}"? Whoever uses it loses access.`)) act(e.target, () => api("DELETE", `subs/${sub.id}`));
        }}, "Delete"))),
    h("div", {class: "link"},
      h("input", {readonly: true, value: sub.url, "aria-label": "Subscription link", onfocus: e => e.target.select()}),
      h("button", {onclick: () => copy(sub.url)}, "Copy"),
      h("button", {class: "ghost", onclick: () => { if (!qr.getAttribute("src")) qr.src = `api/subs/${sub.id}/qr`; qr.hidden = !qr.hidden; }}, "QR")),
    qr,
    lim,
    h("div", {class: "meter", "data-sub-usage": sub.id}, h("div", {class: "bar", hidden: true}, h("i")), h("div", {class: "muted live"})),
    h("p", {class: "muted devices", "data-sub-devices": sub.id}),
    h("div", {class: "checks"}, state.nodes.map(n => h("label", {},
      h("input", {type: "checkbox", checked: sub.nodes.includes(n.name),
        onchange: e => act(e.target, () => api("POST", `subs/${sub.id}`, {nodes: pick(n.name, e.target.checked)}))}),
      ` ${n.flag} ${n.name}`))),
    h("label", {class: "muted"},
      h("input", {type: "checkbox", checked: sub.auto, onchange: e => act(e.target, () => api("POST", `subs/${sub.id}`, {auto: e.target.checked}))}),
      " Add new countries to this link automatically"));
}

function subsCard() {
  const f = h("form", {class: "add", onsubmit: e => {
      e.preventDefault();
      act(f.querySelector("button"), async () => {
        const r = await api("POST", "subs", {name: f.elements.subname.value.trim()}); f.reset(); return r;
      });
    }},
    h("input", {name: "subname", placeholder: "New link name, e.g. Family", required: true, maxlength: 40}),
    h("button", {type: "submit"}, "Create link"));
  return h("section", {class: "card"}, h("h2", {}, "Subscription links"),
    h("p", {class: "muted"}, "Each link has its own keys. Untick a country or delete a link, and whoever has that link loses access to it."),
    state.subs.map(subCard), f);
}

let nordEditing = false;

function nordCard() {
  const nord = state.nord;
  const info = h("div", {class: "note info-box", hidden: true},
    h("strong", {}, "How to get your NordVPN service credentials"),
    h("ol", {},
      h("li", {}, "Log in to your Nord Account at ",
        h("a", {href: "https://my.nordaccount.com/", target: "_blank", rel: "noopener noreferrer"}, "my.nordaccount.com"), "."),
      h("li", {}, "Open NordVPN, then Set up NordVPN manually. Nord emails you a code to confirm it's you."),
      h("li", {}, "Under Service credentials, copy the Username and the Password. They're not your Nord email and password."),
      h("li", {}, "Turn on NordVPN proxies here, paste both, and tick the places you want. Each one becomes a country in your links, named after where it exits.")),
    h("p", {class: "muted"}, "Nord's proxies are in the Netherlands, Sweden and the USA. Your phone only ever connects to this server, which connects to Nord, so they work anywhere your links work."));
  const sw = h("input", {type: "checkbox", class: "switch", checked: nord.active, "aria-label": "Activate NordVPN proxies",
    onchange: e => {
      const on = e.target.checked, added = nord.places.filter(p => p.node).map(p => p.node);
      if (!on && added.length && !confirm(`Turn off NordVPN proxies? ${added.join(", ")} disappear from every link.`)) { e.target.checked = true; return; }
      act(e.target, () => api("POST", "nord", {active: on}));
    }});
  const head = h("div", {class: "cardhead"},
    h("h2", {}, "NordVPN SOCKS5 proxies"),
    h("button", {class: "info", type: "button", title: "How to get your service credentials", "aria-label": "How to get your service credentials",
      onclick: () => { info.hidden = !info.hidden; }}, "i"),
    h("label", {class: "toggle"}, sw, " Activate NordVPN proxies"));
  const body = [];
  if (nord.active && (!nord.credentials || nordEditing)) {
    const f = h("form", {class: "add", onsubmit: e => {
        e.preventDefault();
        act(f.querySelector("button"), async () => {
          const r = await api("POST", "nord/login", {user: f.elements.user.value.trim(), pass: f.elements.pass.value.trim()});
          nordEditing = false; return r;
        });
      }},
      h("input", {name: "user", autocomplete: "off", required: true, placeholder: "Service credentials: username"}),
      h("input", {name: "pass", type: "password", autocomplete: "off", required: true, placeholder: "Service credentials: password"}),
      h("button", {type: "submit"}, "Save"),
      nordEditing ? h("button", {type: "button", class: "ghost", onclick: () => { nordEditing = false; render(); }}, "Cancel") : null);
    body.push(h("p", {class: "muted"}, "Paste your NordVPN service credentials. Not sure where they are? Press the i."), f);
  } else if (nord.active) {
    body.push(h("div", {class: "checks nord-places"}, nord.places.map(p => h("label", {},
      h("input", {type: "checkbox", checked: !!p.node, onchange: e => act(e.target, () => api("POST", `nord/places/${p.id}`, {on: e.target.checked}))}),
      ` ${p.flag} ${p.label}`, p.node ? h("span", {class: "muted"}, ` · ${p.node}`) : null))),
      h("p", {class: "muted"}, "Ticking a place adds it as a country (it takes a few seconds while it's tested); unticking removes it. New countries go into links that add new countries automatically.",
        " ", h("button", {type: "button", class: "linkish", onclick: () => { nordEditing = true; render(); }}, "Change credentials")));
  } else {
    body.push(h("p", {class: "muted"}, "Use your NordVPN account for extra countries: the Netherlands, Sweden and the USA."));
  }
  return h("section", {class: "card"}, head, info, body);
}

let wgReplacing = null, nordCountries = null;

function confForm(send, label, withName) {  // paste a WireGuard config, or pick its .conf file
  const f = h("form", {class: "wgform", onsubmit: e => { e.preventDefault(); act(f.querySelector("button[type=submit]"), () => send(f)); }},
    h("textarea", {name: "config", rows: 8, spellcheck: "false", autocomplete: "off", required: true, "aria-label": "WireGuard config",
      placeholder: "[Interface]\nPrivateKey = ...\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = ...\nEndpoint = 203.0.113.5:51820"}),
    h("div", {class: "add"},
      h("input", {type: "file", accept: ".conf,text/plain", "aria-label": "WireGuard config file",
        onchange: async e => { const file = e.target.files[0]; if (file) f.elements.config.value = await file.text(); }}),
      withName ? h("input", {name: "wgname", placeholder: "Name (blank: its country)", pattern: "[A-Za-z0-9][A-Za-z0-9 \\-]{0,23}",
        title: "Optional. Blank names it after the country it exits in."}) : null,
      h("button", {type: "submit"}, label)));
  return f;
}

function wgCards() {
  const wgs = state.nodes.filter(n => n.wg);
  const info = h("div", {class: "note info-box", hidden: true},
    h("strong", {}, "Where to get a WireGuard config"),
    h("ol", {},
      h("li", {}, "Proton VPN: at ", h("a", {href: "https://account.protonvpn.com/downloads", target: "_blank", rel: "noopener noreferrer"}, "account.protonvpn.com"),
        ", open Downloads, then WireGuard configuration. Pick Router as the platform and a server, press Create, then Download. The free plan works with Proton's free countries."),
      h("li", {}, "NordVPN: no file needed. Use NordVPN over WireGuard below, with an access token, for any Nord country."),
      h("li", {}, "Mullvad, Surfshark, IVPN or your own WireGuard server: download a WireGuard config for Linux or a router and add it the same way.")),
    h("p", {class: "muted"}, "Each config belongs to one VPN server and uses one of your VPN account's devices. Your phone only ever connects to this server; the WireGuard tunnel runs from this server to the VPN, so it works anywhere your links work."));
  const rows = wgs.map(n => {
    const row = h("div", {class: "row"},
      h("div", {class: "grow"},
        h("div", {class: "name"}, `${n.flag} ${n.name}`.trim()),
        h("div", {class: "muted"}, [n.wg.provider || "WireGuard", n.wg.label, n.wg.endpoint].filter(Boolean).join(" · ")),
        n.exit ? h("div", {class: "muted"}, `Exits at ${n.exit}`) : null,
        h("div", {class: "muted health", "data-health": n.name})),
      h("div", {class: "btns"},
        n.wg.nord
          ? h("button", {class: "ghost", title: "Move to another server Nord recommends", onclick: e => act(e.target, () => api("POST", `wg/${enc(n.name)}/server`))}, "New server")
          : h("button", {class: "ghost", onclick: () => { wgReplacing = wgReplacing === n.name ? null : n.name; render(); }}, "Replace config"),
        h("button", {class: "ghost danger", onclick: e => {
          if (confirm(`Delete ${n.name}? It disappears from every link.`)) act(e.target, () => api("DELETE", `nodes/${enc(n.name)}`));
        }}, "Delete")));
    if (wgReplacing !== n.name) return row;
    return [row, h("p", {class: "muted"}, `A new config for ${n.name}, for example another server of the same VPN. Its links stay the same.`),
      confForm(async f => { const r = await api("POST", `wg/${enc(n.name)}/replace`, {config: f.elements.config.value}); wgReplacing = null; return r; }, "Save new config")];
  });
  const add = confForm(async f => {
    const r = await api("POST", "wg", {config: f.elements.config.value, name: f.elements.wgname.value.trim()}); f.reset(); return r;
  }, "Add country", true);
  const main = h("section", {class: "card"},
    h("div", {class: "cardhead"}, h("h2", {}, "WireGuard"),
      h("button", {class: "info", type: "button", title: "Where to get a WireGuard config", "aria-label": "Where to get a WireGuard config",
        onclick: () => { info.hidden = !info.hidden; }}, "i")),
    info,
    h("p", {class: "muted"}, "Connect this server to any WireGuard VPN, like Proton VPN, NordVPN or Mullvad. Each config becomes a country in your links."),
    rows.length ? rows : h("p", {class: "muted"}, "No WireGuard countries yet."),
    h("h3", {}, "Add a WireGuard config"), add,
    h("p", {class: "muted"}, "Adding takes a few seconds: the config is tried first, and only added if it connects. The private key in it stays on this server."));
  return [main, nordWgCard()];
}

function nordWgCard() {
  const body = [];
  if (!state.nord_wg.token) {
    const f = h("form", {class: "add", onsubmit: e => {
        e.preventDefault();
        act(f.querySelector("button"), async () => { const r = await api("POST", "wg-nord/login", {token: f.elements.token.value.trim()}); nordCountries = null; return r; });
      }},
      h("input", {name: "token", type: "password", autocomplete: "off", required: true, placeholder: "NordVPN access token"}),
      h("button", {type: "submit"}, "Save"));
    body.push(h("p", {class: "muted"}, "Every NordVPN country, not just the three with SOCKS5 proxies. You need an access token:"),
      h("ol", {class: "steps muted"},
        h("li", {}, "Log in to your Nord Account at ", h("a", {href: "https://my.nordaccount.com/", target: "_blank", rel: "noopener noreferrer"}, "my.nordaccount.com"), "."),
        h("li", {}, "Open NordVPN, then Set up NordVPN manually. Nord emails you a code to confirm it's you."),
        h("li", {}, "Under Access token, press Generate new token, then copy it here.")), f);
  } else {
    if (!nordCountries) api("GET", "wg-nord/countries").then(r => { nordCountries = r.countries; if (tab === "wg") render(); }).catch(e => toast(e.message, true));
    const sel = h("select", {name: "country", required: true, "aria-label": "NordVPN country"},
      h("option", {value: ""}, nordCountries ? "Pick a country" : "Loading NordVPN's countries..."),
      (nordCountries || []).map(c => h("option", {value: c.code, disabled: c.added}, `${c.flag} ${c.name}${c.added ? " (added)" : ""}`)));
    const f = h("form", {class: "add", onsubmit: e => {
        e.preventDefault();
        act(f.querySelector("button"), async () => { const r = await api("POST", "wg-nord/add", {country: sel.value}); nordCountries = null; return r; });
      }}, sel, h("button", {type: "submit"}, "Add country"));
    body.push(h("p", {class: "muted"}, "Pick any NordVPN country. Each uses the server Nord recommends; if that server goes down, press New server above."), f,
      h("p", {class: "muted"}, h("button", {type: "button", class: "linkish", onclick: e => {
        if (confirm("Forget the NordVPN access token? Countries already added keep working.")) act(e.target, async () => { const r = await api("DELETE", "wg-nord"); nordCountries = null; return r; });
      }}, "Forget the access token")));
  }
  return h("section", {class: "card"}, h("h2", {}, "NordVPN over WireGuard"), body);
}

function alertsCard() {
  const tg = state.telegram, body = [];
  if (!tg.bot) {
    const f = h("form", {class: "add", onsubmit: e => {
        e.preventDefault();
        act(f.querySelector("button"), () => api("POST", "telegram", {token: f.elements.token.value.trim()}));
      }},
      h("input", {name: "token", type: "password", autocomplete: "off", required: true, placeholder: "Bot token, like 123456789:AAE..."}),
      h("button", {type: "submit"}, "Connect"));
    body.push(h("ol", {class: "steps muted"},
      h("li", {}, "In Telegram, open @BotFather, send /newbot and follow its steps."),
      h("li", {}, "Paste the token it gives you here and press Connect."),
      h("li", {}, "Send your new bot any message, then press Find me.")), f);
  } else if (!tg.to) {
    body.push(h("p", {}, `Connected to @${tg.bot}. Send it any message in Telegram, then press Find me.`),
      h("div", {class: "btns"},
        h("button", {onclick: e => act(e.target, () => api("POST", "telegram/find"))}, "Find me"),
        h("button", {class: "ghost", onclick: e => act(e.target, () => api("DELETE", "telegram"))}, "Start over")));
  } else {
    body.push(h("p", {}, `Alerts go to ${tg.to} through @${tg.bot}.`),
      h("div", {class: "btns"},
        h("button", {class: "ghost", onclick: e => act(e.target, () => api("POST", "telegram/test"))}, "Send a test"),
        h("button", {class: "ghost danger", onclick: e => {
          if (confirm("Turn off Telegram alerts?")) act(e.target, () => api("DELETE", "telegram"));
        }}, "Turn off")));
  }
  return h("section", {class: "card"}, h("h2", {}, "Telegram alerts"),
    h("p", {class: "muted"}, "A message when a country goes down or comes back, when the site your VLESS links look like stops answering, when a link has used 80% of its data, runs out or ends, and when the VPN stops answering. In China Telegram itself needs the VPN, so an alert can reach you late."),
    body);
}

function settingsCard() {
  const s = state.server;
  const f = h("form", {class: "add", onsubmit: e => {
      e.preventDefault();
      const el = f.elements;
      if (el.pw1.value !== el.pw2.value) return toast("The new passwords don't match.", true);
      act(f.querySelector("button"), async () => {
        const r = await api("POST", "password", {current: el.cur.value, new: el.pw1.value}); f.reset(); await load(); return r;
      });
    }},
    h("input", {name: "cur", type: "password", placeholder: "Current password", required: true, autocomplete: "current-password"}),
    h("input", {name: "pw1", type: "password", placeholder: "New password (8+ characters)", required: true, minlength: 8, autocomplete: "new-password"}),
    h("input", {name: "pw2", type: "password", placeholder: "New password again", required: true, minlength: 8, autocomplete: "new-password"}),
    h("button", {type: "submit"}, "Change password"));
  const info = [["Normal link (VLESS-Reality)", `TCP ${s.vless_port}, looks like ${s.sni}`],
                [`${s.sni} from here`, h("span", {class: "muted health", "data-health": DISGUISE})],
                ["HY2 link (Hysteria2)", s.hy2 ? `UDP ${s.hy2_port}` : "off"],
                ["Subscription page", `${s.domain}:${s.sub_port}`], ["sing-box", s.version]];
  return h("section", {class: "card"}, h("h2", {}, "Settings"),
    h("dl", {}, info.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
    h("p", {class: "muted"}, "To change ports or the site the VPN looks like, edit the settings at the top of setup.sh and run it again. Links and keys are kept."),
    h("div", {class: "row"},
      h("div", {class: "grow"}, h("div", {class: "name"}, "Backup"),
        h("div", {class: "muted"}, "One file with your keys, countries, links, proxy logins and settings, so keep it private. To put it back on this or a new server, copy it there and run: vpn restore FILE")),
      h("a", {class: "button", href: "api/backup", download: ""}, "Download backup")),
    f);
}

api("GET", "me").then(r => r.ok ? load() : showLogin()).catch(() => showLogin());
""".replace("__LOGO__", json.dumps(LOGO_SVG))

FAILS = {}
FAILS_LOCK = threading.Lock()


class Panel(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "panel", ""

    def log_message(self, fmt, *args):  # no request logs: paths and links are secrets here
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8", headers=()):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                     ("Referrer-Policy", "no-referrer"),
                     ("Content-Security-Policy", "default-src 'self'; img-src 'self'; frame-ancestors 'none'; "
                                                 "base-uri 'none'; form-action 'self'")) + tuple(headers):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def client_ip(self):  # Caddy sets this; the panel itself only listens on 127.0.0.1
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    def session(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "vpn_session":
                return v
        return ""

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 65536:
            raise Fail("That request is too large.")
        if not n:
            return {}
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            raise Fail("Bad request.")
        if not isinstance(data, dict):
            raise Fail("Bad request.")
        return data

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_DELETE(self):
        self.handle_any("DELETE")

    def handle_any(self, method):
        path = urllib.parse.urlsplit(self.path).path
        try:
            if method == "GET" and path in ("/", "/index.html"):
                return self.send(200, INDEX_HTML, "text/html; charset=utf-8")
            if method == "GET" and path == "/app.js":
                return self.send(200, APP_JS, "text/javascript; charset=utf-8")
            if method == "GET" and path == "/app.css":
                return self.send(200, APP_CSS, "text/css; charset=utf-8")
            if method == "GET" and path == "/favicon.svg":
                return self.send(200, FAVICON_SVG, "image/svg+xml")
            if not path.startswith("/api/"):
                return self.send(404, {"error": "Not found."})
            if method != "GET" and self.headers.get("X-VPN") != "1":  # blocks cross-site form posts
                return self.send(403, {"error": "Forbidden."})
            parts = [urllib.parse.unquote(p) for p in path[len("/api/"):].split("/") if p]
            s = load(S_PATH)
            if parts == ["me"]:
                return self.send(200, {"ok": valid_session(s, self.session())})
            if parts == ["login"] and method == "POST":
                return self.login(s)
            if not valid_session(s, self.session()):
                return self.send(401, {"error": "Please log in."})
            return self.route(method, parts, s)
        except Fail as e:
            return self.send(400, {"error": str(e)})
        except Exception as e:  # keep serving; the details go to the service log
            sys.stderr.write("panel error: %r\n" % (e,))
            sys.stderr.flush()
            return self.send(500, {"error": "Something went wrong on the server. On the server, run: vpn status"})

    def login(self, s):
        ip, now = self.client_ip(), time.time()
        with FAILS_LOCK:
            count, since = FAILS.get(ip, (0, now))
            if now - since > 600:
                count, since = 0, now
        if count >= 5:
            return self.send(429, {"error": "Too many wrong passwords. Wait 10 minutes and try again."})
        if not check_pw(str(self.body().get("password", "")), s.get("panel_hash", "")):
            with FAILS_LOCK:
                FAILS[ip] = (count + 1, since)
            time.sleep(1)
            return self.send(401, {"error": "Wrong password."})
        with FAILS_LOCK:
            FAILS.pop(ip, None)
        return self.send(200, {"ok": True}, headers=[("Set-Cookie", cookie(make_session(s)))])

    def route(self, method, p, s):
        if p == ["logout"] and method == "POST":
            return self.send(200, {"ok": True}, headers=[("Set-Cookie", cookie("", 0))])
        if p == ["state"] and method == "GET":
            return self.send(200, State().public())
        if p == ["live"] and method == "GET":
            return self.send(200, guard_status())
        if p == ["history"] and method == "GET":
            return self.send(200, load(os.path.join(os.path.dirname(GUARD_STATUS), "history.json"), {}))
        if p == ["backup"] and method == "GET":
            with Locked():
                data = make_backup()
            name = "continet-personal-backup-%s.tgz" % time.strftime("%Y-%m-%d")
            return self.send(200, data, "application/gzip",
                             headers=[("Content-Disposition", 'attachment; filename="%s"' % name)])
        if len(p) == 3 and p[0] == "subs" and p[2] == "qr" and method == "GET":
            st = State()
            rc, out, _ = run(["qrencode", "-t", "SVG", "-o", "-", st.sub_url(st.sub(p[1], id_only=True))])
            return self.send(200, out, "image/svg+xml") if rc == 0 else self.send(404, {"error": "No QR."})
        if p == ["password"] and method == "POST":
            b = self.body()
            if not check_pw(str(b.get("current", "")), s.get("panel_hash", "")):
                raise Fail("The current password is wrong.")
            new = str(b.get("new", ""))
            if len(new) < 8:
                raise Fail("Use at least 8 characters.")
            with Locked():
                s = load(S_PATH)
                s["panel_hash"] = hash_pw(new)
                save_json(S_PATH, s)
                if os.path.exists(FIRST_PW):
                    os.unlink(FIRST_PW)
            return self.send(200, {"message": "Password changed."}, headers=[("Set-Cookie", cookie(make_session(s)))])
        if p[:1] in (["wg"], ["wg-nord"]):
            return self.wireguard(method, p, s)
        if method == "POST" and len(p) == 3 and p[0] == "nodes" and p[2] == "speed":
            msg = run_speed(s, State().node(p[1]))
            return self.send(200, {"message": msg, "state": State().public()})
        b = self.body() if method == "POST" else {}
        with Locked():
            st = State()
            msg = self.change(st, method, p, b)
            return self.send(200, {"message": msg, "state": st.public()})

    def wireguard(self, m, p, s):
        """WireGuard changes. Trying a config out and asking NordVPN take a few seconds, so that happens
        first, and only the change itself holds the lock."""
        b = self.body() if m == "POST" else {}
        if m == "GET" and p == ["wg-nord", "countries"]:
            have = {n.get("nord_wg") for n in State().nodes}
            return self.send(200, {"countries": [dict(c, flag=flag(c["code"]), added=c["code"] in have)
                                                 for c in nord_countries()]})
        if m == "POST" and p == ["wg-nord", "login"]:
            token, key = nord_wg_key(str(b.get("token", "")))
            op = lambda st: st.nord_wg_login(token, key)
        elif m == "DELETE" and p == ["wg-nord"]:
            op = lambda st: st.nord_wg_forget()
        elif m == "POST" and p == ["wg-nord", "add"]:
            wg, extra = nord_wg(s, str(b.get("country", "")))
            if any(n.get("nord_wg") == extra["nord_wg"] for n in State().nodes):
                raise Fail("That NordVPN country is already added.")
            info = wg_ready(wg)
            op = lambda st: st.add_wg("", wg, info, extra)
        elif m == "POST" and p == ["wg"]:
            wg = parse_wg(b.get("config", ""))
            name = str(b.get("name") or "").strip()
            if name:
                State().check_name(name)
            info = wg_ready(wg)
            op = lambda st: st.add_wg(name, wg, info)
        elif m == "POST" and len(p) == 3 and p[0] == "wg" and p[2] == "replace":
            if not State().node(p[1]).get("wg"):
                raise Fail("%s isn't a WireGuard country." % p[1])
            wg = parse_wg(b.get("config", ""))
            info = wg_ready(wg)
            op = lambda st: st.replace_wg(p[1], wg, info)
        elif m == "POST" and len(p) == 3 and p[0] == "wg" and p[2] == "server":
            n = State().node(p[1])
            if not n.get("nord_wg"):
                raise Fail("Only NordVPN WireGuard countries can switch servers here. For others, replace the config.")
            wg, extra = nord_wg(s, n["nord_wg"], avoid=n["wg"].get("label", ""))
            info = wg_ready(wg)
            op = lambda st: st.replace_wg(p[1], wg, info, extra)
        else:
            raise Fail("Unknown action.")
        with Locked():
            st = State()
            msg = op(st)
            return self.send(200, {"message": msg, "state": st.public()})

    @staticmethod
    def change(st, m, p, b):
        if m == "POST" and p == ["nodes"]:
            return st.add_node(str(b.get("name", "")).strip(), parse_proxy(str(b.get("proxy", ""))),
                               parse_count(b.get("limit"), "A thread limit", 100000) or 0)
        if m == "POST" and p == ["nodes-order"]:
            return st.reorder([str(x) for x in b.get("names") or []])
        if len(p) >= 2 and p[0] == "nodes":
            if m == "DELETE" and len(p) == 2:
                return st.remove_node(p[1])
            if m == "POST" and len(p) == 2:
                name = b.get("name")
                return st.edit_node(p[1], None if name is None else str(name), str(b.get("proxy") or ""), b.get("limit"))
            if m == "POST" and p[2:] == ["test"]:
                return st.test_node(p[1])
        if m == "POST" and p == ["nord"]:
            return st.nord_activate(bool(b.get("active")))
        if m == "POST" and p == ["nord", "login"]:
            return st.nord_login(str(b.get("user", "")), str(b.get("pass", "")))
        if m == "POST" and len(p) == 3 and p[:2] == ["nord", "places"]:
            return st.nord_place(p[2], bool(b.get("on")))
        if m == "POST" and p == ["subs"]:
            return st.add_sub(str(b.get("name", "")))
        if len(p) >= 2 and p[0] == "subs":
            st.sub(p[1], id_only=True)  # Panel requests must never resolve a name.
            if m == "DELETE" and len(p) == 2:
                return st.remove_sub(p[1])
            if m == "POST" and len(p) == 2:
                return st.edit_sub(p[1], b)
            if m == "POST" and p[2:] == ["reset"]:
                return st.reset_sub(p[1])
            if m == "POST" and p[2:] == ["usage-reset"]:
                return st.reset_usage(p[1])
            if m == "POST" and p[2:] == ["extend"]:
                return st.extend_sub(p[1])
        if p == ["telegram"]:
            if m == "POST":
                return st.tg_token(str(b.get("token", "")))
            if m == "DELETE":
                return st.tg_off()
        if m == "POST" and p == ["telegram", "find"]:
            return st.tg_find()
        if m == "POST" and p == ["telegram", "test"]:
            return st.tg_test()
        raise Fail("Unknown action.")


class PanelServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------------------------------------------------------------- commands

USAGE = """ContiNET Personal: manage this VPN server.

vpn list                 show your countries and subscription links
vpn add [NAME]           add a SOCKS5 proxy (asks for it); named after its country unless you give a NAME
vpn rename NAME NEW      give a country its own name; vpn rename NAME auto names it after its country again
vpn change NAME          put a new proxy behind a country; its links stay the same
vpn remove NAME          delete a country
vpn sub [LINK]           show subscription links and QR codes (import one, then just refresh)
vpn links NAME [LINK]    show one country's single links and QR codes
vpn test                 check each country's exit IP (and update its flag)
vpn usage                live: threads per country, devices and data per link
vpn speed [NAME]         speed test from this server through one country, or all of them
vpn limit NAME [N|off]   most connections a country's proxy allows at once (its threads)
vpn devices LINK [N|off] most devices that can use a link at once
vpn quota LINK [GB|off] [DAY]   data per month for a link, resetting on DAY (1-28)
vpn quota LINK reset     set a link's data for this month back to zero
vpn ends LINK [DATE|off] last day a link works, like 2027-01-31 (after it, its devices can't connect)
vpn extend LINK          one more month for a link (from its end date, or from today)
vpn nord                 show NordVPN's proxy places and which are added
vpn nord login           save your NordVPN service credentials (Nord Account: NordVPN, Set up manually)
vpn nord add PLACE       add a NordVPN place, e.g. vpn nord add amsterdam (vpn nord remove PLACE takes it out)
vpn wg                   show WireGuard countries (Proton VPN, NordVPN, Mullvad, your own...)
vpn wg add FILE [NAME]   add a WireGuard config (a .conf file, or - to paste it) as a country
vpn wg replace NAME FILE put a new WireGuard config behind a country; its links stay the same
vpn wg nord login        save a NordVPN access token, for every Nord country over WireGuard
vpn wg nord list         show NordVPN's countries (vpn wg nord add DE adds Germany)
vpn wg server NAME       move a NordVPN WireGuard country to another recommended server
vpn panel                show the web panel address and login
vpn panel password       set a new panel password
vpn status               show whether everything is running, and the health of each country
vpn alerts [test|off]    Telegram alerts (set them up in the panel, under Telegram alerts)
vpn backup [FILE]        save keys, countries, links and settings to one file (keep it private)
vpn restore FILE         put a backup on this server (set it up with setup.sh first)
vpn restart              rebuild the config and restart the VPN
vpn update               update sing-box and Caddy to their latest versions
vpn uninstall            remove the VPN from this server"""


def qr(text):
    if shutil.which("qrencode"):
        subprocess.run(["qrencode", "-t", "ANSIUTF8", text])


def read_proxy(name):
    """Ask for a proxy (hidden when typed), check it, and return the text as given."""
    if sys.stdin.isatty():
        text = getpass.getpass("Proxy for %s as host:port:user:pass or user:pass@host:port (hidden): " % name)
    else:
        text = sys.stdin.readline()
    parse_proxy(text)
    return text.strip()


def sub_limits(sub):
    return "%s, %s%s" % ("%d devices at once" % sub["devices"] if sub.get("devices") else "any number of devices",
                         "%g GB a month (resets on day %d)" % (sub["quota_gb"], sub.get("reset_day", 1))
                         if sub.get("quota_gb") else "unlimited data",
                         (", ended on %s" if ended(sub) else ", works until %s") % sub["ends"] if sub.get("ends") else "")


def read_text(path):
    if path == "-":
        if sys.stdin.isatty():
            print("Paste the WireGuard config, then press Ctrl-D on an empty line:")
        return sys.stdin.read(65536)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(65536)
    except OSError as e:
        raise Fail("Couldn't read %s: %s." % (path, e.strerror))


def cmd_wg(args):
    st = State()
    if not args:
        for n in st.wg_nodes():
            w = n["wg"]
            print("%-24s WireGuard %s%s, %s" % (st.label(n), w.get("provider") or "", " " + w["label"] if w.get("label") else "",
                                                hostport(w["peer"]["host"], w["peer"]["port"])))
        if not st.wg_nodes():
            print("No WireGuard countries yet. Add one with: vpn wg add FILE")
        print("NordVPN access token: %s" % ("saved" if (st.s.get("nord_wg") or {}).get("key") else "none (vpn wg nord login)"))
        return
    if args[0] == "add" and 2 <= len(args) <= 3:
        wg = parse_wg(read_text(args[1]))
        name = args[2] if len(args) > 2 else ""
        if name:
            st.check_name(name)
        info = wg_ready(wg)
        with Locked():
            return print(State().add_wg(name, wg, info))
    if args[0] == "replace" and len(args) == 3:
        if not st.node(args[1]).get("wg"):
            raise Fail("%s isn't a WireGuard country." % args[1])
        wg = parse_wg(read_text(args[2]))
        info = wg_ready(wg)
        with Locked():
            return print(State().replace_wg(args[1], wg, info))
    if args[0] == "server" and len(args) == 2:
        n = st.node(args[1])
        if not n.get("nord_wg"):
            raise Fail("Only NordVPN WireGuard countries can switch servers. For others: vpn wg replace NAME FILE")
        wg, extra = nord_wg(st.s, n["nord_wg"], avoid=n["wg"].get("label", ""))
        info = wg_ready(wg)
        with Locked():
            return print(State().replace_wg(args[1], wg, info, extra))
    if args == ["nord", "login"]:
        token = (getpass.getpass("NordVPN access token (hidden): ") if sys.stdin.isatty() else sys.stdin.readline())
        token, key = nord_wg_key(token)
        with Locked():
            return print(State().nord_wg_login(token, key))
    if args == ["nord", "list"]:
        have = {n.get("nord_wg"): n["name"] for n in st.nodes if n.get("nord_wg")}
        for c in nord_countries():
            print("%s  %s %s%s" % (c["code"], flag(c["code"]), c["name"], "  (added as %s)" % have[c["code"]] if c["code"] in have else ""))
        return
    if args[:2] == ["nord", "add"] and len(args) == 3:
        wg, extra = nord_wg(st.s, args[2])
        if any(n.get("nord_wg") == extra["nord_wg"] for n in st.nodes):
            raise Fail("That NordVPN country is already added.")
        info = wg_ready(wg)
        with Locked():
            return print(State().add_wg("", wg, info, extra))
    print(USAGE)


def cmd_speed(name=None):
    st = State()
    for n in [st.node(name)] if name else st.nodes:
        print("Testing %s..." % n["name"], flush=True)
        print("  " + run_speed(st.s, n))


def cmd_ends(key, value=None):
    sub = State().sub(key)
    if value is None:
        print("%s: %s" % (sub["name"], sub_limits(sub)))
        return
    with Locked():
        st = State()
        st.edit_sub(key, {"ends": value})
        print("%s: %s" % (st.sub(key)["name"], sub_limits(st.sub(key))))


def cmd_extend(key):
    with Locked():
        print(State().extend_sub(key))


def cmd_alerts(args):
    st = State()
    tg = st.s.get("telegram") or {}
    if args == ["test"]:
        return print(st.tg_test())
    if args == ["off"]:
        with Locked():
            return print(State().tg_off())
    if not tg.get("chat"):
        print("Telegram alerts aren't set up. In the panel, under Telegram alerts, add your bot's token.")
    else:
        print("Telegram alerts go to %s through @%s. Test them with: vpn alerts test" % (tg["to"], tg["bot"]))
    print("Recent alerts:")
    out = run(["journalctl", "-u", SVC_GUARD, "--no-pager", "-o", "cat", "-n", "2000"])[1]
    lines = [l.split("guard: alert: ", 1)[1] for l in out.splitlines() if "guard: alert: " in l][-10:]
    print("\n".join("  " + l for l in lines) or "  none")


def cmd_backup(path=None):
    path = path or "/root/continet-personal-backup-%s.tgz" % time.strftime("%Y-%m-%d")
    with Locked():
        data = make_backup()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
    print("Saved %s. It holds your keys, links and proxy logins, so keep it private." % path)
    print("To put it back on this or a new server (set it up with setup.sh first): vpn restore %s" % path)


def cmd_restore(path, yes=False):
    if not os.path.exists(SB):
        raise Fail("Set this server up first (sh setup.sh), then run: vpn restore %s" % path)
    files, s = read_backup(path)
    nodes = json.loads(files["nodes.json"].decode("utf-8"))
    if not yes:
        try:
            answer = input("Replace this server's countries, links, keys and panel password with the ones in %s? "
                           "[y/N] " % path)
        except EOFError:
            answer = ""
        if answer.strip().lower() != "y":
            print("Nothing changed.")
            return
    old = load(S_PATH, {}).get("subdomain")
    # Rebuild the rest the way setup does, with the backup's settings and this server's address.
    sslip = re.sub(r"[.:]", "-", s.get("ip", "")) + ".sslip.io"
    direct = next(n for n in nodes if isinstance(n, dict) and n.get("direct"))
    env = {"VLESS_PORT": s.get("vless_port", 443), "HY2_PORT": s.get("hy2_port", 443), "SUB_PORT": s.get("sub_port", 8443),
           "SUB_HTTP_PORT": s.get("sub_http_port", 80), "PANEL_PORT": s.get("panel_port", 8099),
           "API_PORT": s.get("api_port", 8098), "PROBE_PORT": s.get("probe_port", 8097),
           "REALITY_SNI": s.get("sni", "www.microsoft.com"),
           "HY2_SNI": s.get("hy2_sni", "bing.com"), "HY2": "yes" if s.get("hy2", True) else "no",
           "PANEL": "yes" if s.get("panel", True) else "no",
           "SUB_DOMAIN": s["subdomain"] if s.get("subdomain") and s["subdomain"] != sslip else "",
           "SERVER_NAME": "" if direct.get("auto", True) else direct["name"], "PANEL_PASSWORD": "", "PUBLIC_IP": ""}
    # Rebuild in memory and validate both services before changing any live files.
    try:
        subs = json.loads(files["subs.json"])
        usage = json.loads(files.get("usage.json", b'{"subs": {}}'))
        if not s.get("panel_hash") or not isinstance(usage["subs"], dict):
            raise Fail("Incomplete panel or usage settings in the backup.")
        for field in ("token", "id", "name"):
            if len({x[field] for x in subs}) != len(subs):
                raise Fail("Duplicate link %s in the backup." % field)
        if any(not TOKEN_RE.fullmatch(x["token"]) for x in subs):
            raise Fail("Invalid subscription token in the backup.")
        st = State(s, nodes, subs)
        caddy = prepare_settings(st, {k: str(v) for k, v in env.items()}.get)
        with tempfile.TemporaryDirectory() as stage:
            for name in ("cert.pem", "key.pem"):
                write_file(os.path.join(stage, name), files[name].decode("utf-8"), owner=None)
            st.checked_config(usage, cert_dir=stage)
            staged = os.path.join(stage, "Caddyfile")
            write_file(staged, caddy, owner=None)
            if run([CADDY, "adapt", "--config", staged, "--adapter", "caddyfile"])[0]:
                raise Fail("Caddy rejected the backup's settings.")
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise Fail("Incomplete or invalid backup settings.") from e

    # Stop before locking so the old guard can finish its last flush.
    if not svc("stop", SVC_GUARD):
        raise Fail("Could not stop the guard. No settings changed.")
    try:
        with Locked(), rollback_files(CERT, KEY, CADDYFILE, FIRST_PW) as rollback:
            if os.path.exists(S_PATH):
                fd, safe = tempfile.mkstemp(dir="/root", prefix="vpn-before-restore-", suffix=".tgz")
                with os.fdopen(fd, "wb") as f:
                    f.write(make_backup())
                print("Saved what was here first: %s" % safe)
            for target in (CERT, KEY):
                write_file(target, files[os.path.basename(target)].decode("utf-8"))
            with contextlib.suppress(FileNotFoundError):
                os.unlink(FIRST_PW)
            save_json(USAGE_PATH, usage)
            st.save()
            write_file(CADDYFILE, caddy, 0o640, ("root", WEB_USER))
            write_file(SB_CONF, st.checked_config(usage))
            rollback.recover = restart_restored_services
            restart_restored_services()
    finally:
        if not svc("active", SVC_GUARD) and not svc("start", SVC_GUARD):
            print("Guard did not start. Check vpn status.", file=sys.stderr)
    now = load(S_PATH).get("subdomain")
    print("Restored %s." % path)
    if old and now != old:
        print("This server's address isn't the one in the backup, so each link's address changed. Import them "
              "again from: vpn sub (the keys are the same).")


def cmd_list():
    st = State()
    for n in st.nodes:
        where = ("this server itself" if n.get("direct") else
                 "WireGuard " + hostport(n["wg"]["peer"]["host"], n["wg"]["peer"]["port"]) if n.get("wg") else
                 "proxy " + hostport(n["host"], n["port"]))
        if n.get("limit"):
            where += ", at most %d threads" % n["limit"]
        print("%-24s %s" % (st.label(n), where))
    print()
    for sub in st.subs:
        print("Link %s: %s (%s)" % (sub["name"], ", ".join(sub["nodes"]) or "no countries", sub_limits(sub)))


def cmd_limit(name, value=None):
    n = State().node(name)
    if value is None:
        print("%s: %s" % (name, "at most %d threads at once" % n["limit"] if n.get("limit") else "no thread limit"))
        return
    with Locked():
        print(State().edit_node(name, name, "", value))


def cmd_devices(key, value=None):
    sub = State().sub(key)
    if value is None:
        print("%s: %s" % (sub["name"], sub_limits(sub)))
        return
    with Locked():
        print(State().edit_sub(key, {"devices": value}))


def cmd_quota(key, value=None, day=None):
    sub = State().sub(key)
    if value is None:
        print("%s: %s" % (sub["name"], sub_limits(sub)))
        return
    with Locked():
        st = State()
        if value == "reset" and day is None:
            print(st.reset_usage(key))
            return
        changes = {"quota_gb": value}
        if day is not None:
            changes["reset_day"] = day
        print(st.edit_sub(key, changes))


def cmd_usage():
    st, live, usage = State(), guard_status(), load_usage()
    if not live.get("ok"):
        print(live.get("error"))
    print("Countries:")
    for n in st.nodes:
        x = (live.get("nodes") or {}).get(n["name"])
        lim = n.get("limit")
        now = ("%d of %d threads in use" % (x["open"], lim) if lim else "%d connections open" % x["open"]) if x else "?"
        extra = ", %d idle, peak %d in the last hour, %d idle closed today" % (x["idle"], x["peak"], x["freed"]) if x else ""
        print("  %-14s %s%s" % (n["name"], now, extra))
    print("Links:")
    for sub in st.subs:
        x = (live.get("subs") or {}).get(sub["id"])
        rec = sub_usage(sub, usage)
        used = x["used"] if x else rec["up"] + rec["down"]
        start = datetime.datetime.strptime(rec["start"], "%Y-%m-%d").date()
        data = ("%s of %g GB used, resets %s" % (fmt_bytes(used), sub["quota_gb"], next_reset(start))
                if sub.get("quota_gb") else "%s used since %s" % (fmt_bytes(used), rec["start"]))
        if sub.get("quota_gb") and used >= sub["quota_gb"] * GIB:
            data += " (OUT OF DATA: its devices can't connect)"
        devs = ", ".join("%s (%d connection%s)" % (ip, c, "" if c == 1 else "s") for ip, c, _ in x["devices"]) if x else "?"
        print("  %s: %s" % (sub["name"], data))
        print("    devices now%s: %s" % (" (limit %d)" % sub["devices"] if sub.get("devices") else "", devs or "none"))
        if x and x["refused"]:
            print("    turned away for the device limit: %s" % ", ".join("%s %ds ago" % (ip, t) for ip, t in x["refused"]))


def cmd_add(name=None):
    if name:
        State().check_name(name)
    proxy = parse_proxy(read_proxy(name or "the new country"))
    with Locked():
        print(State().add_node(name or "", proxy))


def cmd_nord(args):
    sub = args[0] if args else ""
    if not args:
        st = State()
        pub = st.nord_public()
        print("NordVPN proxies: %s, credentials %s" % ("on" if pub["active"] else "off", "saved" if pub["credentials"] else "not saved"))
        for x in pub["places"]:
            print("  %-12s %-28s %s" % (x["id"], x["label"], ("added as " + x["node"]) if x["node"] else ""))
        return
    if sub == "login" and len(args) == 1:
        if sys.stdin.isatty():
            user = input("Service credentials username: ")
            pw = getpass.getpass("Service credentials password (hidden): ")
        else:
            user, pw = sys.stdin.readline(), sys.stdin.readline()
        with Locked():
            print(State().nord_login(user, pw))
    elif sub in ("add", "remove") and len(args) == 2:
        with Locked():
            print(State().nord_place(args[1], sub == "add"))
    elif sub == "off" and len(args) == 1:
        with Locked():
            print(State().nord_activate(False))
    else:
        print(USAGE)


def cmd_setup_nord(places=""):
    """Used by setup.sh: username and password on stdin (both may be blank), then a comma list of places."""
    user, pw = sys.stdin.readline().strip(), sys.stdin.readline().strip()
    if user and pw:
        with Locked():
            print(State().nord_login(user, pw))
    for place in [x.strip().lower().replace(" ", "-") for x in (places or "").split(",") if x.strip()]:
        with Locked():
            print(State().nord_place(place, True))


def cmd_rename(name, new):
    with Locked():
        print(State().edit_node(name, "" if new.lower() == "auto" else new))


def cmd_setup_proxy(limit=None):
    """Used by setup.sh: one PROXIES line on stdin, "proxy" or "Name=proxy". Updates the country with that
    name or that proxy address if there is one, otherwise adds it."""
    line = sys.stdin.readline().strip()
    head, eq, rest = line.partition("=")
    name, spec = (head.strip(), rest.strip()) if eq and NAME_RE.match(head.strip()) else ("", line)
    proxy = parse_proxy(spec)
    with Locked():
        st = State()
        n = (next((x for x in st.nodes if name and x["name"] == name), None) or
             next((x for x in st.nodes if not x.get("direct") and x.get("host") == proxy["host"]
                   and x.get("port") == proxy["port"]), None))
        if n:
            print(st.edit_node(n["name"], name or None, spec, limit or None))
        else:
            print(st.add_node(name, proxy, parse_count(limit or None, "PROXY_LIMIT", 100000) or 0))


def cmd_change(name):
    n = State().node(name)
    if n.get("direct"):
        raise Fail("%s is this server itself and has no proxy." % name)
    if n.get("wg"):
        raise Fail("%s is a WireGuard country. Put a new config behind it with: vpn wg replace %s FILE" % (name, name))
    text = read_proxy(name)
    with Locked():
        print(State().edit_node(name, None, text))


def cmd_remove(name, yes=False):
    State().node(name)
    if not yes and input("Remove %s from every link? [y/N] " % name).strip().lower() != "y":
        print("Nothing changed.")
        return
    with Locked():
        print(State().remove_node(name))


def cmd_sub(key=None):
    st = State()
    with Locked():
        st.write_subs()
    for sub in [st.sub(key)] if key else st.subs:
        url = st.sub_url(sub)
        print("\n%s (%s):\n%s" % (sub["name"], ", ".join(sub["nodes"]) or "no countries", url))
        qr(url)
    if not st.subs:
        print("There are no subscription links. Make one in the panel.")
        return
    code = run(["curl", "-s", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}", st.sub_url(st.subs[0])])[1]
    if code == "200":
        print("The links work.")
    else:
        print("The links aren't answering yet. Check that TCP %s and %s are open in your provider's firewall, "
              "then run: vpn restart" % (st.s.get("sub_port", 8443), st.s.get("sub_http_port", 80)))


def cmd_links(name, key=None):
    st = State()
    st.node(name)
    sub = st.sub(key) if key else next((x for x in st.subs if name in x["nodes"]), None)
    if not sub or name not in sub["nodes"]:
        raise Fail("%s isn't in %s." % (name, "that link" if key else "any link"))
    print("Keys from the link %s:" % sub["name"])
    for link in st.links(sub, name):
        print("\n%s:\n%s" % (urllib.parse.unquote(link.rsplit("#", 1)[1]), link))
        qr(link)


def cmd_test():
    with Locked():
        st = State()
        for n in st.nodes:
            info = exit_info(n, 10 if n.get("direct") else 15)
            if info:
                n["cc"], n["exit"] = info.get("country", ""), fmt_exit(info)
                print("%s exit: %s" % (n["name"], n["exit"]))
            else:
                print("%s exit: no answer. Check its proxy, or swap it with: vpn change %s" % (n["name"], n["name"]))
        st.commit()
        if st.renamed:
            print("Names follow the exits:%s" % st.said_renames())
    print("Flags and names match these exits. If one changed, refresh the subscription in your app.")


def cmd_panel(args):
    st = State()
    if not st.s.get("panel", True):
        raise Fail("The panel is turned off. Set PANEL=yes in setup.sh and run it again.")
    if args[:1] == ["password"]:
        pw = getpass.getpass("New panel password (8+ characters, blank makes one up): ")
        if pw and pw != getpass.getpass("Again: "):
            raise Fail("They don't match. Nothing changed.")
        if pw and len(pw) < 8:
            raise Fail("Use at least 8 characters. Nothing changed.")
        made = not pw
        pw = pw or secrets.token_urlsafe(12)
        with Locked():
            st = State()
            st.s["panel_hash"] = hash_pw(pw)
            save_json(S_PATH, st.s)
            if os.path.exists(FIRST_PW):
                os.unlink(FIRST_PW)
        print("Panel password changed." + (" It is: %s" % pw if made else ""))
        return
    print("ContiNET Personal panel: %s" % st.panel_url())
    try:
        with open(FIRST_PW) as f:
            print("Password:  %s   (change it in the panel)" % f.read().strip())
    except FileNotFoundError:
        print("Password:  the one you set. Forgot it? Run: vpn panel password")


def cmd_status():
    st = State()
    names = [SVC_SB, SVC_CADDY, SVC_GUARD] + ([SVC_PANEL] if st.s.get("panel", True) else [])
    for name in names:
        print("%-14s %s" % (name, "running" if svc("active", name) else "STOPPED"))
    print("sing-box %s, %s" % (sb_version(), run([CADDY, "version"])[1].split(" ")[0].strip() or "Caddy ?"))
    health = guard_status().get("health") or {}
    print("Countries:")
    for name in [n["name"] for n in st.nodes] + [DISGUISE]:
        h = health.get(name)
        label = "%s (VLESS disguise)" % st.s.get("sni") if name == DISGUISE else name
        if not h or (h["ok"] is None and not h["fails"]):
            state = "not checked yet"
        elif h["ok"] is False:
            state = "DOWN for %s: %s" % (fmt_span(h["for"]), h["problem"])
        elif h["fails"]:
            state = "didn't answer the last check (%s); checking again" % h["problem"]
        else:
            state = "working, %d ms (24 h: avg %s ms, %d of %d checks failed; checked %s ago)" % (
                h["ms"] or 0, h.get("avg") or "?", h.get("failed") or 0, h.get("checks") or 0, fmt_span(h["checked"]))
        print("  %-24s %s" % (label, state))
    print("Links: %s" % ", ".join(x["name"] + (" (ended)" if ended(x) else "") for x in st.subs))
    if st.s.get("panel", True):
        print("Panel: %s" % st.panel_url())


def restart_restored_services():
    reload_singbox(restart=True)
    restart_auxiliary(include_guard=False)
    # Start the guard last. Stopping a running guard while holding Locked
    # could deadlock its final usage flush.
    if not svc("enable", SVC_GUARD) or not svc("start", SVC_GUARD):
        raise Fail("Could not start the guard.")
    time.sleep(1)
    if not svc("active", SVC_GUARD):
        raise Fail("Guard exited after startup.")


def cmd_restart():
    restart_auxiliary()
    with Locked():
        print(State().commit(restart=True))


def restart_auxiliary(include_guard=True):
    panel = State().s.get("panel", True)
    services = [(SVC_CADDY, True), (SVC_PANEL, panel)]
    if include_guard:
        services.append((SVC_GUARD, True))
    for name, on in services:
        if on:
            if not svc("enable", name) or not svc("restart", name):
                raise Fail("Could not restart %s." % name)
        else:
            if not svc("stop", name) or not svc("disable", name):
                raise Fail("Could not disable %s." % name)
    time.sleep(2)
    for name, on in services:
        if on and not svc("active", name):
            raise Fail("%s did not start:\n%s" % (name, svc_logs(name)))


ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv7l": "armv7",
        "armv6l": "armv6", "ppc64le": "ppc64le", "riscv64": "riscv64", "s390x": "s390x"}


def latest(repo):
    rc, out, err = run(["curl", "-fsSL", "--max-time", "20", "https://api.github.com/repos/%s/releases/latest" % repo])
    try:
        return json.loads(out)["tag_name"].lstrip("v")
    except (ValueError, KeyError):
        raise Fail("Couldn't ask GitHub for the latest %s (%s)." % (repo, (err or out).strip()[:200]))


def download(url, dest):
    rc, _, err = run(["curl", "-fsSL", "--retry", "2", "--max-time", "300", "-o", dest, url], timeout=320)
    if rc != 0:
        raise Fail("Download failed: %s (%s)" % (url, err.strip()))


def put_binary(data, dest):
    tmp = dest + ".new"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)  # a rename works even while the old one is running


def cmd_update():
    arch = ARCH.get(os.uname().machine)
    if not arch:
        raise Fail("This CPU type (%s) isn't supported." % os.uname().machine)
    want_sb = os.environ.get("SINGBOX_VERSION") or latest("SagerNet/sing-box")
    want_caddy = os.environ.get("CADDY_VERSION") or latest("caddyserver/caddy")
    have_caddy = run([CADDY, "version"])[1].split(" ")[0].strip().lstrip("v")
    changed = []
    with tempfile.TemporaryDirectory() as tmp:
        if (sb_version() if os.path.exists(SB) else "") != want_sb:
            print("Downloading sing-box %s" % want_sb)
            name = "sing-box-%s-linux-%s" % (want_sb, arch)
            download("https://github.com/SagerNet/sing-box/releases/download/v%s/%s.tar.gz" % (want_sb, name),
                     tmp + "/sb.tgz")
            with tarfile.open(tmp + "/sb.tgz") as t:
                put_binary(t.extractfile(name + "/sing-box").read(), SB)
            changed.append(SVC_SB)
        if have_caddy != want_caddy:
            print("Downloading Caddy %s" % want_caddy)
            base = "https://github.com/caddyserver/caddy/releases/download/v%s/caddy_%s_" % (want_caddy, want_caddy)
            fname = "caddy_%s_linux_%s.tar.gz" % (want_caddy, arch)
            download(base + "linux_%s.tar.gz" % arch, tmp + "/caddy.tgz")
            download(base + "checksums.txt", tmp + "/sums")
            with open(tmp + "/sums") as f:
                want = next((l.split()[0] for l in f if l.split()[1:] == [fname]), None)
            with open(tmp + "/caddy.tgz", "rb") as f:
                got = hashlib.sha512(f.read()).hexdigest()
            if want != got:
                raise Fail("The Caddy download didn't match its checksum. Nothing changed.")
            with tarfile.open(tmp + "/caddy.tgz") as t:
                put_binary(t.extractfile("caddy").read(), CADDY)
            changed.append(SVC_CADDY)
    for name in changed:
        if svc("active", name):
            svc("restart", name)
    print("sing-box %s and Caddy %s are installed." % (want_sb, want_caddy) if changed else
          "sing-box %s and Caddy %s are already the latest." % (want_sb, want_caddy))


CADDY_TEMPLATE = """{{
    admin off
    persist_config off
    http_port {http}
    https_port {sub}
}}

{domain}:{sub} {{
    header -Server
{panel}    handle {{
        root * {web}
        header Cache-Control "no-store"
        header Content-Type "text/plain; charset=utf-8"
        templates
        file_server
    }}
}}
"""

CADDY_PANEL = """    redir /{token} /{token}/
    handle_path /{token}/* {{
        reverse_proxy 127.0.0.1:{port}
    }}
"""


def cmd_init():
    """Called by setup.sh: create or update /etc/vpn from the settings it passes in."""
    s, nodes = load(S_PATH, {}), load(N_PATH, [])
    st = State(s, nodes, load(SUBS_PATH, []))
    caddy = prepare_settings(st, os.environ.get)
    if not os.path.exists(SUBS_PATH):
        st.subs = [default_sub(st.s, st.nodes)]
    if not (os.path.exists(CERT) and os.path.exists(KEY)):
        rc, _, err = run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt",
                          "ec_paramgen_curve:prime256v1", "-days", "3650", "-keyout", KEY, "-out", CERT,
                          "-subj", "/CN=" + s["hy2_sni"]])
        if rc != 0:
            raise Fail("Couldn't make the Hysteria2 certificate: " + err.strip())
    for path in (CERT, KEY):
        os.chown(path, *ids(USER))
        os.chmod(path, 0o600)
    st.save()
    write_file(CADDYFILE, caddy, 0o640, ("root", WEB_USER))
    print("Server: %s %s at %s" % (flag(st.direct()["cc"]), s["name"], s["ip"]))


def prepare_settings(st, env):
    s, nodes = st.s, st.nodes
    rc, out, _ = run(["curl", "-s", "--max-time", "10", "https://ipinfo.io/json"])
    try:
        here = json.loads(out) if rc == 0 else {}
    except ValueError:
        here = {}
    ip = env("PUBLIC_IP") or here.get("ip")
    for flagged in ("-4", "-6"):
        if not ip:
            ip = run(["curl", flagged, "-s", "--max-time", "10", "https://api64.ipify.org"])[1].strip()
    ip = ip or s.get("ip")
    if not ip:
        raise Fail("Couldn't find this server's public IP. Set PUBLIC_IP at the top of setup.sh.")
    if not s.get("priv"):
        rc, out, err = run([SB, "generate", "reality-keypair"])
        keys = dict(line.split(": ", 1) for line in out.splitlines() if ": " in line)
        if "PrivateKey" not in keys or "PublicKey" not in keys:
            raise Fail("sing-box couldn't make the server keys: %s" % (err or out or "no output").strip())
        s["priv"], s["pub"] = keys["PrivateKey"].strip(), keys["PublicKey"].strip()
        s["sid"] = run([SB, "generate", "rand", "--hex", "8"])[1].strip()
    s.setdefault("subtok", secrets.token_hex(16))
    direct = next((n for n in nodes if n.get("direct")), None)
    custom = clean_name(env("SERVER_NAME", ""))  # blank: named after the country the server is in
    if custom and any(n["name"] == custom and n is not direct for n in nodes):
        raise Fail("A country is already called %s. Pick another SERVER_NAME." % custom)
    ports = {k: int(env(k.upper(), d)) for k, d in
             (("vless_port", "443"), ("hy2_port", "443"), ("sub_port", "8443"), ("sub_http_port", "80"),
              ("panel_port", "8099"), ("api_port", "8098"), ("probe_port", "8097"))}
    s.update(ports, ip=ip, sni=env("REALITY_SNI", "www.microsoft.com"), hy2_sni=env("HY2_SNI", "bing.com"),
             hy2=env("HY2", "yes") == "yes", panel=env("PANEL", "yes") == "yes",
             subdomain=env("SUB_DOMAIN") or re.sub(r"[.:]", "-", ip) + ".sslip.io")
    s.setdefault("panel_token", secrets.token_hex(12))
    s.setdefault("panel_secret", secrets.token_hex(32))
    s.setdefault("api_secret", secrets.token_hex(24))
    s.setdefault("probe_secret", secrets.token_hex(16))
    if env("PANEL_PASSWORD"):
        s["panel_hash"] = hash_pw(env("PANEL_PASSWORD"))
        if os.path.exists(FIRST_PW):
            os.unlink(FIRST_PW)
    elif not s.get("panel_hash"):
        pw = secrets.token_urlsafe(12)
        s["panel_hash"] = hash_pw(pw)
        write_file(FIRST_PW, pw + "\n")
    if not direct:
        direct = {"name": "Server", "direct": True}
        nodes.insert(0, direct)
    for n in nodes:  # names from older versions now follow their countries too
        n.setdefault("auto", True)
    nord_hand = next((n for n in nodes if n.get("host") in NORD_BY_HOST), None)
    if nord_hand and not (s.get("nord") or {}).get("user"):  # Nord proxies added by hand: keep their login
        s["nord"] = {"user": nord_hand["user"], "pass": nord_hand["pass"], "active": True}
    direct["cc"] = here.get("country") or direct.get("cc", "")
    direct["auto"] = not custom
    old = direct["name"]
    if custom and old != custom:
        st.rename(old, custom)
    st.auto_names()
    st.s["name"] = st.direct()["name"]
    panel = CADDY_PANEL.format(token=s["panel_token"], port=s["panel_port"]) if s["panel"] else ""
    return CADDY_TEMPLATE.format(http=s["sub_http_port"], sub=s["sub_port"], domain=s["subdomain"],
                                 panel=panel, web=WEB)


def cmd_serve():
    s = load(S_PATH)
    if os.geteuid() == 0:
        print("Note: the panel normally runs as the vpn user, not root.", file=sys.stderr)
    httpd = PanelServer(("127.0.0.1", int(s.get("panel_port", 8099))), Panel)
    print("Panel listening on 127.0.0.1:%s" % s.get("panel_port", 8099), flush=True)
    httpd.serve_forever()


def cmd_guard():
    if not load(S_PATH).get("api_secret"):
        raise Fail("The guard needs a newer setup. Run setup.sh again.")
    g, last_err, down_since, said_down = Guard(), None, None, False
    for job in (g.health.run, g.alerts.run):
        threading.Thread(target=job, daemon=True).start()
    print("Guard watching connections", flush=True)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    while not stop.is_set():
        now, err = time.time(), None
        try:
            status = g.tick(now)
            if said_down:
                g.alerts.send("\U0001f7e2 The VPN (sing-box) answers again.")
            down_since, said_down = None, False
        except (OSError, ValueError) as e:  # sing-box restarting, or not answering
            status, err = {"time": now, "ok": False, "error": "sing-box isn't answering the guard."}, repr(e)
            g.totals = None
            down_since = down_since or now
            if not said_down and now - down_since >= 60:
                g.alerts.send("\U0001f534 The VPN (sing-box) hasn't answered for a minute. On the server, run: vpn status")
                said_down = True
        except Exception as e:  # keep guarding; the details go to the service log
            status, err = {"time": now, "ok": False, "error": "The guard hit a problem: %s" % e}, repr(e)
        status["health"] = g.health.snapshot(now)
        if err and err != last_err:
            print("guard: %s" % err, file=sys.stderr, flush=True)
        last_err = err
        try:
            write_file(GUARD_STATUS, json.dumps(status), 0o640, None)
        except OSError:
            pass
        stop.wait(max(0.2, 1 - (time.time() - now)))
    if g.pending:
        g.flush()


def cmd_uninstall():
    if input("Remove the VPN from this server? [y/N] ").strip().lower() != "y":
        print("Nothing changed.")
        return
    for name in (SVC_GUARD, SVC_PANEL, SVC_CADDY, SVC_SB):
        svc("stop", name)
        svc("disable", name)
        path = "/etc/systemd/system/%s.service" % name
        if os.path.exists(path):
            os.unlink(path)
    run(["systemctl", "daemon-reload"])
    for path in (SB, CADDY, "/etc/sysctl.d/99-vpn-bbr.conf"):
        if os.path.exists(path):
            os.unlink(path)
    for path in ("/var/lib/vpn", WEB, os.path.dirname(CADDYFILE)):
        shutil.rmtree(path, ignore_errors=True)
    if input("Also delete the keys and countries in %s? Your links stop working for good. [y/N] "
             % D).strip().lower() == "y":
        shutil.rmtree(D, ignore_errors=True)
        print("Deleted %s." % D)
    else:
        print("Kept %s, so running setup.sh again brings back the same links." % D)
    os.unlink(os.path.abspath(sys.argv[0]))
    print("The VPN is removed.")


def main(argv):
    cmd, args = (argv[1] if len(argv) > 1 else ""), argv[2:]
    if cmd == "serve":
        return cmd_serve()
    if cmd == "guard":
        return cmd_guard()
    if os.geteuid() != 0:
        raise Fail("Run as root first: sudo -i")
    one = args[0] if args else None
    simple = {"list": cmd_list, "test": cmd_test, "status": cmd_status, "restart": cmd_restart, "usage": cmd_usage,
              "update": cmd_update, "init": cmd_init, "uninstall": cmd_uninstall}
    if cmd in simple and not args:
        return simple[cmd]()
    if cmd == "add" and len(args) <= 1:
        return cmd_add(one)
    if cmd in ("change", "remove") and one:
        return {"change": cmd_change, "remove": cmd_remove}[cmd](one)
    if cmd == "rename" and len(args) == 2:
        return cmd_rename(*args)
    if cmd == "setup-proxy" and len(args) <= 1:  # used by setup.sh
        return cmd_setup_proxy(one)
    if cmd == "remove-yes" and one:  # used by scripts
        return cmd_remove(one, yes=True)
    if cmd == "sub" and len(args) <= 1:
        return cmd_sub(one)
    if cmd == "links" and 1 <= len(args) <= 2:
        return cmd_links(one, args[1] if len(args) > 1 else None)
    if cmd == "panel":
        return cmd_panel(args)
    if cmd == "nord":
        return cmd_nord(args)
    if cmd == "setup-nord" and len(args) <= 1:  # used by setup.sh
        return cmd_setup_nord(one)
    if cmd == "limit" and 1 <= len(args) <= 2:
        return cmd_limit(*args)
    if cmd == "devices" and 1 <= len(args) <= 2:
        return cmd_devices(*args)
    if cmd == "quota" and 1 <= len(args) <= 3:
        return cmd_quota(*args)
    if cmd == "wg":
        return cmd_wg(args)
    if cmd == "speed" and len(args) <= 1:
        return cmd_speed(one)
    if cmd == "ends" and 1 <= len(args) <= 2:
        return cmd_ends(*args)
    if cmd == "extend" and len(args) == 1:
        return cmd_extend(one)
    if cmd == "alerts" and len(args) <= 1:
        return cmd_alerts(args)
    if cmd == "backup" and len(args) <= 1:
        return cmd_backup(one)
    if cmd == "restore" and 1 <= len(args) <= 2 and args[1:] in ([], ["--yes"]):
        return cmd_restore(one, yes=args[1:] == ["--yes"])
    if cmd in ("version", "--version"):
        return print("ContiNET Personal %s" % VERSION)
    print(USAGE)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except Fail as e:
        print(e, file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print()
        sys.exit(130)
VPN_PY_EOF
chmod 755 "$VPN.new" && mv -f "$VPN.new" "$VPN"

say "Creating the service users and folders"
mkuser() {
  id -u "$1" >/dev/null 2>&1 && return 0
  local nl; nl=$(command -v nologin 2>/dev/null || echo /bin/false)
  useradd --system --user-group --no-create-home --home-dir /var/lib/vpn --shell "$nl" "$1"
}
mkuser vpn; mkuser vpn-web
mkdir -p /etc/vpn /etc/vpn-web /var/lib/vpn/sing-box /var/lib/vpn/caddy /var/www/vpn-sub
chown -R vpn:vpn /etc/vpn /var/lib/vpn/sing-box; chmod 700 /etc/vpn /var/lib/vpn/sing-box
chown root:vpn-web /etc/vpn-web; chmod 750 /etc/vpn-web
chown vpn-web:vpn-web /var/lib/vpn/caddy; chmod 700 /var/lib/vpn/caddy; chmod 755 /var/lib/vpn
chown -R vpn:vpn-web /var/www/vpn-sub; chmod 2750 /var/www/vpn-sub
find /var/www/vpn-sub -type f -exec chmod 640 {} + 2>/dev/null || true

say "Getting sing-box and Caddy"
"$VPN" update

say "Making keys and settings"
SERVER_NAME="$SERVER_NAME" PANEL="$PANEL" PANEL_PASSWORD="$PANEL_PASSWORD" REALITY_SNI="$REALITY_SNI" \
  HY2="$HY2" HY2_SNI="$HY2_SNI" VLESS_PORT="$VLESS_PORT" HY2_PORT="$HY2_PORT" SUB_PORT="$SUB_PORT" \
  SUB_HTTP_PORT="$SUB_HTTP_PORT" PANEL_PORT="$PANEL_PORT" API_PORT="$API_PORT" PROBE_PORT="$PROBE_PORT" SUB_DOMAIN="$SUB_DOMAIN" \
  PUBLIC_IP="$PUBLIC_IP" "$VPN" init
/usr/local/bin/caddy adapt --config /etc/vpn-web/Caddyfile --adapter caddyfile >/dev/null 2>&1 ||
  die "Caddy didn't accept its settings. Check SUB_DOMAIN and the ports."

say "Setting up the services"
cat > /etc/systemd/system/vpn-sing-box.service <<'EOF'
[Unit]
Description=ContiNET Personal VPN server (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
User=vpn
Group=vpn
ExecStart=/usr/local/bin/sing-box run -c /etc/vpn/sing-box.json -D /var/lib/vpn/sing-box
ExecReload=/bin/kill -HUP $MAINPID
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/vpn-caddy.service <<'EOF'
[Unit]
Description=ContiNET Personal links and panel (Caddy)
After=network-online.target
Wants=network-online.target

[Service]
User=vpn-web
Group=vpn-web
Environment=XDG_DATA_HOME=/var/lib/vpn/caddy XDG_CONFIG_HOME=/var/lib/vpn/caddy
ExecStart=/usr/local/bin/caddy run --config /etc/vpn-web/Caddyfile --adapter caddyfile
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/vpn-panel.service <<'EOF'
[Unit]
Description=ContiNET Personal web panel
After=network.target

[Service]
User=vpn
Group=vpn
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/local/bin/vpn serve
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/vpn-guard.service <<'EOF'
[Unit]
Description=ContiNET Personal guard (thread, device and data limits)
After=vpn-sing-box.service

[Service]
User=vpn
Group=vpn
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/local/bin/vpn guard
RuntimeDirectory=vpn-guard
RuntimeDirectoryMode=0750
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

say "Checking ports"
systemctl stop vpn-guard vpn-panel vpn-caddy vpn-sing-box 2>/dev/null || true
port_user() {  # t|u PORT -> name of the program listening there, or nothing
  ss -H -l"$1"np "sport = :$2" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2 || true
}
if command -v ss >/dev/null 2>&1; then
  checks=("t $VLESS_PORT" "t $SUB_PORT" "t $SUB_HTTP_PORT" "t $PANEL_PORT" "t $API_PORT" "t $PROBE_PORT")
  [ "$HY2" = yes ] && checks+=("u $HY2_PORT")
  for c in "${checks[@]}"; do
    read -r proto port <<< "$c"
    label="$port/$([ "$proto" = t ] && echo TCP || echo UDP)"
    who=$(port_user "$proto" "$port")
    [ -n "$who" ] || continue
    case "$who" in
      sing-box|caddy)  # an earlier, single-file version of this VPN used the stock service names
        echo "Port $label is used by an older $who service. Switching it over to vpn-$who."
        systemctl disable --now "$who" >/dev/null 2>&1 || true
        sleep 1
        [ -z "$(port_user "$proto" "$port")" ] || die "Port $label is still in use by $who. Stop it, then run this again." ;;
      *) die "Port $label is already used by $who. Free it, or pick another port at the top of setup.sh." ;;
    esac
  done
fi

ports=("$VLESS_PORT/tcp" "$SUB_PORT/tcp" "$SUB_HTTP_PORT/tcp"); [ "$HY2" = yes ] && ports+=("$HY2_PORT/udp")
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  say "Opening ports in ufw"
  for p in "${ports[@]}"; do ufw allow "$p" >/dev/null; done
fi

if [ "$BBR" = yes ]; then
  say "Turning on BBR"
  modprobe tcp_bbr 2>/dev/null || true
  printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/99-vpn-bbr.conf
  sysctl -p /etc/sysctl.d/99-vpn-bbr.conf >/dev/null 2>&1 || echo "(BBR isn't available on this kernel; skipping.)"
fi

say "Starting everything"
"$VPN" restart

say "Adding proxy countries"
added=0
while IFS= read -r line; do
  line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
  [ -n "$line" ] || continue
  printf '%s\n' "$line" | "$VPN" setup-proxy "$PROXY_LIMIT"
  added=1
done <<< "$PROXIES"
if [ "$added" = 0 ] && [ -t 0 ] && [ "$(python3 -c 'import json; print(len(json.load(open("/etc/vpn/nodes.json"))))')" = 1 ]; then
  echo "Add your SOCKS5 proxies. Each is named after the country it exits in (you can also do this later in the panel)."
  while read -rsp "Proxy as host:port:user:pass or user:pass@host:port (hidden; just Enter to finish): " p && [ -n "$p" ]; do
    echo
    printf '%s\n' "$p" | "$VPN" setup-proxy "$PROXY_LIMIT" || true
  done
  echo
fi

if [ -n "$NORD_USER$NORD_PASS$NORD_PLACES" ]; then
  say "Adding NordVPN proxies"
  printf '%s\n%s\n' "$NORD_USER" "$NORD_PASS" | "$VPN" setup-nord "$NORD_PLACES" || echo "(Some NordVPN places weren't added; see above.)"
fi

say "Checking exits"
"$VPN" test
say "Your subscription links"
sleep 5
"$VPN" sub
if [ "$PANEL" = yes ]; then say "Your web panel"; "$VPN" panel; fi
echo
echo "ContiNET Personal is ready. If your cloud provider has its own firewall, open: TCP $VLESS_PORT, TCP $SUB_PORT, TCP $SUB_HTTP_PORT$([ "$HY2" = yes ] && echo ", UDP $HY2_PORT")."
echo "Later: vpn list | vpn add | vpn rename NAME NEW | vpn remove NAME | vpn sub | vpn panel | vpn usage | vpn limit NAME N | vpn status"
