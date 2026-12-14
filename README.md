# ContiNET Personal

One script that turns a Debian or Ubuntu server into a VPN with subscription links and a web panel.
Connect to your server and come out on any continent, in any country you have a proxy for.

- **sing-box** serves two kinds of link per country: **VLESS-Reality** (TCP, looks like a visit to
  www.microsoft.com) and **Hysteria2** (UDP, faster on bad connections).
- One node is the server's own connection; every **SOCKS5 proxy** you add becomes another country,
  so you can exit in the USA, Turkey, and so on through one server.
- **Caddy** serves the subscription links and the panel over HTTPS with a free certificate
  (`<ip>.sslip.io`, no domain needed).
- The **web panel** adds, edits, tests, reorders and deletes countries, and sorts them into
  **subscription links**. Each link has its own keys, so you can give one to family and revoke it
  without touching yours.
- **Names and flags follow the real exits.** Setup looks up where the server and each proxy come out,
  so your app shows 🇯🇵 Japan, 🇺🇸 USA, 🇹🇷 Turkey, and USA-1 and USA-2 for two proxies in the same
  country. You can give any country its own name instead. The subscription shows up as ContiNET Personal.
- **NordVPN SOCKS5:** turn on NordVPN proxies in the panel, paste your Nord service credentials and
  tick places in the Netherlands, Sweden and the USA. Each becomes another country.
- **WireGuard:** add any WireGuard config (Proton VPN, Mullvad, Surfshark, your own server) as a
  country, or every NordVPN country with a Nord access token. The tunnel runs from your server to the
  VPN; your phone still only connects to your server.
- **Limits:** a thread limit per proxy country so the proxy never runs out, plus a number of devices,
  a monthly data allowance and an end date per subscription link. Shadowrocket shows each link's data
  used, and a blocked link shows why ("⛔ Out of data · back Jan 1").
- **Health watch:** every few minutes each country is tested through its proxy, and so is the site
  the normal link looks like. The panel shows which work, each country's latency over the last 24
  hours, and which are down and since when. A speed test measures download and upload per country.
- **Telegram alerts** when a country goes down or comes back, when a link runs low, runs out or ends,
  and when the VPN stops answering.
- **Backups:** one file with everything, from the panel or `vpn backup`; `vpn restore` puts it back.

![The web panel](panel-screenshot.png)

## Install

On a fresh Debian or Ubuntu server, log in, become root (`sudo -i`) and run:

```bash
curl -fsSL https://raw.githubusercontent.com/qpfkt/ContiNET-Personal/main/setup.sh -o setup.sh && sh setup.sh
```

To change settings first (see below), download it, edit the top of `setup.sh`, then run `sh setup.sh`.
You can also paste [`paste-into-server.txt`](paste-into-server.txt) into the server's terminal
(open it, press *Raw*, copy everything), or clone the repo:

```bash
git clone https://github.com/qpfkt/ContiNET-Personal && sh ContiNET-Personal/setup.sh
```

Setup names the server after the country it's in, asks for your proxies (each is named after the
country it exits in), then installs and starts everything. At the end it prints your subscription
link, the panel address and the panel password. If your cloud provider has its own firewall, open
**TCP 443, UDP 443, TCP 8443 and TCP 80** there (see [Firewall](#firewall)).

Running `setup.sh` again is safe: keys, links and countries are kept, and settings you changed at
the top of the file are applied.

## Firewall

If `ufw` is active on the server, setup opens these ports in it. Most cloud providers also have a
firewall of their own, outside the server, and the ports have to be open there too: Tencent Cloud Lighthouse
calls it *Firewall*; Tencent CVM, Alibaba Cloud and AWS call it *Security groups*; Oracle Cloud calls
it *Security lists*; Google Cloud, *VPC firewall rules*; Azure, *Network security group*.

| Open | For | Setting |
|---|---|---|
| TCP 443 | The normal link (VLESS-Reality) | `VLESS_PORT` |
| UDP 443 | The HY2 link (Hysteria2). Easy to miss: many firewall rules only cover TCP | `HY2_PORT` |
| TCP 8443 | Subscription links and the panel | `SUB_PORT` |
| TCP 80 | Caddy's free HTTPS certificate for port 8443. Keep it open: the certificate renews regularly | `SUB_HTTP_PORT` |

If you change a port in the settings, open that one instead. Setup prints the list for your settings
when it finishes.

Keep 8099 (`PANEL_PORT`), 8098 (`API_PORT`) and 8097 (`PROBE_PORT`) closed. They only listen on the
server itself (127.0.0.1), for the panel behind Caddy, the guard and the health checks, so opening them
does nothing useful.

Outgoing traffic is allowed by default almost everywhere. If your provider limits it, the server needs
to reach DNS, HTTPS (TCP 443: downloads, exit and health checks, speed tests, Telegram), your SOCKS5
proxies' ports (NordVPN's is TCP 1080) and your WireGuard servers' ports (usually UDP 51820).

## Settings

The top of `setup.sh` holds the settings. Leave them blank for automatic.

| Setting | Default | What it does |
|---|---|---|
| `SERVER_NAME` | the server's country | Name of the server's own node in your app, e.g. Japan |
| `PANEL` | `yes` | Turn the web panel on or off |
| `PANEL_PASSWORD` | made up and shown | Panel password. See it again with `vpn panel` until you change it |
| `PROXIES` | asks you | Proxies to add, one per line: `host:port:user:pass` or `user:pass@host:port`. Each is named after its country; write `Name=proxy` to pick a name |
| `PROXY_LIMIT` | none | Thread limit for those proxies: the most connections each allows at once, e.g. `100` |
| `NORD_USER` / `NORD_PASS` | none | Your NordVPN service credentials, to add Nord's proxies (see below) |
| `NORD_PLACES` | none | Nord places to add, e.g. `amsterdam, stockholm, los-angeles` |
| `REALITY_SNI` | `www.microsoft.com` | The site the normal link looks like |
| `HY2` | `yes` | Also make Hysteria2 links |
| `HY2_SNI` | `bing.com` | Name in the Hysteria2 certificate |
| `VLESS_PORT` / `HY2_PORT` | `443` / `443` | VPN ports (TCP / UDP) |
| `SUB_PORT` | `8443` | HTTPS port for subscription links and the panel |
| `SUB_HTTP_PORT` | `80` | Needed for the free certificate; keep it 80 |
| `PANEL_PORT` | `8099` | Local port behind Caddy; only change it if something else uses it |
| `API_PORT` | `8098` | Local port the guard uses to see and close connections; only change it if it's taken |
| `PROBE_PORT` | `8097` | Local port health checks use to reach WireGuard countries; only change it if it's taken |
| `SUB_DOMAIN` | `<ip>.sslip.io` | Your own domain for the links, if you have one |
| `PUBLIC_IP` | detected | The server's public IP |
| `BBR` | `yes` | Faster TCP congestion control |

If you fill in `PROXIES` or `PANEL_PASSWORD`, keep that copy to yourself. Name it `setup.local.sh`
and git will ignore it.

## The panel

`vpn panel` shows its address (a secret path on your subscription address) and the login.

The panel has six tabs: Countries, NordVPN SOCKS5, WireGuard, Links, Alerts and Settings. A red dot on a tab means
something there needs a look (a country down, a link out of data or ended), and while a country is
down a red banner above the tabs says which; tap it to go there.

- **Countries:** add a proxy (optionally with a name and a thread limit), change its proxy or
  limit, give it your own name (a blank name goes back to its country's name), test where it exits,
  move it up or down (the order your app shows, which also decides USA-1 and USA-2), or delete it.
  Each country shows live how many connections it has open and how many are idle, whether its last
  health check worked, its latency over the last 24 hours, and its last speed test.
- **NordVPN SOCKS5:** the switch turns them on; the ⓘ shows how to get your service credentials.
  Paste them (ContiNET Personal checks them with Nord first), then tick the places you want. Unticking a place
  removes it, and turning the switch off removes them all.
- **WireGuard:** paste a WireGuard config or pick its `.conf` file, or add NordVPN countries with an
  access token; replace a config, move a Nord country to a new server, or delete one (see below).
- **Subscription links:** create a link, tick the countries it should have, copy it or show its QR
  code. *New link* gives it a new address and new keys and retires the old one. *Add new countries
  automatically* puts countries you add later into that link too. *Limits* sets how many devices can
  use it at once, how much data it gets a month and the last day it works (*+1 month* adds a month).
  Each link shows live which devices are connected and how much data it has used.
- **Telegram alerts:** connect your own bot (see below).
- **Settings:** change the panel password, see ports and versions, check the site the normal link
  looks like, and download a backup.

Proxy passwords are never sent to the browser. The panel runs as an unprivileged `vpn` user behind
Caddy, needs the password to do anything, and blocks repeated wrong passwords for 10 minutes.

## The vpn command

```
vpn list                 show your countries and subscription links
vpn add [NAME]           add a SOCKS5 proxy (asks for it); named after its country unless you give a NAME
vpn rename NAME NEW      give a country its own name; vpn rename NAME auto names it after its country again
vpn change NAME          put a new proxy behind a country; its links stay the same
vpn remove NAME          delete a country
vpn sub [LINK]           show subscription links and QR codes
vpn links NAME [LINK]    show one country's single links and QR codes
vpn test                 check each country's exit IP (and update its flag)
vpn usage                live: threads per country, devices and data per link
vpn speed [NAME]         speed test from this server through one country, or all of them
vpn limit NAME [N|off]   most connections a country's proxy allows at once (its threads)
vpn devices LINK [N|off] most devices that can use a link at once
vpn quota LINK [GB|off] [DAY]   data per month for a link, resetting on DAY (1-28)
vpn quota LINK reset     set a link's data for this month back to zero
vpn ends LINK [DATE|off] last day a link works, like 2027-01-31
vpn extend LINK          one more month for a link (from its end date, or from today)
vpn nord                 show NordVPN's proxy places and which are added
vpn nord login           save your NordVPN service credentials
vpn nord add PLACE       add a NordVPN place, e.g. vpn nord add amsterdam (vpn nord remove PLACE takes it out)
vpn wg                   show WireGuard countries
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
vpn uninstall            remove the VPN from this server
```

The command and the panel share the same data, so use whichever is handy. `LINK` is a link's name
in quotes, like `"All countries"`, or its id (the default link's id is `all`).

## Names

Every country is named after where it really exits, checked through its proxy when you add it, when
you press *Test* and with `vpn test`: Japan, USA, Turkey, UK, Hong Kong and so on, with a matching
flag. When two exit in the same country they become USA-1 and USA-2, numbered top to bottom; delete
one and the other is plain USA again. A name you pick yourself stays put. Renaming never changes a
country's keys, so your app keeps working; refresh the subscription to see the new names.

The subscription itself is called ContiNET Personal (other links are called ContiNET Personal plus the link's name).
Shadowrocket reads that from a `REMARKS=` line in the subscription. Other apps read it from the
`Profile-Title` and `Content-Disposition` headers.

## NordVPN SOCKS5

If you have a NordVPN account, its SOCKS5 proxies can be extra countries. Your phone never connects
to Nord itself: it connects to your server as usual, and the server connects to Nord. So the Nord
countries work anywhere your links work, even where NordVPN's own app is blocked.

To get your service credentials (they're not your Nord email and password):

1. Log in to your Nord Account at [my.nordaccount.com](https://my.nordaccount.com/).
2. Open NordVPN, then *Set up NordVPN manually*. Nord emails you a code to confirm it's you.
3. Under *Service credentials*, copy the username and the password.

Then turn on *NordVPN proxies* in the panel, paste both and tick places. You can also put them in
`NORD_USER`, `NORD_PASS` and `NORD_PLACES` before running setup, or use `vpn nord login`.

| Place | Nord's address (port 1080) |
|---|---|
| `nl`, `amsterdam` | `nl.socks.nordhold.net`, `amsterdam.nl.socks.nordhold.net` |
| `se`, `stockholm` | `se.socks.nordhold.net`, `stockholm.se.socks.nordhold.net` |
| `us` (any US city) | `us.socks.nordhold.net` |
| `atlanta`, `chicago`, `dallas`, `los-angeles`, `new-york`, `phoenix` | `<city>.us.socks.nordhold.net` |

Nord keeps each address pointed at a working server. Like any SOCKS5 proxy, the stretch between your
server and Nord isn't encrypted, which includes the login. Websites can tell Nord's addresses belong
to a VPN. For more countries, and encryption all the way, use NordVPN over WireGuard instead.

## WireGuard

Any VPN that gives you a WireGuard config can be a country. The tunnel runs from your server to the
VPN: your phone connects to your server as usual, and only the server speaks WireGuard. So it works
anywhere your links work, even where WireGuard itself is blocked.

- **Proton VPN:** at [account.protonvpn.com](https://account.protonvpn.com/downloads), open
  *Downloads*, then *WireGuard configuration*. Pick *Router* as the platform and a server, press
  *Create*, then *Download*. The free plan works with Proton's free countries. Paste the file into the
  WireGuard tab, or run `vpn wg add FILE`.
- **NordVPN:** no file needed. In your Nord Account, open NordVPN, then *Set up NordVPN manually*, and
  under *Access token* press *Generate new token*. Paste it under *NordVPN over WireGuard* and pick
  any of Nord's countries. Each uses the server Nord recommends; *New server* moves it to another.
- **Anything else** (Mullvad, Surfshark, IVPN, your own WireGuard server): download a WireGuard
  config for Linux or a router and add it the same way.

A config is tried in a throwaway copy of sing-box first and only added if it connects; the country
is then named after where it exits. Names are looked up through the tunnel with the VPN's own DNS,
so sites answer for that country. Each config belongs to one VPN server and uses one of your VPN
account's devices; if its server goes away, the health watch says so, and *Replace config* puts a new
one behind the same country without changing your links. WireGuard countries have no thread limit.
Private keys and the Nord token stay on the server.

## Latency and speed

The health watch's checks double as latency monitoring: each country's time to fetch a small page
through it is kept for 24 hours. The panel draws it as a small graph under each country (gaps and red
dots are failed checks) and shows the 24-hour average; `vpn status` lists the averages.

*Run a speed test* under a country (or `vpn speed NAME`) downloads, then uploads, from this server
through that country for a few seconds each. Downloads come from two sources that answer from near
wherever the country exits, Cloudflare's speed test and Netflix's fast.com, and the better result
counts (Cloudflare limits an IP after a couple of pieces, so a second source keeps the result honest);
uploads go to Cloudflare. It measures the server's side, not your phone's own connection, and uses up
to about 150 MB of the country's data, so mind proxies with a data limit.

## Limits

A small service, `vpn-guard`, looks at every open connection once a second. It reads sing-box's
connection list on `127.0.0.1` with a secret, and it never records where connections go.

- **Thread limit (per country).** Proxy plans often allow a number of "threads": connections open at
  once. Every connection an app opens through a country uses one, and phones keep many open while
  idle. Once a country reaches 80% of its limit, the guard closes the connections that have been
  idle longest until it's back to 70%. Apps reopen them when they need them. It never closes a
  connection that's moving data.
- **Devices at once (per link).** A device is one IP address, so devices on the same Wi-Fi count as
  one. A device keeps its place while it's in use. Once it has been quiet for 10 seconds, a new
  device can take its place, so a phone that moves between Wi-Fi and mobile data isn't locked out.
  A device over the limit has its connections closed as soon as they open.
- **Data per month (per link).** The guard counts observed uploads and downloads for each link.
  Connections that start and finish between samples can go uncounted. Traffic with no identified
  link stays separate, so the totals are estimates. The guard saves pending usage on a normal
  shutdown. A crash can still lose the last 15 seconds of samples. On the link's reset day (1st to 28th)
  it goes back to zero. When a link runs out, its keys are taken out of sing-box until it resets, or
  until you raise its allowance or reset it in the panel. Taking keys out reloads sing-box, which
  briefly drops everyone's connections, so it only happens when a link runs out or comes back.
  Links with a data limit send the `Subscription-Userinfo` header, so Shadowrocket shows the data
  used and left each time it updates the subscription. It shows the reset day as the expiry date.
- **End date (per link).** A link works through its end date and stops the day after; its keys come
  out of sing-box like a link that ran out of data. *+1 month* (or `vpn extend LINK`) adds a month
  to the end date, or to today if the link has already ended. Shadowrocket shows the end date as
  the expiry date.

When a link is out of data or has ended, its subscription gets an extra entry at the top, like
"⛔ Out of data · back Jan 1" or "⛔ Ended on Dec 31", so whoever uses it sees why it stopped once their
app updates the subscription. The entry leads nowhere. The link's real entries stay listed with
the same keys, so they work again as soon as the link does, even before the app updates.

## Health watch

The guard also tests each country every 5 minutes: it opens a small page (Cloudflare's
`/cdn-cgi/trace`) through the country's proxy, the way an app would. It checks that the site the
normal link looks like (`REALITY_SNI`, normally www.microsoft.com) still answers this server over
TLS 1.3, because Reality can't work without it. After a failed check it tries again a minute later;
two failures in a row mark it down, and one success marks it up again.

The panel shows each country's state under its name ("Working · 180 ms" or "Down for 12 min: its
proxy refused"), with a red banner at the top while something is down. `vpn status` lists the same.

## Telegram alerts

Under *Telegram alerts* in the panel:

1. In Telegram, open @BotFather, send `/newbot` and follow its steps.
2. Paste the token it gives you and press *Connect*.
3. Send your new bot any message, then press *Find me*. It answers with a first message.

From then on you get a message when a country goes down or comes back, when the site the normal link
looks like stops answering, when a link has used 80% of its data, runs out or ends (and when it works
again), and when sing-box hasn't answered for a minute. The token stays on the server. Telegram
needs the VPN in China, so an alert can reach you late. `vpn alerts` shows the last few alerts.

## Backups

*Download backup* under Settings, or `vpn backup`, saves one `.tgz` with your keys, countries, links,
data used, proxy logins, Nord credentials and panel password hash. The archive is unencrypted.
Store it privately. The temporary plaintext panel password is excluded and ignored when restoring
older backups. If you still use the generated password, save it in your password manager first.

To put it back, on this server or a new one: set the server up with `setup.sh`, copy the file
over, and run `vpn restore FILE`. Restore checks the staged sing-box and Caddy configurations
before applying changes. If a service fails to restart, it attempts to restore the previous files
and restart the old services. It saves what was there first to `/root/vpn-before-restore-*.tgz`,
then rebuilds everything with the backup's keys and settings. On the same server, apps keep working
without re-importing anything. On a new server the links' address changes (it holds the server's IP
unless you set `SUB_DOMAIN`), so import them again from `vpn sub`; the keys are the same.

## Normal link or HY2?

Both are encrypted between your phone and the server: the normal link with TLS 1.3 through Reality
(the `encryption=none` in it only means VLESS adds no second layer), HY2 with QUIC.

| | Normal (VLESS-Reality) | HY2 (Hysteria2) |
|---|---|---|
| Runs over | TCP | UDP |
| Strength | Very hard to detect or block | Faster on lossy mobile data, weak Wi-Fi, busy evenings |
| Weakness | Slows down on lossy connections | Some networks block or throttle UDP |

Use the normal one by default and switch to HY2 when it feels slow. For proxy countries, HY2 only
speeds up the phone-to-server part; the server-to-proxy part is the same either way.

**About SOCKS5:** between this server and a proxy, SOCKS5 is not encrypted, and that includes the
proxy's username and password. HTTPS sites stay encrypted end to end. To make a leaked proxy login
useless, ask your proxy provider to accept connections only from your server's IP.

## Works on

Debian and Ubuntu (tested on fresh Debian 12, Debian 13 and Ubuntu 24.04), on amd64, arm64, armv7,
armv6, ppc64le, riscv64 and s390x. Setup installs what it needs with apt and downloads sing-box and
Caddy straight from their GitHub releases; Caddy's download is checked against its published checksum.

## Moving from the old single-file script

Servers set up with the earlier single-file `vpn-setup.sh` can run `setup.sh`
straight over it. It reuses the keys in `/etc/vpn`, keeps the same subscription address, and swaps
the old `sing-box` and `caddy` services for `vpn-sing-box` and `vpn-caddy`. Your app keeps working
without re-importing anything.

## What goes where

| Path | What |
|---|---|
| `/etc/vpn/` | Keys, countries (with WireGuard configs), links, data used (`usage.json`), speed tests (`speed.json`), Telegram settings, generated sing-box config (owned by `vpn`) |
| `/etc/vpn-web/Caddyfile` | Caddy's config |
| `/var/www/vpn-sub/` | The subscription files Caddy serves |
| `/run/vpn-guard/status.json`, `history.json` | The guard's live numbers, health checks and 24 h latency history |
| `/usr/local/bin/vpn`, `sing-box`, `caddy` | The programs |
| `vpn-sing-box`, `vpn-caddy`, `vpn-panel`, `vpn-guard` | The services |

## Changing the code

Run `python3 -B -m unittest discover -s tests` for isolated regression tests.

`setup.sh` and `paste-into-server.txt` are built from `src/`. Edit `src/setup.sh.in` (the installer)
or `src/vpn.py` (the vpn command and the panel), then run `sh build.sh`.

## License

Apache License 2.0: free to use, change and share, also commercially. If you share it or build on
it, keep the [NOTICE](NOTICE) file, which credits ContiNET with a link to
https://github.com/qpfkt/ContiNET-Personal, and show it wherever your project lists credits. The
license doesn't cover the ContiNET name, so don't call your own project ContiNET. See
[LICENSE](LICENSE).
