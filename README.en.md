# wgsplit

[Русский](README.md) | **English**

A WireGuard and AmneziaWG (1.0–3.1) client for Linux (systemd), Windows 11 and macOS that sends selected services, only Russian or only Western resources, or all traffic into the tunnel. Right after installation only ChatGPT, Claude and Gemini use the tunnel and everything else goes through your provider, even if the `.conf` says `AllowedIPs = 0.0.0.0/0, ::/0`. These three are ordinary services from the built-in database: you can remove them and add Discord, Telegram, YouTube and others. Several tunnels work at the same time: for example, Russian sites go through a server in Russia, and Polish ones through Poland.

## Screenshots

The window looks the same on Windows and macOS. The screenshots show the Russian interface; English is available in the language list at the top right. Configs, addresses and traffic in the screenshots are demo data.

**Tunnel:** several configs work at once, each with its own countries and services.

<img src="docs/screenshots/tunnel.png" width="720" alt="Tunnel tab: three configs with the countries and services assigned to them">

**What to route:** the mode and services from the database.

<img src="docs/screenshots/rules.png" width="720" alt="What to route tab: modes, added services and search">

**Check:** which path each site takes.

<img src="docs/screenshots/check.png" width="720" alt="Check tab: external IPs and the path of each site">

## Quick start

Prebuilt binaries are on the [Releases](https://github.com/Buterbroad/wgsplit/releases) page.

### Linux

```bash
chmod +x wgsplit
sudo ./wgsplit import wg0.conf
sudo ./wgsplit service install   # copies the program to /usr/local/bin and enables autostart
sudo wgsplit start
sudo wgsplit check chatgpt.com
sudo wgsplit status -w
```

### Windows 11: window

1. Extract the whole archive: `wgsplit-gui.exe`, `wgsplit.exe` and `wintun.dll` must be in the same folder.
2. Run `wgsplit-gui.exe` and allow it to run as administrator. The file is not signed, so SmartScreen may warn about an unknown publisher.
3. On the "Tunnel" tab, click "Import config" and turn on the switch at the top. The first time you turn it on, the program installs its service in `C:\Program Files\wgsplit` and adds a Start menu shortcut.

| Tab | What it contains |
|---|---|
| Tunnel | importing `.conf` and `.vpn`, choosing the main config, what goes through the others, handshake and traffic of each |
| What to route | one switch for all traffic, the mode, services from the database, your own domains |
| Check | external IPs via your provider and the tunnel, real connections to sites, addresses in the tunnel |
| Log | the service log, with a problems-only view |
| About | version, build details, GitHub link, licenses |

- "Open in a separate window" moves the check into its own window, which can be kept on top of the others.
- "Check all" opens one main domain of each enabled service and your own domains. `example.org` is checked for comparison: it should go direct.
- The check cannot see browser settings. If the browser uses its own DoH, the check will succeed while the browser bypasses the tunnel.
- You can close the window: the tunnel runs in the service. There is no tray icon.
- The window and the `wgsplit.exe` commands change the same settings.
- The window needs Microsoft Edge WebView2. If it is missing, the program offers to install it; for a machine without internet access there is an [offline installer](https://go.microsoft.com/fwlink/?linkid=2124701).

**Updating.** Run the new `wgsplit-gui.exe` from the extracted folder and click "Update service". Your configs and domain list are kept.

### Windows 11: command line

Open a terminal as administrator in the folder with `wgsplit.exe` and `wintun.dll`:

```powershell
.\wgsplit.exe import C:\path\wg0.conf
.\wgsplit.exe service install    # copies the files to C:\Program Files\wgsplit
.\wgsplit.exe start
.\wgsplit.exe check chatgpt.com
.\wgsplit.exe status -w
```

To run the program from any folder, add `C:\Program Files\wgsplit` to `PATH`.

### macOS: window

The window has to be built on the Mac itself because it needs Apple's tools. You will need [Go](https://go.dev/dl/) and Xcode Command Line Tools:

```bash
xcode-select --install     # if not installed yet
cd wgsplit                 # the source code folder
make mac-install           # builds wgsplit.app, copies it to Applications and opens it
```

- The window is the same as on Windows: config import, service and domain switches, the check on a tab and in a separate window.
- On launch, macOS asks for the administrator password once. Routes and DNS cannot be changed without it, so the window closes if you decline.
- You can close the window: the tunnel runs in a launchd service and starts with the system.
- After rebuilding, run `make mac-install` again, open the window and click "Update service".
- macOS 13 or newer is required, as [Go 1.27 demands](https://go.dev/doc/go1.27). If colors in the window look wrong, update Safari: its engine renders the window.

### macOS: command line

The release archive contains ready-made programs: `wgsplit-macos-arm64` for Apple Silicon and `wgsplit-macos-amd64` for Intel.

```bash
xattr -d com.apple.quarantine wgsplit-macos-arm64   # the file is not signed with an Apple Developer ID
chmod +x wgsplit-macos-arm64
sudo ./wgsplit-macos-arm64 import wg0.conf
sudo ./wgsplit-macos-arm64 service install
sudo wgsplit start
sudo wgsplit check chatgpt.com
sudo wgsplit status -w
```

### After starting

1. Turn off the previous connection to the same server (`wg-quick down wg0` or the WireGuard app). Two clients with one key will keep interrupting each other.
2. Fully quit and reopen the browser: it still holds old connections and a DNS cache.
3. Turn off "Secure DNS" (DoH) in the browser if a specific provider is selected there. Otherwise the browser resolves names without wgsplit.
4. On a Mac, turn off iCloud Private Relay. It [encrypts DNS itself](https://www.apple.com/icloud/docs/iCloud_Private_Relay_Overview_Dec2021.pdf), so Safari would bypass wgsplit. The same applies to installed profiles with encrypted DNS.

## AmneziaWG

It is imported the same way as regular WireGuard. The protocol is detected from the config parameters and shown in the window and in `status`.

| Version | Detected by these parameters |
|---|---|
| 1.0 | `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4` |
| 1.5 | `I1`–`I5` |
| 2.0 | `S3`, `S4`, ranges in `H1`–`H4` |
| 3.0 | `HeaderProtectionKey`, `ContentPaddingAddition`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`, a range in `PersistentKeepalive` |
| 3.1 | `RandomTrailers`, `DisableCookies` |

- **What to import.** A `.conf` file in AmneziaWG format or a `.vpn` file from the Amnezia app. If you received a `vpn://…` key as text, save it to a file with the `.vpn` extension. Only WireGuard and AmneziaWG are taken from the key.
- **Keys that will not work.** Amnezia subscription keys (Premium, Free) and full server access keys do not contain a ready config. For those, export the connection as an AmneziaWG `.conf`.
- **Matching the server.** `S1`–`S4`, `H1`–`H4`, `HeaderProtectionKey` and `RandomTrailers` must be the same as on the server. Adding them only to the client config does not work: there will be no handshake. With `HeaderProtectionKey`, the `S1`–`S4` values must be at least 12.
- **MTU.** If the config does not specify an MTU, 1280 is used for AmneziaWG and 1420 for WireGuard.
- **Validation on import.** Invalid parameter combinations are rejected immediately, and the message names the parameter.

References: [AmneziaWG parameters](https://docs.amnezia.org/documentation/amnezia-wg/), [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go), [AmneziaWG 3.1 and MTU](https://amnezia.app/blog/amneziawg-3-1-is-here).

## Modes and services

| In the window | Command | What goes into the tunnel |
|---|---|---|
| All traffic through the tunnel | `all-traffic on` | everything except the local network |
| Selected services only | `mode selected` | services from the list |
| Russian resources only | `mode russian` | sites and addresses in Russia; for people who are currently abroad |
| Western resources only | `mode western` | everything except Russian and Belarusian resources |

- `all-traffic off` returns to the previous mode. Everything switches on the fly, without restarting the tunnel.
- Your own domains and the subnets in `custom_cidrs` go into the tunnel in every mode.
- Restart the browser after changing the mode: it remembers old addresses and keeps connections open.

**Services.** On the "What to route" tab, click a service or find it by name or domain. To remove an added service, use the "Delete" button in the list or click it again in the search results. ChatGPT, Claude and Gemini are added from the start and are removed the same way. The same with commands:

```bash
sudo wgsplit services steam                       # search the database
sudo wgsplit add-service discord telegram youtube
sudo wgsplit services                             # what has been added
sudo wgsplit remove-service youtube
sudo wgsplit remove-service claude                # built-in ones too
```

**Where the lists come from.** They are built into the program and work offline. If the tunnel is on and the mode or assignments need the lists, the program updates them once a day. Only the countries in use are downloaded.

| Data | Source |
|---|---|
| Domains of services and Russian sites | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community), MIT |
| Addresses of 238 countries and territories | [ipverse/country-ip-blocks](https://github.com/ipverse/country-ip-blocks), CC0 |
| Telegram addresses | [official Telegram list](https://core.telegram.org/resources/cidr.txt) |

**How the country is determined.** By name first: most countries use their national zone (`.fr`, `.de`, `.by` and `.бел`), while Russia, China and Iran also use site lists from the database. Well-known foreign sites are recognized by name too. If the name says nothing, the country of the IP address decides.

- **Zones sold to everyone** (`.io`, `.ai`, `.tv`, `.me`, `.co` and similar) say nothing about the country. For those countries the IP address decides; Montenegro and Colombia also use zones such as `.gov.me` and `.com.co`.
- **United States.** Google, GitHub, Reddit and other well-known sites count as US sites if they respond from a US address. For other countries they follow the main tunnel's mode, even if their cache is located inside the country.

**Things to keep in mind**

- **Remote server.** In the "all traffic" and "Western resources" modes, replies to incoming connections go into the tunnel, and SSH from the internet may drop. Turn these modes on from the console or the local network.
- **Local networks.** `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7` stay outside the tunnel. If your home network is behind WireGuard, add its subnet to `custom_cidrs`.
- **IPv6.** If the profile has no IPv6, sites open over IPv4. A program that connects to an IPv6 address without DNS will go direct.
- **Discord and WhatsApp calls.** Voice may use addresses that do not appear in DNS. If messages work but calls do not, turn on "Western resources only" or all traffic.

## Several tunnels

One profile is the main one and follows the mode described in the previous section. The others are assigned what to carry and turn on together with the main one. An example with servers in Germany, Poland, Belarus and Russia:

```bash
sudo wgsplit import germany.conf
sudo wgsplit import poland.conf
sudo wgsplit import belarus.conf
sudo wgsplit import russia.conf

sudo wgsplit use germany                  # main: OpenAI, Claude, Gemini and everything the mode covers
sudo wgsplit assign russia ru             # Russian resources
sudo wgsplit assign belarus by            # Belarusian resources
sudo wgsplit assign poland pl netflix     # Polish resources and Netflix
sudo wgsplit tunnels                      # what goes where and whether each tunnel is up
sudo wgsplit check ya.ru
```

In the window, do the same on the "Tunnel" tab: click "+ Send here" next to the config and start typing a name, such as "fran", "united" or "netflix". Matching countries and services appear, and Enter picks the highlighted row. Countries can be found by Russian or English name and by code. Enter a domain or subnet in full. While the field is empty, the list shows all countries.

| What to assign | Example |
|---|---|
| Any country, by code or name | `fr`, `"United States"`, `"South Korea"`; all codes: `wgsplit countries` |
| A service from the database | `netflix`, `telegram`, `youtube` |
| A domain with its subdomains | `example.com` |
| A subnet | `203.0.113.0/24` |

- **Mode and assignments.** Assignments work in every mode. With "All traffic through the tunnel", everything else goes through the main profile; with "Selected services only", it goes direct.
- **Priority.** Domains you entered yourself come first, then services, then countries, and finally the mode. YouTube assigned to Poland stays in Poland even if the address is German.
- **`ListenPort` from the config is not used.** Each tunnel takes a random free port, so having `ListenPort = 51820` in several configs is not a problem.
- **The same `Address`** in different configs is also fine: the interface gets a different local address, while the server sees the one from the config.
- **If a tunnel does not come up,** the program retries every 30 seconds. Meanwhile, sites assigned to it do not open rather than bypass the tunnel.
- **Assignments change on the fly,** without interrupting the other tunnels. `use` changes the main profile and restarts all of them.
- **DNS.** Each additional tunnel needs its own DNS server from `dns.extra_upstreams` in `rules.yaml`. The list has [six](https://adguard-dns.io/kb/general/dns-providers/); add more if you need more tunnels.

Assignments are stored in the `assign` section of `rules.yaml`.

## Languages

The program is available in Russian (`ru`) and English (`en`).

- **In the window.** Choose a language in the list at the top right. It changes immediately, without interrupting the tunnel.
- **On the command line.** `sudo wgsplit language en`; on Windows, `wgsplit language en` in an administrator terminal.
- **By default** the system language is used, or English if it is not in the list.
- The language is shared by the window, commands and service. Old log entries and comments in an existing `rules.yaml` are not translated.

**Adding a language.** Copy `internal/i18n/locales/en.json` under the new code, for example `lt.json`, put the language name in `@name`, translate the values (leave the keys unchanged) and run `make`. The language will appear in the window and in the `language` command, and a test will name any missing strings. For the Mac, add the code to `CFBundleLocalizations` in `cmd/wgsplit-gui/macos/Info.plist`.

## Commands

| Command | Action |
|---|---|
| `import FILE [--name NAME] [--force]` | add a profile from a `.conf` or `.vpn` |
| `profiles`, `use NAME` | list profiles; switch profile, also while running |
| `start [NAME]`, `stop`, `restart` | control; without the service installed, `start` runs in the current window |
| `status [-w] [--json]` | domains, IPs and traffic in the tunnel; `-w` refreshes every second |
| `logs [-f] [-n 100]` | log |
| `add-domain`, `remove-domain` | your own domains, applied immediately |
| `all-traffic on`, `all-traffic off` | all traffic into the tunnel |
| `mode [selected, russian, western]` | mode; without a name shows the current one |
| `assign PROFILE WHAT...`, `unassign WHAT...` | send a country, service, domain or subnet to the profile's tunnel |
| `countries [WORD]` | country codes: all or those matching the name |
| `tunnels` | profiles, their tunnels and what goes through them |
| `services [WORD]` | added services, or a database search |
| `add-service`, `remove-service` | services from the database, applied immediately |
| `enable`, `disable` | turn a service or a single rule on or off, for example `disable intercom.io "*.intercom.io"` (the domain and its subdomains) |
| `domains`, `check DOMAIN` | active rules; where a domain will go |
| `reload` | apply manual edits of `rules.yaml` |
| `service install`, `service uninstall` | system service |
| `language [CODE]` | language of the program, window and log; without a code shows the list |
| `recover` | restore system DNS and routes after a failure |
| `version` | version and build details; no administrator rights needed |
| `run --debug` | run in the console with a verbose log |

`example.com` matches only the domain itself, and `*.example.com` only its subdomains. You usually need both:

```bash
sudo wgsplit add-domain perplexity.ai "*.perplexity.ai"
```

Disabled rules are stored in `disabled_domains` in `rules.yaml`; the lists themselves do not change.

## Files

| | Linux | Windows | macOS |
|---|---|---|---|
| Rules | `/etc/wgsplit/rules.yaml` | `C:\ProgramData\wgsplit\rules.yaml` | `/Library/Application Support/wgsplit/rules.yaml` |
| Profiles | `/etc/wgsplit/profiles/` | `C:\ProgramData\wgsplit\profiles\` | `/Library/Application Support/wgsplit/profiles/` |
| Log | `/var/log/wgsplit/wgsplit.log` | `C:\ProgramData\wgsplit\logs\wgsplit.log` | `/Library/Logs/wgsplit/wgsplit.log` |

If your network has Active Directory or local names, list their DNS servers in `rules.yaml`, otherwise those names will not resolve:

```yaml
dns:
  forward_zones:
    corp.example.com: [udp://192.168.1.10]
```

Changes to the `dns`, `routes` or `interface` sections need `wgsplit restart`; `reload` is enough for everything else.

## Architecture

```
browser ──DNS──► system resolver ──► proxy 127.0.0.1:53
                                          │
              path via tunnel ────────────┼────── direct path
                        │                 │
             DoH via the tunnel           DoH/DoT via your provider
                        │                 │
          AllowedIPs + OS route           │
                        │                 │
                        └── DNS response ─┘
```

- **Go, wireguard-go and amneziawg-go.** Regular configs are handled by wireguard-go, configs with AmneziaWG parameters by amneziawg-go. They share routes, DNS and checks; the code is the same for every OS and does not use cgo. The tunnel runs in userspace: the program sees packet headers and knows which routes are still in use.
- **Window.** Wails and WebView2 (WebKit on macOS): the interface calls Go functions directly and no network port is opened. The service controls the tunnel. On macOS the window runs as a regular user, while a helper with root rights performs the actions: it connects to the window itself over a private unix socket and exits together with it.
- **System DNS.** On Linux with systemd-resolved, DNS is set on the tunnel interface with the `~.` domain and disappears with it. Without systemd-resolved, `/etc/resolv.conf` is replaced temporarily and the original is saved. On Windows an NRPT rule for the `.` zone is created. On macOS DNS is set for all network services through `networksetup`; the previous values are saved and restored on stop.
- **Two sets of DNS servers.** Target domains are resolved through the tunnel (Cloudflare DoH), the rest directly (Google DoH, Quad9 DoT). As a result, your provider does not see queries for target domains, and CDNs return addresses close to the exit point.
- **All traffic and Western resources.** The routes `0.0.0.0/1` and `128.0.0.0/1` are set (plus `::/1` and `8000::/1` with IPv6), and the default route is left alone. The WireGuard server, local networks and addresses of direct sites get their own routes via the regular gateway. They are set again when the network changes. The list is kept on disk, so `recover` and the next start remove them after a failure.
- **Additional tunnels.** Each has its own interface (`wgsplit1`, `wgsplit2`…), its own routes and its own DNS server, queried inside the tunnel. Direct routes to the servers are set before the tunnels are turned on, so one tunnel does not end up inside another.

### The race between DNS and the first packet

An application cannot send a SYN or QUIC Initial until it knows the IP. So the proxy holds back the response itself:

1. It gets the addresses over DoH through the tunnel.
2. It adds them to the peer's `AllowedIPs` if they are not covered yet.
3. It adds a `/32` or `/128` route and waits for the kernel to confirm it (netlink ACK on Linux, IP Helper API return on Windows, `route -n get` output on macOS).
4. Only then does it return the DNS response.

If step 2 or 3 fails, the application gets `SERVFAIL` instead of an address that would bypass the tunnel. A cached response goes through the same steps. The protocol does not matter: the route applies to both TCP and UDP/QUIC.

Other ways around the tunnel are closed too:

- **HTTPS/SVCB records.** They may contain `ipv4hint`/`ipv6hint`, which let a browser connect without A/AAAA. For target domains they get an empty response. HTTP/3 keeps working through `Alt-Svc`, but ECH is disabled for these domains.
- **Old IPs in the browser cache.** A route is removed only after `max(TTL, 30 minutes)` has passed and the address has seen no packets for 30 minutes. Long-lived connections are not broken.
- **IPv6.** If the `.conf` has no IPv6 address, AAAA for target domains are returned empty. If it does, `/128` routes into the tunnel are set for them.

### ChatGPT, Claude and Gemini

- **Domain lists** come from the service database (`openai`, `anthropic`, `google-gemini`) and are updated with it. The program adds what the services need to work fully: `challenges.cloudflare.com`, `*.livekit.cloud`, `*.intercom.io`, `*.clients6.google.com`.
- **Gemini** does not pull all of `google.com` into the tunnel: search, mail and maps go direct.
- **Updating from earlier versions.** The `presets` section of `rules.yaml` is moved to `services` on first start: enabled presets become services, disabled ones are not added. Individually disabled rules and domains you entered are kept, and the old file remains next to it as `rules.yaml.bak`.
- **ChatGPT voice.** Media server addresses arrive inside WebRTC, so they cannot be caught through DNS. The program downloads the official IP list and updates it once a day. These addresses go into the tunnel that ChatGPT is assigned to.

References:
[OpenAI: network recommendations](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps),
[OpenAI: voice mode IPs](https://openai.com/chatgpt-voice.json),
[LiveKit: firewall](https://docs.livekit.io/deploy/admin/firewall/),
[Claude: network configuration](https://code.claude.com/docs/en/network-config),
[Claude Desktop](https://code.claude.com/docs/en/desktop),
[Google: Gemini and firewalls](https://knowledge.workspace.google.com/admin/generative-ai/gemini-app/gemini-app-firewall-settings),
[Google: host lists](https://support.google.com/a/answer/9012184).

## Project structure

```
wgsplit/
├── cmd/wgsplit/            CLI
│   ├── main.go
│   ├── helper_darwin.go    window helper with root rights
│   └── console_{linux,windows,darwin}.go
├── cmd/wgsplit-gui/        window for Windows and macOS
│   ├── main_windows.go
│   ├── main_darwin.go
│   ├── macos/              Info.plist and icon
│   ├── rsrc_windows_amd64.syso
│   └── winres/             icon and manifest
├── internal/
│   ├── gui/                window logic, site checks, ui/ (HTML, CSS, JS)
│   │   └── remote/         link between the macOS window and the helper
│   ├── control/            actions shared by the CLI and the window
│   ├── config/             rules.yaml and migration of settings from earlier versions
│   ├── base/               service and country database, updates
│   ├── policy/             modes: which path a domain or address takes
│   ├── match/              domain and wildcard matching
│   ├── wgconf/             parsing of .conf, AmneziaWG parameters and vpn:// keys
│   ├── tunnel/             wireguard-go and amneziawg-go, AllowedIPs, packet accounting
│   ├── netcfg/             addresses and routes: netlink / IP Helper API / route
│   ├── routes/             routes into and around the tunnel, TTL
│   ├── dnsproxy/           DNS proxy, DoH/DoT, cache
│   ├── osdns/              system DNS: resolved, resolv.conf, NRPT, networksetup
│   ├── engine/             start and stop order, subnet lists
│   ├── daemon/             control API on a unix socket
│   ├── service/            systemd / Windows service / launchd
│   ├── i18n/               translations: locales/*.json
│   ├── version/            version number (VERSION) and build details
│   ├── paths/              directories and permissions
│   └── logx/               log with rotation
├── go.mod, go.sum
├── Makefile
└── LICENSE
```

## Building

Go 1.27.5 or newer is required; only the macOS window needs cgo.

```bash
make            # checks, tests and builds for Linux, Windows and macOS (without the window) in dist/
make mac-app    # wgsplit.app, only on a Mac
```

The version number is stored in `internal/version/VERSION`. After changing it, run `make resources` to update the properties of `wgsplit-gui.exe`; for the Mac it is filled in automatically.

Without make, on Linux:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o wgsplit ./cmd/wgsplit
```

On Windows (PowerShell):

```powershell
$env:CGO_ENABLED="0"; go build -trimpath -ldflags "-s -w" -o wgsplit.exe ./cmd/wgsplit
go build -trimpath -tags desktop,production -ldflags "-s -w -H windowsgui" -o wgsplit-gui.exe ./cmd/wgsplit-gui
```

For Windows, put `wintun.dll` next to the program; take it from `wintun/bin/amd64/` in [wintun-0.14.1.zip](https://www.wintun.net/builds/wintun-0.14.1.zip). SHA-256 of the archive: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.

## Permissions

- **Linux.** The CLI is run with `sudo`. The service runs as root, but systemd leaves it only `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE` and `CAP_DAC_OVERRIDE`. `/dev/net/tun` is required; the WireGuard kernel module is not. Profiles are accessible only to root.
- **Windows.** Administrator rights are required to create the adapter, routes and NRPT rule. The service runs as SYSTEM, and the folder with keys is open only to SYSTEM and administrators.
- **macOS.** Commands need `sudo`; the window asks for the password itself. The service runs as root, and its program is in `/Library/PrivilegedHelperTools`. Profiles are accessible only to root.
- **Configs.** `PostUp`, `PreUp`, `DNS` and `Table` from the `.conf` are not applied, and the program warns about it.

## Limitations

- **Shared IPs.** A route is set for an address, not a domain. If another site lives on the same Cloudflare or Google IP, it will go through the tunnel too. For the same reason one IP cannot use two tunnels at once: the more specific rule gets it, and if they are equal, the site opened first. `check` and the window show this.
- **Addresses without DNS.** A program that connects to an IP directly is not covered by a country assignment: the main tunnel's mode applies to it. Assigned subnets and Telegram addresses work without DNS too.
- **Database accuracy.** The lists are maintained by the community. A site on foreign hosting that is not in the database counts as foreign, even if it is Russian.
- **Switching profiles and stopping.** For a short time there is no tunnel, and new connections go direct.
- **Applications with their own DNS.** Applications with built-in DoH and containers with their own DNS server do not go through the proxy.
- **Port 53.** `127.0.0.1:53` must be free. On Linux with systemd-resolved, you can set another port in `dns.listen`. On a Mac, Internet Sharing may be using the port.
- **NRPT from Group Policy.** Such rules take priority over local ones, and the wgsplit rule will not work.
- **`nslookup` on Windows** ignores NRPT. Check with `Resolve-DnsName` or `wgsplit check`.
- **Other protocols.** VLESS/Reality, Shadowsocks, Hysteria 2 and OpenVPN are not supported: they work differently from WireGuard and need a separate engine.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `status`: handshake "none yet" | check the keys, endpoint and UDP port of the server; turn off any second client with the same key; for AmneziaWG, compare the parameters with the server |
| A site opens directly | `wgsplit check DOMAIN`; turn off DoH in the browser and restart it |
| Part of a site does not load | find the domain in the developer tools (Network) and add it with `add-domain` |
| No DNS after a failure | `wgsplit recover` |
| "could not bind DNS port" | `ss -lunp 'sport = :53'`; on Windows `Get-NetUDPEndpoint -LocalPort 53`; on a Mac `sudo lsof -nP -iUDP:53` |

## License

MIT. The v2fly domain lists are distributed under MIT, and the ipverse country addresses under CC0. The wireguard-go and amneziawg-go libraries are also MIT. `wintun.dll` is distributed under WireGuard LLC's own license (`wintun-LICENSE.txt` in the release archive), and the v2fly lists come with `LICENSE-domain-list.txt`.
