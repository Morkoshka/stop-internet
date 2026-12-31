<div align="center">

<p><img src="docs/images/sign.svg" width="100%" alt="stop-internet: fail-closed kill switch for TUN-based VPN clients on Windows. Traffic runs through a shield into a tunnel. When the tunnel goes down, the sign turns red and nothing gets past the shield."></p>

**Nothing reaches the internet past the tunnel:**<br>
not before the VPN connects, not while it reconnects, not after it crashes.

<a href="https://github.com/Morkoshka/stop-internet/releases/latest"><img src="docs/images/download.svg" height="56" alt="Download for Windows"></a>

[![Release](https://img.shields.io/github/v/release/Morkoshka/stop-internet?style=flat-square&label=release&color=1f883d)](https://github.com/Morkoshka/stop-internet/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Morkoshka/stop-internet/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/Morkoshka/stop-internet/actions/workflows/ci.yml)
![Windows 10 and 11, x64](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-59636e?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-2024-59636e?style=flat-square&logo=rust)
[![License: MIT](https://img.shields.io/badge/license-MIT-59636e?style=flat-square)](LICENSE)

[Install](#getting-started) · [How it works](#how-it-works) · [Documentation](#documentation) · [Русский](README.ru.md)

</div>

## Why

A TUN-based VPN client routes traffic into its virtual adapter, but nothing
stops programs from using the physical one while the tunnel is not there.
Diagnostics with [Happ](https://www.happ.su) 4.3 on Windows found connections
that stayed outside the tunnel even while the VPN was on:

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/leaks-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/leaks-light.svg">
  <img src="docs/images/leaks-light.svg" width="100%" alt="Timeline of a session. Without a kill switch, traffic leaks while Windows starts, while the VPN reconnects and after it crashes; connections of the browser, chat and music programs and of the Windows push service stay outside the VPN even while it is on. With stop-internet, the internet is blocked at these moments and goes through the VPN the rest of the time.">
</picture>
</p>

- Browser, chat and music programs opened connections during a reconnect.
  These stayed on the physical adapter when the tunnel came back.
- The push notification service of Windows opened a connection at boot and
  kept it outside the tunnel for the whole session.

The protection built into VPN cores goes away when the core exits, which is
exactly when it is needed. stop-internet does not depend on the client: its
rules live in Windows itself.

## Features

stop-internet is **fail-closed**: a failure closes the network instead of
opening it.

| When | What happens |
|---|---|
| **The tunnel drops** | Traffic is blocked at once. Packets with the tunnel's address cannot leave through another adapter. |
| **The VPN client, its core or stop-internet crashes** | The block stays: it depends on none of them. Windows restarts a crashed service in a few seconds. |
| **Windows starts** | The network is closed from the start of the TCP/IP driver until the VPN is up. |
| **Windows Firewall allows a program** | That opens no hole: the block of stop-internet outweighs it. |
| **Something deletes the filters** | The service checks them once a minute and puts back what is missing. Until then they do not block. |
| **A program looks for a way around** | DNS to the router, IPv6 and Teredo outside the tunnel are closed. Only proxy mode without a tunnel leaves the DNS of Windows open. |
| **You leave normal internet on** | It ends by itself after the time you chose, at the latest with the next reboot, sleep or sign-in. |

The exception is trial mode, an option of the installer: it keeps nothing
persistent.

And it stays out of your way:

- **The VPN client stays in charge.** Rule sets, direct rules and per-app
  exclusions work as before. Apps on the `direct` list of stop-internet, a
  game for example, keep their network access when the tunnel drops.
- **Not only for Happ.** For another client with TUN, name its adapter and
  its processes in one TOML file. So far only Happ 4.3 is tested.
- **It picks the mode by itself.** With "Automatic" on in the tray menu,
  proxy mode is on while the VPN client runs as the system proxy, tunnel-only
  mode otherwise.
- **Small and quiet.** Native code in Rust, an installer under 3 MB, nothing
  else to install. It never goes online itself: no telemetry, no update
  checks.

## Modes

One icon in the tray shows the state at a glance and switches modes:

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/tray-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/tray-light.svg">
  <img src="docs/images/tray-light.svg" width="100%" alt="The tray menu: Automatic, Tunnel only, Proxy, Normal internet (for 15 minutes, for 1 hour, until reboot or sleep), Service log, Close icon. The icon is a green shield with a check mark while the internet goes through the VPN, a red one with a cross while there is no tunnel and the internet is blocked, and a grey one with a dash while protection is off.">
</picture>
</p>

- <img src="docs/images/shield-green.svg" width="20" height="20" align="top" alt="green"> <img src="docs/images/shield-red.svg" width="20" height="20" align="top" alt="red"> **Tunnel only** is the default: it is on after every
  boot and whenever normal internet ends. No tunnel, no internet.
- <img src="docs/images/shield-green.svg" width="20" height="20" align="top" alt="green"> **Proxy** is for a VPN client in system proxy mode, without TUN.
  Programs go through the tunnel or the local proxy of the client.
- <img src="docs/images/shield-grey.svg" width="20" height="20" align="top" alt="grey"> **Normal internet** turns protection off, only on purpose, through a UAC
  prompt, and only for a time.

The icon is also red while the service is not running. The signs on the
shield differ too, so the states can be told apart without colors. The menu
follows Windows: its display language, Russian or English, and its light or
dark theme.

## How it works

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/how-light.svg">
  <img src="docs/images/how-light.svg" width="100%" alt="Traffic of all programs meets two layers of filters in the Windows Filtering Platform. Session filters allow the tunnel and the VPN client while the tunnel is up. Persistent filters block everything else and survive a crash and a reboot. stopinet-service sets the filters; the tray icon and the stopinet command-line tool talk to it over a named pipe, and Windows tells it about adapters and sleep.">
</picture>
</p>

The service keeps a persistent baseline of filters in the Windows Filtering
Platform (WFP). It blocks everything except loopback, DHCP, IPv6 neighbor
discovery and apps on the `direct` list, and it survives reboots and
crashes. While the tunnel adapter is up, the service adds session filters for
the tunnel and for the VPN daemon that carries it, and drops every packet
with the tunnel's address that tries to leave through another adapter.
Session filters vanish with the service. Each change is one transaction, so
there is no moment without rules.

What it does not cover:

- what the VPN client itself sends directly, by its direct rules and
  exclusions, and apps on the `direct` list;
- WSL2, containers, Windows Sandbox and virtual machines of Hyper-V: the
  filters of the host do not see their traffic;
- programs that run as administrator: they can stop the service or remove
  the filters.

The [design document](docs/design.md) has the threat model, the rule table,
the WFP mapping and the reasons behind each decision.

## Getting started

The installer comes with rules for Happ in its default folder. **For another
VPN client, prepare a configuration first**, see below: without it your client
gets blocked as well.

1. Download `stop-internet-<version>-setup.exe` from the
   [latest release](https://github.com/Morkoshka/stop-internet/releases/latest).
   How to check the file is under "Check the download" below.
2. Run it. It is not signed, so SmartScreen may say "Windows protected your
   PC" (More info, Run anyway), and UAC shows "Unknown publisher". Smart App
   Control of Windows 11, if it is on, may block it, and there is no way
   around that.
3. Connect the VPN. The shield in the tray turns green.

> [!CAUTION]
> Keep the way out at hand: Start menu → "stop-internet - emergency off",
> or `stopinet panic` in an elevated terminal. Both stop the service and
> remove every filter, the persistent ones included, and need no network.
> Protection returns when the service starts again. The
> [recovery guide](docs/recovery.md) covers the rest. Go through the
> [manual tests](docs/testing.md) before relying on it.

<details>
<summary><b>Set it up for another VPN client</b></summary>

Change these lines in a copy of
[`config/stopinet.example.toml`](config/stopinet.example.toml):

```toml
[tunnel]
adapter_name = "happ-default-tun"
driver = "Wintun"

[client]
tunnel_apps = ['C:\Program Files\FlyFrogLLC\Happ\happd.exe']      # carry the tunnel
proxy_apps = ['C:\Program Files\FlyFrogLLC\Happ\core\xray.exe']   # carry the system proxy

[direct]
apps = ['D:\Games\SomeGame\game.exe']                             # may always go out directly
```

and give the installer its full path:

```powershell
.\stop-internet-<version>-setup.exe /CONFIG="<full path>"
```

</details>

<details>
<summary><b>Check the download</b></summary>

Download `SHA256SUMS.txt` from the release too: the hash must be the one in
it. With the [GitHub CLI](https://cli.github.com), the attestation also shows
that the Release workflow of this repository built the file from its tag:

```powershell
(Get-FileHash .\stop-internet-<version>-setup.exe).Hash
gh attestation verify .\stop-internet-<version>-setup.exe --repo Morkoshka/stop-internet
```

Releases after 0.1.1 are immutable: nobody can replace their files once they
are published. Two more commands check that the release is immutable and that
the file belongs to it:

```powershell
gh release verify v<version> --repo Morkoshka/stop-internet
gh release verify-asset v<version> .\stop-internet-<version>-setup.exe --repo Morkoshka/stop-internet
```

</details>

<details>
<summary><b>What the installer does</b></summary>

The wizard speaks Russian or English, like Windows. The programs go to
`C:\Program Files\stop-internet`, the configuration to
`C:\ProgramData\stop-internet`, and the tray icon starts at every sign-in. A
Start menu folder, which the wizard lets you leave out, holds the icon,
"emergency off" and the recovery guide. To uninstall stop-internet, use
Settings → Apps.

"Trial mode" on the tasks page keeps nothing persistent: whenever the service
is not running, also after a crash and while Windows starts, the network is
open, although the icon is red. Run the installer again without it for the
persistent baseline. Without `/CONFIG` the installer keeps the installed
configuration, or installs the example for Happ.

</details>

<details>
<summary><b>Build from source</b></summary>

**Requirements:** Windows 10 or 11 on x64, [Rust](https://rustup.rs) with
the MSVC toolchain (rustup downloads the version named in
`rust-toolchain.toml` by itself),
[Inno Setup](https://jrsoftware.org/isinfo.php) 6.4 or later for the
installer (the build script finds version 7 too, but the releases are built
with 6), an elevated PowerShell for everything that installs or sets filters.

1. Build and run the tests:

   ```powershell
   cargo build --release
   cargo test
   ```

2. Copy [`config/stopinet.example.toml`](config/stopinet.example.toml) to
   `config/stopinet.local.toml` (ignored by git) and fill in your VPN
   client: the tunnel adapter, its processes and the apps for the `direct`
   list. See the rules it gives without touching the system:

   ```powershell
   .\target\release\stopinet.exe policy --config config\stopinet.local.toml --mode tunnel --tunnel down
   ```

3. Try the rules for two minutes; they roll back by themselves:

   ```powershell
   .\target\release\stopinet.exe trial --config config\stopinet.local.toml
   ```

4. Build the installer:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\build-installer.ps1
   ```

   `-ExecutionPolicy Bypass` lets this one script run where Windows blocks
   scripts by default; the setting of the system stays as it is. The script
   writes `target\installer\stop-internet-<version>-setup.exe`. Run it with
   your configuration, given by its full path:

   ```powershell
   .\target\installer\stop-internet-<version>-setup.exe /CONFIG="$PWD\config\stopinet.local.toml"
   ```

   Without the installer, the command-line tool does the same, except the
   Start menu and Settings → Apps; `--session-only` is the trial mode:

   ```powershell
   .\target\release\stopinet.exe install --config config\stopinet.local.toml --session-only
   ```

</details>

### Everyday use

The tray icon is all you need. From a terminal (`stopinet` is
`C:\Program Files\stop-internet\stopinet.exe`, which is not on `PATH`):

```powershell
stopinet status                      # service, mode, filters, tunnel
stopinet mode proxy                  # or tunnel
stopinet mode normal --minutes 15    # elevated terminal only
stopinet uninstall                   # without the installer; configuration and log stay
```

While "Automatic" is on in the tray menu, the tray sets the protected
mode back to the one that fits the system proxy.

## Tests

Version 0.2.0 passed all of this before its release:

| How | What |
|---|---|
| **By hand** on a PC with Windows 11 and Happ 4.3 | An update, loss of the tunnel, a pulled cable, sleep, sign-in, a reboot and both emergency exits. Captures of the physical adapter with the tunnel up, with the tunnel down and with the cable pulled showed no leaks. |
| **[By a script](tools/system-test.ps1)** on Windows Server 2025 machines of GitHub | The block as an ordinary program meets it, a crash of the service, a failing update, emergency off, removal of the filters. |
| **In CI** on every push to `main` | More than 200 unit tests, clippy, the build of the installer. |

## Documentation

| Document | What is in it |
|---|---|
| **[Design](docs/design.md)** | Threat model, modes, rules, WFP filters, lifecycle and the reasons behind the decisions |
| **[Recovery guide](docs/recovery.md)** | What to do when the internet does not work, from turning protection off for a while to programs gone missing |
| **[Manual tests](docs/testing.md)** | What to check on a real machine, step by step, leak tests included |
| **[Changelog](CHANGELOG.md)** | What changed in each version |
| **[Wiki](https://github.com/Morkoshka/stop-internet/wiki)** | Design, manual tests and the recovery guide, in English and Russian |

<details>
<summary><b>Repository layout</b></summary>

| Path | Content |
|---|---|
| `crates/stopinet-core` | configuration, policy model, modes, pipe protocol; no unsafe code |
| `crates/stopinet-win` | WFP engine, persistent baseline, tunnel adapter lookup, named pipe |
| `crates/stopinet-service` | Windows service |
| `crates/stopinet-tray` | tray icon |
| `crates/stopinet-cli` | `stopinet` command-line tool |
| `crates/stopinet-icon` | the shield: tray icon, icon and version of the programs and the installer; no unsafe code |
| `installer/` | Inno Setup script of the installer |
| `config/` | example configuration |
| `docs/` | design, manual tests, recovery guide, pictures |
| `tools/build-installer.ps1` | builds the programs and the installer |
| `tools/system-test.ps1` | tests the service on a real Windows; runs only on machines of GitHub |
| `tools/diag.ps1` | read-only, anonymized network diagnostics |
| `tools/blocked.ps1` | anonymized report of blocked connections (turns on auditing while it runs) |
| `tools/leaks.ps1` | anonymized report of what left through the physical adapter (runs a pktmon capture and audits permitted connections while it runs) |
| `tools/remove-filters.ps1` | disables and stops the service and removes the filters when the programs do not start; the installer puts it next to them |
| `tools/release-notes.ps1` | text of a GitHub release, from `CHANGELOG.md` and `CHANGELOG.ru.md` |

</details>

## License

[MIT](LICENSE)
