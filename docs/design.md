# Design

English | [Русский](design.ru.md)

This document describes how stop-internet works and why it is built this
way. It is the reference for the implementation; the README is the short
version.

## Goal

A Windows utility that keeps a TUN-based VPN client **fail-closed**. While
protection is on, applications can reach the internet only through the
tunnel. When the tunnel disappears, the VPN client crashes or stop-internet
itself crashes, traffic stays blocked.

The routing of the VPN client must keep working exactly as configured there:
direct and proxy rules, rule sets, per-app exclusions.

The reference client is [Happ](https://www.happ.su) 4.3 for Windows (Xray
core). stop-internet is not tied to it: the tunnel adapter and the client
processes come from the configuration.

## Threat model

stop-internet protects against:

- applications sending traffic past the tunnel before it comes up (boot,
  reconnect) or after it went down;
- connections opened while the tunnel was down. They stay on the physical
  adapter even after the tunnel returns: with Happ 4.3, browser, chat and
  music clients kept such connections after a reconnect;
- long-lived connections opened before the tunnel, for example the Windows
  push notification service, which otherwise stays outside the tunnel for the
  whole session;
- DNS queries to the router or the ISP resolver (except in proxy mode, see
  [Modes](#modes)), IPv6 and Teredo outside the tunnel;
- the VPN client, its core or stop-internet crashing;
- forgetting that protection is off: "normal internet" is time-limited and
  every boot, sleep and user logon returns to the protected mode.

It does not protect against:

- routing decisions of the VPN client itself. What the client sends directly
  (direct rules, excluded apps, "proxy only selected apps") goes directly, by
  design. stop-internet guarantees only that nothing bypasses the client;
- guests of Hyper-V: WSL2, containers, virtual machines, Windows Sandbox.
  The filters of the host do not see their traffic, see
  [Mapping to WFP](#mapping-to-wfp);
- software running as administrator: it can stop the service or remove the
  filters. Stopping is still fail-closed, except in session-only mode.
  Removal is not: a running service puts missing filters back, but only at
  its next check, see [Lifecycle](#lifecycle);
- anything inside the tunnel, which is the job of the VPN.

## How Happ 4.3 routes traffic on Windows

Observed with anonymized diagnostics ([`tools/diag.ps1`](../tools/diag.ps1)):

- `HappService` (`happd.exe`, LocalSystem) creates the Wintun adapter
  `happ-default-tun` and runs a user-space TCP/IP stack on it.
- `xray.exe` is the proxy core, started by the Happ UI. It listens for SOCKS
  and HTTP on loopback.
- Adapter name, GUID and index stay the same across reconnects. When Happ
  disconnects, the adapter is removed.

```mermaid
flowchart LR
    App[Application] --> TUN[happ-default-tun]
    TUN --> D[happd.exe]
    D -- "SOCKS on loopback" --> X[xray.exe]
    X -- "proxied and direct-rule traffic" --> TUN
    D -- "server and direct traffic" --> NIC[Physical adapter]
    Ex[Excluded app] --> TUN
```

| Traffic | Path |
|---|---|
| Ordinary app | TUN → happd → xray → TUN again → happd → physical adapter → VPN server |
| Direct rule (rule sets) | xray → TUN → happd → physical adapter |
| App excluded in Happ | TUN → happd → physical adapter, xray not involved, UDP included |
| System proxy mode, no TUN | app → loopback proxy → xray → physical adapter; xray finds the server through the system resolver |
| Happ itself | happd keeps one connection of its own on the physical adapter |
| Subscription updates | `Happ.exe` (the UI) connects directly, HTTPS; while connected this works through the rules for the tunnel |

So with TUN, **only `happd.exe` needs the physical adapter**. In system proxy
mode only `xray.exe` does, and the Windows DNS client for its DNS queries.
While Happ is disconnected, `Happ.exe` can update subscriptions only if it is
in the `direct` list; then the provider sees the subscription server and the
update checks of Happ.

## Modes

| Mode | Applications | VPN client on the physical adapter | Tray icon |
|---|---|---|---|
| Tunnel only (default) | through the tunnel | tunnel daemon, only while the tunnel is up | green / red |
| Proxy | through the tunnel or the client's local proxy | tunnel daemon while the tunnel is up; proxy core always; DNS queries of the system resolver while the tunnel is down | green |
| Normal internet | anything | anything | grey |

In every protected mode, applications from the `direct` list may use the
physical adapter (see [Excluded apps](#excluded-apps-when-the-tunnel-drops)),
and loopback, DHCP and IPv6 neighbor discovery are allowed. In proxy mode
the icon stays green with the tunnel down too: the proxy core may go out
directly either way, and whether it runs is not checked.

Without TUN the proxy core finds its server through the system resolver, so
proxy mode, while the tunnel is down, also lets the Windows DNS client
(`svchost.exe`) send queries to port 53. The router and the provider then
see the names programs look up, not their traffic: whatever does not go
through the proxy stays blocked. The browser does not look names up itself
when it uses the proxy. With the tunnel up, DNS goes through the tunnel only:
Windows may send a query to every adapter at once, so the rule would leak
names to the router. Tunnel-only mode keeps DNS closed while the tunnel is
down.

"Normal internet" lowers protection, so switching to it needs an elevated
administrator, which the tray gets through a UAC prompt. It lasts as long as
chosen from `normal_mode.durations_min` (15 minutes, an hour or until reboot
by default) and then returns to "tunnel only". It also ends on every service
start and boot, when the computer goes to sleep or hibernation, on every
wake-up and user logon. Proxy mode survives sleep and a logon; a service
start always begins in "tunnel only".

The tray can choose between the two protected modes by itself: proxy mode
while the system proxy of Windows points to this computer, as it does with
Happ in system proxy mode, and "tunnel only" otherwise. It never selects
"normal internet" and leaves it alone while it lasts. See
[Tray icon and named pipe](#tray-icon-and-named-pipe).

## Policy

`stopinet-core` builds an ordered list of abstract rules from the
configuration, the mode and the tunnel state (`Policy::build`). The service
maps each rule to WFP filters. Run `stopinet policy` to see the result for any
mode and state without touching the system.

| # | Rule | Scope | When |
|---|---|---|---|
| 1 | permit all traffic | session | normal internet |
| 2 | block packets with an address of the tunnel adapter on other interfaces, loopback excluded | session | protected mode, tunnel up |
| 3 | permit traffic on the tunnel adapter | session | protected mode, tunnel up |
| 4 | permit tunnel daemon (`happd.exe`) | session | protected mode, tunnel up |
| 5 | permit proxy core (`xray.exe`) | session | proxy mode |
| 6 | permit DNS queries of the Windows DNS client (`svchost.exe`, remote port 53, outbound) | session | proxy mode, tunnel down |
| 7 | permit loopback | persistent | always |
| 8 | permit DHCP and DHCPv6 of the Windows DHCP client (`svchost.exe`) | persistent | always |
| 9 | permit IPv6 neighbor discovery | persistent | always |
| 10 | permit apps from the `direct` list | persistent | always |
| 11 | permit local network, DNS excluded | persistent | if `allow_lan` |
| 12 | block everything | persistent | always |

Persistent rules never depend on the mode or the tunnel. They are what the
Base Filtering Engine enforces by itself after a reboot or a service crash, so
they always form the safe baseline. A unit test checks this invariant for
every mode and state.

### Mapping to WFP

- One provider and one sublayer with the highest weight, both owned by
  stop-internet. Earlier rules get higher filter weights; the first matching
  filter in the sublayer decides.
- WFP arbitration lets a block in any sublayer override permits from other
  sublayers. Allow rules of Windows Firewall or other software cannot open
  holes in the baseline.
- Layers: `ALE_AUTH_CONNECT` and `ALE_AUTH_RECV_ACCEPT` for IPv4 and IPv6.
  "Block everything" is on `IPFORWARD` as well, so traffic that the network
  stack of the host forwards, for example from a mobile hotspot, is blocked
  in the protected modes.
  Rule 2 alone is on `OUTBOUND_IPPACKET`, which sees every packet, see
  [Decisions](#decisions).
- Guests of Hyper-V are not covered: WSL2, containers, virtual machines and
  Windows Sandbox. Their packets go through a virtual switch, where the
  filters of the host do not see them. While the tunnel is up, a guest
  behind the NAT of Hyper-V follows the routes of the host into the tunnel.
  Without the tunnel its traffic goes out past the block. A guest bridged to
  the network by an external switch is past the tunnel at any time.
  stop-internet has no rules for guests.
- Conditions:

| Matcher | WFP condition |
|---|---|
| Loopback | `FWPM_CONDITION_FLAGS` has `FWP_CONDITION_FLAG_IS_LOOPBACK` |
| DHCP | `svchost.exe`, UDP, local port 68 / remote 67, local 546 / remote 547. Outbound only to 255.255.255.255, the private and link-local ranges and 100.64.0.0/10; for DHCPv6 to `ff02::1:2` and `fe80::/10` |
| Neighbor discovery | ICMPv6 type 133 to 137 |
| Tunnel adapter | `FWPM_CONDITION_IP_LOCAL_INTERFACE` equals the adapter LUID |
| Tunnel addresses on other interfaces | `FWPM_CONDITION_IP_LOCAL_ADDRESS` is an address of the adapter, `FWPM_CONDITION_IP_LOCAL_INTERFACE` is not its LUID, `FWPM_CONDITION_FLAGS` without `FWP_CONDITION_FLAG_IS_LOOPBACK` |
| App | `FWPM_CONDITION_ALE_APP_ID` from `FwpmGetAppIdFromFileName0` |
| Local network | `FWPM_CONDITION_IP_REMOTE_ADDRESS` in private, link-local and multicast ranges, remote port not 53 |

- DHCP needs no address where a server cannot be. The shared address space
  of providers, 100.64.0.0/10, is there for computers behind carrier-grade
  NAT. Inbound the remote address is open: the answer to a broadcast comes
  from the address of the server, and a computer connected to the provider
  without a router may have one with a public address. Windows cannot renew
  such a lease at that address directly; later it asks by broadcast, which
  is permitted. If `C:\Windows\System32\svchost.exe` cannot be found, for
  example because Windows is on another drive, the service log names the
  rules that are missing.
- Session rules live in a dynamic WFP session of the service and vanish with
  it. Persistent rules use `FWPM_FILTER_FLAG_PERSISTENT`; boot-time copies
  (`FWPM_FILTER_FLAG_BOOTTIME`) cover the time before the Base Filtering
  Engine starts.
- The provider and the sublayer are persistent, and the session filters of
  the service are added on top of them. The provider names no service on
  purpose: the Base Filtering Engine skips persistent objects of a provider
  whose service is not set to start automatically, and the baseline must
  hold even when the service is disabled.
- The persistent baseline is replaced in one transaction, the boot-time
  copies in a second one. The copies only matter between the start of the
  TCP/IP driver and the start of the Base Filtering Engine, so a failure to
  update them is logged and does not stop the service.
- Every change of state is applied in one WFP transaction, so there is no
  moment without a rule set. The transaction first removes all session
  filters of stop-internet, also those that the service does not know of:
  Windows can report an error for a change that it has made, or fail to
  close a session. The rule of "normal internet" that permits everything
  would then outweigh all later ones. If the list of the filters cannot be
  read, or one of them belongs to another session and cannot be deleted, the
  change fails.
- A change that fails is tried again: three attempts at most, and no new one
  after 2 seconds. After a failed change of the session rules the service
  first closes its session with every rule in it. Unless Windows fails to do
  so, the baseline alone blocks until the next attempt, and nothing of
  "normal internet" is left. If the last attempt fails too, the service
  exits with an error. That ends every session that is still open, the
  baseline goes on blocking, and the service control manager starts the
  service again. Two exceptions: a baseline that is complete except for a
  program that has just turned up is tried again a minute later, without
  ending the service; and session-only mode has no baseline, so there an
  error can open the network, see "Session-only mode" below.

## Lifecycle

- **Boot.** Boot-time filters block until the Base Filtering Engine starts,
  then the persistent baseline takes over. The service starts automatically
  after the Base Filtering Engine, in "tunnel only".
- **Service start.** The service loads the configuration, replaces the
  persistent baseline with the one built from it, opens its dynamic session
  and adds the session rules for the current tunnel state. Only then does it
  report "running". If any step fails, it exits with an error code and the
  previous baseline keeps blocking.
- **Tunnel up or down.** The service listens to notifications about
  interfaces (`NotifyIpInterfaceChange`) and their addresses
  (`NotifyUnicastIpAddressChange`) and rechecks every 2 seconds as a safety
  net. On a change it rebuilds the session rules. The tunnel is "up"
  when an adapter with the configured alias and driver exists and is
  operational.
- **Missing and unknown filters.** Once a minute the service counts its
  filters and compares them with what it installed. If another program
  removed some, it puts back the part that is not complete, the baseline
  (with the provider and the sublayer if they are gone too) or the session
  rules, and logs what was missing. Until the check notices, usually within
  a minute, a missing baseline blocks nothing. The same goes for the case
  that it cannot be installed again: the service exits with an error and
  tries at every restart. A check that fails is repeated a minute later; the
  third failure in a row ends the service with an error, so that it starts
  over. Boot-time copies that could not be installed do not count as
  missing. If there are more session filters than the service knows of, it
  makes the rules anew. That removes the others or, if they belong to
  another session, ends the service like any change that fails.
- **Programs that are not there yet.** WFP needs the file of a program to
  build its filter. Programs of the configuration that are not found are
  skipped, with a note in the log, and with the same check once a minute
  the service looks for them again and adds their rules when they have
  turned up. A program on a network share is looked for only when the rules
  are rebuilt, since a server that does not answer would hold up the
  service.
- **Sleep and wake-up.** On `PBT_APMSUSPEND`, sent before the computer goes
  to sleep or hibernation, "normal internet" ends, so that the computer
  wakes up with the rules of "tunnel only" and nothing passes the tunnel by
  before the service runs again. The service answers Windows when these
  rules are in place, or after 2 seconds, about as long as Windows waits.
  Not every sleep is announced, for example not one because the battery is
  empty, so "normal internet" also ends on `PBT_APMRESUMEAUTOMATIC`, sent on
  every wake-up. The protected modes stay as they were. In the manual tests
  a shutdown and power-on with Fast Startup enabled started the service
  anew, which ends "normal internet" as well.
- **User logon.** On `WTS_SESSION_LOGON` "normal internet" ends too. This
  covers a power-on with Fast Startup that resumes the service instead of
  starting it, and a sign-in after a sign-out or a switch of users.
- **Mode change.** A client asks over the named pipe (see
  [Tray icon and named pipe](#tray-icon-and-named-pipe)). The service
  carries out the request in its main loop, in the order of the events, and
  answers only when the new rules are in place. A timed "normal internet" is
  checked with the tunnel, every 2 seconds, so it usually ends at most that
  much late.
- **Switching to a protected mode.** Adding filters at ALE layers makes
  Windows re-authorize existing connections, so direct connections opened in
  normal mode are cut. Step C8 of the manual tests checks this.
- **Service stop or crash.** The dynamic session closes, session rules
  disappear, the baseline stays. After a crash or a failed start the service
  control manager restarts the service after 5, 10 and 30 seconds; the
  failure count resets after a day.
- **Uninstall and emergency.** `stopinet uninstall` and `stopinet panic`
  stop the service first, because its session filters go away only with its
  session, then remove every object of the stop-internet provider,
  persistent and boot-time ones included. `panic` keeps the service
  installed: protection returns when it starts again. The Start menu
  shortcut "emergency off" runs `panic` without a terminal. If `uninstall`
  cannot remove every object, it keeps the programs, so that it can be run
  again.
- **`panic` and a crash.** Windows cannot be told to forget a restart that it
  has planned after a crash. So `panic` leaves a mark as soon as the service
  is stopped, and the service asks Windows why it was started
  (`QueryServiceDynamicInformation`). If the reason is a restart after a
  failure and the mark is there, the service logs this and ends without an
  error and without filters, so that Windows does not start it again. Any
  other start, and one whose reason or mark cannot be read, removes the mark
  and protects as usual. If the restart came just before the mark, `panic`
  sees that the service was there again and starts over, with three tries at
  most. If the service cannot be stopped, `panic` removes the mark: a service
  that goes on protecting must not stay off after a crash. The mark is a
  volatile registry key in `HKLM\SOFTWARE`: only administrators can write
  there, and it does not survive a restart of Windows.
- **`panic` and a service that does not stop.** `panic` waits up to 30
  seconds for a service that is just starting, since it takes no requests
  before it runs, and then 30 more for it to stop. After that it ends the
  process of the service; the mark keeps the restart that follows from
  protecting. If this fails as well, `panic` removes the persistent filters
  and ends with an error, since a running service puts them back within a
  minute.
- **Session-only mode.** `stopinet install --session-only` starts the service
  with `--session-only`. It installs nothing persistent and keeps every rule,
  the baseline included, in its dynamic session, like a trial without a time
  limit. Stopping the service removes every filter. It is meant for the first
  tests of the service on a real machine.

  This mode protects less when something goes wrong: where the points above
  leave the blocking to the baseline, nothing blocks here once the session
  is closed.
  - After a failed attempt to change the rules the session stays open with
    the earlier ones. The rules of a protected mode go on blocking, but
    those of "normal internet" leave the network open until an attempt
    succeeds.
  - If every attempt fails, the service closes the session, which opens the
    network, and tries again in a new one: at least once, and up to three
    times while the same 2 seconds last.
  - If that fails too, the service exits with an error. The network stays
    open until the service control manager has started the service again: 5
    seconds after the first failure, 10 after the second and 30 after each
    further one. If the start keeps failing, there is no limit to this. The
    same goes for a crash, a failed start and the third failed check in a
    row.

## Tray icon and named pipe

```mermaid
sequenceDiagram
    participant T as stopinet-tray (user)
    participant E as stopinet-tray, elevated
    participant S as stopinet-service
    loop every second
        T->>S: status
        S-->>T: ok mode=tunnel tunnel=up left=- durations=15,60,0 ...
    end
    T->>S: mode proxy
    S-->>T: ok mode=proxy ...
    T->>E: start through a UAC prompt
    E->>S: mode normal 15
    S-->>E: ok mode=normal ... left=900
```

**Named pipe.** `\\.\pipe\stopinet` belongs to the service:

- It is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and a limit of one
  instance, so no other process can serve the name while the service runs.
  Clients also check that the pipe belongs to the process of the running
  service (`GetNamedPipeServerProcessId` against the service manager).
- The security descriptor gives full access to SYSTEM and Administrators.
  Interactive users may read and write, but not create pipe instances
  (`FILE_CREATE_PIPE_INSTANCE` is part of `GENERIC_WRITE`, so they get
  `0x12019b` instead). Remote clients are rejected.
- Clients connect at the identification level. That lets the service read
  the client's token, but not act as the client.
- "Normal internet" is accepted only if the Administrators group is enabled
  in the client token: an elevated administrator or LocalSystem. In the
  filtered token of an administrator without UAC elevation the group is for
  deny only and does not count. Every other request is open to every
  client, since it keeps or raises protection.
- A connection carries one request line and one response line, each with a
  time limit, so a client that hangs blocks others for a few seconds at
  most. If the pipe cannot be created, the service logs it and keeps
  protecting.

| Request | Answer |
|---|---|
| `status` | `ok mode=<tunnel\|proxy\|normal> tunnel=<up\|down> left=<seconds\|reset\|-> durations=<minutes,...> skipped=<number> version=<version>` |
| `mode tunnel`, `mode proxy` | the same state line after the change |
| `mode normal <minutes>` | the same, or `refused not-elevated`; `0` minutes means until the next reboot, sleep or logon |
| anything else | `refused bad-request` |

`skipped` is the number of programs without rules, because their files were
not found (see [Lifecycle](#lifecycle)), and `version` is that of the
service. `stopinet status` shows both. The names of the programs stay in the
service log.

`refused unavailable` means the service did not carry out the request in
time, for example because it is stopping. Clients ignore keys they do not
know, so a newer service does not break an older tray. An older service
sends neither `skipped` nor `version`, and newer clients do without them.

**Tray icon.** `stopinet-tray.exe` runs in the session of the user, without
administrator rights:

- It asks the service for its state once a second and shows it in the icon
  and the tooltip. The icon is a shield with a white sign, so the states
  differ by shape as well as by color, also next to round icons of other
  programs: a green one with a check mark, a red one with a cross, a grey
  one with a dash. When the service cannot be asked, the icon is red and the
  tooltip says why: not installed, stopped, an older version without the
  pipe, or the pipe held by another program.
- The menu, in Russian or English like the display language of Windows
  (`GetUserDefaultUILanguage`), shows the state on two short lines, switches
  between "tunnel only" and proxy mode directly, offers "normal internet"
  for each duration of the configuration, opens the service log and closes
  the icon. Closing the icon does not change the protection.
- "Automatic" in the menu, on by default, keeps the protected mode in
  line with the system proxy of the user. While the manual proxy or the
  proxy script of Windows points to a loopback address, the VPN client runs
  in system proxy mode and the tray asks for proxy mode; otherwise it asks
  for "tunnel only". If the client crashes and leaves the proxy on, nothing
  listens on it, and the traffic of the programs stays blocked. But the mode
  stays "proxy", and there, while the tunnel is down, the Windows DNS client
  may send queries (rule 6): the router and the provider see the names
  programs look up. This is accepted, see [Modes](#modes).
  - The settings are read with `WinHttpGetIEProxyConfigForCurrentUser`,
    which returns the proxy and the script only while they are turned on,
    whenever something under
    `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
    changes (`RegNotifyChangeKeyValue`), as Chromium does. After each
    status poll the mode is checked again, so it is right again after a
    service start or the end of "normal internet".
  - It is the tray and not the service, because the proxy is a setting of
    the user, and the service, as LocalSystem, cannot tell whose setting
    counts. It needs no new right: every client of the pipe may switch
    between the protected modes.
  - Choosing a protected mode by hand turns it off, choosing "normal
    internet" does not. The choice is kept in `HKCU\Software\stop-internet`
    (`FollowSystemProxy`), which `uninstall` leaves, like the
    configuration. While it is on, a mode set with `stopinet mode tunnel`
    or `proxy` is set back within a second.
  - With several users signed in at once, each tray follows the proxy of
    its own user; it should stay on for one of them only.
- The menu opens with its left edge at the cursor and its bottom edge on
  the taskbar (beside it for a top or side taskbar, above the icon in the
  overflow area), so the taskbar never covers it. The cursor, the icon
  rectangle (`Shell_NotifyIconGetRect`) and the taskbar
  (`ABM_GETTASKBARPOS`) are all in physical pixels: the tray is per-monitor
  DPI aware.
- The menu is dark or light like the app theme in the Windows settings.
  Win32 has no documented API for dark popup menus, so the tray uses the
  functions of `uxtheme.dll` that Windows itself uses, by ordinal, and only
  on Windows 10 1903 or later, where their signatures are known. Without
  them the menu stays light.
- For "normal internet" the tray starts itself again through a UAC prompt,
  as `stopinet-tray.exe --normal <minutes>`. That instance only sends the
  request and shows a message if it fails. It is the tray and not
  `stopinet.exe`, so that no console window opens.
- For emergencies there is `stopinet-tray.exe --panic`, the "emergency off"
  shortcut of the installer. It asks for confirmation, starts itself again
  through a UAC prompt as `--panic-now`, runs `stopinet.exe panic` from its
  own folder without a console window and shows the result. It needs no
  service, so it helps where the menu cannot: the service is stopped, does
  not start or does not answer.
- There are no notifications: the state is in the icon, and with "do not
  disturb" on they would go unseen anyway. They can be added later.
- `stopinet install` adds the tray to
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, so it starts at every
  sign-in of every user, and starts it in the current session through
  Explorer, which runs without elevation. The entry can be turned off in Task
  Manager under Startup apps. `install` and `uninstall` close running icons
  first, because a running program cannot be replaced or deleted.
- One icon per session (a mutex in the `Local\` namespace). The icon comes
  back when Explorer restarts (`TaskbarCreated`); while the shell does not
  take it, for example at a busy sign-in, the program tries again every
  second. After a change of the display scale it is drawn again in the new
  size. The icons are drawn in code (`stopinet-icon`). `docs/images` has SVG copies for the
  documentation, and a unit test checks that they match the shape, the
  colors and the signs of the code.

## Excluded apps when the tunnel drops

Apps in the `direct` list are permitted on any interface, in every protected
mode, persistently. While the tunnel is up, Windows routes them into the
tunnel and the VPN client sends them out directly. When the tunnel goes away,
they go out directly by themselves and are still permitted. A game excluded
from the tunnel therefore keeps its network access.

Limits:

- Whether a running session survives the switch depends on the application.
  The path changes from "through the VPN daemon" to "directly", so the source
  port seen by the server changes. TCP connections are reset; UDP sessions
  often recover. stop-internet adds no break of its own.
- In tunnel-only mode the system DNS resolver stays blocked while the tunnel
  is down, otherwise the domains of all applications would leak. Excluded
  apps can keep existing connections but cannot resolve new names until the
  tunnel returns. In proxy mode it is open then, see [Modes](#modes).
- A game may depend on its platform client (for example Steam) for its
  session. Such a client has to be in the `direct` list too.
- While Happ is connected, it carries excluded apps through `happd.exe` and
  its user-space network stack. So they lose the network when the service
  stops while the tunnel is up (`happd.exe` is permitted only by session
  rules), and their ping is higher than with Happ disconnected. The WFP
  filters of stop-internet work in the kernel and add no noticeable delay.

## Components

| Component | Runs as | Role |
|---|---|---|
| `stopinet-core` | library | configuration, policy model, mode selection with its timer, pipe protocol; no unsafe code, no system calls |
| `stopinet-win` | library | WFP engine, persistent baseline, adapter lookup and notifications, named pipe, tray autostart; all unsafe code of the service and the CLI |
| `stopinet-service` | LocalSystem service | WFP filters, tunnel, power and logon events, named pipe server |
| `stopinet-tray` | user session | status icon, menu in Russian or English, mode switching, following the system proxy; its window and registry code is its own unsafe code |
| `stopinet` | CLI | policy dry run, trial, install, uninstall, panic, status, mode |
| `stopinet-icon` | library | the shield: pixels of the tray icon, the `.ico` of the installer, the icon and version resources of the programs; no unsafe code |
| `installer/` | Inno Setup | wizard, entry in Settings → Apps, Start menu shortcuts; wraps `stopinet install` and `uninstall`, see [Installer](#installer) |

- The tray and the CLI talk to the service over a named pipe. Its security
  descriptor admits SYSTEM, Administrators and the interactive user.
  Requests that lower protection need an elevated client token, which the
  tray obtains with a UAC prompt. See
  [Tray icon and named pipe](#tray-icon-and-named-pipe).
- The programs live in `%ProgramFiles%\stop-internet`, so only
  administrators can replace the binary of a LocalSystem service, or the
  tray that every user starts at sign-in.
- The configuration lives in `%ProgramData%\stop-internet\config.toml`. The
  folder gets its own permissions: full control for SYSTEM and
  Administrators, read for Users, nothing inherited from `ProgramData`.
- Any program may create folders in `ProgramData`, so this one may have been
  there before the installation, and the owner of a file can always give
  itself access again. `install` therefore makes Administrators the owner of
  the folder and of everything in it. It does this before it stops the
  service, and ends with an error that names the file if there is a link in
  the folder, or if a program still holds something open that belonged to
  another account. After such an error the earlier owners are put back, so
  that the next try finds the same. If only a later step fails, the warnings
  below have been printed and do not come again; with `--config` the one about
  the kept configuration is not printed at all. Once the new configuration is
  written next to the installed one, it checks the folder again. If the
  configuration that is kept could be changed by an ordinary program until
  then, `install` prints a warning with its path. One gap is left: Windows
  does not show that a program has opened the folder only to change its
  permissions, and such a program keeps this right until it ends. So if
  anything belonged to another account, `install` also asks to restart Windows
  and to install the configuration again from a file of your own. Setup shows
  these warnings in a message at the end, a silent installation only in its
  log. If the folder is missing when the service starts, the service creates
  it with the same permissions from the first moment, or goes on without a
  log.
- The service log, `%ProgramData%\stop-internet\service.log`, records events
  (start, stop, mode changes, tunnel up and down, errors), never remote
  addresses. Over 1 MiB it starts over and keeps one previous file.
- The programs carry the green shield and their version. The build script
  of each one draws the shield in sizes from 16 to 256 pixels and writes
  it, with the version from `Cargo.toml` and a name for Task Manager
  ("stop-internet", "stop-internet service", "stop-internet command-line
  tool"), into a `.res` file that the linker adds to the program, without
  the resource compiler of the Windows SDK. The installer gets the same
  shield as an `.ico` file, and Settings → Apps shows the icon of
  `stopinet-tray.exe`.

## Installer

`installer/stop-internet.iss` builds `stop-internet-<version>-setup.exe`
with Inno Setup 6.4 or later; `tools/build-installer.ps1` builds the
programs, collects the licenses of their libraries and passes the version
from `Cargo.toml`. The installer is a wrapper: the programs, the service,
the filters and the autostart of the icon stay the job of `stopinet
install` and `stopinet uninstall`.

- **Install and upgrade.** After the "Ready" page Setup extracts the three
  programs into its temporary folder and runs `stopinet install` from
  there, without a window. That closes the running icons, stops the
  service, puts the programs into `C:\Program Files\stop-internet`,
  registers and starts the service and starts the icon without elevation.
  While the service is stopped, the baseline keeps blocking. If `install`
  fails, Setup stops with its output and adds nothing of its own; the setup
  log in `%TEMP%` has the output as well.
- **A failed update.** `install` first writes the new programs and the new
  configuration next to the installed ones (`*.install-new`) with copies of
  the installed ones (`*.install-old`), while the service still runs. After
  the service has stopped it only renames, so every file is the old one or the
  new one at any moment, also after a power cut. If a step fails, the start of
  the new version included, `install` stops the new version, puts the
  programs, the configuration and the registration of the service back and
  starts the earlier version and the icon. A service that was off, for example
  after `stopinet panic`, stays off, and the filters of the new version are
  removed again if there were none before. There is one exception: if the
  switch to session-only mode has already removed the baseline of a stopped
  service, the service is started, because only it can bring the baseline
  back. From before the stop until the new service runs, or until just before
  the earlier one is started again, Windows does not restart the service after
  a crash: the restart would come seconds later and could switch on a
  protection that was off. If the earlier version does not start at once,
  Windows tries again. The error says what failed and whether the earlier
  version is back. If something could not be put back, it names
  `stopinet panic` for a blocked network and `stopinet status` for an open one.
- **What a failed installation leaves.** A first installation leaves nothing
  except the log. If filters are left that block, the programs stay, because
  it takes them to remove the filters; likewise if the new service could not
  be ended. For the same reason the new programs stay if those of a registered
  service were missing.
- **An installation that is ended halfway.** If `install` itself is ended,
  the service may stay stopped until Windows restarts or `install` runs
  again. Until then the baseline keeps blocking, but without one, in
  session-only mode or after the switch to it, the network is open. Windows
  also does not restart the service after a crash until `install` has run to
  its end.
- **Configuration.** An installed configuration is kept. Without one, Setup
  installs the example for Happ, and first warns if `happd.exe` is not where
  the example expects it: with another VPN client that configuration blocks
  the internet. `/CONFIG=<file>` installs another configuration, also in a
  silent install (`/VERYSILENT`).
- **Trial mode.** A task of the wizard, off by default, passes
  `--session-only`. This mode has no baseline, so the network is open while
  the service is stopped, also during an upgrade.
- **Start menu.** A task of the wizard, on by default, adds a folder with
  the icon, "emergency off" (see
  [Tray icon and named pipe](#tray-icon-and-named-pipe)) and the
  [recovery guide](recovery.md) in the language of the wizard. With the
  task off, an upgrade removes the folder of the earlier installation. The
  guide and the example configuration are in the program folder anyway,
  readable without the network.
- **Without the programs.** `remove-filters.ps1` in the program folder
  disables the service, stops it and removes the filters when the programs
  do not start, see the [recovery guide](recovery.md). The network is closed
  at that moment, so the script is installed together with them. Where Smart
  App Control is on, the script may not work either.
- **No Visual C++ package.** The C runtime is linked into the programs
  (`.cargo/config.toml`), so that they start on a Windows without
  `vcruntime140.dll`. `tools/build-installer.ps1` reads their import tables
  and stops if one needs that library or `api-ms-win-crt-*`.
- **Licenses.** `LICENSE.txt` in the program folder is the license of
  stop-internet, `THIRD-PARTY.txt` has those of the libraries in the
  programs, `THIRD-PARTY-RUST.html` those of the Rust standard library. The
  build stops if a library has no license file.
- **Uninstall.** Settings → Apps runs `stopinet uninstall` first. If it
  fails, the uninstaller stops before it deletes anything, so the programs
  that remove the filters stay. Then it asks whether to delete
  `C:\ProgramData\stop-internet`; a silent uninstall keeps it. The setting
  of "Automatic" in `HKCU` stays, as with `stopinet uninstall`.
- The folders are fixed, as in the programs: Setup refuses to run on a
  Windows whose program folders are not `C:\Program Files` and
  `C:\ProgramData`. It runs on x64 Windows 10 and 11 only: the service and
  WFP are not tested under x64 emulation on Arm64.
- The programs and the installer are not signed. The UAC prompt shows
  "Unknown publisher", and SmartScreen may warn about a downloaded
  installer. Smart App Control of Windows 11, where it is on, may block the
  installer or a program, and it makes no exceptions for single programs.
- Releases are built by GitHub Actions only. A version tag runs the
  Release workflow: it builds the tagged commit with the Rust version of
  `rust-toolchain.toml` and the dependencies of `Cargo.lock`, runs the tests
  and puts the installer into a draft release with its SHA-256 and a build
  provenance attestation signed through Sigstore, so `gh attestation verify`
  shows that a downloaded installer came from that workflow and tag. The
  text of the release comes from the changelogs. The draft is published by
  hand, after section G of the [manual tests](testing.md).
- Releases after 0.1.1 are immutable: once a release is published, nobody
  can replace its files or move its tag, and a mistake is fixed with a new
  version. GitHub signs an attestation of the published release, which
  `gh release verify` and `gh release verify-asset` check.

## Decisions

- **WFP instead of Windows Firewall rules.** Windows Firewall has dozens of
  built-in allow rules, and other software adds more; with a default
  outbound block each of them is a hole. Its rules also depend on the network
  profile, and nothing would switch them when the tunnel changes. A WFP
  sublayer of our own gives precedence over other permits, persistence across
  reboots and per-interface conditions. WireGuard for Windows and Mullvad use
  the same approach.
- **A packet guard for the tunnel addresses.** The ALE layers authorize a
  connection once, when it opens. A connection opened through the tunnel
  keeps the tunnel's address and goes on sending when the routes of the
  tunnel go away, while the adapter itself still counts as up. A capture
  after a wake-up showed exactly that: connection attempts with the
  tunnel's address left through the physical adapter. Rule 2 drops such
  packets on `OUTBOUND_IPPACKET`, which sees every packet, retransmissions
  included. It exists only while the tunnel is up; once the service sees
  the tunnel down, the session filters change, and WFP authorizes the open
  connections again, against the baseline. The service reads the addresses
  of the adapter together with its state, on every change of an interface
  or an address and every 2 seconds. An address that the client assigns a
  moment after the adapter comes up changes no interface, but its own
  notification puts its filter in place at once.
- **Rust.** Filtering happens in the Windows kernel, so the language does not
  affect network speed. Rust gives a small native service without a runtime
  or garbage collector, memory safety, and typed Windows API bindings from
  Microsoft's `windows` crate.
- **Inno Setup instead of MSI.** The installer only has to wrap
  `stopinet install`, speak Russian or English like the tray and stop
  cleanly when `install` or `uninstall` fails. Inno Setup does this with one
  script and its own uninstaller, and it is preinstalled on the Windows
  runners of GitHub Actions. An MSI would describe the service, the
  permissions and the removal of the filters again in WiX, next to the
  tested Rust code, or call `stopinet.exe` from custom actions anyway, and
  its wizard has one language per package.
- **No tunnel health probes.** A tunnel that is up but broken passes nothing,
  so it is already safe. Health is a possible future status indicator, not a
  security feature.

## Testing

- Unit tests cover the configuration, the policy invariants, the filter
  plan (including "the persistent part is the same in every state"), the
  tunnel observation, the event loop of the service and what it does when
  a WFP call fails or filters disappear, an installation in which every step
  fails in turn, the mode selection
  with its timer and resets, the pipe protocol, a round trip over a real
  named pipe, the icons and menu of the tray, and how it reads the system
  proxy and picks the mode from it. They run in CI.
- Anything that installs filters or services is tested manually by the owner
  of the machine, following a written checklist
  ([`docs/testing.md`](testing.md)): capture what leaves through the
  physical adapter with `pktmon`
  ([`tools/leaks.ps1`](../tools/leaks.ps1), which also sends probes like an
  ordinary program and judges what it saw by the rules of the installed
  configuration), read WFP audit events (5157,
  [`tools/blocked.ps1`](../tools/blocked.ps1)), and go through the
  scenarios: kill the client and its core, disconnect the tunnel, pull the
  cable, sleep and wake, reboot, kill the service, IPv6, DNS, UDP and QUIC,
  an excluded app before and after the tunnel drops. A capture of normal
  internet comes first and proves that the capture sees the wire.
- What the service does on a real Windows is also tested on machines of
  GitHub that are thrown away afterwards
  ([`tools/system-test.ps1`](../tools/system-test.ps1), started by hand or
  by a push to the branch `system-tests`). The script installs
  stop-internet and looks from the outside whether the network is closed: a
  copy of `curl.exe` with a rule of its own has to get through, another copy
  must not. It covers trial mode and the baseline, a crash, `panic` in the
  pause after it, a failing update, `remove-filters.ps1` and uninstall. It
  cannot cover Happ and a real tunnel, a reboot, sleep and the look of the
  icon; those stay on the checklist. The script refuses to run anywhere
  else, because it closes the network.
- New rules are tried with `stopinet trial` first: session filters that
  roll back after a timeout. The service is tested in session-only mode
  before the persistent baseline, and `stopinet panic` is checked right after
  the first persistent install, before any reboot.

## Privacy

- Diagnostics are anonymized while they are collected: public addresses
  become labels, user and computer names become placeholders, URLs are
  removed.
- The repository contains no real addresses, keys or subscription links.
  Examples use documentation ranges (RFC 5737).
- Logs of stop-internet contain no remote addresses.

## Roadmap

1. Design, configuration and policy model. **Done.**
2. WFP engine and CLI with session filters and automatic rollback. **Done.**
3. Tunnel monitor. **Done.** Mode switching moved to step 5, it needs the
   named pipe.
4. Windows service: persistent and boot-time filters, crash and power
   handling; `install`, `uninstall`, `panic`, `status`. **Done.**
5. Tray icon, named pipe, mode switching, UAC, timed normal mode and the
   automatic choice by the system proxy. **Done.**
6. Installer package and a recovery guide. **Done.**
7. Full test checklist, release builds. **Done.**
