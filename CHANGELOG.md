# Changelog

English | [Русский](CHANGELOG.ru.md)

Notable changes of stop-internet, newest first. Versions follow
[Semantic Versioning](https://semver.org); while the version starts with
0, a minor version may change behavior. The section of each version
becomes the text of its
[GitHub release](https://github.com/Morkoshka/stop-internet/releases).

## Unreleased

## 0.2.0 - 2026-12-31

### Added

- `remove-filters.ps1` in the program folder removes every filter of
  stop-internet when its programs are gone or do not start. It needs only
  Windows itself and no network. It also disables the service and says how
  to turn protection on again; `-List` only shows what is there. See the
  recovery guide.
- Programs of the configuration that appear after the start of the service
  get their rules within a minute, without a restart (except those on a
  network share).
- `stopinet status` shows the versions of the program and of the service,
  and how many programs of the configuration were not found.
  `stopinet --version` prints the version of the program alone.
- The licenses of the libraries in the programs: `THIRD-PARTY.txt` and
  `THIRD-PARTY-RUST.html` in the program folder.

### Changed

- `stopinet panic` and `stopinet install` end the process of a service that
  does not stop.
- `stopinet` refuses options that a command does not take, instead of
  ignoring them.
- Releases are immutable from this version on: nobody can replace the files
  of a published release. `gh release verify` and `gh release verify-asset`
  check that, see the README.

### Fixed

- The rule for DHCP let any program send UDP to any address through the
  ports of DHCP. It now holds only for `svchost.exe`, the process of the
  Windows DHCP client, and outgoing only towards addresses where a DHCP
  server can be.
- "Normal internet" ends when the computer goes to sleep, not only after
  the wake-up. Before, programs could reach the internet past the tunnel
  for a moment after it.
- `stopinet panic` right after a crash of the service lasts: the restart by
  Windows a few seconds later no longer switches protection on again.
  Protection returns with the next start of Windows or of the service.
- An update that fails puts back the earlier version with its
  configuration and kind of installation, full or trial mode, and starts it
  if it ran. Before, it could leave the service stopped and the internet
  blocked. A first installation that fails is undone too.
- Administrators own `C:\ProgramData\stop-internet`, the folder with the
  configuration, also if another program created it before the
  installation. Before, that program could give itself access again and
  change the rules. `stopinet install` and the installer warn if that was
  possible. They stop with an error if the folder or something in it is a
  link, or if a program holds open what belonged to another account.
- Filters of stop-internet that another program removed come back within a
  minute.
- A single failed call of the Windows Filtering Platform no longer ends the
  service: a change of the rules gets up to three attempts within about 2
  seconds. Between them only the baseline applies. Trial mode has no
  baseline: there the earlier rules stay during these attempts. If all of
  them fail, the service closes its session, which opens the network, and
  tries again in a new one before it gives up.
- The programs start on a Windows without the Visual C++ package. Before,
  neither the service nor `stopinet panic` started without it, while
  persistent filters that were already in place kept blocking.
- The tray icon no longer stays away when Windows is too busy to take it at
  sign-in, and stays sharp after a change of the display scale.
- `tools/leaks.ps1` compares programs by their path. Before, any program
  with the file name of an allowed one passed as ok. UDP ports 67 and 547
  at a public address no longer pass as DHCP.
- `tools/blocked.ps1` and `tools/leaks.ps1` say when the event log could not
  be read, instead of reporting that there were no events.
- The documents promised more than the filters do. They now say what is not
  blocked: guests of Hyper-V (WSL2, containers, virtual machines) while the
  tunnel is down, and at any time if they are bridged to the network; the
  DNS of Windows in proxy mode without a tunnel; and everything in trial
  mode while the service is not running.

## 0.1.1 - 2026-11-24

### Added

- The shield as the icon of the programs and the installer. The programs
  also show their name and version in the file properties and in Task
  Manager.

### Changed

- The filter that keeps the tunnel's addresses on the tunnel adapter is in
  place as soon as the VPN client gives the adapter an address. The service
  now listens to address changes too, instead of finding a new address on
  its check every 2 seconds.
- `tools/leaks.ps1` ends its report with a verdict: it reads the mode from
  the service and the rules from the installed configuration, marks each
  row ok, LEAK or ?, and says "No leaks" or what leaked.

## 0.1.0 - 2026-11-24

The first release.

### Added

- Windows service with a persistent and boot-time baseline of WFP filters:
  without the tunnel only loopback, DHCP, IPv6 neighbor discovery and the
  apps from `direct` get through. The baseline survives crashes and
  reboots; `stopinet panic` removes it.
- Session filters for the tunnel adapter and the VPN daemon while the
  tunnel is up; a drop of the tunnel blocks traffic within about 2
  seconds.
- A packet filter that keeps the tunnel's addresses on the tunnel adapter:
  a connection opened through the tunnel cannot go on sending through the
  physical adapter when the routes of the tunnel go away, as after a
  wake-up.
- Modes: tunnel only, the default after every boot, wake-up and sign-in;
  proxy, for a VPN client in system proxy mode; normal internet for 15
  minutes, an hour or until the next reboot, sleep or sign-in, behind a
  UAC prompt.
- Tray icon in English or Russian: shields for the state, mode switching,
  the automatic choice of the mode by the system proxy, the service log.
- `stopinet` command-line tool: `install`, `uninstall`, `status`, `mode`,
  `panic`, `policy` and `trial`, which tries rules that roll back by
  themselves.
- Installer in English or Russian, with a trial mode, an optional Start
  menu folder with "emergency off" and the recovery guide, and an
  uninstaller that keeps the programs if the filters cannot be removed.
- Design document, recovery guide and the manual test checklist with leak
  tests, in English and Russian.
- Anonymized diagnostics: `tools/diag.ps1` (network), `tools/blocked.ps1`
  (blocked connections) and `tools/leaks.ps1` (what left through the
  physical adapter).

### Known limitations

- The programs and the installer are not signed: SmartScreen may warn, and
  UAC shows "Unknown publisher". The checksum and the attestation of the
  release show that the installer was built from this repository.
- x64 Windows 10 and 11 only; tested on Windows 11 with Happ 4.3.
- In proxy mode without the tunnel the Windows DNS client reaches the DNS
  server directly: the router and the provider see the names programs look
  up.
