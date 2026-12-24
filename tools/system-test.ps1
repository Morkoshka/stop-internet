<#
.SYNOPSIS
    Tests stop-internet on a real Windows. Only for a machine of GitHub
    Actions that is thrown away afterwards: it closes the network.

.DESCRIPTION
    Started by .github/workflows/system.yml. It installs the service with a
    tunnel that does not exist, so that everything is blocked, and looks from
    the outside whether the network is closed or open.

    How a check tells "closed" from "open":
      - Two copies of the same curl.exe ask the same servers at the same
        moment. The one in System32 is in "direct" and has to get through,
        the other one must not. If the servers or the network are down, both
        fail, and so does the check. Two copies of a small program do the
        same over UDP.
      - A connection of this script has to be refused by Windows itself (error
        10013), not to time out.
      - While something changes, a thread goes on trying to connect, dozens of
        times a second, so that a short gap is seen too.
      - Windows has to list a filter that blocks everything at every layer,
        also for what cannot be tried here: IPv6, incoming connections and
        forwarded packets.

    The agent of GitHub needs the network too. Once a minute it tells GitHub
    that the job is alive. It tries that five times, 5 to 15 s apart, then it
    cancels the job. So the network is closed for about 20 s at a time, and
    before the next group of checks it is open for as long as the longest
    pause between two attempts. That the network stays closed for hours is
    not tested.

    A second process, the watchdog, opens the network if it stays closed for
    too long, whatever this script does meanwhile.

    The log of the run is public: no addresses are printed.

    The parts do not depend on each other, each needs a fresh machine:
      session-only   trial, trial mode, the modes, a crash
      persistent     owner of the data folder, baseline, who may switch it off
      crash          "panic" after a crash, a crash, a lost filter, a program
                     that turns up later
      update         a normal, a refused and a failing update, lost programs
      recovery       the watchdog, remove-filters.ps1, "panic"
    Each ends with "uninstall" and looks for what is left.

.PARAMETER Part
    What to test.

.PARAMETER Programs
    The folder with the three programs of a release build.

.PARAMETER Cleanup
    Removes what a test that broke off has left. Fails if there was something.

.PARAMETER Watchdog
    Used by the script itself.
#>
param(
    [ValidateSet('session-only', 'persistent', 'crash', 'update', 'recovery')]
    [string]$Part,
    [string]$Programs = 'target\release',
    [switch]$Cleanup,
    [switch]$Watchdog
)

# Before anything else. The variables are those of GitHub Actions; the last
# condition holds even where somebody has set them: only Windows Server.
$product = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $product.ProductType -ne 'ServerNT') {
    Write-Host 'This test closes the network and removes stop-internet. It runs only on a'
    Write-Host 'machine of GitHub Actions. Nothing was changed.'
    exit 2
}

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$installDir = 'C:\Program Files\stop-internet'
$dataDir = 'C:\ProgramData\stop-internet'
$serviceLog = Join-Path $dataDir 'service.log'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\stopinet'
$autostart = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$iconSettings = 'HKCU:\Software\stop-internet'
$providerKey = '{ee4512c1-ffd5-4cd3-bc99-c224a27d5988}'
$exeNames = 'stopinet.exe', 'stopinet-service.exe', 'stopinet-tray.exe'

$programDir = (Resolve-Path $Programs).Path
$source = Join-Path $programDir 'stopinet.exe'
$removeFilters = Join-Path $PSScriptRoot 'remove-filters.ps1'

$work = Join-Path $env:RUNNER_TEMP 'stopinet-system-test'
$targetsFile = Join-Path $work 'targets.txt'
$limitFile = Join-Path $work 'watchdog-limit.txt'
$watchdogLog = Join-Path $work 'watchdog.log'
$watchdogId = Join-Path $work 'watchdog.pid'
# The watchdog has its own copy: the installed one may be missing or broken.
$tool = Join-Path $work 'tool\stopinet.exe'

# Copies of the same program at different paths.
$directCurl = 'C:\Windows\System32\curl.exe'
$otherCurl = Join-Path $work 'other-curl.exe'
$proxyCurl = Join-Path $work 'proxy-curl.exe'
$laterCurl = Join-Path $work 'later-curl.exe'
$directUdp = Join-Path $work 'direct-udp.exe'
$otherUdp = Join-Path $work 'other-udp.exe'

# After how many seconds without network the watchdog acts.
$watchdogLimit = 60

# How long the network is open between two groups of checks.
$restSeconds = 16

# --- calls of Windows ---------------------------------------------------------

# The compiler that comes with Windows PowerShell 5.1 knows C# 5 only.
Add-Type -Language CSharp -IgnoreWarnings -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

namespace SystemTest
{
    // Connections of this process. The results are "open", "blocked" when
    // Windows refuses, or the name of another error; never an address.
    public static class Probe
    {
        public static string Tcp(string address, int timeout)
        {
            using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream,
                ProtocolType.Tcp))
            {
                try
                {
                    IAsyncResult pending = socket.BeginConnect(IPAddress.Parse(address), 80,
                        null, null);
                    if (!pending.AsyncWaitHandle.WaitOne(timeout))
                    {
                        return "timeout";
                    }
                    socket.EndConnect(pending);
                    return "open";
                }
                catch (SocketException error)
                {
                    return Name(error);
                }
            }
        }

        private static string Name(SocketException error)
        {
            return error.SocketErrorCode == SocketError.AccessDenied
                ? "blocked" : error.SocketErrorCode.ToString();
        }
    }

    // Goes on trying to connect until it is stopped.
    public sealed class Watcher
    {
        public int Attempts;
        public int Open;
        public int Blocked;
        public double LongestGap;
        public readonly SortedSet<string> Others = new SortedSet<string>();

        private readonly string[] addresses;
        private readonly Thread thread;
        private volatile bool stopping;

        public Watcher(string[] addresses)
        {
            this.addresses = addresses;
            thread = new Thread(Run);
            thread.IsBackground = true;
            thread.Start();
        }

        public void Stop()
        {
            stopping = true;
            thread.Join();
        }

        private void Run()
        {
            Stopwatch clock = Stopwatch.StartNew();
            while (!stopping)
            {
                bool refused = true;
                foreach (string address in addresses)
                {
                    string result = Probe.Tcp(address, 1500);
                    Attempts++;
                    if (result == "open") { Open++; }
                    else if (result == "blocked") { Blocked++; }
                    else { Others.Add(result); }
                    refused = refused && result == "blocked";
                    LongestGap = Math.Max(LongestGap, clock.Elapsed.TotalSeconds);
                    clock.Restart();
                }
                // What Windows refuses does not leave the machine. Connections
                // that succeed are a load for the servers.
                Thread.Sleep(refused ? 1 : 100);
            }
        }
    }

    public static class Filter
    {
        // As another program with administrator rights would do it.
        public static void Delete(Guid key)
        {
            IntPtr engine;
            Check(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out engine));
            try { Check(FwpmFilterDeleteByKey0(engine, ref key)); }
            finally { FwpmEngineClose0(engine); }
        }

        private static void Check(uint code)
        {
            if (code != 0)
            {
                throw new InvalidOperationException(string.Format("WFP error 0x{0:X8}", code));
            }
        }

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService,
            IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmEngineClose0(IntPtr engineHandle);
    }
}
'@

# A program that asks a public name server over UDP, past the resolver of
# Windows. It exits with 0 if an answer comes. Windows drops blocked UDP
# packets without an error, so only a permitted copy of the same program tells
# "blocked" from "lost".
$udpSource = @'
using System.Net;
using System.Net.Sockets;

public static class AskOverUdp
{
    public static int Main()
    {
        byte[] query = {
            0x5A, 0x5A, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1
        };
        using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram,
            ProtocolType.Udp))
        {
            socket.ReceiveTimeout = 1000;
            try
            {
                socket.Connect(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53));
                socket.Send(query);
                return socket.Receive(new byte[512]) > 12 ? 0 : 1;
            }
            catch (SocketException)
            {
                return 1;
            }
        }
    }
}
'@

# --- helpers ------------------------------------------------------------------

$script:runs = 0

# Runs a program with a time limit. Not with "&": what the program starts, the
# tray icon for example, would inherit the output and keep it open.
function Invoke-Program([string]$Path, [string]$Arguments, [int]$Seconds = 100) {
    $script:runs++
    $output = Join-Path $work "output-$PID-$($script:runs).txt"
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -NoNewWindow -PassThru `
        -RedirectStandardOutput $output -RedirectStandardError "$output.err"
    # Without the handle the exit code gets lost.
    $null = $process.Handle
    if (-not $process.WaitForExit($Seconds * 1000)) {
        $process.Kill()
        throw "$(Split-Path $Path -Leaf) $Arguments did not end within $Seconds s"
    }
    [pscustomobject]@{
        ExitCode = $process.ExitCode
        Output   = @(Get-Content $output, "$output.err") -join "`n"
    }
}

function Invoke-Script([string]$Path, [string]$Arguments = '') {
    Invoke-Program 'powershell.exe' `
        "-NoProfile -ExecutionPolicy Bypass -File `"$Path`" $Arguments"
}

# Waits until the condition holds; says whether it does.
function Wait-Until([int]$Seconds, [scriptblock]$Condition) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $Condition)) {
        if ($clock.Elapsed.TotalSeconds -ge $Seconds) { return $false }
        Start-Sleep -Milliseconds 250
    }
    $true
}

# The servers to try, looked up while the network was open.
function Get-Targets {
    foreach ($line in Get-Content $targetsFile) {
        $name, $address = $line -split ' '
        [pscustomobject]@{ Name = $name; Address = $address }
    }
}

# Whether this process, an ordinary program, reaches one of the servers.
function Test-Internet([int]$Tries = 5) {
    foreach ($try in 1..$Tries) {
        foreach ($target in Get-Targets) {
            if ([SystemTest.Probe]::Tcp($target.Address, 3000) -eq 'open') { return $true }
        }
        if ($try -lt $Tries) { Start-Sleep -Seconds 1 }
    }
    $false
}

# Opens the network, the usual way first. Returns what did it, or nothing.
function Open-Network {
    try {
        $result = Invoke-Program $tool 'panic'
        if ($result.ExitCode -eq 0 -and (Test-Internet)) { return 'stopinet panic' }
    }
    catch { Write-Host "stopinet panic: $($_.Exception.Message)" }
    try { $null = Invoke-Script $removeFilters }
    catch { Write-Host "remove-filters.ps1: $($_.Exception.Message)" }
    if (Test-Internet) { return 'remove-filters.ps1' }
}

# --- watchdog -----------------------------------------------------------------

# Looks at the network itself, so that nothing has to be announced to it.
if ($Watchdog) {
    $closed = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        if (Test-Internet 1) { $closed.Restart() }
        $limit = $watchdogLimit
        try { $limit = [int][IO.File]::ReadAllText($limitFile) } catch { }
        if ($closed.Elapsed.TotalSeconds -gt $limit) {
            $how = Open-Network
            $text = if ($how) { "opened by $how" } else { 'not opened' }
            # Whoever finds the file finds all of it.
            [IO.File]::WriteAllText("$watchdogLog.new", $text)
            Move-Item -Force "$watchdogLog.new" $watchdogLog
            $closed.Restart()
        }
        Start-Sleep -Seconds 1
    }
}

# --- what stop-internet says --------------------------------------------------

# "stopinet status" as an object. -1 stands for what it did not say.
function Get-Status {
    $text = (Invoke-Program $source 'status').Output
    $read = {
        param([string]$Pattern, $Default)
        if ($text -match $Pattern) { $Matches[1].Trim() } else { $Default }
    }
    # It names skipped programs only if there are some and the service answers.
    $mode = & $read '(?m)^mode:\s+(.+)$' '-1'
    $skipped = if ($mode -match '^(-1|unknown)') { -1 } else { 0 }
    [pscustomobject]@{
        Text       = $text
        Service    = & $read '(?m)^service:\s+(.+)$' '-1'
        Mode       = $mode
        Provider   = & $read 'provider ([a-z-]+)' '-1'
        Sublayer   = & $read 'sublayer ([a-z-]+)' '-1'
        Persistent = [int](& $read '(\d+) persistent' -1)
        BootTime   = [int](& $read '(\d+) boot-time' -1)
        Session    = [int](& $read '(\d+) session' -1)
        Skipped    = [int](& $read 'skipped:\s+(\d+)' $skipped)
    }
}

function Format-Filters($Status) {
    '{0}, provider {1}, sublayer {2}, {3} persistent, {4} boot-time, {5} session' -f
        $Status.Service, $Status.Provider, $Status.Sublayer, $Status.Persistent,
        $Status.BootTime, $Status.Session
}

function Get-LogLines {
    if (Test-Path $serviceLog) { Get-Content $serviceLog }
}

# The lines the service has written since there were $Start of them.
function Get-LogSince([int]$Start) {
    @(Get-LogLines | Select-Object -Skip $Start)
}

function Get-LogLength { @(Get-LogLines).Count }

# What Windows itself lists with the provider of stop-internet: the provider,
# the sublayer and the filters. "show filters" would not do: it leaves out a
# persistent filter that blocks everything if its boot-time copy is there.
function Get-WindowsObjects {
    $script:runs++
    $file = Join-Path $work "state-$($script:runs).xml"
    $null = & netsh.exe wfp show state "file=$file"
    # The file has more than one root element.
    $text = [IO.File]::ReadAllText($file) -replace '<\?xml[^>]*\?>', ''
    $xml = New-Object Xml.XmlDocument
    $xml.LoadXml("<all>$text</all>")
    $xml.SelectNodes("//item[providerKey='$providerKey']")
}

function Get-WindowsFilters {
    foreach ($item in Get-WindowsObjects) {
        if (-not $item.SelectSingleNode('filterKey')) { continue }
        $flags = @($item.SelectNodes('flags/item') | ForEach-Object { $_.InnerText })
        [pscustomobject]@{
            Key      = [guid]$item.SelectSingleNode('filterKey').InnerText
            Layer    = $item.SelectSingleNode('layerKey').InnerText
            Action   = $item.SelectSingleNode('action/type').InnerText
            IsForAll = $item.SelectNodes('filterCondition/item').Count -eq 0
            Lifetime = if ($flags -contains 'FWPM_FILTER_FLAG_BOOTTIME') { 'boot-time' }
                elseif ($flags -contains 'FWPM_FILTER_FLAG_PERSISTENT') { 'persistent' }
                else { 'session' }
        }
    }
}

# Whether Windows lists the filters that "status" counts, and among them one
# at every layer that blocks everything.
function Check-Listed([string]$When) {
    $status = Get-Status
    $listed = @(Get-WindowsFilters)
    $expected = [ordered]@{
        'persistent' = $status.Persistent
        'boot-time'  = $status.BootTime
        'session'    = $status.Session
    }
    $allLayers = @(foreach ($layer in 'ALE_AUTH_CONNECT', 'ALE_AUTH_RECV_ACCEPT', 'IPFORWARD') {
        "FWPM_LAYER_${layer}_V4"
        "FWPM_LAYER_${layer}_V6"
    }) | Sort-Object
    $ok = $listed.Count -gt 0
    $blocking = 0
    $detail = foreach ($lifetime in $expected.Keys) {
        $filters = @($listed | Where-Object { $_.Lifetime -eq $lifetime })
        $layers = @($filters | Where-Object { $_.IsForAll -and $_.Action -eq 'FWP_ACTION_BLOCK' } |
            ForEach-Object { $_.Layer } | Sort-Object)
        $ok = $ok -and $filters.Count -eq $expected[$lifetime]
        if ($filters.Count) {
            $ok = $ok -and ($layers -join ' ') -eq ($allLayers -join ' ')
            $blocking++
        }
        "$($filters.Count) $lifetime, $($layers.Count) of them block everything"
    }
    Check "Windows lists the same filters $When" ($ok -and $blocking -gt 0) ($detail -join '; ')
}

function Get-ServiceProcessId {
    $process = @(Get-Process -Name 'stopinet-service' -ErrorAction SilentlyContinue)
    if ($process.Count -gt 0) { $process[0].Id } else { 0 }
}

function Get-IconCount {
    @(Get-Process -Name 'stopinet-tray' -ErrorAction SilentlyContinue).Count
}

function Test-ServiceRuns {
    $service = Get-Service -Name 'stopinet' -ErrorAction SilentlyContinue
    $null -ne $service -and $service.Status -eq 'Running'
}

function Get-ProgramHashes([string]$Folder) {
    @(foreach ($name in $exeNames) {
        (Get-FileHash (Join-Path $Folder $name)).Hash
    }) -join ' '
}

# --- checks -------------------------------------------------------------------

$script:crashes = 0
$script:checks = 0
$script:failures = New-Object Collections.Generic.List[string]
$script:section = ''

function Check([string]$What, [bool]$Ok, [string]$Detail = '') {
    $script:checks++
    $text = if ($Detail) { "$What ($Detail)" } else { $What }
    if ($Ok) { Write-Host "  ok    $text" }
    else {
        Write-Host "  FAIL  $text"
        $script:failures.Add("$($script:section): $text")
    }
}

# Whether a copy of curl.exe gets an answer from a server. It does not need
# DNS: the address is known.
function Test-Curl([string]$Curl, $Target) {
    $code = & $Curl -q --silent --noproxy '*' --connect-timeout 5 --max-time 10 --output NUL `
        --write-out '%{http_code}' --resolve "$($Target.Name):80:$($Target.Address)" `
        "http://$($Target.Name)/"
    $LASTEXITCODE -eq 0 -and [int]$code -ge 200
}

# Whether a copy of the UDP program gets an answer.
function Test-Udp([string]$Program, [int]$Tries = 1) {
    foreach ($try in 1..$Tries) {
        & $Program
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    $false
}

# How many of the servers a copy of curl.exe reaches.
function Measure-Curl([string]$Curl, [int]$Tries = 1) {
    $reached = 0
    foreach ($target in $targets) {
        foreach ($try in 1..$Tries) {
            if (Test-Curl $Curl $target) { $reached++; break }
        }
    }
    $reached
}

# Whether Windows can look up a name. Its cache is emptied first.
function Test-Names {
    Clear-DnsClientCache
    $answers = @(Resolve-DnsName 'example.com' -Type A -DnsOnly -QuickTimeout `
        -ErrorAction SilentlyContinue)
    $answers.Count -gt 0
}

# Whether the network is closed, and what says so.
function Test-Closed([switch]$Names) {
    $sockets = @(foreach ($target in $targets) {
        [SystemTest.Probe]::Tcp($target.Address, 3000)
    })
    $other = Measure-Curl $otherCurl
    $direct = Measure-Curl $directCurl 3
    $otherUdpOpen = Test-Udp $otherUdp
    $directUdpOpen = Test-Udp $directUdp 3
    $ok = $other -eq 0 -and $direct -gt 0 -and -not $otherUdpOpen -and $directUdpOpen -and
        @($sockets | Where-Object { $_ -ne 'blocked' }).Count -eq 0
    $detail = "other program $other of $($targets.Count), direct $direct; " +
        "script $($sockets -join ', '); UDP other $otherUdpOpen, direct $directUdpOpen"
    if ($Names) {
        $resolved = Test-Names
        $ok = $ok -and -not $resolved
        $detail += "; names $(if ($resolved) { 'open' } else { 'closed' })"
    }
    [pscustomobject]@{ Ok = $ok; Detail = $detail }
}

# Whether an ordinary program reaches everything, and what says so.
function Test-Open([switch]$Names) {
    $sockets = @(foreach ($target in $targets) {
        [SystemTest.Probe]::Tcp($target.Address, 3000)
    })
    $other = Measure-Curl $otherCurl
    $udp = Test-Udp $otherUdp
    $ok = $other -gt 0 -and $sockets -contains 'open' -and $udp
    $detail = "other program $other of $($targets.Count); " +
        "script $($sockets -join ', '); UDP other $udp"
    if ($Names) {
        $resolved = Test-Names
        $ok = $ok -and $resolved
        $detail += "; names $(if ($resolved) { 'open' } else { 'closed' })"
    }
    [pscustomobject]@{ Ok = $ok; Detail = $detail }
}

function Check-Closed([string]$When, [switch]$Names) {
    $found = Test-Closed -Names:$Names
    Check "closed $When" $found.Ok $found.Detail
}

function Check-Open([string]$When, [switch]$Names) {
    $script:found = $null
    $ok = Wait-Until 15 {
        $script:found = Test-Open -Names:$Names
        $script:found.Ok
    }
    Check "open $When" $ok $script:found.Detail
}

function Start-Watcher {
    New-Object SystemTest.Watcher (, [string[]]@($targets | ForEach-Object { $_.Address }))
}

function Format-Watcher($Watcher) {
    '{0} attempts, {1} open, {2} blocked, other: {3}; longest pause {4:N3} s' -f
        $Watcher.Attempts, $Watcher.Open, $Watcher.Blocked,
        $(if ($Watcher.Others.Count) { $Watcher.Others -join ', ' } else { 'none' }),
        $Watcher.LongestGap
}

# Every attempt was refused by Windows, and there was one all the time.
function Test-StayedClosed($Watcher) {
    $Watcher.Stop()
    $Watcher.Open -eq 0 -and $Watcher.Blocked -eq $Watcher.Attempts -and
        $Watcher.Attempts -ge 50 -and $Watcher.LongestGap -lt 0.5
}

function Check-StayedClosed([string]$When, $Watcher) {
    $ok = Test-StayedClosed $Watcher
    Check "never open $When" $ok (Format-Watcher $Watcher)
}

# An installation with the persistent baseline and no tunnel.
function Check-Baseline([string]$When, [int]$Filters) {
    $status = Get-Status
    $ok = $status.Service -eq 'running, start AutoStart' -and
        $status.Mode -eq 'tunnel only, tunnel down' -and
        $status.Provider -eq 'persistent' -and $status.Sublayer -eq 'persistent' -and
        $status.Persistent -eq $Filters -and $status.BootTime -eq $Filters -and
        $Filters -gt 0 -and $status.Session -eq 0
    Check "baseline in place $When" $ok "$(Format-Filters $status); expected $Filters"
}

# Neither "status" nor Windows itself knows a filter, the sublayer or the
# provider.
function Check-NoFilters([string]$When) {
    $status = Get-Status
    $listed = @(Get-WindowsObjects).Count
    $ok = $status.Provider -eq 'none' -and $status.Sublayer -eq 'none' -and
        $status.Persistent -eq 0 -and $status.BootTime -eq 0 -and $status.Session -eq 0 -and
        $listed -eq 0
    Check "no filters $When" $ok "$(Format-Filters $status); Windows lists $listed"
}

# Lines in the log that mean trouble. A lost filter is expected in one place.
function Check-Log([string]$When, [int]$Start = 0, [int]$Lost = 0) {
    $lines = @(Get-LogSince $Start)
    $bad = @($lines -match 'cannot|not updated|not available|unknown filters|service failed')
    $missing = @($lines -match 'filters are missing')
    Check "nothing wrong in the log $When" (
        $bad.Count -eq 0 -and $missing.Count -eq $Lost -and (Get-LogLength) -gt 0
    ) ((@("$($lines.Count) lines") + $bad + $missing) -join '; ')
}

# The watchdog lives and had nothing to do.
function Check-Watchdog {
    $alive = -not $script:watchdogProcess.HasExited
    $acted = Test-Path $watchdogLog
    if (-not $alive -or $acted) {
        Check 'the watchdog runs and had nothing to do' $false "running: $alive, acted: $acted"
    }
    if (-not $alive) { throw 'the watchdog is gone, too dangerous to go on' }
}

# Lets the agent of GitHub reach its server. Every group of checks leaves a
# service that runs, unless there is none yet.
function Open-ForAgent {
    if ($null -eq (Get-Service -Name 'stopinet' -ErrorAction SilentlyContinue)) { return }
    Check 'the service still runs' (Test-ServiceRuns)
    Set-Mode 'normal --minutes 5'
    Check 'normal internet opens the network' (Test-Internet)
    Start-Sleep -Seconds $restSeconds
    Set-Mode 'tunnel'
}

# One group of checks. An error ends only the group; without any check it has
# failed too.
function Section([string]$Name, [scriptblock]$Body) {
    $script:section = $Name
    Write-Host ''
    Write-Host "$(Get-Date -Format 'HH:mm:ss')  $Name"
    $failed = $script:failures.Count
    $checked = $script:checks
    try {
        Check-Watchdog
        Open-ForAgent
        $checked = $script:checks
        & $Body
        Check-Watchdog
    }
    catch {
        $line = $_.InvocationInfo.ScriptLineNumber
        Check 'ran to the end' $false "$($_.Exception.Message), line $line"
    }
    if ($script:checks -eq $checked) { Check 'has checks' $false }
    if ($script:failures.Count -gt $failed) {
        Write-Host '  --- stopinet status'
        Write-Host (Get-Status).Text
        Write-Host '  --- service.log, last lines'
        Get-LogLines | Select-Object -Last 25 | Out-Host
        Write-Host '  ---'
    }
}

# The opposite of what is checked before the installation.
function Check-NotOpen {
    $found = Test-Open
    Check 'a closed network does not count as open' (-not $found.Ok) $found.Detail
}

# Installs and says what the program printed if that failed.
function Install([string]$When, [string]$Arguments, [string]$Program = $source) {
    $result = Invoke-Program $Program "install $Arguments"
    Check "install $When" (
        $result.ExitCode -eq 0 -and $result.Output -match '(?m)^service running\.'
    ) $(if ($result.ExitCode -ne 0) { $result.Output })
}

# Ends the service the way a crash would.
function Stop-ServiceProcess {
    $script:crashes++
    Stop-Process -Name 'stopinet-service' -Force
}

# How often the service has ended unexpectedly, as Windows counts it: 7031
# with a restart to follow, 7034 without one.
function Get-CrashCount {
    $filter = @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7031, 7034 }
    @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue |
        Where-Object { $_.Properties[0].Value -eq 'stop-internet' }).Count
}

# Waits for Windows to start the service again after a crash.
function Wait-Restart([int]$OldProcessId) {
    Wait-Until 45 {
        $now = Get-ServiceProcessId
        $now -ne 0 -and $now -ne $OldProcessId -and (Test-ServiceRuns)
    }
}

function Set-Mode([string]$Mode) {
    $result = Invoke-Program $source "mode $Mode"
    if ($result.ExitCode -ne 0) { throw "mode ${Mode}: $($result.Output)" }
}

# How long the service has been running, in seconds.
function Get-ServiceAge {
    ((Get-Date) - (Get-Process -Id (Get-ServiceProcessId)).StartTime).TotalSeconds
}

# The service looks at its filters 60 s after its start. Waits for that with
# an open network and sets the mode shortly before.
function Wait-FirstCheck([string]$Mode) {
    if ((Get-ServiceAge) -gt 45) { throw 'too late for the first check of the service' }
    Set-Mode 'normal --minutes 5'
    while ((Get-ServiceAge) -lt 52) { Start-Sleep -Milliseconds 250 }
    Set-Mode $Mode
    while ((Get-ServiceAge) -lt 65) { Start-Sleep -Milliseconds 250 }
}

# --- clean up after a test that broke off -------------------------------------

if ($Cleanup) {
    if (-not (Test-Path $targetsFile)) {
        Write-Host 'The test did not get as far as to change anything.'
        exit 0
    }
    if (Test-Path $watchdogId) {
        Get-Process -Id ([int](Get-Content $watchdogId)) -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessName -eq 'powershell' } | Stop-Process -Force
    }
    $status = Get-Status
    Write-Host (Format-Filters $status)
    $left = $status.Service -ne 'not installed' -or $status.Provider -ne 'none' -or
        $status.Sublayer -ne 'none' -or (Test-Path $installDir) -or
        $status.Persistent -ne 0 -or $status.BootTime -ne 0 -or $status.Session -ne 0
    if ($left) {
        Write-Host 'The test has left something behind, removing it.'
        try { Write-Host (Invoke-Program $source 'uninstall').Output }
        catch { Write-Host $_.Exception.Message }
    }
    $open = Test-Internet
    if (-not $open) {
        Write-Host "The network is closed. Opened by: $(Open-Network)"
        $open = Test-Internet
    }
    Write-Host "Network open: $open"
    exit ([int]($left -or -not $open))
}

# --- preparations -------------------------------------------------------------

if (-not $Part) {
    Write-Host 'Nothing to do: -Part is missing.'
    exit 1
}
if (Get-Service -Name 'stopinet' -ErrorAction SilentlyContinue) {
    Write-Host 'stop-internet is already installed here. Nothing was changed.'
    exit 1
}
if (Test-Path $work) {
    Write-Host "Something is left from an earlier test: $work. Nothing was changed."
    exit 1
}

$null = New-Item -ItemType Directory (Split-Path $tool)
Copy-Item $source $tool
Copy-Item $directCurl $otherCurl
Copy-Item $directCurl $proxyCurl
Add-Type -Language CSharp -IgnoreWarnings -TypeDefinition $udpSource `
    -OutputType ConsoleApplication -OutputAssembly $directUdp
Copy-Item $directUdp $otherUdp

$targetLines = foreach ($name in 'github.com', 'example.com') {
    $record = @(Resolve-DnsName $name -Type A -DnsOnly | Where-Object { $_.Type -eq 'A' })[0]
    "$name $($record.IPAddress)"
}
[IO.File]::WriteAllLines($targetsFile, [string[]]$targetLines)
$targets = @(Get-Targets)

$config = Join-Path $work 'config.toml'
$configText = @"
[tunnel]
adapter_name = "stopinet-system-test"
driver = "Wintun"

[client]
tunnel_apps = ['C:\Windows\System32\stopinet-system-test.exe']
proxy_apps = ['$proxyCurl']

[direct]
apps = ['$directCurl', '$directUdp', '$laterCurl']

[network]
allow_lan = false

[normal_mode]
durations_min = [15, 60, 0]
"@
[IO.File]::WriteAllText($config, $configText)

# "Automatic" off in the icon. It sets the mode by the system proxy, and
# without one it would end the proxy mode at once.
$null = New-Item $iconSettings -Force
Set-ItemProperty $iconSettings 'FollowSystemProxy' 0 -Type DWord

$script:watchdogProcess = Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -PassThru `
    -ArgumentList ("-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Watchdog " +
        "-Programs `"$programDir`"")
[IO.File]::WriteAllText($watchdogId, "$($script:watchdogProcess.Id)")

# --- parts --------------------------------------------------------------------

# Removes stop-internet and looks for what is left.
function Test-Uninstall([int]$Lost = 0) {
    Section 'uninstall' {
        Check-Listed 'before it'
        $icons = Get-IconCount
        Check 'the icon runs and is set to start before it' (
            $icons -eq 1 -and $null -ne (Get-Item $autostart).GetValue('stop-internet')
        ) "$icons running"
        $result = Invoke-Program $source 'uninstall'
        Check 'uninstall' ($result.ExitCode -eq 0 -and $result.Output -match 'service removed') `
            $(if ($result.ExitCode -ne 0) { $result.Output })
        Check-Open 'after it' -Names
        Check-NoFilters 'after it'
        Check 'the service is gone' ((Get-Status).Service -eq 'not installed' -and
            $null -eq (Get-Service -Name 'stopinet' -ErrorAction SilentlyContinue) -and
            (Get-ServiceProcessId) -eq 0)
        Check 'the programs are gone' (-not (Test-Path $installDir))
        Check 'the icon does not start any more' (
            $null -eq (Get-Item $autostart).GetValue('stop-internet') -and (Get-IconCount) -eq 0)
        Check 'the configuration and the log stay' (
            (Test-Path (Join-Path $dataDir 'config.toml')) -and (Test-Path $serviceLog))
        Check-Log 'of the whole test' -Lost $Lost
        $crashes = Get-CrashCount
        Check 'the service has crashed only when the test ended it' (
            $crashes -eq $script:crashes) "$crashes of $($script:crashes)"
    }
}

function Test-SessionOnly {
    Section 'trial' {
        $process = Start-Process -FilePath $source -PassThru -NoNewWindow `
            -ArgumentList "trial --config `"$config`" --seconds 12" `
            -RedirectStandardOutput (Join-Path $work 'trial.txt')
        $null = $process.Handle
        $null = Wait-Until 10 { (Get-Status).Session -gt 0 }
        Check-Closed 'during a trial'
        $ended = $process.WaitForExit(40000)
        Check 'the trial ends by itself' ($ended -and $process.ExitCode -eq 0)
        Check-Open 'after it'
        Check-NoFilters 'after it'
    }

    Section 'A1, A2: install --session-only' {
        Install 'in trial mode' "--config `"$config`" --session-only"
        Check-Closed 'after the installation' -Names
        Check-NotOpen
        $status = Get-Status
        Check 'only session filters' (
            $status.Service -eq 'running, start AutoStart, session-only' -and
            $status.Mode -eq 'tunnel only, tunnel down' -and
            $status.Provider -eq 'session' -and $status.Sublayer -eq 'session' -and
            $status.Persistent -eq 0 -and $status.BootTime -eq 0 -and $status.Session -gt 0
        ) (Format-Filters $status)
        Check-Listed 'after the installation'
        $version = (Invoke-Program $source '--version').Output.Trim() -replace '^stopinet ', ''
        Check 'one version everywhere' (
            $version -match '^\d+\.\d+\.\d+$' -and
            $status.Text.Contains("stopinet $version, service $version")) $version
    }

    Section 'A8: the modes, no filters left over' {
        Restart-Service 'stopinet'
        $before = (Get-Status).Session
        $start = Get-LogLength
        Set-Mode 'normal --minutes 5'
        Check-Open 'with normal internet' -Names
        Set-Mode 'proxy'
        $proxy = Measure-Curl $proxyCurl 3
        $other = Measure-Curl $otherCurl
        $names = Test-Names
        Check 'proxy mode: only the proxy program and names' (
            $proxy -gt 0 -and $other -eq 0 -and $names
        ) "proxy program $proxy, other program $other of $($targets.Count), names $names"
        Set-Mode 'tunnel'
        Check-Closed 'in tunnel mode again' -Names
        Check 'the proxy program is closed again' ((Measure-Curl $proxyCurl) -eq 0)
        Wait-FirstCheck 'tunnel'
        $status = Get-Status
        $logged = @(@(Get-LogSince $start) -match ': \d+ filters in the session')
        $last = if ($logged.Count) { $logged[-1] -replace '.*: (\d+) filters.*', '$1' } else { '' }
        Check 'as many session filters as before and in the log' (
            $status.Session -eq $before -and $last -eq "$before" -and $logged.Count -eq 5
        ) "before $before, now $($status.Session), last in the log $last"
        Check-Log 'after a minute' $start
        Check-Closed 'after a minute'
    }

    Section 'A5: a crash in trial mode' {
        $before = (Get-Status).Session
        $old = Get-ServiceProcessId
        $watcher = Start-Watcher
        Stop-ServiceProcess
        Check-Open 'while the service is gone'
        Check 'Windows starts the service again' (Wait-Restart $old)
        $watcher.Stop()
        Check 'the watcher has seen the gap' ($watcher.Open -gt 0) (Format-Watcher $watcher)
        Check-Closed 'after the restart'
        $status = Get-Status
        Check 'as many filters as before' ($status.Session -eq $before) (Format-Filters $status)
    }

    Section 'A4: stop and start in trial mode' {
        Stop-Service 'stopinet'
        Check-Open 'while it is stopped'
        Check-NoFilters 'while it is stopped'
        Start-Service 'stopinet'
        Check-Closed 'after the start'
    }

    Section 'E10: to a persistent installation and back' {
        Install 'with the baseline' ''
        Check-Closed 'with the baseline'
        Check-Baseline 'instead of trial mode' (Get-Status).Persistent
        Install 'in trial mode again' '--session-only'
        Check-Closed 'in trial mode again'
        $status = Get-Status
        Check 'no baseline left' ($status.Persistent -eq 0 -and $status.BootTime -eq 0 -and
            $status.Provider -eq 'session' -and $status.Session -gt 0) (Format-Filters $status)
    }

    Test-Uninstall
}

function Test-Persistent {
    $user = 'stopinet-test'
    $password = ConvertTo-SecureString "$([guid]::NewGuid())aA1!" -AsPlainText -Force
    $credential = New-Object Management.Automation.PSCredential "$env:COMPUTERNAME\$user", $password
    $planted = Join-Path $dataDir 'planted.txt'
    $administrators = 'S-1-5-32-544'

    # Runs a command as a user without administrator rights; returns the exit
    # code.
    $asUser = {
        param([string]$Command)
        $process = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -PassThru `
            -ArgumentList "/d /c `"$Command`"" -Credential $credential `
            -WorkingDirectory "$env:SystemRoot\System32" -WindowStyle Hidden
        $null = $process.Handle
        if (-not $process.WaitForExit(30000)) { throw 'a command of the user did not end' }
        $process.ExitCode
    }
    $ownerOf = {
        param([string]$Path)
        (Get-Acl $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    }

    Section 'B1: install into a data folder of another user' {
        $null = New-LocalUser -Name $user -Password $password
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
        $made = & $asUser "md $dataDir && echo planted> $planted"
        $userSid = (Get-LocalUser $user).SID.Value
        Check 'the folder belongs to the user before' (
            $made -eq 0 -and (& $ownerOf $dataDir) -eq $userSid -and
            (& $asUser "echo more>> $planted") -eq 0)

        $result = Invoke-Program $source "install --config `"$config`""
        Check 'install' ($result.ExitCode -eq 0 -and $result.Output -match 'service running\.') `
            $(if ($result.ExitCode -ne 0) { $result.Output })
        Check 'it warns about the folder' ($result.Output -match '(?m)^warning: until now')
        Check-Closed 'after the installation' -Names
        Check-NotOpen

        $files = $dataDir, $planted, $serviceLog, (Join-Path $dataDir 'config.toml')
        $foreign = @($files | Where-Object { (& $ownerOf $_) -ne $administrators })
        Check 'everything belongs to administrators' ($foreign.Count -eq 0) ($foreign -join ', ')
        $text = Get-Content (Join-Path $dataDir 'config.toml') -Raw
        $codes = @(
            & $asUser "echo more>> $planted"
            & $asUser "echo more>> $dataDir\config.toml"
            & $asUser "echo new> $dataDir\new.txt"
        )
        Check 'the user cannot write there any more' (
            $codes -notcontains 0 -and -not (Test-Path "$dataDir\new.txt") -and
            (Get-Content (Join-Path $dataDir 'config.toml') -Raw) -eq $text
        ) "exit codes $($codes -join ', ')"

        $script:baseline = (Get-Status).Persistent
        Check-Baseline 'after the installation' $script:baseline
        Check-Listed 'after the installation'
        $line = 'baseline installed: {0} persistent filters, {0} boot-time copies' -f $script:baseline
        Check 'the log says so' (@(@(Get-LogLines) -match [regex]::Escape($line)).Count -gt 0)
    }

    # Without a tunnel only the proxy mode has session filters on top of the
    # baseline. B8 looks at those of the tunnel.
    Section 'as B8: session filters on top of the baseline' {
        Restart-Service 'stopinet'
        $start = Get-LogLength
        Set-Mode 'proxy'
        $before = (Get-Status).Session
        Wait-FirstCheck 'proxy'
        $proxy = Measure-Curl $proxyCurl 3
        $names = Test-Names
        Check 'proxy mode opens the proxy program and names' ($proxy -gt 0 -and $names) `
            "proxy program $proxy of $($targets.Count), names $names"
        Check-Closed 'in proxy mode for the others'
        $status = Get-Status
        $logged = @(@(Get-LogSince $start) -match ': \d+ filters in the session')
        $last = if ($logged.Count) { $logged[-1] -replace '.*: (\d+) filters.*', '$1' } else { '' }
        Check 'as many session filters as before and in the log' (
            $before -gt 0 -and $status.Session -eq $before -and $last -eq "$before" -and
            $logged.Count -eq 3
        ) "before $before, now $($status.Session), last in the log $last"
        Check 'the baseline is untouched' (
            $status.Persistent -eq $script:baseline -and $status.BootTime -eq $script:baseline
        ) (Format-Filters $status)
        Check-Log 'after a minute' $start
        Set-Mode 'tunnel'
        Check 'the proxy program is closed again' ((Measure-Curl $proxyCurl) -eq 0)
        Check-Closed 'in tunnel mode'
        Check-Baseline 'in tunnel mode' $script:baseline
    }

    Section 'C4: normal internet needs an administrator' {
        $start = Get-LogLength
        $code = & $asUser "`"$installDir\stopinet.exe`" mode normal --minutes 5"
        Check 'the user is refused' (
            $code -eq 1 -and
            @(@(Get-LogSince $start) -match 'normal internet refused').Count -eq 1)
        Check-Closed 'after the request of the user'
        Set-Mode 'normal --minutes 5'
        Check-Open 'after the request of an administrator' -Names
        Set-Mode 'tunnel'
        Check-Closed 'in tunnel mode again' -Names
        Check-Baseline 'in tunnel mode again' $script:baseline
    }

    Test-Uninstall
}

function Test-Crash {
    Section 'install' {
        Install 'with the baseline' "--config `"$config`""
        Check-Closed 'after the installation' -Names
        Check-NotOpen
        $script:baseline = (Get-Status).Persistent
        Check-Baseline 'after the installation' $script:baseline
    }

    Section 'E13: panic in the pause after a crash' {
        $start = Get-LogLength
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Stop-ServiceProcess
        $result = Invoke-Program $source 'panic'
        Check 'panic' ($result.ExitCode -eq 0 -and $result.Output -match 'Protection is off') `
            $(if ($result.ExitCode -ne 0) { $result.Output })
        Check-Open 'after panic' -Names
        Check-NoFilters 'after panic'
        while ($clock.Elapsed.TotalSeconds -lt 42) { Start-Sleep -Milliseconds 500 }
        $lines = @(Get-LogSince $start)
        Check 'Windows has restarted the service, which stays off' (
            $lines.Count -gt 0 -and
            $lines[-1] -match 'restarted by Windows after a failure, but `stopinet panic`'
        ) $(if ($lines.Count) { $lines[-1] } else { 'no new line in the log' })
        Check 'the service is stopped' ((Get-Service 'stopinet').Status -eq 'Stopped')
        Check-Open 'after 40 seconds'
        Check-NoFilters 'after 40 seconds'

        $start = Get-LogLength
        Start-Service 'stopinet'
        Check-Closed 'after the service was started by hand'
        Check-Baseline 'after the service was started by hand' $script:baseline
        Check 'the log says that protection returns' (
            @(@(Get-LogSince $start) -match 'started again after `stopinet panic`').Count -eq 1)
    }

    # The second crash: Windows waits 10 s after it, 5 s after the first.
    Section 'B4: a crash' {
        $old = Get-ServiceProcessId
        $watcher = Start-Watcher
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Stop-ServiceProcess
        Check 'the service is gone' (Wait-Until 3 { (Get-ServiceProcessId) -eq 0 })
        Check-Closed 'while the service is gone'
        Check 'it was gone all that time' ((Get-ServiceProcessId) -eq 0) `
            ('{0:N1} s after the crash' -f $clock.Elapsed.TotalSeconds)
        Check 'Windows starts the service again' (Wait-Restart $old) `
            ('after {0:N1} s' -f $clock.Elapsed.TotalSeconds)
        Check-Closed 'after the restart'
        Check-StayedClosed 'from the crash to the restart' $watcher
        Check-Baseline 'after the restart' $script:baseline
    }

    Section 'a lost filter comes back' {
        $start = Get-LogLength
        $block = @(Get-WindowsFilters | Where-Object {
            $_.Lifetime -eq 'persistent' -and $_.Layer -eq 'FWPM_LAYER_ALE_AUTH_CONNECT_V4' -and
            $_.Action -eq 'FWP_ACTION_BLOCK'
        })
        Check 'there is one filter that blocks IPv4 connections' ($block.Count -eq 1) `
            "$($block.Count)"
        # At once: the service may look at any moment.
        [SystemTest.Filter]::Delete($block[0].Key)
        $open = Test-Internet 1
        $status = Get-Status
        Check 'without it the network is open' $open
        Check 'one filter less' ($status.Persistent -eq $script:baseline - 1) `
            (Format-Filters $status)
        $back = Wait-Until 75 { (Get-Status).Persistent -eq $script:baseline }
        Check 'the service puts it back within a minute' $back
        # Wait-FirstCheck relies on this.
        $line = @(@(Get-LogSince $start) -match 'filters are missing')[0]
        $age = ([datetime]$line.Substring(0, 23) -
            (Get-Process -Id (Get-ServiceProcessId)).StartTime).TotalSeconds
        Check 'the service looks every 60 s' ($age % 60 -lt 5) ('{0:N1} s after its start' -f $age)
        Check-Closed 'with the filter back'
        Check-Baseline 'with the filter back' $script:baseline
        $lines = @(Get-LogSince $start)
        Check 'the log says so' (
            @($lines -match 'filters are missing: 1 persistent').Count -eq 1 -and
            @($lines -match 'baseline installed').Count -eq 1) ($lines -join '; ')
    }

    Section 'B9: a program from direct that turns up later' {
        Check 'the program is skipped before' ((Get-Status).Skipped -eq 1)
        $start = Get-LogLength
        Copy-Item $directCurl $laterCurl
        $passes = Measure-Curl $laterCurl
        # The service may look at any moment.
        Check 'it does not get through at once' ($passes -eq 0 -or (Get-Status).Skipped -eq 0)
        Set-Mode 'normal --minutes 5'
        $found = Wait-Until 75 { (Get-Status).Skipped -eq 0 }
        Set-Mode 'tunnel'
        Check 'it gets through within a minute' ($found -and (Measure-Curl $laterCurl 3) -gt 0)
        Check-Closed 'for other programs'
        $status = Get-Status
        Check-Baseline 'with 4 more filters' ($script:baseline + 4)
        Check 'no program is skipped now' ($status.Skipped -eq 0)
        Check 'the log says so' (
            @(@(Get-LogSince $start) -match 'app later-curl\.exe found').Count -eq 1)
    }

    Test-Uninstall -Lost 1
}

function Test-Update {
    $installedConfig = Join-Path $dataDir 'config.toml'
    $next = Join-Path $work 'next'
    $broken = Join-Path $work 'broken'
    $otherConfig = Join-Path $work 'other.toml'

    # Three restarts after a crash or a failed start, as "install" sets them.
    $restarts = {
        $text = (& sc.exe qfailure stopinet) -join "`n"
        $delays = @([regex]::Matches($text, 'RESTART -- Delay = (\d+)') |
            ForEach-Object { $_.Groups[1].Value }) -join ' '
        Check 'three restarts after a crash are set' (
            $delays -eq '5000 10000 30000' -and
            (Get-ItemProperty $serviceKey).FailureActionsOnNonCrashFailures -eq 1
        ) $delays
    }
    $leftovers = {
        $files = @(Get-ChildItem $installDir, $dataDir -Force |
            ForEach-Object { $_.Name } | Where-Object { $_ -match '\.install-(new|old)' })
        Check 'no half-installed files' ($files.Count -eq 0) ($files -join ', ')
    }

    Section 'a first installation' {
        # A copy with one more byte at the end works the same, but its hash
        # tells which version is installed.
        $null = New-Item -ItemType Directory $next, $broken
        foreach ($name in $exeNames) {
            Copy-Item (Join-Path $programDir $name) $next
            $stream = [IO.File]::Open((Join-Path $next $name), 'Append')
            $stream.WriteByte(0)
            $stream.Dispose()
        }
        Copy-Item $source, (Join-Path $programDir 'stopinet-tray.exe') $broken
        Copy-Item $directCurl (Join-Path $broken 'stopinet-service.exe')
        [IO.File]::WriteAllText($otherConfig, $configText + "`n# another one`n")

        Install 'for the first time' "--config `"$config`""
        Check-Closed 'after the installation' -Names
        Check-NotOpen
        $script:baseline = (Get-Status).Persistent
        Check-Baseline 'after the installation' $script:baseline
        Check 'the programs are there' (
            (Get-ProgramHashes $installDir) -eq (Get-ProgramHashes $programDir))
        & $restarts
    }

    Section 'E7: a broken configuration' {
        $file = Join-Path $work 'broken.toml'
        [IO.File]::WriteAllText($file, 'tunnel = [')
        $old = Get-ServiceProcessId
        $watcher = Start-Watcher
        $result = Invoke-Program $source "install --config `"$file`""
        Check 'install fails' ($result.ExitCode -eq 1 -and
            $result.Output -match 'invalid configuration')
        Check 'the service was not touched' ($old -ne 0 -and (Get-ServiceProcessId) -eq $old)
        Check 'the configuration is the earlier one' (
            [IO.File]::ReadAllText($installedConfig) -eq $configText)
        Check-Closed 'after it'
        Check-StayedClosed 'meanwhile' $watcher
        Check-Baseline 'after it' $script:baseline
    }

    Section 'an update' {
        $old = Get-ServiceProcessId
        $watcher = Start-Watcher
        Install 'of another version' '' (Join-Path $next 'stopinet.exe')
        Check-Closed 'after the update'
        Check-StayedClosed 'during the update' $watcher
        Check-Baseline 'after the update' $script:baseline
        Check 'the new version is installed and runs' (
            (Get-ProgramHashes $installDir) -eq (Get-ProgramHashes $next) -and
            (Get-ProgramHashes $installDir) -ne (Get-ProgramHashes $programDir) -and
            (Get-ServiceProcessId) -notin 0, $old)
        Check 'the configuration is the earlier one' (
            [IO.File]::ReadAllText($installedConfig) -eq $configText)
        & $restarts
        & $leftovers
    }

    Section 'E14: an update to a service that does not start' {
        $old = Get-ServiceProcessId
        $watcher = Start-Watcher
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $icons = Get-IconCount
        $result = Invoke-Program (Join-Path $broken 'stopinet.exe') "install --config `"$otherConfig`""
        $seconds = $clock.Elapsed.TotalSeconds
        $reason = ($result.Output -split "`n" -match 'cannot start') -join '; '
        Check 'install fails' (
            $result.ExitCode -eq 1 -and $result.Output -match 'cannot start the service'
        ) ('after {0:N0} s: {1}' -f $seconds, $reason)
        Check 'the earlier version is back' (
            $result.Output -match 'The earlier version is back and running\.' -and
            (Get-ProgramHashes $installDir) -eq (Get-ProgramHashes $next) -and
            (Get-ServiceProcessId) -notin 0, $old
        ) (($result.Output -split "`n")[-1])
        Check 'as many icons as before' (
            $icons -gt 0 -and (Wait-Until 15 { (Get-IconCount) -eq $icons })) "$icons"
        Check 'its configuration is back' (
            [IO.File]::ReadAllText($installedConfig) -eq $configText)
        Check-Closed 'after it'
        Check-StayedClosed 'meanwhile' $watcher
        Check-Baseline 'after it' $script:baseline
        & $restarts
        & $leftovers
    }

    Section 'a crash after the failed update' {
        $old = Get-ServiceProcessId
        Stop-ServiceProcess
        Check 'Windows still restarts the service after a crash' (Wait-Restart $old)
        Check-Closed 'after a crash'
        Check-Baseline 'after a crash' $script:baseline
    }

    # Stops the service and deletes the installed programs. Only the baseline
    # is left.
    $losePrograms = {
        Stop-Service 'stopinet'
        Get-Process -Name 'stopinet-tray' -ErrorAction SilentlyContinue | Stop-Process -Force
        $null = Wait-Until 10 {
            -not (Get-Process -Name 'stopinet-tray', 'stopinet-service' -ErrorAction SilentlyContinue)
        }
        Remove-Item -Recurse -Force $installDir
        Check 'the programs are deleted' (-not (Test-Path $installDir))
    }

    Section 'an update when the programs are gone' {
        $watcher = Start-Watcher
        & $losePrograms
        Check-Closed 'without the programs'
        Install 'over the missing programs' ''
        Check-Closed 'after the update'
        Check-StayedClosed 'meanwhile' $watcher
        Check-Baseline 'after the update' $script:baseline
        Check 'the programs are back' (
            (Get-ProgramHashes $installDir) -eq (Get-ProgramHashes $programDir))
    }

    Section 'a failing update when the programs are gone' {
        $watcher = Start-Watcher
        & $losePrograms
        $result = Invoke-Program (Join-Path $broken 'stopinet.exe') 'install'
        Check 'install fails' ($result.ExitCode -eq 1 -and
            $result.Output -match 'cannot start the service') (($result.Output -split "`n")[-1])
        Check-Closed 'after it'
        Check-StayedClosed 'meanwhile' $watcher
        $left = Join-Path $installDir 'stopinet.exe'
        Check 'the tool to open the network is there' (Test-Path $left)
        $result = Invoke-Program $left 'panic'
        Check 'panic with that tool' ($result.ExitCode -eq 0) `
            $(if ($result.ExitCode -ne 0) { $result.Output })
        Check-Open 'after panic'
        Check-NoFilters 'after panic'
        Install 'after that' ''
        Check-Closed 'after the installation'
        Check-Baseline 'after the installation' $script:baseline
    }

    Test-Uninstall
}

function Test-Recovery {
    # Lets the watchdog act early, does nothing itself, and says what the
    # watchdog did. This is what happens when the script hangs.
    $hang = {
        try {
            [IO.File]::WriteAllText($limitFile, '5')
            $acted = Wait-Until 60 { Test-Path $watchdogLog }
        }
        finally { [IO.File]::Delete($limitFile) }
        if ($acted) { [IO.File]::ReadAllText($watchdogLog) } else { 'nothing' }
        [IO.File]::Delete($watchdogLog)
    }
    $enable = {
        Set-Service 'stopinet' -StartupType Automatic
        Start-Service 'stopinet'
    }

    Section 'install' {
        Install 'with the baseline' "--config `"$config`""
        Check-Closed 'after the installation' -Names
        Check-NotOpen
        $script:baseline = (Get-Status).Persistent
        Check-Baseline 'after the installation' $script:baseline
    }

    Section 'the watchdog opens the network when the test hangs' {
        $text = & $hang
        Check 'with panic' ($text -eq 'opened by stopinet panic') $text
        Check-Open 'after the watchdog'
        Check-NoFilters 'after the watchdog'
        Start-Service 'stopinet'
        Check-Closed 'after the start of the service'
        Check-Baseline 'after the start of the service' $script:baseline
    }

    Section 'the same when "panic" does not work' {
        Rename-Item $tool 'stopinet.gone'
        try { $text = & $hang }
        finally { Rename-Item (Join-Path (Split-Path $tool) 'stopinet.gone') 'stopinet.exe' }
        Check 'with the script' (
            $text -eq 'opened by remove-filters.ps1') $text
        Check-Open 'after the watchdog'
        Check-NoFilters 'after the watchdog'
        & $enable
        Check-Closed 'after the start of the service'
        Check-Baseline 'after the start of the service' $script:baseline
    }

    Section 'E15: remove-filters.ps1' {
        $status = Get-Status
        $old = Get-ServiceProcessId
        $result = Invoke-Script $removeFilters '-List'
        $counts = 'filters:\s+{0} persistent, {1} boot-time, {2} session' -f
            $status.Persistent, $status.BootTime, $status.Session
        Check '-List shows what "status" shows' (
            $result.ExitCode -eq 0 -and $result.Output -match $counts -and
            $result.Output -match 'service:\s+Running, start Automatic' -and
            $result.Output -match 'provider persistent, sublayer persistent' -and
            $result.Output -match 'Nothing was changed\.')
        Check-Closed 'after -List'
        Check-Baseline 'after -List' $script:baseline
        Check 'the service was not touched' ((Get-ServiceProcessId) -eq $old)

        $result = Invoke-Script $removeFilters
        Check 'the script says that nothing is left' (
            $result.ExitCode -eq 0 -and
            $result.Output -match "Filters removed: $(2 * $script:baseline)\." -and
            $result.Output -match 'Nothing of stop-internet is left') `
            (@($result.Output -split "`n" -match 'removed|failed') -join '; ')
        Check-Open 'after the script' -Names
        Check-NoFilters 'after the script'
        $service = Get-Service 'stopinet'
        Check 'the service is stopped and disabled' (
            $service.Status -eq 'Stopped' -and $service.StartType -eq 'Disabled')
        & $enable
        Check-Closed 'after the way back'
        Check-Baseline 'after the way back' $script:baseline
    }

    Section 'remove-filters.ps1 when the programs are gone' {
        Stop-Service 'stopinet'
        Get-Process -Name 'stopinet-tray' -ErrorAction SilentlyContinue | Stop-Process -Force
        $null = Wait-Until 10 {
            -not (Get-Process -Name 'stopinet-tray', 'stopinet-service' -ErrorAction SilentlyContinue)
        }
        Remove-Item -Recurse -Force $installDir
        Check 'the programs are deleted' (-not (Test-Path $installDir))
        Check-Closed 'without the programs'
        $result = Invoke-Script $removeFilters
        Check 'the script succeeds' ($result.ExitCode -eq 0)
        Check-Open 'after the script'
        Check-NoFilters 'after the script'
        Install 'to get the programs back' ''
        Check-Closed 'after the installation'
        Check-Baseline 'after the installation' $script:baseline
    }

    Section 'B2: panic' {
        $result = Invoke-Program (Join-Path $installDir 'stopinet.exe') 'panic'
        Check 'panic' ($result.ExitCode -eq 0 -and $result.Output -match 'Protection is off') `
            $(if ($result.ExitCode -ne 0) { $result.Output })
        Check 'the service is stopped' (
            (Get-Service 'stopinet').Status -eq 'Stopped' -and (Get-ServiceProcessId) -eq 0)
        Check-Open 'after panic' -Names
        Check-NoFilters 'after panic'
        Start-Service 'stopinet'
        Check-Closed 'after the start of the service'
        Check-Baseline 'after the start of the service' $script:baseline
    }

    Test-Uninstall
}

# --- run ----------------------------------------------------------------------

$script:baseline = 0
$opened = ''
try {
    Section 'before the installation' {
        Check-Open 'before anything is changed' -Names
        $direct = Measure-Curl $directCurl
        $proxy = Measure-Curl $proxyCurl
        $udp = Test-Udp $directUdp 3
        Check 'the programs with rules of their own get through too' (
            $direct -gt 0 -and $proxy -gt 0 -and $udp
        ) "direct $direct, proxy $proxy of $($targets.Count), UDP direct $udp"
        Check-NoFilters 'before anything is changed'

        # Checks that can only say yes would prove nothing.
        $found = Test-Closed
        Check 'an open network does not count as closed' (-not $found.Ok) $found.Detail
        $watcher = Start-Watcher
        Start-Sleep -Seconds 3
        Check 'nor as closed all the time' (-not (Test-StayedClosed $watcher)) `
            (Format-Watcher $watcher)
    }
    if ($script:failures.Count -gt 0) {
        Write-Host 'The network does not work as expected before the test, so it would prove nothing.'
    }
    else {
        switch ($Part) {
            'session-only' { Test-SessionOnly }
            'persistent' { Test-Persistent }
            'crash' { Test-Crash }
            'update' { Test-Update }
            'recovery' { Test-Recovery }
        }
    }
}
finally {
    # The machine needs its network to report the result.
    if (-not (Test-Internet)) {
        $opened = Open-Network
        Write-Host "The network was closed at the end. Opened by: $opened"
    }
    Stop-Process -Id $script:watchdogProcess.Id -Force -ErrorAction SilentlyContinue
}
# In case it acted after the last look at it.
if (Test-Path $watchdogLog) { $script:failures.Add('the watchdog had to open the network') }

Write-Host ''
Write-Host "$($script:checks) checks, $($script:failures.Count) failed"
$script:failures | ForEach-Object { Write-Host "  $_" }
exit ([int]($script:failures.Count -gt 0 -or $opened -ne '' -or $script:checks -lt 20))
