<#
.SYNOPSIS
    Last resort: removes every filter of stop-internet from Windows without
    the programs of stop-internet.

.DESCRIPTION
    For the case when the programs are gone or do not start, but their
    filters stay in Windows and keep blocking. Needs no network and nothing
    but Windows itself. While the programs work, "stopinet panic" and the
    "emergency off" shortcut do the same.

    What it does, in this order:
      1. disables the service "stopinet", then stops it; if it does not
         stop, ends its process "stopinet-service";
      2. removes the persistent and the boot-time filters of stop-internet,
         each on its own, so that one failure does not keep the others, then
         its sublayer and its provider;
      3. looks again and says what is left, if anything.

    Filters of Windows and of other programs are not touched: only objects
    with the provider key of stop-internet are.

    Afterwards nothing keeps traffic inside the VPN tunnel, also after a
    restart of Windows: the service stays disabled until it is turned on
    again. The script prints how.

    Nothing is changed with -List, without administrator rights, in a 32-bit
    PowerShell, and when Windows runs the script in a restricted language
    mode, as Smart App Control can do.

    Run from an elevated PowerShell. The exit code is 0 when nothing of
    stop-internet is left and its service is disabled, or with -List when
    everything could be read.

.PARAMETER List
    Only show what stop-internet has in Windows. Changes nothing.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\stop-internet\remove-filters.ps1" -List

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\stop-internet\remove-filters.ps1"
#>
param(
    [switch]$List
)

$ErrorActionPreference = 'Stop'

$service = 'stopinet'
$program = 'stopinet-service'

# How long the service, its process and its filters may take to go away.
$stopSeconds = 15
$exitSeconds = 10

# Everything below is a copy of crates/stopinet-win/src/wfp.rs and plan.rs;
# crates/stopinet-win/tests/scripts.rs compares the keys, the layers, the
# offsets and the constants.
$provider = '{ee4512c1-ffd5-4cd3-bc99-c224a27d5988}'
$sublayer = '{078778d7-2a5e-4f62-9eda-011b82a57eb3}'

# Every layer stop-internet has filters at.
$layers = @(
    '{c38d57d1-05a7-4c33-904f-7fbceee60e82}' # ALE_AUTH_CONNECT_V4
    '{4a72393b-319f-44bc-84c3-ba54dcb3b6b4}' # ALE_AUTH_CONNECT_V6
    '{e1cd9fe7-f4b5-4273-96c0-592e487b8650}' # ALE_AUTH_RECV_ACCEPT_V4
    '{a3b42c97-9f04-4672-b87e-cee9c483257f}' # ALE_AUTH_RECV_ACCEPT_V6
    '{a82acc24-4ee1-4ee1-b465-fd1d25cb10a4}' # IPFORWARD_V4
    '{7b964818-19c7-493a-b71f-832c3684d28c}' # IPFORWARD_V6
    '{1e5c9fae-8a84-4135-a331-950b54229ecd}' # OUTBOUND_IPPACKET_V4
    '{a3b3ab6b-3564-488c-9117-f34e82142763}' # OUTBOUND_IPPACKET_V6
)

# --- checks, before anything is changed --------------------------------------

# First of all: outside the full language mode the checks below fail too.
$languageMode = $ExecutionContext.SessionState.LanguageMode
if ($languageMode -ne 'FullLanguage') {
    Write-Host "Windows runs this script in the $languageMode mode of PowerShell, in which it"
    Write-Host 'cannot reach the filters. The usual reason is Smart App Control or another'
    Write-Host 'App Control policy: they restrict scripts without a signature.'
    Write-Host 'Nothing was changed. Run the installer of stop-internet again instead: it puts'
    Write-Host 'the programs back, and they can remove the filters.'
    exit 1
}

# The offsets below are those of 64-bit Windows.
if ([IntPtr]::Size -ne 8) {
    Write-Host 'This is a 32-bit PowerShell. Nothing was changed.'
    Write-Host 'Run the script from the usual one: Win+X, "Terminal (Admin)".'
    exit 1
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'Nothing was changed. Run this from an elevated PowerShell: Win+X, "Terminal (Admin)".'
    exit 1
}

# --- Windows Filtering Platform ----------------------------------------------

# The compiler that comes with Windows PowerShell 5.1 knows C# 5 only.
$source = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

// Load fwpuclnt.dll from System32 only.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace StopInternet
{
    // FWPM_FILTER_ENUM_TEMPLATE0
    [StructLayout(LayoutKind.Explicit, Size = 72)]
    public struct FilterEnumTemplate
    {
        [FieldOffset(0)] public IntPtr ProviderKey;
        [FieldOffset(8)] public Guid LayerKey;
        [FieldOffset(24)] public int EnumType;
        [FieldOffset(28)] public uint Flags;
        [FieldOffset(32)] public IntPtr ProviderContextTemplate;
        [FieldOffset(40)] public uint NumFilterConditions;
        [FieldOffset(48)] public IntPtr FilterCondition;
        [FieldOffset(56)] public uint ActionMask;
        [FieldOffset(64)] public IntPtr CalloutKey;
    }

    public sealed class Filter
    {
        public Guid Key;
        public string Lifetime;
    }

    // Session with the Base Filtering Engine. It is not a dynamic one, so
    // what is deleted through it stays deleted.
    public sealed class Engine : IDisposable
    {
        private const uint RPC_C_AUTHN_WINNT = 10;

        private const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
        private const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;

        private const int FWP_FILTER_ENUM_OVERLAPPING = 1;
        private const uint FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME = 8;
        private const uint FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED = 16;
        private const uint ALL_ACTIONS = 0xFFFFFFFF;
        private const uint ENUM_BATCH = 256;

        private const uint FWPM_FILTER_FLAG_PERSISTENT = 1;
        private const uint FWPM_FILTER_FLAG_BOOTTIME = 2;
        private const uint FWPM_PROVIDER_FLAG_PERSISTENT = 1;
        private const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 1;

        // Offsets in FWPM_FILTER0, FWPM_PROVIDER0 and FWPM_SUBLAYER0.
        private const int FILTER_KEY = 0;
        private const int FILTER_FLAGS = 32;
        private const int FILTER_PROVIDER_KEY = 40;
        private const int PROVIDER_FLAGS = 32;
        private const int SUBLAYER_FLAGS = 32;

        private IntPtr handle;

        public Engine()
        {
            // No server name: this computer. No session data: the defaults.
            Check("FwpmEngineOpen0", FwpmEngineOpen0(
                IntPtr.Zero, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out handle));
        }

        public void Dispose()
        {
            if (handle != IntPtr.Zero)
            {
                FwpmEngineClose0(handle);
                handle = IntPtr.Zero;
            }
        }

        // Filters of the provider at one layer, boot-time and disabled ones
        // included.
        public Filter[] Filters(Guid provider, Guid layer)
        {
            List<Filter> found = new List<Filter>();
            IntPtr providerKey = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.Copy(provider.ToByteArray(), 0, providerKey, 16);
                FilterEnumTemplate template = new FilterEnumTemplate();
                template.ProviderKey = providerKey;
                template.LayerKey = layer;
                template.EnumType = FWP_FILTER_ENUM_OVERLAPPING;
                template.Flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME
                    | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
                template.ActionMask = ALL_ACTIONS;

                IntPtr enumHandle;
                Check("FwpmFilterCreateEnumHandle0",
                    FwpmFilterCreateEnumHandle0(handle, ref template, out enumHandle));
                try
                {
                    ReadFilters(enumHandle, provider, found);
                }
                finally
                {
                    FwpmFilterDestroyEnumHandle0(handle, enumHandle);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(providerKey);
            }
            return found.ToArray();
        }

        private void ReadFilters(IntPtr enumHandle, Guid provider, List<Filter> found)
        {
            while (true)
            {
                IntPtr entries;
                uint count;
                Check("FwpmFilterEnum0",
                    FwpmFilterEnum0(handle, enumHandle, ENUM_BATCH, out entries, out count));
                if (entries == IntPtr.Zero)
                {
                    return;
                }
                try
                {
                    for (int i = 0; i < (int)count; i++)
                    {
                        IntPtr filter = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                        // Checked again, so that a filter of another provider
                        // is never taken for ours.
                        IntPtr owner = Marshal.ReadIntPtr(filter, FILTER_PROVIDER_KEY);
                        if (owner == IntPtr.Zero || ReadGuid(owner, 0) != provider)
                        {
                            continue;
                        }
                        Filter item = new Filter();
                        item.Key = ReadGuid(filter, FILTER_KEY);
                        item.Lifetime = FilterLifetime(ReadFlags(filter, FILTER_FLAGS));
                        found.Add(item);
                    }
                }
                finally
                {
                    FwpmFreeMemory0(ref entries);
                }
                if (count < ENUM_BATCH)
                {
                    return;
                }
            }
        }

        // Lifetime of the provider, null if there is none.
        public string Provider(Guid key)
        {
            IntPtr found;
            uint code = FwpmProviderGetByKey0(handle, ref key, out found);
            if (code == FWP_E_PROVIDER_NOT_FOUND)
            {
                return null;
            }
            Check("FwpmProviderGetByKey0", code);
            uint flags = ReadFlags(found, PROVIDER_FLAGS);
            FwpmFreeMemory0(ref found);
            return (flags & FWPM_PROVIDER_FLAG_PERSISTENT) != 0 ? "persistent" : "session";
        }

        // Lifetime of the sublayer, null if there is none.
        public string Sublayer(Guid key)
        {
            IntPtr found;
            uint code = FwpmSubLayerGetByKey0(handle, ref key, out found);
            if (code == FWP_E_SUBLAYER_NOT_FOUND)
            {
                return null;
            }
            Check("FwpmSubLayerGetByKey0", code);
            uint flags = ReadFlags(found, SUBLAYER_FLAGS);
            FwpmFreeMemory0(ref found);
            return (flags & FWPM_SUBLAYER_FLAG_PERSISTENT) != 0 ? "persistent" : "session";
        }

        public void DeleteFilter(Guid key)
        {
            Check("FwpmFilterDeleteByKey0", FwpmFilterDeleteByKey0(handle, ref key));
        }

        public void DeleteSublayer(Guid key)
        {
            Check("FwpmSubLayerDeleteByKey0", FwpmSubLayerDeleteByKey0(handle, ref key));
        }

        public void DeleteProvider(Guid key)
        {
            Check("FwpmProviderDeleteByKey0", FwpmProviderDeleteByKey0(handle, ref key));
        }

        private static string FilterLifetime(uint flags)
        {
            if ((flags & FWPM_FILTER_FLAG_BOOTTIME) != 0)
            {
                return "boot-time";
            }
            return (flags & FWPM_FILTER_FLAG_PERSISTENT) != 0 ? "persistent" : "session";
        }

        private static uint ReadFlags(IntPtr address, int offset)
        {
            return unchecked((uint)Marshal.ReadInt32(address, offset));
        }

        private static Guid ReadGuid(IntPtr address, int offset)
        {
            byte[] bytes = new byte[16];
            Marshal.Copy(new IntPtr(address.ToInt64() + offset), bytes, 0, 16);
            return new Guid(bytes);
        }

        private static void Check(string operation, uint code)
        {
            if (code != 0)
            {
                throw new InvalidOperationException(
                    string.Format("{0} failed with 0x{1:X8}", operation, code));
            }
        }

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService,
            IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmEngineClose0(IntPtr engineHandle);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle,
            ref FilterEnumTemplate enumTemplate, out IntPtr enumHandle);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle,
            uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle,
            IntPtr enumHandle);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmProviderGetByKey0(IntPtr engineHandle, ref Guid key,
            out IntPtr provider);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, ref Guid key,
            out IntPtr subLayer);

        [DllImport("fwpuclnt.dll")]
        private static extern void FwpmFreeMemory0(ref IntPtr memory);
    }
}
'@

function Get-Reason($ErrorRecord) {
    $ErrorRecord.Exception.GetBaseException().Message
}

# What stop-internet has in the Base Filtering Engine now. What cannot be read
# is reported as "unknown" and does not keep the rest from being read.
function Read-Objects {
    $problems = New-Object System.Collections.Generic.List[string]
    $filters = @(foreach ($layer in $layers) {
        try { $engine.Filters([guid]$provider, [guid]$layer) }
        catch { $problems.Add((Get-Reason $_)) }
    })
    try { $sublayerFound = $engine.Sublayer([guid]$sublayer) }
    catch { $sublayerFound = 'unknown'; $problems.Add((Get-Reason $_)) }
    try { $providerFound = $engine.Provider([guid]$provider) }
    catch { $providerFound = 'unknown'; $problems.Add((Get-Reason $_)) }
    [pscustomobject]@{
        Filters  = $filters
        Sublayer = $sublayerFound
        Provider = $providerFound
        Problems = $problems
    }
}

function Get-FilterCount($Objects, [string]$Lifetime) {
    @($Objects.Filters | Where-Object { $_.Lifetime -eq $Lifetime }).Count
}

# The same two lines as in "stopinet status".
function Show-Objects($Objects) {
    $providerText = if ($Objects.Provider) { $Objects.Provider } else { 'none' }
    $sublayerText = if ($Objects.Sublayer) { $Objects.Sublayer } else { 'none' }
    Write-Host "wfp:      provider $providerText, sublayer $sublayerText"
    Write-Host ('filters:  {0} persistent, {1} boot-time, {2} session' -f
        (Get-FilterCount $Objects 'persistent'),
        (Get-FilterCount $Objects 'boot-time'),
        (Get-FilterCount $Objects 'session'))
    foreach ($problem in ($Objects.Problems | Select-Object -Unique)) {
        Write-Host "not read: $problem"
    }
}

# --- service -----------------------------------------------------------------

# The service, nothing if it is not installed. The error id does not depend on
# the display language, its text does.
function Get-Protection {
    try { Get-Service -Name $service }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName*') { throw }
    }
}

# Whether Windows can start the service again. If that cannot be read, it
# has to be assumed.
function Test-ServiceEnabled {
    try {
        $found = Get-Protection
        [bool]$found -and $found.StartType -ne 'Disabled'
    }
    catch { $true }
}

function Test-ProgramRuns {
    @(Get-Process -Name $program -ErrorAction SilentlyContinue).Count -gt 0
}

# Waits until the condition holds; says whether it does.
function Wait-Until([scriptblock]$Condition, [int]$Seconds) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $Condition)) {
        if ($clock.Elapsed.TotalSeconds -ge $Seconds) { return $false }
        Start-Sleep -Milliseconds 250
    }
    $true
}

# Disables the service, then stops it. The other way round Windows would start
# it again: 5 to 30 seconds after its process has ended. Adds what failed to
# $failures.
function Disable-Protection($Controller) {
    if ($Controller) {
        try {
            Set-Service -Name $service -StartupType Disabled
            Write-Host 'Service disabled.'
        }
        catch { $failures.Add("the service was not disabled: $(Get-Reason $_)") }

        try {
            $Controller.Refresh()
            if ($Controller.Status -ne 'Stopped') {
                $Controller.Stop()
                $Controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($stopSeconds))
            }
            Write-Host 'Service stopped.'
        }
        catch { Write-Host "The service does not stop: $(Get-Reason $_)" }
    }

    # A stopped service still needs a moment to exit. Its session filters go
    # away with the process.
    if (Wait-Until { -not (Test-ProgramRuns) } 3) { return }
    Write-Host "Ending the process $program."
    try { Get-Process -Name $program -ErrorAction SilentlyContinue | Stop-Process -Force }
    catch { $failures.Add("the process $program was not ended: $(Get-Reason $_)") }
    if (-not (Wait-Until { -not (Test-ProgramRuns) } $exitSeconds)) {
        $failures.Add("the process $program still runs")
    }
}

# --- removal -----------------------------------------------------------------

# Removes the objects one by one; returns the number of filters removed. Adds
# what failed to $failures.
function Remove-Objects {
    # The engine drops the filters of a session shortly after its process ends.
    $null = Wait-Until { (Get-FilterCount (Read-Objects) 'session') -eq 0 } $exitSeconds

    $removed = 0
    $objects = Read-Objects
    foreach ($filter in $objects.Filters) {
        # Belongs to a running program; only the end of that program removes it.
        if ($filter.Lifetime -eq 'session') { continue }
        try {
            $engine.DeleteFilter($filter.Key)
            $removed++
        }
        catch { $failures.Add((Get-Reason $_)) }
    }
    # In this order: the sublayer cannot go before its filters, the provider
    # not before the sublayer.
    if ($objects.Sublayer) {
        try { $engine.DeleteSublayer([guid]$sublayer) }
        catch { $failures.Add((Get-Reason $_)) }
    }
    if ($objects.Provider) {
        try { $engine.DeleteProvider([guid]$provider) }
        catch { $failures.Add((Get-Reason $_)) }
    }
    $removed
}

# --- run ---------------------------------------------------------------------

# Without -IgnoreWarnings any warning is an error, also one that is not about
# the source: a folder in the LIB variable that no longer exists, for example.
try { Add-Type -TypeDefinition $source -Language CSharp -IgnoreWarnings }
catch {
    Write-Host "Cannot compile the part that calls Windows: $(Get-Reason $_)"
    Write-Host 'Nothing was changed.'
    exit 1
}
try { $engine = New-Object StopInternet.Engine }
catch {
    Write-Host "Cannot open Windows Filtering Platform: $(Get-Reason $_)"
    Write-Host 'Nothing was changed. The service "Base Filtering Engine" has to run: Start-Service BFE'
    exit 1
}

$failures = New-Object System.Collections.Generic.List[string]
try {
    # A service that cannot be read must not keep the filters in place.
    $controller = $null
    $serviceText = 'not installed'
    try {
        $controller = Get-Protection
        if ($controller) { $serviceText = "$($controller.Status), start $($controller.StartType)" }
    }
    catch { $serviceText = "unknown, $(Get-Reason $_)" }
    Write-Host "service:  $serviceText"
    $before = Read-Objects
    Show-Objects $before
    if ($List) {
        Write-Host 'Nothing was changed.'
        exit ([int]($before.Problems.Count -gt 0 -or $serviceText -like 'unknown*'))
    }

    Write-Host ''
    Disable-Protection $controller
    $removed = Remove-Objects
    Write-Host "Filters removed: $removed."

    Write-Host ''
    $after = Read-Objects
    Show-Objects $after
}
finally {
    $engine.Dispose()
}

foreach ($failure in ($failures | Select-Object -Unique)) { Write-Host "failed:   $failure" }
Write-Host ''

$filtersLeft = $after.Filters.Count
$clean = $filtersLeft -eq 0 -and -not $after.Sublayer -and -not $after.Provider -and
    $after.Problems.Count -eq 0
if ($clean) {
    Write-Host 'Nothing of stop-internet is left in Windows Filtering Platform.'
    Write-Host 'Protection is off: programs reach the internet without the VPN too.'
} elseif ((Get-FilterCount $after 'session') -gt 0) {
    Write-Host 'Session filters are left. They belong to a running program of stop-internet, for'
    Write-Host 'example "stopinet trial". Close it, or restart Windows, and run this script again.'
} elseif ($filtersLeft -gt 0 -or $after.Problems.Count -gt 0) {
    Write-Host 'Something is left or could not be read. Restart Windows and run this script again.'
} else {
    Write-Host 'No filter is left, so stop-internet blocks nothing. The sublayer or the provider'
    Write-Host 'stayed; they do nothing on their own. Restart Windows and run this script again.'
}

$serviceEnabled = Test-ServiceEnabled
if ($serviceEnabled) {
    Write-Host ''
    Write-Host 'The service is not disabled. It brings the filters back: within a minute if it still'
    Write-Host 'runs, otherwise when it starts again, at the latest with Windows. Disable it, then'
    Write-Host 'run this script once more:'
    Write-Host "  Set-Service $service -StartupType Disabled"
}

Write-Host ''
if ($serviceText -ne 'not installed') {
    Write-Host 'To turn protection on again:'
    Write-Host "  Set-Service $service -StartupType Automatic"
    Write-Host "  Start-Service $service"
    Write-Host 'If its programs are gone, run the installer of stop-internet instead.'
} else {
    Write-Host 'To turn protection on again, run the installer of stop-internet.'
}
exit ([int](-not $clean -or $serviceEnabled))
