<#
.SYNOPSIS
Builds the installer: target\installer\stop-internet-<version>-setup.exe.

.DESCRIPTION
Builds the release programs with cargo and checks that they need no
Visual C++ package, writes the icon of Setup to target\icon\stop-internet.ico
and the licenses of the libraries in the programs to target\licenses, then
compiles installer\stop-internet.iss with Inno Setup 6.4 or later, 7 included.
The version comes from Cargo.toml.

It writes only into target\ and changes nothing on the system, except that
rustup and cargo download what they miss into their own folders. ISCC.exe is
taken from $env:ISCC, from PATH or from the usual install folders of
Inno Setup 6 and 7 (winget installs it for the user or for the machine).

.PARAMETER SkipBuild
Use the programs already in target\release, for example in CI after
`cargo build --release`.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\build-installer.ps1

Windows blocks scripts by default; Bypass lifts that for this run only.
#>
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Find-Iscc {
    if ($env:ISCC) {
        if (Test-Path -LiteralPath $env:ISCC) { return $env:ISCC }
        throw "ISCC is set to '$env:ISCC', but there is no such file."
    }
    $onPath = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    foreach ($name in 'Inno Setup 6', 'Inno Setup 7') {
        $candidates = @(
            (Join-Path ${env:ProgramFiles(x86)} "$name\ISCC.exe"),
            (Join-Path $env:ProgramFiles "$name\ISCC.exe"),
            (Join-Path $env:LOCALAPPDATA "Programs\$name\ISCC.exe")
        )
        foreach ($candidate in $candidates) {
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }
    throw 'Inno Setup 6 or 7 not found. Install it (winget install --id JRSoftware.InnoSetup -e) or set $env:ISCC to ISCC.exe.'
}

# The output of a program, read as UTF-8. PowerShell itself would read it in
# the code page of the console and spoil a path with letters outside of it.
function Read-Output([string]$Program, [string]$Arguments) {
    $start = New-Object System.Diagnostics.ProcessStartInfo($Program, $Arguments)
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.StandardOutputEncoding = $utf8
    $process = [System.Diagnostics.Process]::Start($start)
    $output = $process.StandardOutput.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw "$Program $Arguments failed." }
    $output
}

# The names of the libraries in the import table of a program (PE format).
function Get-ImportedLibrary([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $pe = [BitConverter]::ToInt32($bytes, 0x3C)
    if ([BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550) { throw "$Path is not a PE file." }
    $sectionCount = [BitConverter]::ToUInt16($bytes, $pe + 6)
    $optional = $pe + 24
    if ([BitConverter]::ToUInt16($bytes, $optional) -ne 0x20B) { throw "$Path is not a 64-bit program." }
    $sections = $optional + [BitConverter]::ToUInt16($bytes, $pe + 20)

    # The place in the file of an address in memory.
    function Get-Offset([uint32]$Address) {
        for ($i = 0; $i -lt $sectionCount; $i++) {
            $section = $sections + 40 * $i
            $start = [BitConverter]::ToUInt32($bytes, $section + 12)
            $size = [BitConverter]::ToUInt32($bytes, $section + 16)
            if ($Address -ge $start -and $Address -lt $start + $size) {
                return $Address - $start + [BitConverter]::ToUInt32($bytes, $section + 20)
            }
        }
        throw "The import table of $Path is damaged."
    }

    # The second data directory. One entry is 20 bytes, with the address of the
    # name at 12; an entry without a name ends the table.
    $table = [BitConverter]::ToUInt32($bytes, $optional + 120)
    if ($table -eq 0) { throw "$Path has no import table." }
    for ($entry = Get-Offset $table; ; $entry += 20) {
        $name = [BitConverter]::ToUInt32($bytes, $entry + 12)
        if ($name -eq 0) { break }
        $first = Get-Offset $name
        $end = [Array]::IndexOf($bytes, [byte]0, $first)
        [Text.Encoding]::ASCII.GetString($bytes, $first, $end - $first)
    }
}

# Stops if a program needs the C runtime from outside. With vcruntime140.dll
# neither the service nor `stopinet panic` would start on a Windows without
# the Visual C++ package, while the persistent filters keep blocking. The
# api-ms-win-crt-* libraries are part of Windows 10, but they show just as
# well that the runtime was not linked in.
function Assert-StaticRuntime([string]$Path) {
    $foreign = @(Get-ImportedLibrary $Path) -match '^(vcruntime|msvcp|ucrtbase|api-ms-win-crt-)'
    if ($foreign) {
        throw "$Path imports $($foreign -join ', '). Build it with crt-static: see .cargo\config.toml, and check that RUSTFLAGS is not set."
    }
}

# The libraries that end up in the programs: their normal dependencies, without
# our own crates and without procedural macros, which run only during the
# build. The list is from cargo tree, because cargo metadata also names
# optional libraries that are turned off.
function Get-BundledPackage($Metadata) {
    $tree = Read-Output 'cargo' ('tree --locked --target x86_64-pc-windows-msvc -e normal,no-proc-macro ' +
        '--prefix none --no-dedupe --format {p} -p stopinet-cli -p stopinet-service -p stopinet-tray')
    foreach ($line in $tree.Trim().Split("`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) {
        $name, $version = $line.Split(' ')[0, 1]
        $package = $Metadata.packages | Where-Object { $_.name -eq $name -and "v$($_.version)" -eq $version }
        if (-not $package) { throw "cargo tree names a library that cargo metadata does not know: $line" }
        # Only our own crates have no source.
        if ($package.source) { $package }
    }
}

# Writes THIRD-PARTY.txt: the list of the libraries, then each license text
# once, with the libraries it belongs to. The standard library of Rust comes
# with a file of its own, which also covers the libraries inside it.
function Write-ThirdPartyLicense($Metadata, [string]$Folder) {
    $rust = Join-Path (Read-Output 'rustc' '--print sysroot').Trim() 'share\doc\rust\COPYRIGHT-library.html'
    if (-not (Test-Path -LiteralPath $rust)) { throw "No license of the Rust standard library: $rust" }
    $rustVersion = (Read-Output 'rustc' '--version').Split(' ')[1]

    $list = @()
    $texts = [ordered]@{}
    foreach ($package in Get-BundledPackage $Metadata) {
        $title = "$($package.name) $($package.version)"
        $list += "- $title, $($package.license), $($package.repository)"
        $source = Split-Path -Parent $package.manifest_path
        $files = @(Get-ChildItem -LiteralPath $source -File | Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING)' })
        if (-not $files) { throw "No license file of $title in $source." }
        foreach ($file in $files) {
            $text = [IO.File]::ReadAllText($file.FullName, $utf8).Replace("`r`n", "`n").Trim("`n")
            if (-not $texts.Contains($text)) { $texts[$text] = @() }
            $texts[$text] += $title
        }
    }
    if (-not $list) { throw 'No libraries found in cargo tree.' }
    $list += "- Rust standard library $rustVersion, MIT OR Apache-2.0, https://github.com/rust-lang/rust, see THIRD-PARTY-RUST.html"

    $line = '-' * 78
    $parts = @("The programs of stop-internet contain these libraries. Their licenses follow.`n`n" + ($list -join "`n"))
    foreach ($text in $texts.Keys) {
        $parts += "$line`n$($texts[$text] -join "`n")`n$line`n`n$text"
    }
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    $target = Join-Path $Folder 'THIRD-PARTY.txt'
    [IO.File]::WriteAllText($target, (($parts -join "`n`n") + "`n").Replace("`n", "`r`n"), $utf8)
    Copy-Item -LiteralPath $rust -Destination (Join-Path $Folder 'THIRD-PARTY-RUST.html') -Force
}

Push-Location $root
try {
    if (-not $SkipBuild) {
        cargo build --workspace --release --locked
        if ($LASTEXITCODE -ne 0) { throw 'cargo build failed.' }
    }
    foreach ($program in 'stopinet.exe', 'stopinet-service.exe', 'stopinet-tray.exe') {
        Assert-StaticRuntime (Join-Path $root "target\release\$program")
    }

    $metadata = Read-Output 'cargo' 'metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc' | ConvertFrom-Json
    $version = ($metadata.packages | Where-Object { $_.name -eq 'stopinet-cli' }).version
    if (-not $version) { throw 'No version of stopinet-cli in cargo metadata.' }

    # Where installer\stop-internet.iss expects them.
    Write-ThirdPartyLicense $metadata (Join-Path $root 'target\licenses')
    New-Item -ItemType Directory -Force -Path 'target\icon' | Out-Null
    cargo run --quiet --release --locked -p stopinet-icon --example ico -- 'target\icon\stop-internet.ico'
    if ($LASTEXITCODE -ne 0) { throw 'Writing the icon failed.' }

    $iscc = Find-Iscc
    & $iscc /Q "/DAppVersion=$version" 'installer\stop-internet.iss'
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE." }
    Write-Host "Built target\installer\stop-internet-$version-setup.exe"
}
finally {
    Pop-Location
}
