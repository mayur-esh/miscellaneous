<#
.SYNOPSIS
    Pull specific files out of a Microsoft update (MSU or CAB) and rebuild them
    into full binaries you can diff.

.DESCRIPTION
    Rewrite of PatchExtract.ps1 v1.4 (Greg Linares @Laughing_Mantis, wumb0),
    narrowed to "give me this file". Handles:
      * legacy MSUs, including nested CABs (Cab_N_for_KB...)
      * Windows 10/11 cumulative updates whose CABs hold f\ r\ n\ deltas
      * PSF cumulative updates (payload in a .psf next to the CAB)
      * MSWIM MSUs (Windows 11 24H2+), which need an elevated shell
      * .msu files nested inside an MSU (up to 4 levels), MSCF or MSWIM

    Only the files you ask for are extracted. A CAB is listed first (cheap) and
    decompressed only if it holds a match or a nested CAB. PSF entries are read
    straight from their byte ranges.

    Delta handling, so the output is a real PE file:
      n\  null-compressed: decompressed with no base file.
      f\  forward delta from the RTM base: needs that base. Taken from
          -BaseFile, or found in this machine's WinSxS (installed file plus
          its r\ delta gives the RTM file). Works when this machine runs the
          same Windows build family as the patch.
      r\  reverse delta: only used to build the base, never written out.

    Delta engine (needed for PSF and for n\ / f\): UpdateCompression.dll from the
    patch's DesktopDeployment.cab, else a download from Microsoft's symbol
    server, else %windir%\System32\msdelta.dll. Each must carry a valid
    Microsoft Authenticode signature or it is not loaded.

.PARAMETER Patch
    The .msu or .cab file.

.PARAMETER File
    File name(s) to extract. Wildcards allowed (ntoskrnl.exe, win32k*.sys).
    A pattern containing '\' matches the whole stored path instead of the name.
    A bare name with no extension or wildcard (iisutil) also matches iisutil.*.

.PARAMETER OutPath
    Output folder. Default: a folder named after the patch, next to it.

.PARAMETER Arch
    Component architecture prefix(es) to keep: amd64, x86, wow64, arm64, msil.
    Default: all.

.PARAMETER BaseFile
    RTM version of the file, used to apply f\ deltas instead of WinSxS lookup.

.PARAMETER BaseReverseDelta
    r\ delta for -BaseFile when -BaseFile is not the RTM version; applied to
    -BaseFile first to get the RTM file.

.PARAMETER ThrottleLimit
    Max expand.exe processes at once. Default: logical processor count.

.PARAMETER KeepWork
    Keep the temporary extraction folder.

.PARAMETER Force
    Overwrite output files that already exist.

.EXAMPLE
    .\Get-PatchFile.ps1 -Patch .\windows11.0-kb5048685-x64.msu -File ntoskrnl.exe -Arch amd64

.EXAMPLE
    .\Get-PatchFile.ps1 .\kb.msu 'win32k*.sys','ntfs.sys' -OutPath D:\diff\post -Verbose

.OUTPUTS
    One object per output file: Arch, File, Version, SHA256, Kind, Path, Note.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$Patch,

    [Parameter(Mandatory = $true, Position = 1)]
    [ValidatePattern('^[^"\s]+$')]
    [string[]]$File,

    [string]$OutPath,

    [ValidateNotNullOrEmpty()]
    [string[]]$Arch = @('*'),

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$BaseFile,

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$BaseReverseDelta,

    [ValidateRange(1, 256)]
    [int]$ThrottleLimit = [Environment]::ProcessorCount,

    [switch]$KeepWork,

    [switch]$Force
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- constants
$script:MsdlUrl = 'https://msdl.microsoft.com/download/symbols/updatecompression.dll/2F47410A82000/updatecompression.dll'
$script:ComponentRegex = [regex]'^(?<arch>[^_]+)_(?<name>.+)_(?<token>[0-9a-f]{16}|none)_(?<ver>\d+(?:\.\d+){3})_(?<culture>[^_]+)_(?<hash>[0-9a-f]+)$'
$script:EngineReady = $null

# ---------------------------------------------------------------- native helper
function Initialize-DeltaType {
    if ('PatchExtractV2.Delta' -as [type]) { return }
    # C# 5 syntax only, so Windows PowerShell 5.1 can compile it.
    # Add-Type treats compiler warnings as errors unless told otherwise.
    Add-Type -IgnoreWarnings -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
#pragma warning disable 0649, 0169

namespace PatchExtractV2 {
    public static class Delta {
        [StructLayout(LayoutKind.Sequential)]
        private struct DELTA_INPUT {
            public IntPtr lpStart;
            public UIntPtr uSize;
            [MarshalAs(UnmanagedType.Bool)] public bool Editable;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DELTA_OUTPUT {
            public IntPtr lpStart;
            public UIntPtr uSize;
        }

        // BOOL WINAPI ApplyDeltaB(DELTA_FLAG_TYPE (__int64), DELTA_INPUT, DELTA_INPUT, LPDELTA_OUTPUT)
        // Structs go by value, which is correct on x86, x64 and ARM64.
        [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private delegate bool ApplyDeltaBFn(long flags, DELTA_INPUT source, DELTA_INPUT delta, out DELTA_OUTPUT target);

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private delegate bool DeltaFreeFn(IntPtr buffer);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryExW(string path, IntPtr reserved, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr module, string name);

        private static ApplyDeltaBFn applyFn;
        private static DeltaFreeFn freeFn;
        public static string LoadedPath;

        public static void Load(string fullPath) {
            // Absolute path; dependencies resolve only from the DLL's folder and System32.
            const uint LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR = 0x100;
            const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800;
            IntPtr h = LoadLibraryExW(fullPath, IntPtr.Zero, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (h == IntPtr.Zero)
                throw new InvalidOperationException("LoadLibraryEx failed for " + fullPath + ", Win32 error " + Marshal.GetLastWin32Error());
            IntPtr pApply = GetProcAddress(h, "ApplyDeltaB");
            IntPtr pFree = GetProcAddress(h, "DeltaFree");
            if (pApply == IntPtr.Zero || pFree == IntPtr.Zero)
                throw new InvalidOperationException(fullPath + " does not export ApplyDeltaB/DeltaFree");
            applyFn = (ApplyDeltaBFn)Marshal.GetDelegateForFunctionPointer(pApply, typeof(ApplyDeltaBFn));
            freeFn = (DeltaFreeFn)Marshal.GetDelegateForFunctionPointer(pFree, typeof(DeltaFreeFn));
            LoadedPath = fullPath;
        }

        // source may be null for null-compressed (n\) data and the PSF manifest.
        // DELTA_APPLY_FLAG_ALLOW_PA19 (1) is set only for PA19 data. Always setting it was the
        // suspected cause of the manifest decode failure on KB5143579 with UpdateCompression.dll.
        public static byte[] Apply(byte[] source, byte[] delta) {
            if (applyFn == null) throw new InvalidOperationException("Delta engine not loaded");
            if (delta == null || delta.Length < 4) throw new ArgumentException("empty delta");
            long flags = (delta[0] == (byte)'P' && delta[1] == (byte)'A' && delta[2] == (byte)'1' && delta[3] == (byte)'9') ? 1L : 0L;
            GCHandle hs = default(GCHandle);
            GCHandle hd = default(GCHandle);
            try {
                DELTA_INPUT s = new DELTA_INPUT();
                DELTA_INPUT d = new DELTA_INPUT();
                if (source != null && source.Length > 0) {
                    hs = GCHandle.Alloc(source, GCHandleType.Pinned);
                    s.lpStart = hs.AddrOfPinnedObject();
                    s.uSize = new UIntPtr((ulong)source.Length);
                }
                hd = GCHandle.Alloc(delta, GCHandleType.Pinned);
                d.lpStart = hd.AddrOfPinnedObject();
                d.uSize = new UIntPtr((ulong)delta.Length);

                DELTA_OUTPUT o;
                if (!applyFn(flags, s, d, out o))
                    throw new InvalidOperationException(string.Format("ApplyDeltaB failed (flags {0}, delta magic '{1}'), error 0x{2:X8}",
                        flags, System.Text.Encoding.ASCII.GetString(delta, 0, 4), Marshal.GetLastWin32Error()));
                try {
                    byte[] result = new byte[checked((int)o.uSize.ToUInt64())];
                    Marshal.Copy(o.lpStart, result, 0, result.Length);
                    return result;
                } finally {
                    freeFn(o.lpStart);
                }
            } finally {
                if (hs.IsAllocated) hs.Free();
                if (hd.IsAllocated) hd.Free();
            }
        }

        public static bool IsMagic(byte[] b, int offset) {
            if (b == null || b.Length < offset + 4) return false;
            if (b[offset] != (byte)'P' || b[offset + 1] != (byte)'A') return false;
            byte x = b[offset + 2], y = b[offset + 3];
            return (x == (byte)'1' && y == (byte)'9') || (x == (byte)'3' && (y == (byte)'0' || y == (byte)'1'));
        }

        public static bool IsDelta(byte[] b) { return IsMagic(b, 0) || IsMagic(b, 4); }

        // Windows Update deltas usually carry a 4-byte CRC32 before the PAxx magic.
        public static byte[] StripCrc(byte[] b) {
            if (b != null && b.Length >= 8 && !IsMagic(b, 0) && IsMagic(b, 4)) {
                byte[] r = new byte[b.Length - 4];
                Buffer.BlockCopy(b, 4, r, 0, r.Length);
                return r;
            }
            return b;
        }
    }
}
'@
}

# ---------------------------------------------------------------- small helpers
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-QuotedPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    # Windows paths cannot contain '"'. A trailing '\' would escape the closing quote.
    '"' + $Path.TrimEnd('\') + '"'
}

function Test-TrustedMicrosoftFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
        Write-Verbose "Signature check failed for ${Path}: $($sig.Status)"
        return $false
    }
    $ok = $sig.SignerCertificate.Subject -match '(^|,\s*)O=Microsoft Corporation(\s*,|$)'
    if (-not $ok) { Write-Verbose "Signer of $Path is not Microsoft: $($sig.SignerCertificate.Subject)" }
    return $ok
}

function ConvertFrom-StoredPath {
    # Parses 'amd64_microsoft-windows-os-kernel_31bf3856ad364e35_10.0.22621.4317_none_<hash>\f\ntoskrnl.exe'
    param([Parameter(Mandatory = $true)][string]$Stored)
    $norm = $Stored.Replace('/', '\').TrimStart('\')
    $seg = $norm.Split('\')
    $info = [ordered]@{
        Stored = $norm; Leaf = $seg[-1]; Component = $null; Arch = $null; Name = $null
        Token = $null; Version = $null; Culture = $null; Hash = $null; Kind = 'other'
    }
    if ($seg.Count -ge 2) {
        $m = $script:ComponentRegex.Match($seg[0])
        if ($m.Success) {
            $info.Component = $seg[0]
            $info.Arch = $m.Groups['arch'].Value
            $info.Name = $m.Groups['name'].Value
            $info.Token = $m.Groups['token'].Value
            $info.Version = $m.Groups['ver'].Value
            $info.Culture = $m.Groups['culture'].Value
            $info.Hash = $m.Groups['hash'].Value
            if ($seg.Count -eq 2) { $info.Kind = 'full' }
            elseif ($seg.Count -eq 3 -and $seg[1] -in 'f', 'r', 'n') { $info.Kind = $seg[1].ToLowerInvariant() }
        }
    }
    [pscustomobject]$info
}

function Test-WantedPath {
    param(
        [Parameter(Mandatory = $true)]$Info,
        [Parameter(Mandatory = $true)][string[]]$Pattern,
        [Parameter(Mandatory = $true)][string[]]$Arch
    )
    $hit = $false
    foreach ($p in $Pattern) {
        $target = if ($p.Contains('\')) { $Info.Stored } else { $Info.Leaf }
        if ($target -like $p) { $hit = $true; break }
    }
    if (-not $hit) { return $false }
    if ($Arch -contains '*') { return $true }
    return ($null -ne $Info.Arch -and $Arch -contains $Info.Arch)
}

function ConvertFrom-ExpandListing {
    # expand -D prints '<cab path>: <stored name>' per file.
    param([string]$Text)
    foreach ($line in ($Text -split '\r?\n')) {
        $m = [regex]::Match($line, '^.+?\.cab: (?<n>.+?)\s*$', 'IgnoreCase')
        if ($m.Success) { $m.Groups['n'].Value }
    }
}

# ---------------------------------------------------------------- expand.exe, in parallel
function Invoke-ExpandBatch {
    # Each job: @{ Args = '<argument string>'; Tag = <anything> }. Returns one result per job.
    param(
        [Parameter(Mandatory = $true)][object[]]$Jobs,
        [Parameter(Mandatory = $true)][int]$Throttle
    )
    $results = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $Jobs.Count; $i += $Throttle) {
        $last = [Math]::Min($i + $Throttle, $Jobs.Count) - 1
        $running = New-Object System.Collections.Generic.List[object]
        foreach ($job in $Jobs[$i..$last]) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $script:ExpandExe
            $psi.Arguments = $job.Args
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            Write-Verbose "expand.exe $($job.Args)"
            $p = [Diagnostics.Process]::Start($psi)
            # Drain both pipes asynchronously so a chatty expand.exe never blocks.
            $running.Add([pscustomobject]@{
                    Job = $job; Proc = $p
                    Out = $p.StandardOutput.ReadToEndAsync()
                    Err = $p.StandardError.ReadToEndAsync()
                })
        }
        foreach ($r in $running) {
            $r.Proc.WaitForExit()
            $results.Add([pscustomobject]@{
                    Tag = $r.Job.Tag; Args = $r.Job.Args; ExitCode = $r.Proc.ExitCode
                    StdOut = $r.Out.Result; StdErr = $r.Err.Result
                })
            $r.Proc.Dispose()
        }
    }
    , $results.ToArray()
}

# ---------------------------------------------------------------- delta engine
# Engines are tried in this order. If one cannot decode a PSF manifest, the next is loaded.
$script:EngineKinds = @('cab', 'msdl', 'system')
$script:EngineIndex = 0

function Get-EngineCandidatePath {
    param([Parameter(Mandatory = $true)][string]$Kind)
    $engDir = Join-Path $script:WorkDir 'engine'
    if ($Kind -eq 'cab') {
        # UpdateCompression.dll from the patch's own DesktopDeployment.cab
        foreach ($src in $script:SourceDirs) {
            $dd = @(Get-ChildItem -LiteralPath $src -Filter 'DesktopDeployment*.cab' -File -ErrorAction SilentlyContinue)
            if ($dd.Count -eq 0) { continue }
            $dir = Join-Path $engDir 'cab'
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            $null = Invoke-ExpandBatch -Throttle 1 -Jobs @(@{
                    Args = '-F:UpdateCompression.dll {0} {1}' -f (ConvertTo-QuotedPath $dd[0].FullName), (ConvertTo-QuotedPath $dir)
                    Tag  = $null
                })
            $p = Join-Path $dir 'UpdateCompression.dll'
            if (Test-Path -LiteralPath $p) { return $p }
        }
        return $null
    }
    if ($Kind -eq 'msdl') {
        $dir = Join-Path $engDir 'msdl'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $p = Join-Path $dir 'UpdateCompression.dll'
        Write-Verbose "Downloading $script:MsdlUrl"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try { Invoke-WebRequest -UseBasicParsing -Uri $script:MsdlUrl -OutFile $p }
        catch { Write-Warning "Download of UpdateCompression.dll failed: $($_.Exception.Message)"; return $null }
        return $p
    }
    # In-box engine; older, may not read the newest deltas.
    return (Join-Path $env:windir 'System32\msdelta.dll')
}

function Switch-DeltaEngine {
    # Loads the next trusted engine. Returns $false when none are left.
    Initialize-DeltaType
    while ($script:EngineIndex -lt $script:EngineKinds.Count) {
        $kind = $script:EngineKinds[$script:EngineIndex]
        $script:EngineIndex++
        $dll = Get-EngineCandidatePath -Kind $kind
        if (-not $dll -or -not (Test-Path -LiteralPath $dll)) { continue }
        if (-not (Test-TrustedMicrosoftFile -Path $dll)) {
            Write-Warning "Not loading $dll : no valid Microsoft signature."
            continue
        }
        try {
            [PatchExtractV2.Delta]::Load((Resolve-Path -LiteralPath $dll).ProviderPath)
            Write-Verbose "Delta engine: $dll"
            return $true
        } catch { Write-Warning "Could not load ${dll}: $($_.Exception.Message)" }
    }
    return $false
}

function Initialize-DeltaEngine {
    if ($null -eq $script:EngineReady) {
        $script:EngineReady = Switch-DeltaEngine
        if (-not $script:EngineReady) { Write-Warning 'No trusted delta engine available. PSF payloads and n\ / f\ deltas cannot be decoded.' }
    }
    return $script:EngineReady
}

# ---------------------------------------------------------------- PSF
function Get-PsfRecord {
    param(
        [Parameter(Mandatory = $true)][string]$PsfPath,
        [Parameter(Mandatory = $true)][string[]]$Pattern,
        [Parameter(Mandatory = $true)][string[]]$Arch
    )
    $fs = [IO.File]::OpenRead($PsfPath)
    try {
        $br = New-Object IO.BinaryReader $fs
        # PSTREAM header: 'PSTREAM\0' at 0x0, manifest offset (uint32) at 0x28, manifest length (uint32) at 0x2C.
        # PatchExtract 1.4 read the "length" at 0x4, which is really the tail of the signature ('EAM\0' = 5,062,981),
        # so it only worked while the manifest delta was smaller than that.
        $sig = [Text.Encoding]::ASCII.GetString($br.ReadBytes(8))
        $null = $fs.Seek(0x28, [IO.SeekOrigin]::Begin)
        $manifestOff = [long]$br.ReadUInt32()
        $manifestLen = [long]$br.ReadUInt32()
        if ($sig -ne "PSTREAM`0" -or $manifestOff -lt 0x30 -or $manifestLen -eq 0 -or ($manifestOff + $manifestLen) -gt $fs.Length -or $manifestLen -gt [int]::MaxValue) {
            Write-Warning "$PsfPath has an unexpected header (signature '$sig', manifest offset $manifestOff, length $manifestLen); skipped."
            $script:PsfSkipped = $true
            return
        }
        $null = $fs.Seek($manifestOff, [IO.SeekOrigin]::Begin)
        $manifestDelta = $br.ReadBytes([int]$manifestLen)
        if ($manifestDelta.Length -ne $manifestLen) { throw "Truncated PSF manifest in $PsfPath" }

        $manifestBytes = $null
        while ($null -eq $manifestBytes) {
            try { $manifestBytes = [PatchExtractV2.Delta]::Apply($null, $manifestDelta) }
            catch {
                Write-Warning ("PSF manifest decode failed with {0}: {1}" -f [PatchExtractV2.Delta]::LoadedPath, $_.Exception.GetBaseException().Message)
                if (-not (Switch-DeltaEngine)) {
                    $null = $fs.Seek(0, [IO.SeekOrigin]::Begin)
                    $head = $br.ReadBytes(0x90)
                    $hex = for ($o = 0; $o -lt $head.Length; $o += 16) {
                        '{0:X4}: {1}' -f $o, [BitConverter]::ToString($head, $o, [Math]::Min(16, $head.Length - $o))
                    }
                    Write-Warning ("No engine could decode the PSF manifest of {0} (offset 0x{1:X}, length {2}). The PSF payload is skipped. First 0x90 bytes:`n{3}" -f
                        $PsfPath, $manifestOff, $manifestLen, ($hex -join "`n"))
                    $script:PsfSkipped = $true
                    return
                }
            }
        }
        $xml = New-Object Xml.XmlDocument
        $xml.XmlResolver = $null                       # no external entities
        $xml.LoadXml([Text.Encoding]::UTF8.GetString($manifestBytes))
        $root = $xml.DocumentElement
        if ($root.LocalName -ne 'Container' -or $root.GetAttribute('type') -ne 'PSF') {
            throw "Unexpected PSF manifest root in $PsfPath"
        }
        $filesNode = $root['Files']
        if ($null -eq $filesNode) { throw "PSF manifest in $PsfPath has no Files node" }

        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            foreach ($entry in $filesNode.ChildNodes) {
                if ($entry.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
                $info = ConvertFrom-StoredPath -Stored $entry.GetAttribute('name')
                if (-not (Test-WantedPath -Info $info -Pattern $Pattern -Arch $Arch)) { continue }

                $delta = $entry['Delta']
                $src = if ($delta) { $delta['Source'] } else { $null }
                if ($null -eq $src) { Write-Warning "No Source for $($info.Stored) in PSF"; continue }
                $offset = [long]$src.GetAttribute('offset')
                $length = [int]$src.GetAttribute('length')
                $type = $src.GetAttribute('type')

                $null = $fs.Seek($offset, [IO.SeekOrigin]::Begin)
                $bytes = $br.ReadBytes($length)
                if ($bytes.Length -ne $length) { Write-Warning "Short read for $($info.Stored)"; continue }

                $hashNode = $src['Hash']
                if ($hashNode -and $hashNode.GetAttribute('value')) {
                    $alg = $hashNode.GetAttribute('alg')
                    if (-not $alg -or $alg -match 'sha-?256') {
                        $actual = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')
                        if ($actual -ne $hashNode.GetAttribute('value').ToUpperInvariant()) {
                            Write-Warning "PSF hash mismatch for $($info.Stored); continuing as asked."
                        }
                    }
                }

                # Unwrap transport compression. Type names unverified: on failure keep the raw bytes.
                if ($type -and $type -ne 'RAW') {
                    try { $bytes = [PatchExtractV2.Delta]::Apply($null, $bytes) }
                    catch { Write-Verbose "Kept raw bytes for $($info.Stored) (type $type): $($_.Exception.Message)" }
                }
                [pscustomobject]@{ Info = $info; Path = $null; Bytes = $bytes; Origin = $PsfPath }
            }
        } finally { $sha.Dispose() }
    } finally { $fs.Dispose() }
}

# ---------------------------------------------------------------- CABs
function Get-CabRecord {
    param(
        [Parameter(Mandatory = $true)][string[]]$Cab,
        [Parameter(Mandatory = $true)][string]$WorkDir,
        [Parameter(Mandatory = $true)][string[]]$Pattern,
        [Parameter(Mandatory = $true)][string[]]$Arch,
        [Parameter(Mandatory = $true)][int]$Throttle
    )
    $records = New-Object System.Collections.Generic.List[object]
    $queue = @($Cab)
    $n = 0
    while ($queue.Count -gt 0) {
        # 1. List every CAB on this level (headers only, no decompression).
        $listJobs = foreach ($c in $queue) { @{ Args = '-D ' + (ConvertTo-QuotedPath $c); Tag = $c } }
        $listings = Invoke-ExpandBatch -Jobs @($listJobs) -Throttle $Throttle

        # 2. Plan extractions: only CABs with a match or a nested CAB.
        $plans = New-Object System.Collections.Generic.List[object]
        $jobs = New-Object System.Collections.Generic.List[object]
        foreach ($l in $listings) {
            $n++
            $stage = Join-Path $WorkDir ('cab{0:D3}' -f $n)
            $names = @(ConvertFrom-ExpandListing -Text $l.StdOut)
            $plan = [pscustomobject]@{ Cab = $l.Tag; Stage = $stage; All = $false; Wanted = @(); Nested = @() }
            $q = '{0} {1}' -f (ConvertTo-QuotedPath $l.Tag), (ConvertTo-QuotedPath $stage)

            if ($names.Count -eq 0) {
                Write-Warning "Could not read the listing of $($l.Tag) (exit $($l.ExitCode)); extracting all of it."
                $plan.All = $true
                New-Item -ItemType Directory -Force -Path $stage | Out-Null
                $jobs.Add(@{ Args = "-F:* $q"; Tag = $plan })
                $plans.Add($plan)
                continue
            }
            $plan.Wanted = @($names | Where-Object { Test-WantedPath -Info (ConvertFrom-StoredPath -Stored $_) -Pattern $Pattern -Arch $Arch })
            $plan.Nested = @($names | Where-Object { $_ -like '*.cab' })
            if ($plan.Wanted.Count -eq 0 -and $plan.Nested.Count -eq 0) { continue }

            New-Item -ItemType Directory -Force -Path $stage | Out-Null
            if ($plan.Nested.Count -gt 0) { $jobs.Add(@{ Args = "-F:*.cab $q"; Tag = $plan }) }
            $leaves = @($plan.Wanted | ForEach-Object { (ConvertFrom-StoredPath -Stored $_).Leaf } | Sort-Object -Unique)
            if ($leaves.Count -gt 8) { $leaves = @('*') }   # one pass beats many
            foreach ($leaf in $leaves) { $jobs.Add(@{ Args = "-F:$leaf $q"; Tag = $plan }) }
            $plans.Add($plan)
        }
        if ($jobs.Count -gt 0) {
            foreach ($r in (Invoke-ExpandBatch -Jobs $jobs.ToArray() -Throttle $Throttle)) {
                if ($r.ExitCode -ne 0) { Write-Warning "expand.exe exit $($r.ExitCode): $($r.Args)" }
            }
        }

        # 3. Verify what landed; fall back to a full extract if -F skipped files.
        $next = New-Object System.Collections.Generic.List[string]
        foreach ($plan in $plans) {
            if (-not $plan.All) {
                $missing = @($plan.Wanted + $plan.Nested | Where-Object { -not (Test-Path -LiteralPath (Join-Path $plan.Stage $_)) })
                if ($missing.Count -gt 0) {
                    Write-Warning "$($missing.Count) file(s) not extracted by name from $($plan.Cab); extracting all of it."
                    $null = Invoke-ExpandBatch -Throttle 1 -Jobs @(@{
                            Args = '-F:* {0} {1}' -f (ConvertTo-QuotedPath $plan.Cab), (ConvertTo-QuotedPath $plan.Stage); Tag = $null
                        })
                }
            }
            if ($plan.All) {
                $prefix = $plan.Stage.TrimEnd('\').Length + 1
                foreach ($f in (Get-ChildItem -LiteralPath $plan.Stage -Recurse -File -ErrorAction SilentlyContinue)) {
                    $rel = $f.FullName.Substring($prefix)
                    if ($rel -like '*.cab') { $next.Add($f.FullName); continue }
                    $info = ConvertFrom-StoredPath -Stored $rel
                    if (Test-WantedPath -Info $info -Pattern $Pattern -Arch $Arch) {
                        $records.Add([pscustomobject]@{ Info = $info; Path = $f.FullName; Bytes = $null; Origin = $plan.Cab })
                    }
                }
                continue
            }
            foreach ($w in $plan.Wanted) {
                $p = Join-Path $plan.Stage $w
                if (Test-Path -LiteralPath $p) {
                    $records.Add([pscustomobject]@{ Info = (ConvertFrom-StoredPath -Stored $w); Path = $p; Bytes = $null; Origin = $plan.Cab })
                } else { Write-Warning "Listed but not extracted: $w from $($plan.Cab)" }
            }
            foreach ($c in $plan.Nested) {
                $p = Join-Path $plan.Stage $c
                if (Test-Path -LiteralPath $p) { $next.Add($p) }
            }
        }
        $queue = @($next)
    }
    , $records.ToArray()
}

# ---------------------------------------------------------------- base files for f\ deltas
function Get-BaseCandidate {
    # Emits RTM base candidates as @{ Bytes; From }. Callers try each until ApplyDeltaB succeeds.
    param([Parameter(Mandatory = $true)]$Info)
    if ($BaseFile) {
        $b = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $BaseFile).ProviderPath)
        $from = $BaseFile
        if ($BaseReverseDelta) {
            $r = [PatchExtractV2.Delta]::StripCrc([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $BaseReverseDelta).ProviderPath))
            $b = [PatchExtractV2.Delta]::Apply($b, $r)
            $from = "$BaseFile + $BaseReverseDelta"
        }
        [pscustomobject]@{ Bytes = $b; From = $from }
        return
    }
    if (-not $Info.Name) { return }

    $sxs = Join-Path $env:windir 'WinSxS'
    $filter = '{0}_{1}_{2}_*_{3}_*' -f $Info.Arch, $Info.Name, $Info.Token, $Info.Culture
    $dirs = @(Get-ChildItem -LiteralPath $sxs -Directory -Filter $filter -ErrorAction SilentlyContinue | ForEach-Object {
            $m = $script:ComponentRegex.Match($_.Name)
            # -Filter also matches 8.3 names; confirm the fields exactly.
            if ($m.Success -and $m.Groups['arch'].Value -eq $Info.Arch -and $m.Groups['name'].Value -eq $Info.Name -and
                $m.Groups['token'].Value -eq $Info.Token -and $m.Groups['culture'].Value -eq $Info.Culture) {
                [pscustomobject]@{ Dir = $_.FullName; Version = [version]$m.Groups['ver'].Value }
            }
        } | Sort-Object Version -Descending)

    foreach ($d in $dirs) {
        $full = Join-Path $d.Dir $Info.Leaf
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
        $fb = [IO.File]::ReadAllBytes($full)
        $rev = Join-Path (Join-Path $d.Dir 'r') $Info.Leaf
        if (Test-Path -LiteralPath $rev -PathType Leaf) {
            try {
                $rtm = [PatchExtractV2.Delta]::Apply($fb, [PatchExtractV2.Delta]::StripCrc([IO.File]::ReadAllBytes($rev)))
                [pscustomobject]@{ Bytes = $rtm; From = "$full + r\$($Info.Leaf)" }
            } catch { Write-Verbose "Reverse delta failed in $($d.Dir): $($_.Exception.Message)" }
        } else {
            # No r\ next to it: may already be the RTM file.
            [pscustomobject]@{ Bytes = $fb; From = $full }
        }
    }
}

# ---------------------------------------------------------------- sources
function Add-PatchSource {
    # Registers the CABs and PSFs inside an MSU (MSCF or MSWIM), then recurses into any .msu it holds.
    param([Parameter(Mandatory = $true)][string]$Path, [int]$Depth = 0)
    if ($Depth -gt 4) { Write-Warning "MSU nesting deeper than 4 levels at $Path; skipped."; return }
    $fs = [IO.File]::OpenRead($Path)
    try { $sigText = [Text.Encoding]::ASCII.GetString((New-Object IO.BinaryReader $fs).ReadBytes(5)) } finally { $fs.Dispose() }

    if ($sigText -eq 'MSWIM') {
        if (-not (Test-IsAdmin)) { throw "$Path is MSWIM format (Windows 11 24H2+). Mounting it needs an elevated shell." }
        # DISM refuses the .msu extension and needs NTFS: stage under the system drive.
        $tmp = Join-Path $env:SystemDrive ('\_patchextract_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $dir = Join-Path $tmp 'mnt'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $script:Mounts.Add([pscustomobject]@{ Mount = $dir; Temp = $tmp })   # registered first, so cleanup always runs
        $wim = Join-Path $tmp 'patch.wim'
        try { New-Item -ItemType HardLink -Path $wim -Value $Path | Out-Null }
        catch { Write-Verbose "Hard link not possible; copying $Path."; Copy-Item -LiteralPath $Path -Destination $wim }
        Write-Verbose "Mounting $Path"
        Mount-WindowsImage -Path $dir -ImagePath $wim -Index 1 -ReadOnly | Out-Null
    } elseif ($sigText.StartsWith('MSCF')) {
        if ($Depth -eq 0 -and [IO.Path]::GetExtension($Path) -ieq '.cab') {
            $script:TopCabs.Add($Path)
            $script:SourceDirs.Add((Split-Path -Parent $Path))
            return
        }
        $script:MsuCount++
        $dir = Join-Path $script:WorkDir ('msu{0:D2}' -f $script:MsuCount)
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $r = Invoke-ExpandBatch -Throttle 1 -Jobs @(@{
                Args = '-F:* {0} {1}' -f (ConvertTo-QuotedPath $Path), (ConvertTo-QuotedPath $dir); Tag = $null
            })
        if ($r[0].ExitCode -ne 0) {
            $msg = "expand.exe failed on $Path (exit $($r[0].ExitCode)): $($r[0].StdErr)"
            if ($Depth -eq 0) { throw $msg }
            Write-Warning $msg
            return
        }
    } else {
        $msg = "Unrecognised format for $Path (first bytes '$sigText'). Expected an MSU or CAB."
        if ($Depth -eq 0) { throw $msg }
        Write-Warning $msg
        return
    }

    $script:SourceDirs.Add($dir)
    foreach ($c in (Get-ChildItem -LiteralPath $dir -Filter '*.cab' -File -ErrorAction SilentlyContinue)) {
        if ($c.Name -ne 'WSUSSCAN.cab' -and $c.Name -notlike 'DesktopDeployment*') { $script:TopCabs.Add($c.FullName) }
    }
    foreach ($p in (Get-ChildItem -LiteralPath $dir -Filter '*.psf' -File -ErrorAction SilentlyContinue)) { $script:Psfs.Add($p.FullName) }
    foreach ($m in (Get-ChildItem -LiteralPath $dir -Filter '*.msu' -File -ErrorAction SilentlyContinue)) {
        Write-Verbose "Nested MSU: $($m.FullName)"
        Add-PatchSource -Path $m.FullName -Depth ($Depth + 1)
    }
}

# ---------------------------------------------------------------- main
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'This script needs Windows (expand.exe, DISM, msdelta).' }

$script:ExpandExe = Join-Path $env:windir 'System32\expand.exe'
if (-not (Test-Path -LiteralPath $script:ExpandExe)) { throw "expand.exe not found at $script:ExpandExe" }

$Patch = (Resolve-Path -LiteralPath $Patch).ProviderPath
if (-not $OutPath) {
    $OutPath = Join-Path (Split-Path -Parent $Patch) ([IO.Path]::GetFileNameWithoutExtension($Patch))
}
New-Item -ItemType Directory -Force -Path $OutPath | Out-Null
$OutPath = (Resolve-Path -LiteralPath $OutPath).ProviderPath
$work = Join-Path $OutPath ('.work-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $work | Out-Null

# A bare name such as 'iisutil' (no extension, no wildcard) also matches 'iisutil.*'.
$patterns = @(foreach ($p in $File) { $p; if ($p -notmatch '[*?.\\\[]') { $p + '.*' } })

$script:WorkDir = $work
$script:SourceDirs = New-Object System.Collections.Generic.List[string]
$script:TopCabs = New-Object System.Collections.Generic.List[string]
$script:Psfs = New-Object System.Collections.Generic.List[string]
$script:Mounts = New-Object System.Collections.Generic.List[object]
$script:MsuCount = 0
$script:PsfSkipped = $false
$results = New-Object System.Collections.Generic.List[object]
try {
    # ---- 1. Find every CAB and PSF, including those inside nested MSUs
    Add-PatchSource -Path $Patch

    # ---- 2. Collect matching entries
    $records = New-Object System.Collections.Generic.List[object]
    if ($script:Psfs.Count -gt 0) {
        if (Initialize-DeltaEngine) {
            foreach ($p in $script:Psfs) {
                foreach ($rec in @(Get-PsfRecord -PsfPath $p -Pattern $patterns -Arch $Arch)) { $records.Add($rec) }
            }
        } else { $script:PsfSkipped = $true }
    }
    if ($script:TopCabs.Count -gt 0) {
        foreach ($rec in (Get-CabRecord -Cab $script:TopCabs.ToArray() -WorkDir $work -Pattern $patterns -Arch $Arch -Throttle $ThrottleLimit)) { $records.Add($rec) }
    }
    if ($records.Count -eq 0) {
        $why = if ($script:PsfSkipped) { ' The PSF payload could not be decoded, and that is where most cumulative-update files live.' } else { '' }
        Write-Warning "Nothing in $Patch matched: $($patterns -join ', ').$why"
        return
    }

    # ---- 3. One output file per component + file name
    $usedPaths = @{}
    $groups = $records | Group-Object { '{0}|{1}' -f $_.Info.Component, $_.Info.Stored.Split('\')[-1] }
    foreach ($g in $groups) {
        $byKind = @{}
        foreach ($rec in $g.Group) { if (-not $byKind.ContainsKey($rec.Info.Kind)) { $byKind[$rec.Info.Kind] = $rec } }
        $info = $g.Group[0].Info
        $getBytes = { param($rec) if ($null -ne $rec.Bytes) { , $rec.Bytes } else { , [IO.File]::ReadAllBytes($rec.Path) } }
        $engineOk = $false
        $note = ''
        $outBytes = $null
        $kind = $null
        $suffix = ''

        if ($byKind.ContainsKey('full') -or $byKind.ContainsKey('other')) {
            $rec = if ($byKind.ContainsKey('full')) { $byKind['full'] } else { $byKind['other'] }
            $outBytes = & $getBytes $rec
            $kind = 'full'
            if ([PatchExtractV2.Delta]::IsDelta($outBytes)) { $note = 'Looks like a delta, not a full file.' }
        } elseif ($byKind.ContainsKey('n')) {
            $raw = & $getBytes $byKind['n']
            if (-not [PatchExtractV2.Delta]::IsDelta($raw)) {
                $outBytes = $raw; $kind = 'n (already full)'
            } elseif (Initialize-DeltaEngine) {
                try {
                    $outBytes = [PatchExtractV2.Delta]::Apply($null, [PatchExtractV2.Delta]::StripCrc($raw))
                    $kind = 'n -> full'
                } catch { $note = "Null-delta decode failed: $($_.Exception.Message)" }
            } else { $note = 'No delta engine.' }
            if ($null -eq $outBytes) { $outBytes = $raw; $kind = 'n (raw delta)'; $suffix = '.ndelta' }
        } elseif ($byKind.ContainsKey('f')) {
            $raw = [PatchExtractV2.Delta]::StripCrc((& $getBytes $byKind['f']))
            if (Initialize-DeltaEngine) {
                foreach ($base in @(Get-BaseCandidate -Info $info)) {
                    try {
                        $outBytes = [PatchExtractV2.Delta]::Apply($base.Bytes, $raw)
                        $kind = 'f + base -> full'
                        $note = "Base: $($base.From)"
                        break
                    } catch { Write-Verbose "Base $($base.From) rejected: $($_.Exception.Message)" }
                }
                if ($null -eq $outBytes) { $note = 'No matching RTM base. Pass -BaseFile (RTM build), or run on a machine with the same Windows build.' }
            } else { $note = 'No delta engine.' }
            if ($null -eq $outBytes) { $outBytes = $raw; $kind = 'f (raw delta)'; $suffix = '.fdelta' }
        } else {
            Write-Warning "Only a reverse delta exists for $($info.Stored); not a usable target file."
            continue
        }

        # Output: <OutPath>\<arch>\<name>_<version>[_<culture>]\<file>
        if ($info.Component) {
            $folder = '{0}_{1}' -f $info.Name, $info.Version
            if ($info.Culture -and $info.Culture -ne 'none') { $folder += '_' + $info.Culture }
            $dir = Join-Path (Join-Path $OutPath $info.Arch) $folder
            if ($usedPaths.ContainsKey($dir + '\' + $info.Leaf)) { $dir += '_' + $info.Hash.Substring(0, [Math]::Min(8, $info.Hash.Length)) }
        } else {
            $dir = Join-Path (Join-Path $OutPath '_other') (Split-Path -Parent $info.Stored)
        }
        $dest = Join-Path $dir ($info.Leaf + $suffix)
        $usedPaths[$dir + '\' + $info.Leaf] = $true
        if ((Test-Path -LiteralPath $dest) -and -not $Force) {
            Write-Warning "$dest exists; use -Force to overwrite."
            continue
        }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllBytes($dest, $outBytes)

        if ($kind -notlike '*raw delta*' -and $info.Version) {
            $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($dest)
            if ($vi.FileMajorPart -or $vi.FileMinorPart -or $vi.FileBuildPart -or $vi.FilePrivatePart) {
                $fileVer = '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
                if ($fileVer -ne $info.Version) { $note = ($note + " File version $fileVer differs from component version $($info.Version).").Trim() }
            }
        }

        $obj = [pscustomobject]@{
            PSTypeName = 'PatchExtract.Result'
            Arch       = $info.Arch
            File       = $info.Leaf
            Version    = $info.Version
            SHA256     = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
            Kind       = $kind
            Path       = $dest
            Note       = $note
        }
        if ($note) { Write-Warning "$($info.Leaf) $($info.Version): $note" }
        $results.Add($obj)
    }
} finally {
    for ($i = $script:Mounts.Count - 1; $i -ge 0; $i--) {   # nested mounts first
        Dismount-WindowsImage -Path $script:Mounts[$i].Mount -Discard -ErrorAction SilentlyContinue | Out-Null
        Remove-Item -LiteralPath $script:Mounts[$i].Temp -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not $KeepWork) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    elseif (Test-Path -LiteralPath $work) { Write-Verbose "Work folder kept: $work" }
}

Update-TypeData -TypeName 'PatchExtract.Result' -DefaultDisplayPropertySet Arch, File, Version, SHA256 -Force
$results
