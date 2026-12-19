# HX DEVICE TOOLS 1.0.0: the Windows side of the device page's Tools tab (files, services, processes, event logs,
# registry, scheduled tasks). Sent by the Remote broker through the agent's signed PowerShell channel and run once as
# NT AUTHORITY\SYSTEM by device_tools_runner.ps1 (Windows PowerShell 5.1 or later). The broker puts one line in front
# of this file: $hxA = '<Base64 JSON>', the operation and its arguments, which are only ever used as data (literal
# paths, names and values; nothing in them is ever run as code). The answer is one line, @@HXTOOL@@ + JSON.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$MaxEntries = 5000
$MaxDownload = 2MB
$MaxEvents = 2000
$Epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)

class Refused : Exception { Refused([string]$m) : base($m) {} }
function Need($ok, [string]$message) { if (-not $ok) { throw [Refused]::new($message) } }
function Unix($d) { if ($null -eq $d -or $d -isnot [DateTime] -or $d.Year -lt 1971) { return $null } [Math]::Round(($d.ToUniversalTime() - $Epoch).TotalSeconds) }
function Str($v, [int]$n) { if ($null -eq $v) { return '' } $s = [string]$v; if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
function Arg([string]$k) { if ($A.PSObject.Properties.Name -contains $k) { $A.$k } else { $null } }
function FullPath([string]$p) {
    Need ($p -and $p.Length -le 4096 -and $p -match '^[A-Za-z]:\\' -and $p.IndexOf([char]0) -lt 0) 'Give a full path such as C:\Temp'
    Need ($p -notmatch '[*?<>|"]') 'Wildcards are not allowed in a path'
    [IO.Path]::GetFullPath($p)
}
# The agent's own folders hold its SSH key and its signed code: never read, listed or changed from here.
$Fenced = @('HXAgent', 'HXHelp', 'HyperXAgent', 'HyperXSentinel', 'HyperXHelp') | ForEach-Object { if ($env:ProgramData) { (Join-Path $env:ProgramData $_).TrimEnd('\').ToLowerInvariant() } }
function Unfenced([string]$p, [bool]$whole = $false) {
    $full = [IO.Path]::GetFullPath($p).TrimEnd('\').ToLowerInvariant()
    try { $i = Get-Item -LiteralPath $p -Force -ErrorAction Stop; if ($i.Target) { $t = @($i.Target)[0]; if ($t) { $full = [IO.Path]::GetFullPath([string]$t).TrimEnd('\').ToLowerInvariant() } } } catch { }
    foreach ($f in $Fenced) {
        Need (-not ($full -eq $f -or $full.StartsWith($f + '\') -or ($whole -and $f.StartsWith($full + '\')))) "The HX agent's own folder cannot be read or changed from here"
    }
    $p
}
function Leaf([string]$n) {
    Need ($n -and $n.Length -le 255 -and $n -notmatch '[\\/:*?"<>|]' -and $n -ne '.' -and $n -ne '..' -and $n.IndexOf([char]0) -lt 0) 'Invalid name'
    $n
}

# ---------------------------------------------------------------------------------------------------------- files
function Files-List {
    $p = Arg 'path'
    if (-not $p) {
        $rows = @(foreach ($d in [IO.DriveInfo]::GetDrives()) {
            $ready = $d.IsReady
            @{ name = $d.Name; type = 'drive'; size = $(if ($ready) { $d.TotalSize } else { $null }); free = $(if ($ready) { $d.AvailableFreeSpace } else { $null });
               label = $(if ($ready) { $d.VolumeLabel } else { '' }); format = $(if ($ready) { $d.DriveFormat } else { '' }); drive = [string]$d.DriveType }
        })
        return @{ path = ''; parent = $null; entries = $rows; truncated = $false; separator = '\' }
    }
    $path = Unfenced (FullPath $p)
    $dir = [IO.DirectoryInfo]::new($path)
    Need $dir.Exists 'Not a folder, or it does not exist'
    $all = @($dir.EnumerateFileSystemInfos() | Sort-Object { $_.Name })
    $rows = @(foreach ($e in ($all | Select-Object -First $MaxEntries)) {
        $isDir = ($e.Attributes -band [IO.FileAttributes]::Directory) -ne 0
        $link = ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
        @{ name = $e.Name; type = $(if ($isDir) { if ($link) { 'dirlink' } else { 'dir' } } elseif ($link) { 'link' } else { 'file' });
           size = $(if ($isDir) { $null } else { $e.Length }); modified = (Unix $e.LastWriteTimeUtc); attributes = [string]$e.Attributes }
    })
    $parent = if ($dir.Parent) { $dir.Parent.FullName } else { '' }
    $space = $null
    try { $drive = [IO.DriveInfo]::new($dir.Root.FullName); if ($drive.IsReady) { $space = @{ total = $drive.TotalSize; free = $drive.AvailableFreeSpace } } } catch { }
    @{ path = $dir.FullName; parent = $parent; entries = $rows; truncated = ($all.Count -gt $MaxEntries); space = $space; separator = '\' }
}
function Files-Download {
    $path = Unfenced (FullPath (Arg 'path'))
    $f = [IO.FileInfo]::new($path)
    Need $f.Exists 'Not a file, or it does not exist'
    Need ($f.Length -le $MaxDownload) ('The file is larger than ' + ($MaxDownload / 1MB) + ' MB; use the remote desktop file transfer to copy it')
    $s = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try { $b = New-Object byte[] $s.Length; $got = 0; while ($got -lt $b.Length) { $r = $s.Read($b, $got, $b.Length - $got); if ($r -le 0) { break }; $got += $r } } finally { $s.Dispose() }
    @{ name = $f.Name; size = $got; data = [Convert]::ToBase64String($b, 0, $got) }
}
function Files-Upload {
    $folder = Unfenced (FullPath (Arg 'path'))
    Need ([IO.Directory]::Exists($folder)) 'The target folder does not exist'
    $full = Join-Path $folder (Leaf (Arg 'name'))
    Need (-not [IO.Directory]::Exists($full)) 'A folder with that name exists'
    Need ((Arg 'overwrite') -eq $true -or -not [IO.File]::Exists($full)) 'A file with that name exists; tick Replace to overwrite it'
    $b = [Convert]::FromBase64String([string](Arg 'data'))
    $tmp = $full + '.hx-upload'
    [IO.File]::WriteAllBytes($tmp, $b)
    try { if ([IO.File]::Exists($full)) { [IO.File]::Replace($tmp, $full, $null) } else { [IO.File]::Move($tmp, $full) } }
    catch { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; throw }
    @{ ok = $true; path = $full; size = $b.Length }
}
function Files-Mkdir {
    $full = Unfenced (Join-Path (Unfenced (FullPath (Arg 'path'))) (Leaf (Arg 'name')))
    Need (-not (Test-Path -LiteralPath $full)) 'Something with that name exists'
    $null = [IO.Directory]::CreateDirectory($full)
    @{ ok = $true; path = $full }
}
function Files-Rename {
    $path = Unfenced (FullPath (Arg 'path')) $true
    Need ($path.TrimEnd('\').Length -gt 2) 'A drive cannot be renamed'
    Need (Test-Path -LiteralPath $path) 'Not found'
    $new = Join-Path (Split-Path -LiteralPath $path -Parent) (Leaf (Arg 'name'))
    Need (-not (Test-Path -LiteralPath $new)) 'Something with the new name exists'
    Rename-Item -LiteralPath $path -NewName (Arg 'name')
    @{ ok = $true; path = $new }
}
$Protected = @($env:SystemRoot, $(if ($env:SystemRoot) { $env:SystemRoot.TrimEnd('\') + '\System32' }), $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, 'C:\Users') |
    Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() }
function Files-Delete {
    $path = (Unfenced (FullPath (Arg 'path')) $true).TrimEnd('\')
    Need ($path.Length -gt 2 -and $Protected -notcontains $path.ToLowerInvariant()) 'This system folder cannot be deleted from here'
    Need (Test-Path -LiteralPath $path) 'Not found'
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        if ((Arg 'recursive') -eq $true) { Remove-Item -LiteralPath $path -Recurse -Force }
        else { Need (-not (Get-ChildItem -LiteralPath $path -Force | Select-Object -First 1)) 'The folder is not empty; tick "Delete everything in it" to remove it with its contents'; $item.Delete() }
    } elseif ($item.PSIsContainer) { [IO.Directory]::Delete($path, $false) }   # a junction or folder link: remove the link only
    else { Remove-Item -LiteralPath $path -Force }
    @{ ok = $true }
}

# ------------------------------------------------------------------------------------------------------- services
function Services-List {
    $rows = @(foreach ($s in (Get-CimInstance -ClassName Win32_Service | Sort-Object Name)) {
        @{ name = $s.Name; display = $s.DisplayName; description = (Str $s.Description 300); active = $s.State; startup = $s.StartMode;
           account = $s.StartName; pid = [int]$s.ProcessId; path = (Str $s.PathName 400) }
    })
    @{ services = $rows; manager = 'windows' }
}
function Service-Name {
    $n = [string](Arg 'name')
    Need ($n -match '^[A-Za-z0-9][A-Za-z0-9_.$@ -]{0,255}$') 'Invalid service name'
    $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
    Need ($null -ne $svc -and $svc.Name -eq $n) 'Service not found'
    $svc
}
function Services-Action {
    $svc = Service-Name
    switch (Arg 'action') {
        'start'   { Start-Service -InputObject $svc }
        'stop'    { Stop-Service -InputObject $svc -Force }
        'restart' { Restart-Service -InputObject $svc -Force }
        'startup' {
            $mode = Arg 'startup'
            Need (@('Automatic', 'Manual', 'Disabled', 'AutomaticDelayed') -contains $mode) 'Choose Automatic, Automatic (delayed), Manual or Disabled'
            if ($mode -eq 'AutomaticDelayed') {
                Set-Service -Name $svc.Name -StartupType Automatic
                $null = & sc.exe config $svc.Name start= delayed-auto
            } else { Set-Service -Name $svc.Name -StartupType $mode }
        }
        default { throw [Refused]::new('Unknown service action') }
    }
    $s = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $svc.Name.Replace("'", "\'") + "'")
    @{ ok = $true; name = $svc.Name; active = $s.State; startup = $s.StartMode }
}

# ------------------------------------------------------------------------------------------------------ processes
function Processes-List {
    $cpus = [Environment]::ProcessorCount
    $first = @{}
    foreach ($p in Get-Process) { try { $first[$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch { } }
    $t0 = [Diagnostics.Stopwatch]::StartNew(); Start-Sleep -Milliseconds 500; $span = $t0.Elapsed.TotalMilliseconds
    $owners = @{}; $cmd = @{}; $parent = @{}
    foreach ($w in Get-CimInstance -ClassName Win32_Process) {
        $cmd[[int]$w.ProcessId] = $w.CommandLine; $parent[[int]$w.ProcessId] = [int]$w.ParentProcessId
    }
    try { foreach ($p in Get-Process -IncludeUserName) { $owners[$p.Id] = $p.UserName } } catch { }
    $rows = @(foreach ($p in Get-Process) {
        $cpu = $null
        try { if ($first.ContainsKey($p.Id)) { $cpu = [Math]::Round([Math]::Max(0, $p.TotalProcessorTime.TotalMilliseconds - $first[$p.Id]) / $span / $cpus * 100, 1) } } catch { }
        $start = $null; try { $start = Unix $p.StartTime } catch { }
        @{ pid = $p.Id; ppid = $parent[$p.Id]; name = $p.ProcessName; user = [string]$owners[$p.Id]; cpu = $cpu;
           memory_mb = [Math]::Round($p.WorkingSet64 / 1MB, 1); started = $start; command = (Str $cmd[$p.Id] 500); session = $p.SessionId }
    })
    $total = $null; try { $total = (Get-CimInstance -ClassName Win32_ComputerSystem).TotalPhysicalMemory } catch { }
    @{ processes = $rows; cpus = $cpus; memory_total = $total }
}
function Processes-Kill {
    $id = Arg 'pid'
    Need ($id -is [int] -or $id -is [long]) 'Invalid process'
    Need ($id -gt 4 -and $id -ne $PID) 'This process cannot be ended'
    $p = Get-Process -Id $id -ErrorAction SilentlyContinue
    Need ($null -ne $p) 'The process has already ended'
    # The name must still match what the list showed, so a reused process id is never ended by mistake.
    Need ($p.ProcessName -eq (Arg 'name')) 'The process changed since the list was loaded; refresh and try again'
    Need (@('csrss', 'wininit', 'smss', 'lsass', 'services', 'winlogon', 'System', 'Idle', 'Registry', 'Memory Compression') -notcontains $p.ProcessName) 'Ending this Windows process would stop the device'
    if ((Arg 'tree') -eq $true) { $null = & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /T /F /PID $id }
    else { Stop-Process -Id $id -Force }
    $ended = $p.WaitForExit(3000)
    @{ ok = $true; ended = $ended }
}

# --------------------------------------------------------------------------------------------------- event logs
$Levels = @{ 1 = 'critical'; 2 = 'error'; 3 = 'warning'; 4 = 'information'; 0 = 'information'; 5 = 'verbose' }
function Events-List {
    $log = [string](Arg 'log'); if (-not $log) { $log = 'System' }
    Need ($log.Length -le 256 -and $log -notmatch '[*?]') 'Invalid log name'
    $f = @{ LogName = $log }
    $level = Arg 'level'
    if ($level -is [int] -and $level -ge 1 -and $level -le 4) { $f.Level = @(1..$level) }
    $hours = Arg 'hours'
    if (($hours -is [int] -or $hours -is [double]) -and $hours -gt 0 -and $hours -le 2160) { $f.StartTime = (Get-Date).AddHours(-$hours) }
    $src = [string](Arg 'source'); if ($src) { Need ($src.Length -le 256 -and $src -notmatch '[*?]') 'Invalid source'; $f.ProviderName = $src }
    $id = Arg 'id'; if ($id -is [int] -and $id -ge 0 -and $id -le 65535) { $f.Id = $id }
    $count = Arg 'count'; if (-not ($count -is [int] -and $count -ge 1 -and $count -le $MaxEvents)) { $count = 200 }
    $text = [string](Arg 'text'); Need ($text.Length -le 200) 'Search text is too long'
    $events = @()
    try {
        $want = if ($text) { [Math]::Min($count * 20, 20000) } else { $count }
        $events = @(Get-WinEvent -FilterHashtable $f -MaxEvents $want -ErrorAction Stop)
    } catch [Exception] {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw [Refused]::new('Could not read the log: ' + (Str $_.Exception.Message 300)) }
    }
    $rows = New-Object Collections.Generic.List[object]
    foreach ($e in $events) {
        $msg = $null; try { $msg = $e.Message } catch { }
        if (-not $msg) { $msg = '(No message text; event data: ' + (($e.Properties | ForEach-Object { [string]$_.Value }) -join ', ') + ')' }
        if ($text -and $msg.IndexOf($text, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and ([string]$e.ProviderName).IndexOf($text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $rows.Add(@{ time = (Unix $e.TimeCreated); level = $(if ($Levels.ContainsKey([int]$e.Level)) { $Levels[[int]$e.Level] } else { [string]$e.Level });
                     source = $e.ProviderName; id = $e.Id; message = (Str $msg 4000); record = $e.RecordId })
        if ($rows.Count -ge $count) { break }
    }
    $logs = @(foreach ($l in @('Application', 'System', 'Security', 'Setup', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-WindowsUpdateClient/Operational', 'Microsoft-Windows-Windows Defender/Operational')) { @{ name = $l; label = $l } })
    @{ events = $rows.ToArray(); logs = $logs }
}

# ------------------------------------------------------------------------------------------------------- registry
$Hives = @{ 'HKLM' = 'LocalMachine'; 'HKEY_LOCAL_MACHINE' = 'LocalMachine'; 'HKU' = 'Users'; 'HKEY_USERS' = 'Users';
            'HKCR' = 'ClassesRoot'; 'HKEY_CLASSES_ROOT' = 'ClassesRoot'; 'HKCC' = 'CurrentConfig'; 'HKEY_CURRENT_CONFIG' = 'CurrentConfig' }
function Reg-Split([string]$p) {
    Need ($p -and $p.Length -le 1024 -and $p.IndexOf([char]0) -lt 0) 'Give a key such as HKLM\SOFTWARE'
    $p = $p.Trim().TrimEnd('\')
    $hive, $rest = $p.Split('\', 2)
    Need ($Hives.ContainsKey($hive.ToUpperInvariant())) 'Use HKLM, HKU, HKCR or HKCC (the device runs this as SYSTEM, so HKCU is HKU\.DEFAULT)'
    $short = @{ 'LocalMachine' = 'HKLM'; 'Users' = 'HKU'; 'ClassesRoot' = 'HKCR'; 'CurrentConfig' = 'HKCC' }[$Hives[$hive.ToUpperInvariant()]]
    # HX SECURITY REVIEW 1.5.0: SYSTEM can read the SAM and LSA secrets (password hashes, service passwords, cached logons).
    $top = ($short + '\' + ([string]$rest).Split('\')[0]).ToUpperInvariant()
    Need ($top -ne 'HKLM\SAM' -and $top -ne 'HKLM\SECURITY') 'The SAM and SECURITY hives hold passwords: they cannot be read or changed from here'
    , @($Hives[$hive.ToUpperInvariant()], [string]$rest, $short)
}
function Reg-Open([string]$p, [bool]$write) {
    $h, $sub, $short = Reg-Split $p
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$h, [Microsoft.Win32.RegistryView]::Registry64)
    if (-not $sub) { return , @($base, $short, '') }
    $k = $base.OpenSubKey($sub, $write)
    Need ($null -ne $k) 'Key not found'
    , @($k, $short, $sub)
}
function Reg-Value($k, [string]$n) {
    $kind = $k.GetValueKind($n)
    $v = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $data = switch ($kind) {
        'Binary' { (($v | Select-Object -First 1024 | ForEach-Object { $_.ToString('x2') }) -join ' ') + $(if ($v.Length -gt 1024) { ' ...' } else { '' }) }
        'MultiString' { @($v) }
        'DWord' { [uint32]([int64]$v -band 0xFFFFFFFF) }
        'QWord' { [string]([uint64]([int64]$v -band 0x7FFFFFFFFFFFFFFF)) }
        default { Str $v 8000 }
    }
    @{ name = $n; kind = [string]$kind; data = $data }
}
function Registry-List {
    $p = [string](Arg 'path')
    if (-not $p) { return @{ path = ''; keys = @('HKLM', 'HKU', 'HKCR', 'HKCC'); values = @() } }
    $k, $short, $sub = Reg-Open $p $false
    try {
        $names = @($k.GetSubKeyNames() | Sort-Object)
        $values = @(foreach ($n in ($k.GetValueNames() | Sort-Object)) { try { Reg-Value $k $n } catch { @{ name = $n; kind = 'Unknown'; data = '' } } })
        @{ path = $(if ($sub) { $short + '\' + $sub } else { $short }); keys = @($names | Select-Object -First $MaxEntries); values = $values; truncated = ($names.Count -gt $MaxEntries) }
    } finally { $k.Dispose() }
}
function Registry-Set {
    $k, $short, $sub = Reg-Open (Arg 'path') $true
    try {
        $n = [string](Arg 'name'); Need ($n.Length -le 16383) 'Invalid value name'
        $kind = [string](Arg 'kind'); $d = Arg 'data'
        $v = switch ($kind) {
            'String' { [string]$d } 'ExpandString' { [string]$d }
            'MultiString' { Need ($d -is [array]) 'Give one line per string'; [string[]]@($d | ForEach-Object { [string]$_ }) }
            'DWord' { $x = [uint32]0; Need ([uint32]::TryParse([string]$d, [ref]$x)) 'Give a number from 0 to 4294967295'; [int32]([int64]$x - $(if ($x -gt 2147483647) { 4294967296 } else { 0 })) }
            'QWord' { $x = [uint64]0; Need ([uint64]::TryParse([string]$d, [ref]$x)) 'Give a whole number from 0'; [int64]([decimal]$x - $(if ($x -gt 9223372036854775807) { [decimal]18446744073709551616 } else { 0 })) }
            'Binary' { $hex = ([string]$d) -replace '[\s,-]', ''; Need ($hex -match '^([0-9A-Fa-f]{2})*$') 'Give hexadecimal bytes such as 01 ff 0a'; [byte[]]@(for ($i = 0; $i -lt $hex.Length; $i += 2) { [Convert]::ToByte($hex.Substring($i, 2), 16) }) }
            default { throw [Refused]::new('Choose String, ExpandString, MultiString, DWord, QWord or Binary') }
        }
        $k.SetValue($n, $v, [Microsoft.Win32.RegistryValueKind]$kind)
        @{ ok = $true; value = (Reg-Value $k $n) }
    } finally { $k.Dispose() }
}
function Registry-DeleteValue {
    $k, $short, $sub = Reg-Open (Arg 'path') $true
    try { $n = [string](Arg 'name'); Need ($null -ne $k.GetValue($n, $null) -or @($k.GetValueNames()) -contains $n) 'Value not found'; $k.DeleteValue($n); @{ ok = $true } } finally { $k.Dispose() }
}
function Registry-CreateKey {
    $k, $short, $sub = Reg-Open (Arg 'path') $true
    try { $n = [string](Arg 'name'); Need ($n -and $n.Length -le 255 -and $n -notmatch '\\') 'Invalid key name'; $c = $k.CreateSubKey($n); $c.Dispose(); @{ ok = $true } } finally { $k.Dispose() }
}
$ProtectedKeys = @('HKLM\SOFTWARE', 'HKLM\SYSTEM', 'HKLM\SYSTEM\CurrentControlSet', 'HKLM\SYSTEM\CurrentControlSet\Services', 'HKLM\SECURITY', 'HKLM\SAM',
                   'HKLM\HARDWARE', 'HKLM\BCD00000000', 'HKLM\SOFTWARE\Microsoft', 'HKLM\SOFTWARE\Microsoft\Windows', 'HKLM\SOFTWARE\Microsoft\Windows NT',
                   'HKLM\SOFTWARE\Policies', 'HKU\.DEFAULT', 'HKCR\CLSID')
function Registry-DeleteKey {
    $h, $sub, $short = Reg-Split (Arg 'path')
    Need ($sub -and $sub.Contains('\')) 'Top-level keys cannot be deleted from here'
    Need (@($ProtectedKeys | ForEach-Object { $_.ToUpperInvariant() }) -notcontains ($short + '\' + $sub).ToUpperInvariant()) 'This system key cannot be deleted from here'
    $parentPath, $leaf = $sub.Substring(0, $sub.LastIndexOf('\')), $sub.Substring($sub.LastIndexOf('\') + 1)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$h, [Microsoft.Win32.RegistryView]::Registry64)
    $p = $base.OpenSubKey($parentPath, $true); Need ($null -ne $p) 'Key not found'
    try { Need ($null -ne $p.OpenSubKey($leaf)) 'Key not found'; $p.DeleteSubKeyTree($leaf); @{ ok = $true } } finally { $p.Dispose() }
}

# ------------------------------------------------------------------------------------------------ scheduled tasks
function Tasks-List {
    $rows = @(foreach ($t in Get-ScheduledTask) {
        $i = $null; try { $i = $t | Get-ScheduledTaskInfo } catch { }
        @{ path = $t.TaskPath; name = $t.TaskName; state = [string]$t.State; author = (Str $t.Author 200); description = (Str $t.Description 500);
           run_as = $t.Principal.UserId; actions = @($t.Actions | ForEach-Object { Str ((@($_.Execute, $_.Arguments) | Where-Object { $_ }) -join ' ') 500 });
           triggers = @($t.Triggers | ForEach-Object { ($_.CimClass.CimClassName -replace '^MSFT_Task|Trigger$', '') + $(if ($_.StartBoundary) { ' ' + $_.StartBoundary } else { '' }) });
           last = $(if ($i) { Unix $i.LastRunTime } else { $null }); next = $(if ($i) { Unix $i.NextRunTime } else { $null }); result = $(if ($i) { $i.LastTaskResult } else { $null }) }
    })
    @{ tasks = $rows }
}
function Task-Get {
    $folder = [string](Arg 'path'); $name = [string](Arg 'name')
    Need ($folder -match '^\\([^*?]{0,400}\\)?$' -and $name -and $name.Length -le 238 -and $name -notmatch '[\\/*?]') 'Invalid task'
    $t = Get-ScheduledTask -TaskPath $folder -TaskName $name -ErrorAction SilentlyContinue
    Need ($null -ne $t -and $t.TaskName -eq $name) 'Task not found'
    $t
}
function Tasks-Action {
    $t = Task-Get
    switch (Arg 'action') {
        'run'     { Start-ScheduledTask -InputObject $t }
        'stop'    { Stop-ScheduledTask -InputObject $t }
        'enable'  { $null = Enable-ScheduledTask -InputObject $t }
        'disable' { $null = Disable-ScheduledTask -InputObject $t }
        'delete'  { Need (-not $t.TaskPath.StartsWith('\Microsoft\')) 'Windows tasks under \Microsoft\ can be disabled, not deleted'; Unregister-ScheduledTask -InputObject $t -Confirm:$false }
        default   { throw [Refused]::new('Unknown task action') }
    }
    @{ ok = $true }
}
function Tasks-Create {
    $name = [string](Arg 'name')
    Need ($name -and $name.Length -le 200 -and $name -notmatch '[\\/:*?"<>|]') 'Give the task a name without \ / : * ? " < > |'
    $exe = [string](Arg 'command'); Need ($exe -and $exe.Length -le 1024) 'Give the program to run'
    $argText = [string](Arg 'arguments'); Need ($argText.Length -le 4096) 'The arguments are too long'
    $folder = '\HX\'
    Need (-not (Get-ScheduledTask -TaskPath $folder -TaskName $name -ErrorAction SilentlyContinue)) 'An HX task with that name exists'
    $action = if ($argText) { New-ScheduledTaskAction -Execute $exe -Argument $argText } else { New-ScheduledTaskAction -Execute $exe }
    $when = [string](Arg 'trigger'); $at = $null
    if ($when -ne 'startup' -and $when -ne 'logon') { $at = [DateTime]::MinValue; Need ([DateTime]::TryParse([string](Arg 'at'), [ref]$at)) 'Give a start date and time' }
    $trigger = switch ($when) {
        'once'    { New-ScheduledTaskTrigger -Once -At $at }
        'daily'   { New-ScheduledTaskTrigger -Daily -At $at }
        'weekly'  { $days = @(Arg 'days'); Need ($days.Count -ge 1 -and -not ($days | Where-Object { @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday') -notcontains $_ })) 'Choose the days of the week'; New-ScheduledTaskTrigger -Weekly -At $at -DaysOfWeek $days }
        'startup' { New-ScheduledTaskTrigger -AtStartup }
        'logon'   { New-ScheduledTaskTrigger -AtLogOn }
        default   { throw [Refused]::new('Choose once, daily, weekly, at startup or at logon') }
    }
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 4) -StartWhenAvailable
    $desc = Str (Arg 'description') 500
    $null = Register-ScheduledTask -TaskPath $folder -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $desc
    @{ ok = $true; path = $folder; name = $name }
}

$Ops = @{
    'files.list' = { Files-List }; 'files.download' = { Files-Download }; 'files.upload' = { Files-Upload }; 'files.mkdir' = { Files-Mkdir };
    'files.rename' = { Files-Rename }; 'files.delete' = { Files-Delete };
    'services.list' = { Services-List }; 'services.start' = { Services-Action }; 'services.stop' = { Services-Action };
    'services.restart' = { Services-Action }; 'services.startup' = { Services-Action };
    'processes.list' = { Processes-List }; 'processes.kill' = { Processes-Kill };
    'events.list' = { Events-List };
    'registry.list' = { Registry-List }; 'registry.set' = { Registry-Set }; 'registry.delete_value' = { Registry-DeleteValue };
    'registry.create_key' = { Registry-CreateKey }; 'registry.delete_key' = { Registry-DeleteKey };
    'tasks.list' = { Tasks-List }; 'tasks.run' = { Tasks-Action }; 'tasks.stop' = { Tasks-Action }; 'tasks.enable' = { Tasks-Action };
    'tasks.disable' = { Tasks-Action }; 'tasks.delete' = { Tasks-Action }; 'tasks.create' = { Tasks-Create }
}
try {
    $A = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($hxA)) | ConvertFrom-Json
    $op = [string]$A.tool + '.' + [string]$A.action
    Need ($Ops.ContainsKey($op)) 'This tool is not available on Windows'
    $answer = & $Ops[$op]
} catch [Refused] {
    $answer = @{ error = $_.Exception.Message }
} catch [UnauthorizedAccessException] {
    $answer = @{ error = 'Access denied: ' + (Str $_.Exception.Message 300) }
} catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    $answer = @{ error = (Str $e.Message 400) }
}
[Console]::Out.Write("`n@@HXTOOL@@" + (ConvertTo-Json -InputObject $answer -Compress -Depth 6) + "`n")
