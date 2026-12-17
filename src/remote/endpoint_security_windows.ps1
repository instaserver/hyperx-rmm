# HX ENDPOINT SECURITY 1.0.0: the Windows side of the device page's "Antivirus & encryption" card. Sent by the Remote
# broker through the agent's signed PowerShell channel and run once as NT AUTHORITY\SYSTEM by device_tools_runner.ps1
# (Windows PowerShell 5.1 or later). The broker puts one line in front of this file: $hxA = '<Base64 JSON>', the
# operation and its arguments, which are only ever used as data. The answer is one line, @@HXTOOL@@ + JSON.
#
# Microsoft Defender through its own cmdlets; BitLocker through its CIM provider (Win32_EncryptableVolume), which works
# without the BitLocker PowerShell module. Recovery passwords leave the device only in the answer to "escrow" and
# "rotate", which the broker stores encrypted and never passes on to the browser.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
$TaskPath = '\HyperX\'

class Refused : Exception { Refused([string]$m) : base($m) {} }
function Need($ok, [string]$message) { if (-not $ok) { throw [Refused]::new($message) } }
function Unix($d) { if ($null -eq $d -or $d -isnot [DateTime] -or $d.Year -lt 1971) { return $null } [Math]::Round(($d.ToUniversalTime() - $Epoch).TotalSeconds) }
function Str($v, [int]$n) { if ($null -eq $v) { return '' } $s = ([string]$v) -replace '[\x00-\x1f\x7f]', ' '; $s = $s.Trim(); if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
function Arg([string]$k) { if ($A.PSObject.Properties.Name -contains $k) { $A.$k } else { $null } }

# ------------------------------------------------------------------------------------------------------- Defender
function Defender {
    try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { return $null }
    $d = @{
        antivirus = [bool]$s.AntivirusEnabled; service = [bool]$s.AMServiceEnabled; realtime = [bool]$s.RealTimeProtectionEnabled
        behavior = [bool]$s.BehaviorMonitorEnabled; ioav = [bool]$s.IoavProtectionEnabled; tamper = [bool]$s.IsTamperProtected
        mode = (Str $s.AMRunningMode 40); product_version = (Str $s.AMProductVersion 40); engine_version = (Str $s.AMEngineVersion 40)
        signature_version = (Str $s.AntivirusSignatureVersion 40); signature_updated = (Unix $s.AntivirusSignatureLastUpdated)
        quick_scan = (Unix $s.QuickScanEndTime); full_scan = (Unix $s.FullScanEndTime); state = [int]$s.ComputerState
        reboot_required = (([int]$s.ComputerState -band 2) -ne 0); full_scan_required = (([int]$s.ComputerState -band 4) -ne 0)
        scanning = [bool](Get-Process -Name MpCmdRun -ErrorAction SilentlyContinue | Where-Object { $_.Id })
    }
    $names = @{}
    try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = @{ name = (Str $t.ThreatName 160); severity = [int]$t.SeverityID; active = [bool]$t.IsActive } } } catch { }
    $rows = New-Object Collections.ArrayList
    try {
        foreach ($x in @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50)) {
            $n = $names[[string]$x.ThreatID]
            [void]$rows.Add(@{ id = [string]$x.ThreatID; name = $(if ($n) { $n.name } else { 'Threat ' + $x.ThreatID }); severity = $(if ($n) { $n.severity } else { 0 })
                active = $(if ($n) { $n.active } else { $false }); detected = (Unix $x.InitialDetectionTime); remediated = (Unix $x.RemediationTime)
                status = [int]$x.ThreatStatusID; action_ok = [bool]$x.ActionSuccess; process = (Str $x.ProcessName 200)
                resources = @(@($x.Resources) | Select-Object -First 3 | ForEach-Object { Str $_ 300 }) })
        }
    } catch { }
    $d.threats = @($rows)
    $d
}
function OtherAntivirus {
    $out = New-Object Collections.ArrayList
    try {
        foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -OperationTimeoutSec 10 -ErrorAction Stop)) {
            $name = Str $p.displayName 80
            if (-not $name -or $name -match 'Windows Defender|Microsoft Defender' -or $out.Count -ge 10) { continue }
            $st = [int]$p.productState
            [void]$out.Add(@{ name = $name; enabled = (($st -band 0x1000) -ne 0); current = (($st -band 0x10) -eq 0); updated = (Str $p.timestamp 60) })
        }
    } catch { }
    @($out)
}
function DefenderActive {
    $d = Defender
    Need ($null -ne $d) 'Microsoft Defender is not available on this device'
    Need ($d.mode -notmatch 'Passive|EDR Block|SxS') ('Microsoft Defender runs in ' + $d.mode + ' mode here: another antivirus is in charge. Use its own console for scans and updates.')
    $d
}
# A scan runs as its own scheduled task (\HyperX\Defender scan), so it keeps running after this session ends and
# shows in Task Scheduler. The task is replaced on every scan.
function Scan([int]$type) {
    $d = DefenderActive
    Need (-not $d.scanning) 'A Microsoft Defender scan is already running on this device'
    $platform = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
    $exe = Get-ChildItem -LiteralPath $platform -Directory -ErrorAction SilentlyContinue | Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending |
        ForEach-Object { Join-Path $_.FullName 'MpCmdRun.exe' } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $exe) { $exe = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe' }
    Need (Test-Path -LiteralPath $exe) 'MpCmdRun.exe was not found'
    $action = New-ScheduledTaskAction -Execute $exe -Argument ('-Scan -ScanType ' + $type)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 12) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null = Register-ScheduledTask -TaskPath $TaskPath -TaskName 'Defender scan' -Action $action -Principal $principal -Settings $settings -Description 'Started from HyperX RMM' -Force
    Start-ScheduledTask -TaskPath $TaskPath -TaskName 'Defender scan'
    @{ ok = $true; started = $(if ($type -eq 2) { 'full' } else { 'quick' }); message = $(if ($type -eq 2) { 'Full scan started. It can take an hour or more; the last scan time updates when it ends.' } else { 'Quick scan started. It usually takes a few minutes.' }) }
}
function Update-Signatures {
    $before = DefenderActive
    Update-MpSignature -ErrorAction Stop
    $after = Defender
    @{ ok = $true; before = $before.signature_version; after = $after.signature_version; updated = $after.signature_updated
       message = $(if ($before.signature_version -eq $after.signature_version) { 'Signatures are already current (' + $after.signature_version + ')' } else { 'Signatures updated to ' + $after.signature_version }) }
}
function Realtime-On {
    $d = DefenderActive
    if ($d.realtime) { return @{ ok = $true; message = 'Real-time protection was already on' } }
    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
    Start-Sleep -Seconds 3
    $after = Defender
    Need $after.realtime 'Real-time protection is still off. A group policy or Intune setting may turn it off; change it there.'
    @{ ok = $true; message = 'Real-time protection is on' }
}
function Remove-Threats {
    $null = DefenderActive
    Remove-MpThreat -ErrorAction Stop
    @{ ok = $true; message = 'Microsoft Defender removed the active threats it could remove. Check the list again in a minute.' }
}

# ------------------------------------------------------------------------------------------------------ BitLocker
$NS = 'root/CIMV2/Security/MicrosoftVolumeEncryption'
$ProtectorTypes = @{ 0 = 'Unknown'; 1 = 'TPM'; 2 = 'External key'; 3 = 'Recovery password'; 4 = 'TPM and PIN'; 5 = 'TPM and startup key'; 6 = 'TPM, PIN and startup key'; 7 = 'Public key'; 8 = 'Password'; 9 = 'TPM and network key'; 10 = 'Active Directory account' }
$Methods = @{ 0 = 'None'; 1 = 'AES 128 with Diffuser'; 2 = 'AES 256 with Diffuser'; 3 = 'AES 128'; 4 = 'AES 256'; 5 = 'Hardware'; 6 = 'XTS-AES 128'; 7 = 'XTS-AES 256' }
function Volumes {
    try { @(Get-CimInstance -Namespace $NS -ClassName Win32_EncryptableVolume -OperationTimeoutSec 20 -ErrorAction Stop | Where-Object { $_.DriveLetter -and ($null -eq $_.VolumeType -or [int]$_.VolumeType -in @(0, 1, 2)) }) }
    catch { $null }
}
function Call($vol, [string]$method, $arguments) {
    $r = if ($arguments) { Invoke-CimMethod -InputObject $vol -MethodName $method -Arguments $arguments -ErrorAction Stop } else { Invoke-CimMethod -InputObject $vol -MethodName $method -ErrorAction Stop }
    Need ([int]$r.ReturnValue -eq 0) ('BitLocker ' + $method + ' failed (0x' + ([uint32]$r.ReturnValue).ToString('X8') + ')')
    $r
}
function Protectors($vol, [int]$type = 0) {
    $r = Call $vol 'GetKeyProtectors' @{ KeyProtectorType = [uint32]$type }
    @($r.VolumeKeyProtectorID | Where-Object { $_ })
}
function VolumeInfo($v) {
    $conv = $null; $pct = $null
    try { $c = Call $v 'GetConversionStatus' $null; $conv = [int]$c.ConversionStatus; $pct = [double]$c.EncryptionPercentage } catch { }
    $method = $null; try { $method = [int](Call $v 'GetEncryptionMethod' $null).EncryptionMethod } catch { }
    $prot = New-Object Collections.ArrayList
    try {
        foreach ($id in (Protectors $v)) {
            $t = $null; try { $t = [int](Call $v 'GetKeyProtectorType' @{ VolumeKeyProtectorID = $id }).KeyProtectorType } catch { }
            [void]$prot.Add(@{ id = [string]$id; type = $(if ($null -ne $t -and $ProtectorTypes.ContainsKey($t)) { $ProtectorTypes[$t] } else { 'Unknown' }); recovery = ($t -eq 3) })
        }
    } catch { }
    @{ mount = (Str $v.DriveLetter 4); os = ([int]$v.VolumeType -eq 0); type = $(switch ([int]$v.VolumeType) { 0 { 'Operating system' } 1 { 'Fixed data' } 2 { 'Removable' } default { 'Volume' } })
       protection = [int]$v.ProtectionStatus; conversion = $conv; percent = $pct
       method = $(if ($null -ne $method -and $Methods.ContainsKey($method)) { $Methods[$method] } else { '' }); protectors = @($prot) }
}
function BitLocker {
    $vols = Volumes
    if ($null -eq $vols) { return @{ available = $false; volumes = @() } }
    @{ available = $true; volumes = @(foreach ($v in $vols) { VolumeInfo $v }) }
}
function Volume([string]$mount) {
    Need ($mount -match '^[A-Za-z]:$') 'Choose a volume such as C:'
    $vols = Volumes
    Need ($null -ne $vols) 'BitLocker is not installed on this device'
    $v = $vols | Where-Object { ([string]$_.DriveLetter).ToUpperInvariant() -eq $mount.ToUpperInvariant() } | Select-Object -First 1
    Need $v ('Volume ' + $mount + ' was not found')
    $v
}
function RecoveryKeys($vol) {
    @(foreach ($id in (Protectors $vol 3)) {
        $pw = (Call $vol 'GetKeyProtectorNumericalPassword' @{ VolumeKeyProtectorID = $id }).NumericalPassword
        @{ volume = (Str $vol.DriveLetter 4); protector = [string]$id; key = [string]$pw }
    })
}
function Escrow {
    $vols = Volumes
    Need ($null -ne $vols) 'BitLocker is not installed on this device'
    $keys = New-Object Collections.ArrayList
    $unprotected = New-Object Collections.ArrayList
    foreach ($v in $vols) {
        $k = @(RecoveryKeys $v)
        foreach ($x in $k) { [void]$keys.Add($x) }
        if (-not $k.Count -and [int]$v.ProtectionStatus -ne 0) { [void]$unprotected.Add((Str $v.DriveLetter 4)) }
    }
    @{ keys = @($keys); without_recovery_password = @($unprotected) }
}
# Rotation, step 1: add a new recovery password and answer with every recovery password of the volume. The broker
# stores the new one, and only then asks for step 2, which removes the old ones (never the last one).
function Add-RecoveryPassword {
    $v = Volume ([string](Arg 'volume'))
    Need ([int]$v.ProtectionStatus -ne 0 -or (Protectors $v).Count) 'BitLocker is not turned on for this volume'
    $r = Call $v 'ProtectKeyWithNumericalPassword' $null
    @{ added = [string]$r.VolumeKeyProtectorID; keys = @(RecoveryKeys $v) }
}
function Remove-RecoveryPasswords {
    $v = Volume ([string](Arg 'volume'))
    $keep = [string](Arg 'keep')
    $ids = @(Arg 'protectors')
    $current = @(Protectors $v 3)
    Need ($current -contains $keep) 'The new recovery password is no longer on the device; nothing was removed'
    $removed = @()
    foreach ($id in $ids) {
        if ($id -eq $keep -or $current -notcontains $id) { continue }
        $null = Call $v 'DeleteKeyProtector' @{ VolumeKeyProtectorID = [string]$id }
        $removed += [string]$id
    }
    @{ ok = $true; removed = $removed; keys = @(RecoveryKeys $v) }
}

$Ops = @{
    'status'            = { @{ defender = (Defender); others = (OtherAntivirus); bitlocker = (BitLocker); platform = 'windows' } }
    'scan_quick'        = { Scan 1 }
    'scan_full'         = { Scan 2 }
    'update_signatures' = { Update-Signatures }
    'realtime_on'       = { Realtime-On }
    'remove_threats'    = { Remove-Threats }
    'escrow'            = { Escrow }
    'rotate_add'        = { Add-RecoveryPassword }
    'rotate_remove'     = { Remove-RecoveryPasswords }
}
try {
    $A = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($hxA)) | ConvertFrom-Json
    $op = [string]$A.action
    Need ($A.tool -eq 'security' -and $Ops.ContainsKey($op)) 'This action is not available on Windows'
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
