# HX LOCAL ADMIN PASSWORDS 1.0.0: the Windows side of local admin password rotation. Sent by the Remote broker through
# the agent's signed PowerShell channel and run once as NT AUTHORITY\SYSTEM by device_tools_runner.ps1 (Windows
# PowerShell 5.1 or later). The broker puts one line in front of this file: $hxA = '<Base64 JSON>', the operation and
# its arguments, which are only ever used as data. The answer is one line, @@HXTOOL@@ + JSON.
#
# Local accounts through ADSI (WinNT provider), which works on every Windows edition without extra modules. The
# built-in Administrator is found by its SID (it ends in -500), so a renamed one is found too. The new password comes
# from the server, which stored it before sending it; it is never written to the answer, a file or a log.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
$DONT_EXPIRE = 0x10000
$DISABLED = 0x2

class Refused : Exception { Refused([string]$m) : base($m) {} }
function Need($ok, [string]$message) { if (-not $ok) { throw [Refused]::new($message) } }
function Str($v, [int]$n) { if ($null -eq $v) { return '' } $s = ([string]$v) -replace '[\x00-\x1f\x7f]', ' '; $s = $s.Trim(); if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
function Arg([string]$k) { if ($A.PSObject.Properties.Name -contains $k) { $A.$k } else { $null } }
function Prop($o, [string]$k) { try { $v = $o.Properties[$k].Value; if ($v -is [array]) { $v[0] } else { $v } } catch { $null } }

function DomainController {
    try { return ([int](Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 20).DomainRole -ge 4) } catch { return $false }
}
function Computer { [ADSI]('WinNT://' + $env:COMPUTERNAME + ',computer') }
function SidOf($u) { try { (New-Object Security.Principal.SecurityIdentifier((Prop $u 'objectSid'), 0)).Value } catch { '' } }
function AdminGroup {
    # The local Administrators group has a different name in other languages: find it by its SID.
    $name = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value
    [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $name.Split('\')[-1] + ',group')
}
function IsAdmin($u) {
    try {
        $sid = SidOf $u
        foreach ($m in @((AdminGroup).psbase.Invoke('Members'))) {
            $b = (New-Object Security.Principal.SecurityIdentifier([byte[]]$m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null), 0)).Value
            if ($b -eq $sid) { return $true }
        }
    } catch { }
    $false
}
function FindAccount([string]$name) {
    $c = Computer
    foreach ($u in $c.Children) {
        if ($u.SchemaClassName -ne 'User') { continue }
        if ($name -eq '') { if ((SidOf $u) -match '^S-1-5-21-.+-500$') { return $u } }
        elseif ([string]$u.Name -ieq $name) { return $u }
    }
    $null
}
function Describe($u, [string]$name) {
    if ($null -eq $u) { return @{ exists = $false; name = $name; builtin = ($name -eq '') } }
    $flags = [int](Prop $u 'UserFlags'); $age = Prop $u 'PasswordAge'
    @{ exists = $true; name = (Str $u.Name 64); sid = (SidOf $u); builtin = ((SidOf $u) -match '-500$'); enabled = (($flags -band $DISABLED) -eq 0)
       never_expires = (($flags -band $DONT_EXPIRE) -ne 0); administrator = (IsAdmin $u)
       last_set = $(if ($null -ne $age) { [Math]::Round(([DateTime]::UtcNow - $Epoch).TotalSeconds - [double]$age) } else { $null }) }
}

function Status {
    $name = [string](Arg 'account')
    @{ platform = 'windows'; domain_controller = (DomainController); account = (Describe (FindAccount $name) $name) }
}

function SetPassword {
    $name = [string](Arg 'account'); $pw = [string](Arg 'password'); $create = (Arg 'create') -eq $true
    Need ($pw.Length -ge 14 -and $pw.Length -le 64) 'Invalid password'
    if (DomainController) { return @{ set = $false; skip = $true; reason = 'This device is a domain controller: it has no local accounts. Its passwords are managed in Active Directory.' } }
    $u = FindAccount $name
    $made = $false
    if ($null -eq $u) {
        Need ($name -ne '') 'The built-in Administrator account was not found on this device'
        Need $create ('There is no local account named ' + $name + ' on this device. Create it, or turn on "Create the account when it is missing".')
        $u = (Computer).Create('User', $name)
        $u.SetPassword($pw)
        $u.SetInfo()
        $script:Changed = $true
        $u.Put('Description', 'Local administrator managed by HyperX RMM')
        $u.Put('UserFlags', ([int](Prop $u 'UserFlags')) -bor $DONT_EXPIRE)
        $u.SetInfo()
        (AdminGroup).Add($u.Path)
        $made = $true
    } else {
        if ($create -and $name -ne '' -and -not (IsAdmin $u)) { (AdminGroup).Add($u.Path) }
        $u.SetPassword($pw)
        $script:Changed = $true
    }
    $u.RefreshCache()
    $age = Prop $u 'PasswordAge'
    if ($null -ne $age -and [double]$age -ge 600) { return @{ set = $null; reason = 'Windows accepted the new password but still shows the old password age' } }
    $d = Describe $u $name
    @{ set = $true; created = $made; account = $d.name; enabled = $d.enabled; administrator = $d.administrator }
}

$Ops = @{ 'status' = { Status }; 'set' = { SetPassword } }
$op = ''; $Changed = $false
try {
    $A = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($hxA)) | ConvertFrom-Json
    $op = [string]$A.action
    Need ($A.tool -eq 'laps' -and $Ops.ContainsKey($op)) 'This action is not available on Windows'
    $answer = & $Ops[$op]
} catch {
    $e = $_.Exception; while ($e.InnerException -and $e -isnot [Refused]) { $e = $e.InnerException }
    $why = $(if ($e -is [UnauthorizedAccessException]) { 'Access denied: ' + (Str $e.Message 300) } else { Str $e.Message 400 })
    # A failed change says so as an answer, not as an error: the server then knows the old password is still in use.
    # SetPassword either changes the password or throws. Once Windows took the new password, a later problem (group membership, reading it back) does not undo that.
    if ($op -ne 'set') { $answer = @{ error = $why } }
    elseif ($Changed) { $answer = @{ set = $true; account = $name; warning = $why } }
    else { $answer = @{ set = $false; reason = $why } }
}
$hxA = $null; $A = $null
[Console]::Out.Write("`n@@HXTOOL@@" + (ConvertTo-Json -InputObject $answer -Compress -Depth 6) + "`n")
