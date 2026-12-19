param([ValidateSet('heartbeat','patch','command','shell','desktop','desktopcapture','patchinstall','software','av','avscan','avrelease')][string]$Mode='heartbeat',[string]$ShellToken='',[string]$Pipe='',[string]$Run='')
$ErrorActionPreference='Stop'
# HX RMM 2.0 moved the agent from C:\ProgramData\HyperXAgent to C:\ProgramData\HXAgent, its scheduled tasks from
# "HyperX Agent ..." to "HX Agent ..." and its Help app to HXHelp. The agent works from the folder it runs in. The first
# heartbeat of this version that runs from the old folder copies it to the new one and moves the tasks over
# (Move-HxLegacyAgent); a heartbeat from the new folder then removes what is left (Remove-HxLegacyAgent).
$hxOldBase=Join-Path $env:ProgramData 'HyperXAgent';$hxNewBase=Join-Path $env:ProgramData 'HXAgent'
$base=$hxNewBase
if($PSCommandPath -and (Split-Path -Parent $PSCommandPath) -ieq $hxOldBase){$base=$hxOldBase}
elseif(-not(Test-Path -LiteralPath $hxNewBase) -and (Test-Path -LiteralPath $hxOldBase)){$base=$hxOldBase}
$hxTaskMoves=[ordered]@{'HyperX Agent Patch'='HX Agent Patch';'HyperX Agent Update'='HX Agent Update';'HyperX Agent Heartbeat'='HX Agent Heartbeat'}
$hxMsiUninstall='__HX_MSI_UNINSTALL_B64__'
function Copy-HxAgentFolder([string]$from,[string]$to){
    # Files and folders only, never a link (a file backup's shadow-copy link, for one).
    foreach($i in @(Get-ChildItem -LiteralPath $from -Force)){
        if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}
        $dest=Join-Path $to $i.Name
        if($i.PSIsContainer){[void][IO.Directory]::CreateDirectory($dest);Copy-HxAgentFolder $i.FullName $dest}else{[IO.File]::Copy($i.FullName,$dest,$true)}
    }
}
function Remove-HxTree([string]$path){
    # Deletes a link itself, never what it points to (Remove-Item -Recurse in Windows PowerShell can follow one).
    if(-not(Test-Path -LiteralPath $path)){return}
    $item=Get-Item -LiteralPath $path -Force
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){if($item.PSIsContainer){[IO.Directory]::Delete($path)}else{[IO.File]::Delete($path)};return}
    if($item.PSIsContainer){
        foreach($c in @(Get-ChildItem -LiteralPath $path -Force)){try{Remove-HxTree $c.FullName}catch{}}
        [IO.Directory]::Delete($path)
    }else{$item.Attributes='Normal';[IO.File]::Delete($path)}
}
function Stop-HxOldTask([string]$name,[bool]$remove){
    if(-not(Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue)){return}
    try{Stop-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop}catch{}
    if($remove){Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false -ErrorAction Stop}
}
function Move-HxLegacyAgent{
    if(-not(Get-ScheduledTask -TaskName 'HX Agent Heartbeat' -TaskPath '\' -ErrorAction SilentlyContinue)){
        foreach($t in 'HyperX Agent Patch','HyperX Agent Update'){$x=Get-ScheduledTask -TaskName $t -TaskPath '\' -ErrorAction SilentlyContinue;if($x -and $x.State -eq 'Running'){return $false}}   # never during a scan or an update
        # The command channel and the Anti-Virus engine write in the folder: stop them for the copy. If the move fails,
        # this agent starts them again on its next heartbeat.
        Stop-HxOldTask 'HyperX Agent Command' $false;Stop-HxOldTask 'HyperX Anti-Virus' $false
        $stage=$hxNewBase+'.moving'
        Remove-HxTree $stage;Remove-HxTree $hxNewBase   # an earlier attempt that never got its tasks
        [void][IO.Directory]::CreateDirectory($stage)
        try{
            Set-Acl -LiteralPath $stage -AclObject (Get-Acl -LiteralPath $hxOldBase)
            Copy-HxAgentFolder $hxOldBase $stage
            foreach($f in 'run.ps1','update.ps1'){$p=Join-Path $stage $f;if(Test-Path -LiteralPath $p){[IO.File]::WriteAllText($p,[IO.File]::ReadAllText($p).Replace("'HyperXAgent'","'HXAgent'"),(New-Object Text.UTF8Encoding($false)))}}
            [IO.Directory]::Move($stage,$hxNewBase)
        }catch{try{Remove-HxTree $stage}catch{};throw}
        try{
            foreach($old in $hxTaskMoves.Keys){
                $t=Get-ScheduledTask -TaskName $old -TaskPath '\' -ErrorAction SilentlyContinue;if(-not $t){continue}
                $actions=@(foreach($a in $t.Actions){New-ScheduledTaskAction -Execute $a.Execute -Argument ([string]$a.Arguments).Replace('\HyperXAgent\','\HXAgent\')})
                Register-ScheduledTask -TaskName $hxTaskMoves[$old] -TaskPath '\' -Action $actions -Trigger $t.Triggers -Settings $t.Settings -Principal $t.Principal -Force -ErrorAction Stop|Out-Null
            }
        }catch{
            foreach($n in $hxTaskMoves.Values){Unregister-ScheduledTask -TaskName $n -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue}
            try{Remove-HxTree $hxNewBase}catch{};throw
        }
    }
    # The new folder and tasks are in place: the old ones go. The agent sets up its command channel, Anti-Virus and Help
    # tasks again under their new names.
    foreach($old in 'HyperX Agent Command','HyperX Anti-Virus','HyperX Agent Patch','HyperX Agent Update'){Stop-HxOldTask $old $true}
    # An agent installed from the HyperX RMM 1.x MSI: give that MSI the uninstaller that knows the new names.
    $remover=Join-Path $env:ProgramFiles 'HyperX RMM\Agent Setup\Uninstall-HyperXAgent.ps1'
    if(-not $hxMsiUninstall.StartsWith('__') -and (Test-Path -LiteralPath $remover)){try{[IO.File]::WriteAllBytes($remover,[Convert]::FromBase64String($hxMsiUninstall))}catch{}}
    try{Start-ScheduledTask -TaskName 'HX Agent Heartbeat' -TaskPath '\'}catch{}
    # This run's own task stays: stopping it would end this script before it could unregister it. The new heartbeat
    # removes it (Remove-HxLegacyAgent).
    return $true
}
if($Mode -eq 'heartbeat' -and $base -eq $hxOldBase -and $PSCommandPath -eq (Join-Path $hxOldBase 'agent.ps1')){
    # Ends this run when the move worked: the new heartbeat task takes over from the new folder.
    try{if(Move-HxLegacyAgent){Write-Output 'Agent moved to C:\ProgramData\HXAgent';exit 0}}catch{Write-Warning ('Agent folder not moved: '+$_.Exception.GetType().Name+': '+$_.Exception.Message)}
}
$hostName=$env:COMPUTERNAME.ToUpperInvariant()
$ssh=Join-Path $env:WINDIR 'System32\OpenSSH\ssh.exe'
$keygen=Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'
$key=Join-Path $base 'id_ed25519'
$boot=Join-Path $base 'bootstrap'
$OutputEncoding=New-Object System.Text.UTF8Encoding($false)
# HX ENDPOINTS 1.0: the server sends, over the authenticated command channel, the ordered addresses this agent may
# use: its site relay, the primary, then fallback servers (a warm standby). Every one must present this server's
# pinned host key (HostKeyAlias), so only a relay or a standby restored from the self-backup can answer.
function Test-HxEndpoint($h,$p){return ($h -is [string] -and $h -cmatch '^[a-z0-9][a-z0-9.:-]{0,252}$' -and ($p -is [int] -or $p -is [long]) -and $p -ge 1 -and $p -le 65535)}
function Get-HxEndpoints {
    $list=New-Object System.Collections.Generic.List[object]
    try{$d=[IO.File]::ReadAllText((Join-Path $base 'servers.json'))|ConvertFrom-Json
        foreach($e in @($d.servers)){if(-not (Test-HxEndpoint $e.host $e.port)){$list.Clear();break};if($list.Count -lt 6){$list.Add([pscustomobject]@{h=[string]$e.host;p=[int]$e.port})}}}catch{$list.Clear()}
    if($list.Count -eq 0){$list.Add([pscustomobject]@{h='__HX_SERVER__';p=22})}
    $preferred=$list[0]
    # Stay on the address that answered last for ten minutes, then try the preferred one again.
    try{$st=[IO.File]::ReadAllText((Join-Path $base 'servers-state.json'))|ConvertFrom-Json;$age=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[double]$st.at
        if($age -ge 0 -and $age -lt 600){for($i=1;$i -lt $list.Count;$i++){if($list[$i].h -ceq $st.host -and $list[$i].p -eq [int]$st.port){$x=$list[$i];$list.RemoveAt($i);$list.Insert(0,$x);break}}}}catch{}
    return @{list=$list;preferred=$preferred}
}
function Set-HxEndpointUsed($e,$preferred){
    $path=Join-Path $base 'servers-state.json'
    try{if($e.h -ceq $preferred.h -and $e.p -eq $preferred.p){if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}}else{Write-HxCommandJson $path @{host=$e.h;port=$e.p;at=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}}}catch{}
}
function Get-HxSshTarget($e){return [string[]]@('-o','HostKeyAlias=__HX_SERVER__','-p',[string]$e.p,('hxsentinel@'+$e.h))}
function Invoke-HxSsh([string]$json,$identity,[int]$connect,[int]$alive){
    # ssh exits 255 when it cannot connect or log in: try the next address. Any other failure is the server's answer.
    $ep=Get-HxEndpoints;$n=0
    foreach($e in $ep.list){
        if($n -ge 4){break};$n++
        $target=Get-HxSshTarget $e
        $out=($json | & $ssh -F "$base\ssh_config" -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$base\known_hosts" -o "GlobalKnownHostsFile=$base\empty_hosts" -o "ConnectTimeout=$connect" -o "ServerAliveInterval=$alive" -o ServerAliveCountMax=2 -o ClearAllForwardings=yes -i $identity $target | Out-String)
        $code=$LASTEXITCODE
        if($code -eq 255){continue}
        Set-HxEndpointUsed $e $ep.preferred
        if($code -ne 0){throw 'HX Agent SSH request failed'}
        return $out
    }
    throw 'HX Agent could not reach any server address'
}
function Send-Report($identity,$data) {
    [void](Invoke-HxSsh ($data | ConvertTo-Json -Depth 8 -Compress) $identity 10 10)
}
function Protect-Key($file) {
    & icacls.exe $file /inheritance:r /grant:r '*S-1-5-18:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Private key ACL failed' }
    & icacls.exe $file /setowner '*S-1-5-18' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Private key ownership failed' }
}
# Advanced telemetry v1. Native CIM providers only; missing sensors remain unknown.
function Get-HxAdvanced {
    $a=@{interfaces=@();disk_io=@();processes=@();sensors=@();gpus=@()}
    try {
        foreach($n in @(Get-CimInstance Win32_PerfFormattedData_Tcpip_NetworkInterface -OperationTimeoutSec 4 | Select-Object -First 64)) {
            $a.interfaces+=@{name=([string]$n.Name).Substring(0,[Math]::Min(120,([string]$n.Name).Length));rx_mbps=[double]$n.BytesReceivedPersec*8/1e6;tx_mbps=[double]$n.BytesSentPersec*8/1e6}
        }
    }catch{}
    try {
        $raw0=@{}; foreach($d in @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -OperationTimeoutSec 4)){$raw0[$d.Name]=$d}
        Start-Sleep -Milliseconds 1000
        foreach($d in @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -OperationTimeoutSec 4 | Where-Object {$_.Name -ne '_Total'} | Select-Object -First 64)){
            $b=$raw0[$d.Name];if(!$b -or !$d.Frequency_PerfTime){continue}
            $dt=([double]$d.Timestamp_PerfTime-[double]$b.Timestamp_PerfTime)/[double]$d.Frequency_PerfTime;if($dt -le 0 -or $dt -gt 30){continue}
            $read=[double]$d.DiskReadsPersec-[double]$b.DiskReadsPersec;$write=[double]$d.DiskWritesPersec-[double]$b.DiskWritesPersec
            $rb=[double]$d.DiskReadBytesPersec-[double]$b.DiskReadBytesPersec;$wb=[double]$d.DiskWriteBytesPersec-[double]$b.DiskWriteBytesPersec
            if([Math]::Min([Math]::Min($read,$write),[Math]::Min($rb,$wb)) -lt 0){continue}
            $rbase=[double]$d.AvgDisksecPerRead_Base-[double]$b.AvgDisksecPerRead_Base;$wbase=[double]$d.AvgDisksecPerWrite_Base-[double]$b.AvgDisksecPerWrite_Base
            $rt=[double]$d.AvgDisksecPerRead-[double]$b.AvgDisksecPerRead;$wt=[double]$d.AvgDisksecPerWrite-[double]$b.AvgDisksecPerWrite
            $a.disk_io+=@{name=[string]$d.Name;read_mbps=$rb/$dt/1e6;write_mbps=$wb/$dt/1e6;read_iops=$read/$dt;write_iops=$write/$dt;read_ms=$(if($rbase -gt 0 -and $rt -ge 0){1000*$rt/$d.Frequency_PerfTime/$rbase}else{$null});write_ms=$(if($wbase -gt 0 -and $wt -ge 0){1000*$wt/$d.Frequency_PerfTime/$wbase}else{$null})}
        }
    }catch{}
    try {
        $rows=@(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -OperationTimeoutSec 5 | Where-Object {$_.IDProcess -gt 0 -and $_.Name -ne '_Total'})
        $top=@((@($rows | Sort-Object PercentProcessorTime -Descending | Select-Object -First 15)+@($rows | Sort-Object WorkingSet -Descending | Select-Object -First 15)) | Sort-Object IDProcess -Unique)
        foreach($p in $top){$a.processes+=@{name=[string]$p.Name;pid=[long]$p.IDProcess;cpu_pct=[Math]::Min(100,[double]$p.PercentProcessorTime/[Math]::Max(1,[Environment]::ProcessorCount));rss_mb=[double]$p.WorkingSet/1048576}}
    }catch{}
    try {
        foreach($s in @(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -OperationTimeoutSec 3 | Select-Object -First 16)){
            $v=[double]$s.CurrentTemperature/10-273.15;if($v -ge -100 -and $v -le 250){$a.sensors+=@{name=('ACPI zone '+$s.InstanceName);temp_c=$v}}
        }
    }catch{}
    try {
        foreach($g in @(Get-CimInstance Win32_VideoController -OperationTimeoutSec 3 | Select-Object -First 16)){$a.gpus+=@{name=[string]$g.Name;util_pct=$null;vram_mb=$null;temp_c=$null}}
    }catch{}
    try {
        # WDDM engine utilization by adapter LUID; busiest engine, not sum across engines.
        $eng=@(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -OperationTimeoutSec 4)
        $groups=$eng | Where-Object {$_.Name -match 'luid_0x[0-9a-f]+_0x[0-9a-f]+_phys_\d+_eng_\d+'} | Group-Object -Property { if($_.Name -match '(luid_0x[0-9a-f]+_0x[0-9a-f]+_phys_\d+_eng_\d+)'){$Matches[1]} }
        $adapters=@{};foreach($g in $groups){if($g.Name -match '^(.*)_eng_\d+$'){$id=$Matches[1];$v=[Math]::Min(100,[double](($g.Group|Measure-Object UtilizationPercentage -Sum).Sum));if(!$adapters.ContainsKey($id) -or $adapters[$id] -lt $v){$adapters[$id]=$v}}}
        $mem=@{};try {foreach($m in @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory -OperationTimeoutSec 3)){if($m.Name -match '(luid_0x[0-9a-f]+_0x[0-9a-f]+_phys_\d+)'){$mem[$Matches[1]]=[double]$m.DedicatedUsage/1048576}}}catch{}
        foreach($id in @($adapters.Keys | Select-Object -First 16)){$a.gpus+=@{name=('WDDM '+$id);util_pct=$adapters[$id];vram_mb=$mem[$id];temp_c=$null}}
    }catch{}
    # Bound strings to protocol limits; no command lines, paths, usernames or environment variables.
    foreach($keyName in @('interfaces','disk_io','processes','sensors','gpus')){foreach($row in $a[$keyName]){$name=([string]$row.name) -replace '[\x00-\x1f\x7f]','?';if(!$name){$name='Unknown'};$row.name=$name.Substring(0,[Math]::Min(120,$name.Length))}}
    return $a
}

# HX POSTURE 1.0: read-only security posture (Microsoft Defender, firewall profiles, BitLocker, Secure Boot and the
# local Administrators group). Sent from the heartbeat at most once an hour and after an agent update. Nothing here
# changes the device: every call below only reads state.
function ConvertTo-HxPostureText($v,[int]$max){$t=([string]$v) -replace '[\x00-\x1f\x7f]',' ';$t=$t.Trim();if($t.Length -gt $max){$t=$t.Substring(0,$max)};return $t}
function Get-HxPostureDefender {
    $d=@{present=$false;others=@()}
    try{
        $s=Get-MpComputerStatus -ErrorAction Stop
        $d.present=$true;$d.antivirus=[bool]$s.AntivirusEnabled;$d.realtime=[bool]$s.RealTimeProtectionEnabled;$d.tamper=[bool]$s.IsTamperProtected
        $d.mode=ConvertTo-HxPostureText $s.AMRunningMode 40;$d.signature_version=ConvertTo-HxPostureText $s.AntivirusSignatureVersion 40
        if($s.AntivirusSignatureLastUpdated){$d.signature_age_hours=[int][Math]::Min(876000,[Math]::Max(0,((Get-Date)-[datetime]$s.AntivirusSignatureLastUpdated).TotalHours))}
        elseif($null -ne $s.AntivirusSignatureAge -and [int]$s.AntivirusSignatureAge -lt 36500){$d.signature_age_hours=[int]$s.AntivirusSignatureAge*24}
    }catch{}
    # Other antivirus products registered with Windows Security Center (desktop editions only; servers have none).
    $others=New-Object System.Collections.ArrayList
    try{
        foreach($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -OperationTimeoutSec 10 -ErrorAction Stop)){
            $name=ConvertTo-HxPostureText $p.displayName 80
            if(-not $name -or $name -match 'Windows Defender|Microsoft Defender' -or $others.Count -ge 10){continue}
            $st=[int]$p.productState
            [void]$others.Add(@{name=$name;enabled=(($st -band 0x1000) -ne 0);current=(($st -band 0x10) -eq 0)})
        }
    }catch{}
    $d.others=@($others)
    return $d
}
function Get-HxPostureFirewall {
    $f=@{profiles=@{};active=@()}
    foreach($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)){
        $name=[string]$p.Name
        if($name -in @('Domain','Private','Public')){$f.profiles[$name]=@{enabled=([string]$p.Enabled -eq 'True');inbound=(ConvertTo-HxPostureText $p.DefaultInboundAction 20)}}
    }
    $active=@()
    try{foreach($c in @(Get-NetConnectionProfile -ErrorAction Stop)){$n=switch([string]$c.NetworkCategory){'DomainAuthenticated'{'Domain'}'Private'{'Private'}'Public'{'Public'}default{''}};if($n -and $n -notin $active){$active+=$n}}}catch{}
    $f.active=@($active)
    return $f
}
function Get-HxPostureBitLocker {
    # BitLocker through its CIM provider, which works without the BitLocker PowerShell module. Without the BitLocker
    # feature (common on Windows Server) the namespace is missing and the check reports that.
    try{$vols=@(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -OperationTimeoutSec 15 -ErrorAction Stop)}catch{return @{available=$false;volumes=@()}}
    $out=New-Object System.Collections.ArrayList
    foreach($x in $vols){
        if(($null -ne $x.VolumeType -and [int]$x.VolumeType -notin @(0,1)) -or -not $x.DriveLetter){continue}
        $conv=$null;try{$conv=[int](Invoke-CimMethod -InputObject $x -MethodName GetConversionStatus -ErrorAction Stop).ConversionStatus}catch{}
        [void]$out.Add(@{mount=(ConvertTo-HxPostureText $x.DriveLetter 4);os=($x.VolumeType -eq 0 -or $x.DriveLetter -eq $env:SystemDrive);protection=[int]$x.ProtectionStatus;conversion=$conv})
        if($out.Count -ge 26){break}
    }
    return @{available=$true;volumes=@($out)}
}
function Get-HxPostureSecureBoot {
    try{if(Confirm-SecureBootUEFI -ErrorAction Stop){return 'on'};return 'off'}
    catch [System.PlatformNotSupportedException]{return 'bios'}
    catch{if($_.Exception.Message -match 'not supported'){return 'bios'};return 'unknown'}
}
function Get-HxPostureAdmins {
    $out=New-Object System.Collections.ArrayList;$dc=$false
    try{$dc=[int](Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10).DomainRole -ge 4}catch{}
    try{
        foreach($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)){
            if($out.Count -ge 100){break}
            [void]$out.Add(@{name=(ConvertTo-HxPostureText $m.Name 120);type=(ConvertTo-HxPostureText $m.ObjectClass 20);source=(ConvertTo-HxPostureText $m.PrincipalSource 20);sid=(ConvertTo-HxPostureText $m.SID.Value 100)})
        }
    }catch{
        # Get-LocalGroupMember stops at a member it cannot resolve (an orphaned SID) and is missing on domain
        # controllers. ADSI lists the same group anyway.
        $out.Clear()
        $group=(New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        foreach($m in @(([ADSI]('WinNT://./'+$group+',group')).psbase.Invoke('Members'))){
            if($out.Count -ge 100){break}
            $t=$m.GetType();$path=[string]$t.InvokeMember('ADsPath','GetProperty',$null,$m,$null);$class=[string]$t.InvokeMember('Class','GetProperty',$null,$m,$null)
            $sid='';try{$sid=(New-Object System.Security.Principal.SecurityIdentifier(([byte[]]$t.InvokeMember('objectSid','GetProperty',$null,$m,$null)),0)).Value}catch{}
            $parts=@(($path -replace '^WinNT://','').Split('/'));$name=($parts | Select-Object -Last 2) -join '\'
            $source=if($sid -like 'S-1-12-1-*'){'AzureAD'}elseif($parts.Count -ge 3){'Local'}else{'ActiveDirectory'}
            [void]$out.Add(@{name=(ConvertTo-HxPostureText $name 120);type=(ConvertTo-HxPostureText $class 20);source=$source;sid=(ConvertTo-HxPostureText $sid 100)})
        }
    }
    return @{members=@($out);domain_controller=$dc}
}
function Get-HxPosture([string]$version) {
    $p=@{mode='posture';version=$version;defender=$null;firewall=$null;bitlocker=$null;secure_boot='unknown';admins=$null}
    try{$p.defender=Get-HxPostureDefender}catch{}
    try{$p.firewall=Get-HxPostureFirewall}catch{}
    try{$p.bitlocker=Get-HxPostureBitLocker}catch{}
    try{$p.secure_boot=Get-HxPostureSecureBoot}catch{}
    try{$p.admins=Get-HxPostureAdmins}catch{}
    return $p
}
function Send-HxPosture([string]$version) {
    $stamp=Join-Path $base 'posture.sent';$now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    try{$s=([IO.File]::ReadAllText($stamp)).Split(' ');$age=$now-[double]$s[1];if($s[0] -ceq $version -and $age -ge 0 -and $age -lt 3600){return}}catch{}
    $p=Get-HxPosture $version;$p.host=$hostName;$p.kind='windows';$p.sampled=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Send-Report $key $p
    [IO.File]::WriteAllText($stamp,$version+' '+[string]$p.sampled)
}
# HX CONFIG CHECKS 1.0: read-only configuration facts for the server's detection templates and baseline checks.
# A fixed list of registry values, services, listening ports and settings; nothing is changed and no text from the
# server is run. Sent from the heartbeat at most once an hour and after an agent update.
$HxFactRegistry=@(
 @('lsa.RunAsPPL','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RunAsPPL'),
 @('lsa.LmCompatibilityLevel','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','LmCompatibilityLevel'),
 @('lsa.NoLMHash','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','NoLMHash'),
 @('lsa.RestrictAnonymous','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymous'),
 @('lsa.RestrictAnonymousSAM','HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymousSAM'),
 @('wdigest.UseLogonCredential','HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest','UseLogonCredential'),
 @('uac.EnableLUA','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableLUA'),
 @('uac.ConsentPromptBehaviorAdmin','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','ConsentPromptBehaviorAdmin'),
 @('autorun.NoDriveTypeAutoRun','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','NoDriveTypeAutoRun'),
 @('dns.EnableMulticast','HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient','EnableMulticast'),
 @('winrm.AllowUnencryptedTraffic','HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service','AllowUnencryptedTraffic'),
 @('winrm.AllowBasic','HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service','AllowBasic'),
 @('ps.EnableScriptBlockLogging','HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging','EnableScriptBlockLogging'),
 @('rdp.fDenyTSConnections','HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server','fDenyTSConnections'),
 @('rdp.UserAuthentication','HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp','UserAuthentication'),
 @('rdp.MinEncryptionLevel','HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp','MinEncryptionLevel'),
 @('smb.server.SMB1','HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','SMB1'),
 @('smb.server.DisableCompression','HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','DisableCompression'),
 @('smb.server.RequireSecuritySignature','HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RequireSecuritySignature'),
 @('smb.client.RequireSecuritySignature','HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','RequireSecuritySignature'),
 @('smb.client.mrxsmb10.Start','HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10','Start'),
 @('print.RestrictDriverInstallationToAdministrators','HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint','RestrictDriverInstallationToAdministrators'),
 @('print.RegisterSpoolerRemoteRpcEndPoint','HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers','RegisterSpoolerRemoteRpcEndPoint'),
 @('schannel.TLS10.Server.Enabled','HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server','Enabled'),
 @('schannel.TLS11.Server.Enabled','HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server','Enabled'),
 @('schannel.SSL30.Server.Enabled','HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server','Enabled'),
 @('tcpip6.DisabledComponents','HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters','DisabledComponents'),
 @('defender.DisableAntiSpyware','HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender','DisableAntiSpyware')
)
$HxFactServices=@('Spooler','TermServLicensing','RemoteRegistry','WinRM','SSDPSRV','upnphost','W3SVC','FTPSVC','TermService','SNMP','TlntSvr','sshd','LanmanServer','WebClient','Browser','XboxGipSvc','MSiSCSI')
function Get-HxFacts([string]$version) {
    $f=[ordered]@{}
    foreach($r in $HxFactRegistry){
        try{$v=(Get-ItemProperty -LiteralPath $r[1] -Name $r[2] -ErrorAction Stop).($r[2]);if($v -is [int] -or $v -is [long] -or $v -is [uint32]){$f['reg.'+$r[0]]=[long]$v}else{$f['reg.'+$r[0]]=ConvertTo-HxPostureText $v 200}}catch{$f['reg.'+$r[0]]=$null}
    }
    try{$smb=Get-SmbServerConfiguration -ErrorAction Stop;$f['smb.server.smb1_enabled']=[bool]$smb.EnableSMB1Protocol;$f['smb.server.signing_required']=[bool]$smb.RequireSecuritySignature;$f['smb.server.encrypt_data']=[bool]$smb.EncryptData}catch{}
    try{
        $run=New-Object System.Collections.ArrayList;$start=@{}
        foreach($s in (Get-CimInstance Win32_Service -ErrorAction Stop)){
            if($s.State -eq 'Running' -and $run.Count -lt 400){[void]$run.Add((ConvertTo-HxPostureText $s.Name 80))}
            if($HxFactServices -contains $s.Name){$f['svc.'+$s.Name+'.start']=ConvertTo-HxPostureText $s.StartMode 20;$f['svc.'+$s.Name+'.state']=ConvertTo-HxPostureText $s.State 20}
        }
        $f['svc.running']=@($run|Sort-Object -Unique)
    }catch{}
    try{
        $names=@{};foreach($p in (Get-Process -ErrorAction SilentlyContinue)){$names[[int]$p.Id]=$p.ProcessName}
        $l=New-Object System.Collections.ArrayList
        foreach($c in (Get-NetTCPConnection -State Listen -ErrorAction Stop)){if($l.Count -ge 300){break};[void]$l.Add((ConvertTo-HxPostureText ($c.LocalAddress+':'+$c.LocalPort+' '+$names[[int]$c.OwningProcess]) 120))}
        $f['listen.tcp']=@($l|Sort-Object -Unique)
        $u=New-Object System.Collections.ArrayList
        foreach($c in (Get-NetUDPEndpoint -ErrorAction Stop)){if($u.Count -ge 300){break};[void]$u.Add((ConvertTo-HxPostureText ($c.LocalAddress+':'+$c.LocalPort+' '+$names[[int]$c.OwningProcess]) 120))}
        $f['listen.udp']=@($u|Sort-Object -Unique)
    }catch{}
    try{$b=@(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction Stop|Where-Object{$_.Enabled});$f['net.ipv6_bound']=($b.Count -gt 0)}catch{}
    try{$g=Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND SID LIKE '%-501'" -ErrorAction Stop|Select-Object -First 1;if($g){$f['accounts.guest_enabled']=-not [bool]$g.Disabled}}catch{}
    try{
        foreach($line in (& net.exe accounts 2>$null)){
            if($line -match '^\s*Minimum password length\s+(\d+)'){$f['policy.min_password_length']=[long]$Matches[1]}
            elseif($line -match '^\s*Maximum password age \(days\):\s+(\S+)'){$f['policy.max_password_age']=ConvertTo-HxPostureText $Matches[1] 20}
            elseif($line -match '^\s*Lockout threshold:\s+(\S+)'){$f['policy.lockout_threshold']=ConvertTo-HxPostureText $Matches[1] 20}
            elseif($line -match '^\s*Length of password history maintained:\s+(\S+)'){$f['policy.password_history']=ConvertTo-HxPostureText $Matches[1] 20}
        }
    }catch{}
    try{$ps2=Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop;$f['feature.powershell_v2']=([string]$ps2.State -eq 'Enabled')}catch{}
    return @{mode='config';version=$version;facts=$f}
}
function Send-HxFacts([string]$version) {
    $stamp=Join-Path $base 'config.sent';$now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    try{$s=([IO.File]::ReadAllText($stamp)).Split(' ');$age=$now-[double]$s[1];if($s[0] -ceq $version -and $age -ge 0 -and $age -lt 3600){return}}catch{}
    $p=Get-HxFacts $version;$p.host=$hostName;$p.kind='windows';$p.sampled=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Send-Report $key $p
    [IO.File]::WriteAllText($stamp,$version+' '+[string]$p.sampled)
}
# HX HYPER-V 1.0: on a Hyper-V host, a read-only list of its VMs (state, vCPU, memory, heartbeat, replication health,
# checkpoints, the guest's host name and IP addresses from the KVP exchange). Nothing is started, stopped or changed.
# Sent from the heartbeat at most every 15 minutes, only where the Hyper-V PowerShell module exists.
function Get-HxHyperVGuest($id){
    $out=@{host='';ips=@()}
    try{
        $k=Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_KvpExchangeComponent -Filter ("SystemName='"+([guid]$id).ToString()+"'") -ErrorAction Stop|Select-Object -First 1
        foreach($item in @($k.GuestIntrinsicExchangeItems)){
            $x=[xml]$item;$n=($x.INSTANCE.PROPERTY|Where-Object{$_.NAME -eq 'Name'}).VALUE;$v=($x.INSTANCE.PROPERTY|Where-Object{$_.NAME -eq 'Data'}).VALUE
            if($n -eq 'FullyQualifiedDomainName'){$out.host=ConvertTo-HxPostureText $v 253}
        }
    }catch{}
    return $out
}
function Get-HxHyperV([string]$version){
    if(-not (Get-Command Get-VM -ErrorAction SilentlyContinue)){return $null}
    $rows=New-Object System.Collections.ArrayList
    foreach($v in @(Get-VM -ErrorAction Stop|Select-Object -First 300)){
        $g=Get-HxHyperVGuest $v.Id
        $ips=@();try{$ips=@((Get-VMNetworkAdapter -VM $v -ErrorAction Stop).IPAddresses|Where-Object{$_ -match '^[0-9a-fA-F.:]{3,45}$'}|Select-Object -First 8)}catch{}
        $cp=@();try{$cp=@(Get-VMSnapshot -VM $v -ErrorAction Stop)}catch{}
        $oldest=$null;if($cp.Count -gt 0){$oldest=[DateTimeOffset]::new((($cp|Sort-Object CreationTime|Select-Object -First 1).CreationTime).ToUniversalTime()).ToUnixTimeSeconds()}
        $mem=[long]$v.MemoryAssigned;if($mem -le 0){$mem=[long]$v.MemoryStartup}
        [void]$rows.Add(@{id=([string]$v.Id);name=(ConvertTo-HxPostureText $v.Name 128);state=(ConvertTo-HxPostureText $v.State 30);cpus=[int]$v.ProcessorCount;memory_mb=[long]($mem/1MB);
            uptime=[long]$v.Uptime.TotalSeconds;heartbeat=(ConvertTo-HxPostureText $v.Heartbeat 40);replication=(ConvertTo-HxPostureText $v.ReplicationHealth 30);
            checkpoints=$cp.Count;oldest_checkpoint=$oldest;guest_host=$g.host;ips=@($ips|ForEach-Object{[string]$_});generation=[int]$v.Generation;config_version=(ConvertTo-HxPostureText $v.Version 10)})
    }
    return @{mode='hyperv';version=$version;vms=@($rows)}
}
function Send-HxHyperV([string]$version) {
    $stamp=Join-Path $base 'hyperv.sent';$now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    try{$s=([IO.File]::ReadAllText($stamp)).Split(' ');$age=$now-[double]$s[1];if($s[0] -ceq $version -and $age -ge 0 -and $age -lt 900){return}}catch{}
    $p=Get-HxHyperV $version
    if($null -eq $p){return}
    $p.host=$hostName;$p.kind='windows';$p.sampled=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Send-Report $key $p
    [IO.File]::WriteAllText($stamp,$version+' '+[string]$p.sampled)
}
# HX REMOTE EXTRAS 1.0.0: network adapters (MAC and IPv4 networks) for Wake-on-LAN, and the magic packet itself.
function Get-HxNics {
    $rows=@()
    foreach($a in @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object {$_.Status -eq 'Up'} | Select-Object -First 8)){
        $mac=([string]$a.MacAddress).Replace('-',':').ToLowerInvariant()
        if($mac -cnotmatch '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$'){continue}
        $ips=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1'} | Select-Object -First 4 | ForEach-Object {[string]$_.IPAddress+'/'+[string]$_.PrefixLength})
        $rows+=@{name=([string]$a.Name).Substring(0,[Math]::Min(32,([string]$a.Name).Length));mac=$mac;ipv4=$ips}
    }
    return ,$rows
}
function Get-HxBroadcast([string]$ip,[int]$prefix){
    $b=[Net.IPAddress]::Parse($ip).GetAddressBytes();[Array]::Reverse($b);$n=[uint64][BitConverter]::ToUInt32($b,0)
    $size=[uint64][Math]::Pow(2,32-$prefix);$bc=[uint32](($n-($n%$size))+$size-1)
    $o=[BitConverter]::GetBytes($bc);[Array]::Reverse($o);return ([Net.IPAddress]::new($o)).ToString()
}
function Send-HxWakeOnLan([string]$action){
    if($action -cnotmatch '^wake_on_lan:([0-9a-f]{12}):((?:[0-9]{1,3}\.){3}[0-9]{1,3})$'){throw 'Invalid wake request'}
    $mac=$Matches[1];$target=$Matches[2]
    # Only the broadcast address of a network this computer is on: never a unicast or a foreign network.
    $local=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {$_.PrefixLength -ge 8 -and $_.PrefixLength -le 30} | ForEach-Object {Get-HxBroadcast ([string]$_.IPAddress) ([int]$_.PrefixLength)})
    if($local -notcontains $target){throw 'Broadcast address is not on a local network'}
    $packet=New-Object 'System.Collections.Generic.List[byte]'
    for($i=0;$i -lt 6;$i++){$packet.Add(255)}
    $raw=[byte[]](0..5|ForEach-Object{[Convert]::ToByte($mac.Substring($_*2,2),16)})
    for($i=0;$i -lt 16;$i++){$packet.AddRange($raw)}
    $bytes=$packet.ToArray();$udp=New-Object Net.Sockets.UdpClient
    try{$udp.EnableBroadcast=$true;foreach($port in 9,7){[void]$udp.Send($bytes,$bytes.Length,$target,$port)}}finally{$udp.Close()}
    return @{sent=$true;mac=(($mac -split '(..)' | Where-Object {$_}) -join ':');broadcast=$target;packets=2}
}
# HX Command. Fixed actions; never execute command text from the server.
$commandPublic='__HX_COMMAND_XML_B64__'
function Invoke-HxCommandTransport($body) {
    $body.host=$hostName;$body.kind='windows'
    $raw=Invoke-HxSsh ($body | ConvertTo-Json -Depth 8 -Compress) $key 6 5
    if($raw.Length -gt 65536){throw 'Command transport failed'}
    return ($raw|ConvertFrom-Json)
}
# Windows PowerShell 5.1 compatible, individually classified checks. No verification bypass.
function Test-HxAction($action){
    if($action -isnot [string]){return $false}
    if($action -cmatch '^shell_open:[0-9a-f]{32}$'){return $true}
    if($action -cmatch '^desktop_open:[0-9a-f]{32}$'){return $true}
    if($action -cmatch '^wake_on_lan:[0-9a-f]{12}:(?:[0-9]{1,3}\.){3}[0-9]{1,3}$'){return $true}  # HX REMOTE EXTRAS 1.0.0
    if($action -cmatch '^consent_ask:[1-9][0-9]:[01]:[a-z][a-z0-9_.-]{1,31}$'){return $true}  # HX HELP 1.0.0: PowerShell consent through the Help app
    # HX PATCH CENTER 1.8.0
    if($action -cin @('patch_inventory','patch_status')){return $true}
    if($action -cmatch '^patch_install:[0-9a-f]{32}:r[01]:[0-9a-f]{32}(?:,[0-9a-f]{32}){0,39}$'){return $true}
    if($action -cmatch '^patch_reboot:[0-9a-f]{32}$'){return $true}
    if($action -cin @('diagnostics','services','patch_scan','service_inventory','process_inventory','time_health','agent_status','agent_logs','force_update','heartbeat_now')){return $true}
    if($action -cmatch '^sw_status:[0-9a-f]{32}$'){return $true}  # HX SOFTWARE 1.0
    if($action -cin @('av_status','av_update')){return $true}  # HX ANTIVIRUS 1.0
    if($action -cmatch '^av_scan:[0-9a-f]{32}:(quick|full)$' -or $action -cmatch '^av_file:[0-9a-f]{32}:(quarantine|restore|delete|kill):[0-9a-f]{32}$'){return $true}
    # Hosts marked as infrastructure in HX RMM Settings (protected_hosts), rendered into the payload when published.
    if($hostName -match '__HX_PROTECTED_RE__'){return $false}
    if($action -cmatch '^av_isolate:[0-9a-f]{32}:(on|off)$'){return $true}  # HX ANTIVIRUS 1.0: never on protected hosts
    if($action -cmatch '^sw_(install|remove):'){return ($null -ne (Get-HxSoftwareWire $action))}  # HX SOFTWARE 1.0
    if($action -cnotmatch '^service_(start|stop|restart):([A-Za-z0-9][A-Za-z0-9_.@-]{0,95})$'){return $false}
    return ($Matches[2] -notmatch '(?:ssh|hyperx|hxrmm|hxagent|hxhelp|hxcommand|network|systemd|dbus|polkit|firewall|ufw|nft|corosync|pve|watchdog|docker|containerd|w32time|ntds|dns|netlogon|kdc|dfsr|lanman|eventlog|schedule|rpc|winrm|termservice|certsvc|defend|security|backup|crypt|lsass|samss|winlogon|mpssvc|bitlocker)')
}
function Get-HxComponentStatus {
    $rows=@(foreach($name in @('HX Agent Heartbeat','HX Agent Patch','HX Agent Update','HX Agent Command')){
        try {$task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop;$info=Get-ScheduledTaskInfo -TaskName $name -TaskPath '\' -ErrorAction Stop
            @{task=$name;state=[string]$task.State;last_result=[long]$info.LastTaskResult;last_run=[string]$info.LastRunTime;next_run=[string]$info.NextRunTime;observed=$true}
        }catch{@{task=$name;observed=$false;error=$_.Exception.GetType().Name}}
    })
    $retry=$null;try{$retry=Get-Content -LiteralPath (Join-Path $base 'update-retry.json') -Raw|ConvertFrom-Json}catch{}
    return @{agent_version="2.0.2";remote_shell=(Get-HxShellCapability);remote_desktop=(Get-HxDesktopCapability);updates_disabled=(Test-Path (Join-Path $base 'updates.disabled'));components=$rows;retry=$retry}
}
function Request-HxComponent([string]$name){
    if($name -eq 'HX Agent Update' -and (Test-Path (Join-Path $base 'updates.disabled'))){throw 'Updates disabled'}
    $task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
    if($task.State -eq 'Running'){return @{request='already active';component=$name}}
    Start-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
    return @{request='accepted';component=$name;completion='Inspect agent status / Fleet for completion'}
}
# HX PATCH CENTER 1.8.0
# Windows patch management through the native Windows Update Agent (WUA) COM API. The existing
# 'HX Agent Patch' task caches a detailed scan; an install runs in a separate SYSTEM process that is
# started only by a signed patch_install ticket naming the exact update IDs and the restart policy.
# Local kill switch: patches.disabled in the agent base (scans keep working; installs and restarts refuse).
$script:HxPatchMaxRows=60
function ConvertTo-HxAscii([string]$text,[int]$max){$t=([string]$text) -replace '[^\x20-\x7e]','?';if($t.Length -gt $max){$t=$t.Substring(0,$max)};return $t}
function Write-HxPatchLog([string]$text){
    try{
        $log=Join-Path $base 'patch-install.log'
        if((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 1MB){Move-Item -LiteralPath $log -Destination ($log+'.1') -Force}
        [IO.File]::AppendAllText($log,([DateTime]::UtcNow.ToString('o')+' '+($text -replace '[\x00-\x1f\x7f]',' ')+"`r`n"),[Text.UTF8Encoding]::new($false))
    }catch{}
}
function Get-HxUpdateId($u){return ([string]$u.Identity.UpdateID).Replace('-','').ToLowerInvariant()}
function Get-HxKb($u){$k=@($u.KBArticleIDs);if($k.Count -gt 0 -and [string]$k[0] -match '^[0-9]{1,9}$'){return 'KB'+[string]$k[0]};return ''}
function Test-HxRebootPending {
    $r=$false
    try{$r=[bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired}catch{}
    return [bool]($r -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
}
function Get-HxBootEpoch {
    try{return [DateTimeOffset]::new((Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 5).LastBootUpTime).ToUnixTimeSeconds()}catch{return $null}
}
function Test-HxPatchRunning {
    $f=$null
    try{$f=[IO.File]::Open((Join-Path $base 'patch-install.lock'),'OpenOrCreate','ReadWrite','None');return $false}catch [IO.IOException]{return $true}finally{if($f){$f.Dispose()}}
}
function Get-HxUpdateRow($u){
    $cls='';foreach($c in $u.Categories){if([string]$c.Type -eq 'UpdateClassification'){$cls=[string]$c.Name;break}}
    $rb=0;try{$rb=[int]$u.InstallationBehavior.RebootBehavior}catch{}
    $size=0;try{$size=[Math]::Round([double]$u.MaxDownloadSize/1MB,1)}catch{}
    $pub=0;try{$pub=[DateTimeOffset]::new([DateTime]::SpecifyKind([DateTime]$u.LastDeploymentChangeTime,'Utc')).ToUnixTimeSeconds()}catch{}
    $rank=switch -Regex ($cls){'^Security'{0};'^Critical'{1};'^Definition'{2};'^Update Rollups'{3};default{4}}
    return @{i=(Get-HxUpdateId $u);k=(Get-HxKb $u);t=(ConvertTo-HxAscii ([string]$u.Title) 110);c=(ConvertTo-HxAscii $cls 40);s=(ConvertTo-HxAscii ([string]$u.MsrcSeverity) 16);m=$size;r=$rb;d=[int][bool]$u.IsDownloaded;p=$pub;rank=$rank}
}
function Save-HxPatchInventory($result){
    $all=@(foreach($u in $result.Updates){Get-HxUpdateRow $u})
    $rows=@($all|Sort-Object {$_.rank},{-$_.p}|Select-Object -First $script:HxPatchMaxRows|ForEach-Object{$_.Remove('rank');$_})
    Write-HxCommandJson (Join-Path $base 'patch-inventory.json') @{ok=$true;scanned=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();total=$all.Count;truncated=($all.Count -gt $script:HxPatchMaxRows);updates=$rows;error=''}
}
function Save-HxPatchScanFailure([string]$reason){
    $path=Join-Path $base 'patch-inventory.json';$prior=$null
    try{if(Test-Path -LiteralPath $path){$prior=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json}}catch{}
    $value=@{ok=$false;scanned=0;total=0;truncated=$false;updates=@();error=(ConvertTo-HxAscii $reason 200);attempted=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}
    if($prior -and $prior.ok -eq $true){$value.scanned=[long]$prior.scanned;$value.total=[int]$prior.total;$value.truncated=[bool]$prior.truncated;$value.updates=@($prior.updates)}
    Write-HxCommandJson $path $value
}
# HX THIRD-PARTY APPS 1.0: winget application updates in Patch Center (classification "Applications").
# Read through the Microsoft.WinGet.Client PowerShell module, Microsoft's supported way to use WinGet as SYSTEM (the
# winget command line is not supported there). The agent never installs the module itself; an administrator does.
# The patch scan only lists updates. An upgrade runs only from a signed patch_install ticket naming the update IDs an
# administrator approved in Patch Center, and installs exactly the approved version from the winget source.
$script:HxAppMax=60
$script:HxWingetId='^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$';$script:HxWingetVersion='^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$'
function Get-HxAppId([string]$src,[string]$key,[string]$target){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$h=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($src+'|'+$key+'@'+$target))}finally{$sha.Dispose()}
    return (-join ($h|ForEach-Object{$_.ToString('x2')})).Substring(0,32)
}
function Import-HxWinGet {
    if(-not(Get-Module -ListAvailable -Name Microsoft.WinGet.Client)){return $false}
    Import-Module Microsoft.WinGet.Client -ErrorAction Stop
    return $true
}
function Get-HxAppRows {
    $rows=@()
    foreach($pkg in @(Get-WinGetPackage -Source winget -ErrorAction Stop)){
        if(-not $pkg.IsUpdateAvailable){continue}
        $id=[string]$pkg.Id;$new=[string]@($pkg.AvailableVersions)[0];$cur=[string]$pkg.InstalledVersion
        if($id -cnotmatch $script:HxWingetId -or $new -cnotmatch $script:HxWingetVersion){continue}
        $rows+=@{i=(Get-HxAppId 'winget' $id $new);k='';t=(ConvertTo-HxAscii (([string]$pkg.Name)+' '+$cur+' -> '+$new+' (winget)') 110);c='Applications';s='';m=0;r=0;d=0;p=0;src='winget';pkg=$id;version=$new;current=(ConvertTo-HxAscii $cur 60)}
    }
    return $rows
}
function Save-HxAppInventory {
    $value=@{scanned=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();sources=@{winget=$false};error='';total=0;rows=@()}
    try{
        if(Import-HxWinGet){$all=@(Get-HxAppRows|Sort-Object {$_.t});$value.total=$all.Count;$value.rows=@($all|Select-Object -First $script:HxAppMax);$value.sources.winget=$true}
        else{$value.error='winget: the Microsoft.WinGet.Client PowerShell module is not installed'}
    }catch{$value.error=ConvertTo-HxAscii ('winget: '+$_.Exception.Message) 300}
    Write-HxCommandJson (Join-Path $base 'app-inventory.json') $value
}
function Get-HxAppSaved {
    $path=Join-Path $base 'app-inventory.json'
    if(-not(Test-Path -LiteralPath $path)){return @()}
    try{return @((Get-Content -LiteralPath $path -Raw|ConvertFrom-Json).rows|Where-Object{$_ -and [string]$_.src -ceq 'winget' -and [string]$_.i -cmatch '^[0-9a-f]{32}$'})}catch{return @()}
}
function Invoke-HxAppUpgrade($x){
    $id=[string]$x.pkg;$ver=[string]$x.version
    if($id -cnotmatch $script:HxWingetId -or $ver -cnotmatch $script:HxWingetVersion){return @{result='failed';message='invalid inventory row';reboot=$false}}
    if(-not(Import-HxWinGet)){return @{result='failed';message='the Microsoft.WinGet.Client module is not installed';reboot=$false}}
    $cur=@(Get-WinGetPackage -Id $id -MatchOption Equals -Source winget -ErrorAction Stop)|Select-Object -First 1
    if(-not $cur){return @{result='not_applicable';message='no longer installed';reboot=$false}}
    if([string]$cur.InstalledVersion -ceq $ver){return @{result='not_applicable';message='already at the approved version';reboot=$false}}
    $res=Update-WinGetPackage -Id $id -MatchOption Equals -Source winget -Version $ver -Mode Silent -ErrorAction Stop
    if($res -and $res.Succeeded()){return @{result='succeeded';message='';reboot=[bool]$res.RebootRequired}}
    $why=if($res){[string]$res.Status+': '+[string]$res.ErrorMessage()}else{'no result'}
    return @{result='failed';message=(ConvertTo-HxAscii ('winget '+$why) 150);reboot=$false}
}
function Get-HxPatchInventory {
    $path=Join-Path $base 'patch-inventory.json'
    $out=@{available=$false;agent_version='2.0.2';reboot_pending=(Test-HxRebootPending);boot_epoch=(Get-HxBootEpoch);disabled=(Test-Path (Join-Path $base 'patches.disabled'))}
    if(-not(Test-Path -LiteralPath $path)){$out.reason='No detailed scan yet';return $out}
    $inv=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
    $out.available=$true;$out.ok=[bool]$inv.ok;$out.scanned=[long]$inv.scanned;$out.total=[int]$inv.total;$out.truncated=[bool]$inv.truncated;$out.error=[string]$inv.error;$out.updates=@($inv.updates|Select-Object -First $script:HxPatchMaxRows)
    try{$a=Get-Content -LiteralPath (Join-Path $base 'app-inventory.json') -Raw -ErrorAction Stop|ConvertFrom-Json;$out.apps=@{scanned=[long]$a.scanned;sources=@{winget=[bool]$a.sources.winget};error=[string]$a.error;total=[int]$a.total}}catch{}
    $out.updates+=@(Get-HxAppSaved|Select-Object -First $script:HxAppMax|ForEach-Object{@{i=[string]$_.i;k='';t=(ConvertTo-HxAscii ([string]$_.t) 110);c='Applications';s='';m=0;r=0;d=0;p=0;src='winget';app=[string]$_.pkg;v=(ConvertTo-HxAscii ([string]$_.version) 60)}})  # app, v: HX APP CATALOG 1.0
    return $out
}
function Get-HxPatchStatus {
    $s=@{agent_version='2.0.2';running=(Test-HxPatchRunning);reboot_pending=(Test-HxRebootPending);boot_epoch=(Get-HxBootEpoch);disabled=(Test-Path (Join-Path $base 'patches.disabled'));last=$null}
    $p=Join-Path $base 'patch-install.json'
    if(Test-Path -LiteralPath $p){try{$s.last=Get-Content -LiteralPath $p -Raw|ConvertFrom-Json}catch{$s.last_error='Unreadable install status'}}
    if($s.last -and [string]$s.last.state -in @('starting','running') -and -not $s.running -and ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$s.last.started) -gt 120){$s.last.state='interrupted'}
    return $s
}
function Start-HxPatchInstall([string]$action,[string]$jobId){
    if(Test-Path (Join-Path $base 'patches.disabled')){throw 'Patching disabled on this endpoint'}
    if($action -cnotmatch '^patch_install:([0-9a-f]{32}):r([01]):([0-9a-f]{32}(?:,[0-9a-f]{32}){0,39})$'){throw 'Invalid patch plan'}
    $dep=$Matches[1];$reboot=if($Matches[2] -ceq '1'){'if_required'}else{'never'};$ids=@($Matches[3].Split(','))
    if(@($ids|Sort-Object -Unique).Count -ne $ids.Count){throw 'Invalid patch plan'}
    if(Test-HxPatchRunning){throw 'Another patch installation is running'}
    $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Write-HxCommandJson (Join-Path $base 'patch-plan.json') @{deployment=$dep;job=$jobId;reboot=$reboot;updates=$ids;issued=$now}
    Write-HxCommandJson (Join-Path $base 'patch-install.json') @{deployment=$dep;state='starting';phase='starting';started=$now;reboot_policy=$reboot;requested=$ids.Count;results=@();agent_version='2.0.2'}
    $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    $argsText='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+(Join-Path $base 'agent.ps1')+'" -Mode patchinstall'
    $p=Start-Process -FilePath $exe -ArgumentList $argsText -WindowStyle Hidden -PassThru
    Write-HxPatchLog ('start requested job='+$jobId+' deployment='+$dep+' updates='+$ids.Count+' reboot='+$reboot+' helper='+$p.Id)
    return @{install='started';deployment=$dep;helper_pid=$p.Id;updates=$ids.Count;reboot_policy=$reboot}
}
function Request-HxPatchReboot([string]$dep){
    if(Test-Path (Join-Path $base 'patches.disabled')){throw 'Patching disabled on this endpoint'}
    if(Test-HxPatchRunning){throw 'A patch installation is still running'}
    Start-Process -FilePath "$env:WINDIR\System32\shutdown.exe" -ArgumentList '/a' -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue  # no stderr in this process; 1116 (nothing to abort) is fine
    & "$env:WINDIR\System32\shutdown.exe" /r /t 10 /d p:2:17 /c ('HX Patch Center: restart requested by an administrator ('+$dep.Substring(0,8)+')')|Out-Null
    $code=$LASTEXITCODE
    if($code -ne 0 -and $code -ne 1190){throw 'Restart could not be scheduled'}
    Write-HxPatchLog ('restart requested deployment='+$dep+' code='+$code)
    return @{reboot=$(if($code -eq 1190){'already_scheduled'}else{'scheduled'});delay_seconds=10;boot_epoch=(Get-HxBootEpoch)}
}
function Invoke-HxPatchInstall {
    $lock=[IO.File]::Open((Join-Path $base 'patch-install.lock'),'OpenOrCreate','ReadWrite','None')
    try{
        $plan=Get-Content -LiteralPath (Join-Path $base 'patch-plan.json') -Raw|ConvertFrom-Json
        $dep=[string]$plan.deployment;if($dep -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid patch plan'}
        $want=@{};foreach($i in @($plan.updates)){if([string]$i -cmatch '^[0-9a-f]{32}$'){$want[[string]$i]=$true}}
        if($want.Count -lt 1 -or $want.Count -gt 40){throw 'Invalid patch plan'}
        $rows=@{}
        $st=@{deployment=$dep;state='running';phase='searching';started=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();ended=$null;reboot_policy=[string]$plan.reboot;requested=$want.Count;results=@();reboot_required=$false;reboot='none';error=$null;agent_version='2.0.2'}
        $path=Join-Path $base 'patch-install.json'
        # Approved winget upgrades (IDs from app-inventory.json) are installed by WinGet; the rest by Windows Update.
        $apps=[ordered]@{};foreach($a in @(Get-HxAppSaved)){$k=[string]$a.i;if($want.ContainsKey($k) -and -not $apps.Contains($k)){$apps[$k]=$a;$want.Remove($k)}}
        Write-HxCommandJson $path $st
        Write-HxPatchLog ('start deployment='+$dep+' updates='+$want.Count+' reboot='+$st.reboot_policy)
        try{
            if(Test-Path (Join-Path $base 'patches.disabled')){throw 'Patching disabled on this endpoint'}
            foreach($k in @($apps.Keys)){
                $x=$apps[$k];$st.phase='installing'
                $rows[$k]=@{id=$k;kb='';title=(ConvertTo-HxAscii ([string]$x.t) 110);result='pending';hresult=0;reboot=$false};$st.results=@($rows.Values);Write-HxCommandJson $path $st
                try{$o=Invoke-HxAppUpgrade $x}catch{$o=@{result='failed';message=(ConvertTo-HxAscii ($_.Exception.GetType().Name+': '+$_.Exception.Message) 150);reboot=$false}}
                $rows[$k].result=[string]$o.result;$rows[$k].reboot=[bool]$o.reboot;if($o.reboot){$st.reboot_required=$true}
                if($o.result -ceq 'failed'){$st.error=ConvertTo-HxAscii ($(if($st.error){$st.error+'; '}else{''})+$rows[$k].title.Substring(0,[Math]::Min(60,$rows[$k].title.Length))+': '+$o.message) 600}
                Write-HxPatchLog ('winget '+[string]$x.pkg+' '+[string]$x.version+' '+$o.result+' '+$o.message)
            }
            if($want.Count -gt 0){
            $session=New-Object -ComObject Microsoft.Update.Session;$session.ClientApplicationID='HX Agent Patch Center'
            $searcher=$session.CreateUpdateSearcher();$searcher.Online=$true
            $found=$searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            if([int]$found.ResultCode -notin @(2,3)){throw 'Windows Update search did not complete'}
            $coll=New-Object -ComObject Microsoft.Update.UpdateColl
            foreach($u in $found.Updates){
                $id=Get-HxUpdateId $u
                if($want.ContainsKey($id) -and -not $rows.ContainsKey($id)){
                    if(-not $u.EulaAccepted){$u.AcceptEula()}
                    [void]$coll.Add($u);$rows[$id]=@{id=$id;kb=(Get-HxKb $u);title=(ConvertTo-HxAscii ([string]$u.Title) 110);result='pending';hresult=0;reboot=$false}
                }
            }
            foreach($id in @($want.Keys)){if(-not $rows.ContainsKey($id)){$rows[$id]=@{id=$id;kb='';title='';result='not_applicable';hresult=0;reboot=$false}}}
            $st.results=@($rows.Values);Write-HxCommandJson $path $st
            if($coll.Count -gt 0){
                $st.phase='downloading';Write-HxCommandJson $path $st
                $dl=$session.CreateUpdateDownloader();$dl.Updates=$coll;$dres=$dl.Download()
                $inst=New-Object -ComObject Microsoft.Update.UpdateColl
                for($i=0;$i -lt $coll.Count;$i++){
                    $u=$coll.Item($i);$id=Get-HxUpdateId $u
                    if($u.IsDownloaded){[void]$inst.Add($u)}else{$rows[$id].result='download_failed';try{$rows[$id].hresult=[int]$dres.GetUpdateResult($i).HResult}catch{}}
                }
                if($inst.Count -gt 0){
                    $st.phase='installing';$st.results=@($rows.Values);Write-HxCommandJson $path $st
                    $installer=$session.CreateUpdateInstaller();$installer.Updates=$inst
                    try{$installer.ForceQuiet=$true}catch{};try{$installer.AllowSourcePrompts=$false}catch{}
                    $ires=$installer.Install()
                    for($i=0;$i -lt $inst.Count;$i++){
                        $id=Get-HxUpdateId ($inst.Item($i));$r=$ires.GetUpdateResult($i)
                        $rows[$id].result=switch([int]$r.ResultCode){2{'succeeded'}3{'succeeded_with_errors'}4{'failed'}5{'aborted'}default{'not_completed'}}
                        $rows[$id].hresult=[int]$r.HResult;$rows[$id].reboot=[bool]$r.RebootRequired
                    }
                    if($ires.RebootRequired){$st.reboot_required=$true}
                }
            }
            }
            $good=@($rows.Values|Where-Object{$_.result -in @('succeeded','succeeded_with_errors','not_applicable')}).Count
            $st.state=if($good -eq $rows.Count){'succeeded'}elseif($good -gt 0){'partial'}else{'failed'}
        }catch{$st.state='failed';$st.error=ConvertTo-HxAscii ($_.Exception.GetType().Name+': '+$_.Exception.Message) 300;$st.hresult=[int]$_.Exception.HResult}
        $st.results=@($rows.Values);$st.reboot_required=[bool]($st.reboot_required -or (Test-HxRebootPending))
        $st.phase='done';$st.ended=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if($st.reboot_required){
            if($st.reboot_policy -ceq 'if_required' -and -not(Test-Path (Join-Path $base 'patches.disabled'))){
                & "$env:WINDIR\System32\shutdown.exe" /r /t 10 /d p:2:17 /c ('HX Patch Center: restarting to finish Windows updates ('+$dep.Substring(0,8)+')')|Out-Null
                $st.reboot=if($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 1190){'scheduled'}else{'failed'};$st.reboot_at=$st.ended+10
            }else{$st.reboot='required'}
        }
        Write-HxCommandJson $path $st
        Write-HxPatchLog ('done deployment='+$dep+' state='+$st.state+' reboot='+$st.reboot+' results='+(@($rows.Values|ForEach-Object{$_.kb+'='+$_.result}) -join ','))
        try{Start-ScheduledTask -TaskName 'HX Agent Patch' -TaskPath '\' -ErrorAction Stop}catch{}
    }finally{$lock.Dispose()}
}
# HX SOFTWARE 1.0: install or remove one package from a signed sw_install / sw_remove ticket (Software page): winget
# through the Microsoft.WinGet.Client module (as for application updates), or Chocolatey when it is already installed.
# The agent never installs either tool. The ticket names the operation, the source, the package ID and, for an install,
# optionally the exact version; nothing else reaches the package manager. The work runs in a helper process and writes
# software-<deployment>.json; the server reads it with sw_status tickets. Protected packages are never removed.
$script:HxSwWire='^sw_(install|remove):([0-9a-f]{32}):(winget|choco):([A-Za-z0-9][A-Za-z0-9._+-]{0,127})(?:=([A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}))?$'
$script:HxSwChoco='^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'
$script:HxSwProtected='(?i)(?:hyperx|hxrmm|hxagent|openssh|^ssh|sudo|systemd|^apt|dpkg|^python3?(?:\.[0-9]+)?(?:-minimal)?$|^libc6|^linux-(?:image|headers|modules|base)|^grub|^shim|^init|^bash$|coreutils|util-linux|proxmox|^pve|ceph|corosync|zfs|^docker|containerd|netplan|ifupdown|network-manager|^openssl$|ca-certificates|^chocolatey$|^Microsoft\.(?:Windows|VCLibs|UI\.Xaml|DesktopAppInstaller|WinGet|PowerShell|DotNet|AppInstaller)|defender)'
function Get-HxSoftwareWire([string]$action){
    if($action -cnotmatch $script:HxSwWire){return $null}
    $w=@{op=$Matches[1];dep=$Matches[2];src=$Matches[3];pkg=$Matches[4];ver=[string]$Matches[5]}
    if($w.src -ceq 'winget' -and $w.pkg -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$'){return $null}
    if($w.src -ceq 'choco' -and $w.pkg -cnotmatch $script:HxSwChoco){return $null}
    if($w.op -ceq 'remove' -and ($w.ver -or $w.pkg -match $script:HxSwProtected)){return $null}
    return $w
}
function Test-HxSoftwareRunning {
    $f=$null
    try{$f=[IO.File]::Open((Join-Path $base 'software.lock'),'OpenOrCreate','ReadWrite','None');return $false}catch [IO.IOException]{return $true}finally{if($f){$f.Dispose()}}
}
function Start-HxSoftware([string]$action){
    $w=Get-HxSoftwareWire $action
    if(-not $w){throw 'Invalid software action'}
    $refuse={param($m) @{started=$false;state='refused';message=$m}}
    if(Test-Path (Join-Path $base 'software.disabled')){return (& $refuse 'Software deployment is turned off on this device (software.disabled in the agent folder)')}
    $path=Join-Path $base ('software-'+$w.dep+'.json')
    if(Test-Path -LiteralPath $path){return @{started=$true;deployment=$w.dep;note='already started'}}
    if((Test-HxPatchRunning) -or (Test-HxSoftwareRunning)){return (& $refuse 'Another installation is running on this device; deploy again later')}
    Get-ChildItem -LiteralPath $base -Filter 'software-*.json' -File -ErrorAction SilentlyContinue|Where-Object{$_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-14)}|Remove-Item -Force -ErrorAction SilentlyContinue
    Write-HxCommandJson $path @{deployment=$w.dep;operation=$w.op;source=$w.src;package=$w.pkg;version=$w.ver;action=$action;state='running';message='Starting';started=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();agent_version='2.0.2'}
    $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    $argsText='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+(Join-Path $base 'agent.ps1')+'" -Mode software -Run '+$w.dep
    $p=Start-Process -FilePath $exe -ArgumentList $argsText -WindowStyle Hidden -PassThru
    Write-HxPatchLog ('software '+$w.op+' '+$w.src+' '+$w.pkg+' deployment='+$w.dep+' helper='+$p.Id)
    return @{started=$true;deployment=$w.dep;operation=$w.op;package=$w.pkg;helper_pid=$p.Id}
}
function Get-HxSoftwareStatus([string]$dep){
    if($dep -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid deployment'}
    $path=Join-Path $base ('software-'+$dep+'.json')
    if(-not(Test-Path -LiteralPath $path)){return @{state='missing';deployment=$dep}}
    $st=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
    $out=@{};foreach($k in @('deployment','operation','source','package','state','message','version','reboot_required','exit','started','ended')){if($null -ne $st.$k){$out[$k]=$st.$k}}
    if([string]$out.state -ceq 'running' -and -not(Test-HxSoftwareRunning) -and ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$out.started) -gt 120){$out.state='failed';$out.message='The installer stopped unexpectedly'}
    return $out
}
function Invoke-HxSoftwareWinget($w){
    if(-not(Import-HxWinGet)){return @{state='failed';message='the Microsoft.WinGet.Client PowerShell module is not installed (see docs/SOFTWARE.md)'}}
    $cur=@(Get-WinGetPackage -Id $w.pkg -MatchOption Equals -Source winget -ErrorAction Stop)|Select-Object -First 1
    if($w.op -ceq 'install'){
        if($cur -and (-not $w.ver -or [string]$cur.InstalledVersion -ceq $w.ver)){return @{state='not_applicable';message=(ConvertTo-HxAscii ('Already installed ('+[string]$cur.InstalledVersion+')') 200);version=(ConvertTo-HxAscii ([string]$cur.InstalledVersion) 60)}}
        $a=@{Id=$w.pkg;MatchOption='Equals';Source='winget';Mode='Silent';ErrorAction='Stop'};if($w.ver){$a.Version=$w.ver}
        if($cur){$res=Update-WinGetPackage @a}else{$a.Scope='SystemOrUnknown';$res=Install-WinGetPackage @a}
    }else{
        if(-not $cur){return @{state='not_applicable';message='Not installed'}}
        $res=Uninstall-WinGetPackage -Id $w.pkg -MatchOption Equals -Source winget -Mode Silent -ErrorAction Stop
    }
    if($res -and $res.Succeeded()){
        $now=@(Get-WinGetPackage -Id $w.pkg -MatchOption Equals -Source winget -ErrorAction SilentlyContinue)|Select-Object -First 1
        return @{state='succeeded';message=$(if($w.op -ceq 'install'){'Installed '+(ConvertTo-HxAscii ([string]$now.InstalledVersion) 60)}else{'Removed'});version=(ConvertTo-HxAscii ([string]$now.InstalledVersion) 60);reboot_required=[bool]$res.RebootRequired}
    }
    $why=if($res){[string]$res.Status+': '+[string]$res.ErrorMessage()}else{'no result'}
    return @{state='failed';message=(ConvertTo-HxAscii ('winget '+$why) 200)}
}
function Get-HxChocoVersion([string]$choco,[string]$pkg,[bool]$v2){
    $listArgs=if($v2){@('list','--exact',$pkg,'--limit-output')}else{@('list','--local-only','--exact',$pkg,'--limit-output')}
    foreach($line in @(& $choco @listArgs 2>$null)){$f=([string]$line).Split('|');if($f.Count -ge 2 -and $f[0] -ieq $pkg){return $f[1]}}
    return $null
}
function Invoke-HxSoftwareChoco($w){
    $choco=Join-Path $env:ProgramData 'chocolatey\bin\choco.exe'
    if(-not(Test-Path -LiteralPath $choco)){return @{state='failed';message='Chocolatey is not installed on this device'}}
    $v2=$false;try{$v2=[version]((& $choco --version 2>$null|Select-Object -First 1).Trim()) -ge [version]'2.0.0'}catch{}
    $cur=Get-HxChocoVersion $choco $w.pkg $v2
    if($w.op -ceq 'install'){
        if($cur -and (-not $w.ver -or $cur -ceq $w.ver)){return @{state='not_applicable';message=(ConvertTo-HxAscii ('Already installed ('+$cur+')') 200);version=(ConvertTo-HxAscii $cur 60)}}
        $a=@($(if($cur){'upgrade'}else{'install'}),$w.pkg,'-y','--no-progress','--limit-output');if($w.ver){$a+='--version='+$w.ver}
    }else{
        if(-not $cur){return @{state='not_applicable';message='Not installed'}}
        $a=@('uninstall',$w.pkg,'-y','--no-progress','--limit-output')
    }
    $text=(& $choco @a 2>&1|Out-String);$code=$LASTEXITCODE
    $now=Get-HxChocoVersion $choco $w.pkg $v2
    $ok=if($w.op -ceq 'install'){$now -and (-not $w.ver -or $now -ceq $w.ver)}else{-not $now}
    $last=ConvertTo-HxAscii ((@($text.Trim() -split "`r?`n")|Select-Object -Last 1)) 160
    if($ok -and $code -in @(0,1641,3010)){return @{state='succeeded';message=$(if($w.op -ceq 'install'){'Installed '+(ConvertTo-HxAscii $now 60)}else{'Removed'});version=(ConvertTo-HxAscii ([string]$now) 60);exit=$code;reboot_required=($code -in @(1641,3010))}}
    return @{state='failed';message=(ConvertTo-HxAscii ('choco exit '+$code+': '+$last) 200);exit=$code}
}
function Invoke-HxSoftwareRun([string]$dep){
    if($dep -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid deployment'}
    $lock=[IO.File]::Open((Join-Path $base 'software.lock'),'OpenOrCreate','ReadWrite','None')
    try{
        $path=Join-Path $base ('software-'+$dep+'.json')
        $saved=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
        $w=Get-HxSoftwareWire ([string]$saved.action)
        if(-not $w -or $w.dep -cne $dep -or [string]$saved.state -cne 'running'){throw 'Plan does not match this deployment'}
        $st=@{};foreach($p in $saved.PSObject.Properties){$st[$p.Name]=$p.Value}
        $st.message=$(if($w.op -ceq 'install'){'Installing '}else{'Removing '})+$w.pkg;Write-HxCommandJson $path $st
        try{$o=if($w.src -ceq 'winget'){Invoke-HxSoftwareWinget $w}else{Invoke-HxSoftwareChoco $w}}
        catch{$o=@{state='failed';message=(ConvertTo-HxAscii ($_.Exception.GetType().Name+': '+$_.Exception.Message) 200)}}
        foreach($k in $o.Keys){$st[$k]=$o[$k]}
        $st.ended=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();if(-not $st.ContainsKey('reboot_required')){$st.reboot_required=[bool](Test-HxRebootPending)}
        Write-HxCommandJson $path $st
        Write-HxPatchLog ('software '+$w.op+' '+$w.src+' '+$w.pkg+' '+$st.state+' '+$st.message)
    }finally{$lock.Dispose()}
}
# HX INVENTORY 1.0: installed programs, Windows build and update level, installed KBs and hardware, sent after each
# patch scan (every 6 hours). Read-only. Matched on the server against vulnerability feeds.
function ConvertTo-HxInvText($v,[int]$max){$t=([string]$v) -replace '[\x00-\x1f\x7f]',' ';$t=$t.Trim();if($t.Length -gt $max){$t=$t.Substring(0,$max)};return $t}
function Get-HxInventory {
    $inv=@{mode='inventory';manager='windows';os=@{};hardware=@{};truncated=$false};$programs=New-Object System.Collections.ArrayList;$hotfixes=New-Object System.Collections.ArrayList
    try{
        $cv=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        $os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10
        $inv.os=@{caption=(ConvertTo-HxInvText $os.Caption 120);version=[string]$os.Version;build=[string]$os.BuildNumber;ubr=[string]$cv.UBR;display_version=(ConvertTo-HxInvText $cv.DisplayVersion 20);edition=(ConvertTo-HxInvText $cv.EditionID 60);installation=(ConvertTo-HxInvText $cv.InstallationType 30);arch=(ConvertTo-HxInvText $os.OSArchitecture 20)}
    }catch{}
    $seen=@{}
    foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
        foreach($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)){
            try{
                $v=Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop
                $name=ConvertTo-HxInvText $v.DisplayName 160
                if(-not $name -or $v.SystemComponent -eq 1 -or $v.ParentKeyName -or $v.ReleaseType -in @('Update','Hotfix','Security Update')){continue}
                $ver=ConvertTo-HxInvText $v.DisplayVersion 60;$pub=ConvertTo-HxInvText $v.Publisher 120
                $id=($name+'|'+$ver).ToLowerInvariant();if($seen.ContainsKey($id)){continue};$seen[$id]=1
                if($programs.Count -ge 4000){$inv.truncated=$true;break}
                [void]$programs.Add(@($name,$ver,$pub,$(if($root -like '*WOW6432Node*'){'x86'}else{'x64'})))
            }catch{}
        }
    }
    try{foreach($h in @(Get-CimInstance Win32_QuickFixEngineering -OperationTimeoutSec 30)){$id=[string]$h.HotFixID;if($id -match '^KB[0-9]{1,9}$' -and $hotfixes.Count -lt 1000){[void]$hotfixes.Add($id)}}}catch{}
    try{
        $cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10;$bios=Get-CimInstance Win32_BIOS -OperationTimeoutSec 10;$cpu=@(Get-CimInstance Win32_Processor -OperationTimeoutSec 10)[0]
        $inv.hardware=@{vendor=(ConvertTo-HxInvText $cs.Manufacturer 120);model=(ConvertTo-HxInvText $cs.Model 120);serial=(ConvertTo-HxInvText $bios.SerialNumber 120);bios=(ConvertTo-HxInvText $bios.SMBIOSBIOSVersion 120);bios_date=$(if($bios.ReleaseDate -is [datetime]){$bios.ReleaseDate.ToString('yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture)}else{''});cpu=(ConvertTo-HxInvText $cpu.Name 120);cores=[int]$cs.NumberOfLogicalProcessors;memory_mb=[int]([double]$cs.TotalPhysicalMemory/1MB)}
    }catch{}
    $inv.programs=@($programs);$inv.hotfixes=@($hotfixes)
    return $inv
}
function Test-HxCommandEnvelope($envelope) {
    $script:HxVerifyStep='envelope';$script:HxVerifyClock=$null
    if($null -eq $envelope -or $envelope.manifest -isnot [string] -or $envelope.signature -isnot [string]){throw 'Invalid command envelope'}
    if($envelope.manifest.Length -gt 5464 -or $envelope.signature.Length -ne 512){throw 'Invalid command envelope'}
    [byte[]]$raw=[Convert]::FromBase64String($envelope.manifest)
    [byte[]]$sig=[Convert]::FromBase64String($envelope.signature)
    if($raw.Length -eq 0 -or $raw.Length -gt 4096 -or $sig.Length -ne 384){throw 'Invalid command envelope'}
    $script:HxVerifyStep='public_key'
    # Match the crypto provider already used by the Windows signed release updater.
    $csp=[Security.Cryptography.CspParameters]::new(24)
    $rsa=[Security.Cryptography.RSACryptoServiceProvider]::new(3072,$csp)
    try {
        $rsa.PersistKeyInCsp=$false
        $rsa.FromXmlString([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($commandPublic)))
        if($rsa.KeySize -ne 3072){throw 'Invalid command public key'}
        $script:HxVerifyStep='signature'
        [string]$oid=[Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256')
        if(-not $rsa.VerifyData($raw,$oid,$sig)){throw 'Invalid command signature'}
    } finally {$rsa.Dispose()}
    $script:HxVerifyStep='json'
    $j=ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($raw)) -ErrorAction Stop
    $script:HxVerifyStep='schema_fields'
    if($null -eq $j -or $j -isnot [pscustomobject]){throw 'Invalid command object'}
    $fields=@('schema','id','host','kind','action','issued','expires')
    $properties=@(foreach($property in $j.PSObject.Properties){[string]$property.Name})
    if($properties.Count -ne $fields.Count){throw 'Invalid command field count'}
    foreach($field in $fields){if($properties -cnotcontains $field){throw 'Invalid command fields'}}
    $script:HxVerifyStep='schema_version'
    if($j.schema -isnot [string] -or $j.schema -cne 'hx-command-v1'){throw 'Invalid command schema'}
    $script:HxVerifyStep='target_host'
    if($j.host -isnot [string] -or $j.host -cne $hostName){throw 'Invalid command target host'}
    $script:HxVerifyStep='target_platform'
    if($j.kind -isnot [string] -or $j.kind -cne 'windows'){throw 'Invalid command target platform'}
    $script:HxVerifyStep='job_id'
    if($j.id -isnot [string] -or $j.id -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid command ID'}
    $script:HxVerifyStep='action'
    if($j.action -isnot [string] -or -not (Test-HxAction $j.action)){throw 'Invalid command action'}
    $script:HxVerifyStep='timestamp_type'
    if(($j.issued -isnot [int] -and $j.issued -isnot [long]) -or ($j.expires -isnot [int] -and $j.expires -isnot [long])){throw 'Invalid command timestamp type'}
    [long]$issued=$j.issued;[long]$expires=$j.expires;[long]$now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    # Only report timestamps from an authenticated ticket, never unsigned inputs.
    $script:HxVerifyClock=@{agent_epoch=$now;issued_epoch=$issued;expires_epoch=$expires}
    $script:HxVerifyStep='issued_in_future'
    if($issued -gt ($now+30)){throw 'Command issued too far in future'}
    $script:HxVerifyStep='expired'
    if($expires -le $now){throw 'Command ticket expired'}
    $script:HxVerifyStep='ticket_lifetime'
    if($issued -le 0 -or $expires -le $issued -or ($expires-$issued) -gt 120){throw 'Invalid command ticket lifetime'}
    $script:HxVerifyStep='delivery_id'
    return $j
}
# The server's current certificate for its HTTPS update channel, sent over the authenticated SSH channel while it
# is not publicly trusted (empty once it is). The updater pins its SHA-256.
function Invoke-HxTlsHint($response){
    $t=$response.tls;if($null -eq $t -or $t.pem -isnot [string] -or $t.sha256 -isnot [string]){return}
    if($t.pem){
        $der=[Convert]::FromBase64String((($t.pem -replace '-----[A-Z ]+-----','') -replace '\s',''))
        $h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($der)) -replace '-',''
        if($der.Length -gt 16384 -or $h -cne $t.sha256){throw 'Certificate hint invalid'}
    }
    $path=Join-Path $base 'tls.json'
    if(Test-Path -LiteralPath $path){try{if(([IO.File]::ReadAllText($path)|ConvertFrom-Json).sha256 -ceq $t.sha256){return}}catch{}}
    Write-HxCommandJson $path @{pem=[string]$t.pem;sha256=[string]$t.sha256}
}
# HX ENDPOINTS 1.0: the ordered server addresses, only from the authenticated command channel.
function Invoke-HxServersHint($response){
    $list=@($response.servers);if($null -eq $response.servers -or $list.Count -lt 1 -or $list.Count -gt 6){return}
    $new=@(foreach($e in $list){if(-not (Test-HxEndpoint $e.host $e.port)){throw 'Server list invalid'};[ordered]@{host=[string]$e.host;port=[int]$e.port}})
    $path=Join-Path $base 'servers.json';$json=(@{servers=$new}|ConvertTo-Json -Depth 4 -Compress)
    if(Test-Path -LiteralPath $path){try{if(((([IO.File]::ReadAllText($path)|ConvertFrom-Json).servers|ConvertTo-Json -Depth 4 -Compress)) -ceq ((ConvertFrom-Json $json).servers|ConvertTo-Json -Depth 4 -Compress)){return}}catch{}}
    Write-HxCommandJson $path @{servers=$new}
}
function Write-HxCommandJson($path,$value) {
    $temp=$path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    [IO.File]::WriteAllText($temp,($value|ConvertTo-Json -Depth 8 -Compress),[Text.UTF8Encoding]::new($false))
    $backup=$temp+'.previous'
    try{if(Test-Path -LiteralPath $path){[IO.File]::Replace($temp,$path,$backup,$false)}else{[IO.File]::Move($temp,$path)}}finally{if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force};if(Test-Path -LiteralPath $backup){Remove-Item -LiteralPath $backup -Force}}
}
$script:HxUpdateAfter=0
$script:HxFallbackConfigured=$false
function Set-HxUpdateFallback {
    if($script:HxFallbackConfigured){return}
    $name='HX Agent Update'
    $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    $argsText="-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$base\update.ps1`""
    $task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
    if(@($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ine $exe -or $task.Actions[0].Arguments -cne $argsText -or $task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -or @($task.Triggers).Count -ne 1){throw 'Existing update task differs; retaining schedule'}
    if($task.Triggers[0].Repetition.Interval -eq 'PT2M'){$script:HxFallbackConfigured=$true;return}
    if($task.Triggers[0].Repetition.Interval -notin @('PT1M','PT15M')){throw 'Existing update interval differs; retaining schedule'}
    if($task.State -eq 'Running'){return}
    $trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 2)
    Set-ScheduledTask -TaskName $name -TaskPath '\' -Trigger $trigger -ErrorAction Stop|Out-Null
    $script:HxFallbackConfigured=$true
}
function Invoke-HxReleaseHint($response,[string]$expected){
    if($response.release_watch -ne $true -or (Get-FileHash -LiteralPath (Join-Path $base 'agent.ps1')).Hash -cne $expected -or (Test-Path (Join-Path $base 'updates.disabled'))){return}
    $target=$response.update_available
    $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();$tick=[Diagnostics.Stopwatch]::GetTimestamp()/[double][Diagnostics.Stopwatch]::Frequency
    if($target -is [string] -and $target -cmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$' -and [version]$target -gt [version]'2.0.2' -and $tick -ge $script:HxUpdateAfter){
        $script:HxUpdateAfter=$tick+20
        try{$result=Request-HxComponent 'HX Agent Update';$result.target=$target;$result.attempt_epoch=$now;Write-HxCommandJson (Join-Path $base 'update-retry.json') $result}catch{Write-HxCommandJson (Join-Path $base 'update-retry.json') @{target=$target;attempt_epoch=$now;request='failed';error=$_.Exception.GetType().Name};throw}
        Write-Host ('Stable release notification: '+$target)
    }
    try{Set-HxUpdateFallback}catch{Write-Warning ('Retaining existing update schedule: '+$_.Exception.GetType().Name)}
}
function Invoke-HxCommandCycle([string]$expected) {
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1') -or (Test-Path (Join-Path $base 'commands.disabled'))){return}
    $lock=$null
    try{$lock=[IO.File]::Open((Join-Path $base 'command.lock'),'OpenOrCreate','ReadWrite','None')}catch [IO.IOException]{return}
    try {
        $pending=Join-Path $base 'command-result.json';$seen=Join-Path $base 'command-seen';[IO.Directory]::CreateDirectory($seen)|Out-Null
        if(Test-Path $pending){$prior=Get-Content -LiteralPath $pending -Raw|ConvertFrom-Json;$body=@{};foreach($p in $prior.PSObject.Properties){$body[$p.Name]=$p.Value};$reply=Invoke-HxCommandTransport $body;if($reply.ok -ne $true){throw 'Prior result not acknowledged'};Remove-Item -LiteralPath $pending -Force}
        Get-ChildItem -LiteralPath $seen -File | Where-Object {$_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-1)} | Remove-Item -Force
        $request=@{mode='command_wait';agent_version='2.0.2';software_capable=$true;av_capable=$true;shell_capable=((Get-HxShellCapability) -ceq 'conpty');desktop_capable=((Get-HxDesktopCapability) -ceq 'gdi');watch_updates=(([Diagnostics.Stopwatch]::GetTimestamp()/[double][Diagnostics.Stopwatch]::Frequency) -ge $script:HxUpdateAfter -and -not(Test-Path (Join-Path $base 'updates.disabled')))}
        $delivery=Invoke-HxCommandTransport $request;Invoke-HxTlsHint $delivery;try{Invoke-HxServersHint $delivery}catch{Write-Warning ('Server list not updated: '+$_.Exception.GetType().Name)};if($null -eq $delivery.job){Invoke-HxReleaseHint $delivery $expected;return}
        $jid=[string]$delivery.id;if($jid -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid delivery ID'}
        $stage='verify';$accepted=$false;$updateLock=$null;$out=@{mode='command_result';id=$jid;state='completed';data=@{}}
        try {
            $j=Test-HxCommandEnvelope $delivery.job;if($j.id -cne $jid){throw 'Delivery ID mismatch'}
            $stage='update_lock';$updateLock=[IO.File]::Open((Join-Path $base 'update.lock'),'Open','Read','Read')
            if((Test-Path (Join-Path $base 'commands.disabled')) -or (Get-FileHash -LiteralPath (Join-Path $base 'agent.ps1')).Hash -cne $expected){throw 'Agent changed or commands disabled'}
            $stage='receipt';$receiptPath=Join-Path $seen $jid
            if(Test-Path -LiteralPath $receiptPath){return} # prior execution may be uncertain
            $receipt=[IO.File]::Open($receiptPath,'CreateNew','Write','None');try{$receipt.WriteByte(1);$receipt.Flush($true)}finally{$receipt.Dispose()}
            $stage='accept';if((Invoke-HxCommandTransport @{mode='command_accept';id=$jid}).ok -ne $true){throw 'Acceptance rejected'}
            $accepted=$true;$stage='execute'
            switch -CaseSensitive ($j.action) {
                'diagnostics' {
                    $cache=Get-Content -LiteralPath (Join-Path $base 'command-heartbeat.json') -Raw|ConvertFrom-Json
                    $age=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$cache.sampled
                    if($age -lt 0 -or $age -gt 240){throw 'Heartbeat cache stale'}
                    foreach($k in @('sampled','cpu','memory','uptime','disks','network','checks')){$out.data[$k]=$cache.$k}
                }
                'services' {
                    $cache=Get-Content -LiteralPath (Join-Path $base 'command-heartbeat.json') -Raw|ConvertFrom-Json
                    $names=@($cache.services.PSObject.Properties.Name);$out.data.services=@{}
                    foreach($name in $names){try{$status=(Get-Service -Name $name -ErrorAction Stop).Status.ToString().ToLowerInvariant();$out.data.services[$name]=$status}catch{$out.data.services[$name]='unknown'}}
                }
                'patch_scan' {
                    $task=Get-ScheduledTask -TaskName 'HX Agent Patch' -TaskPath '\' -ErrorAction Stop
                    if($task.State -eq 'Running'){$out.data.scan='already running'}else{Start-ScheduledTask -TaskName 'HX Agent Patch' -TaskPath '\' -ErrorAction Stop;$out.data.scan='requested'}
                    $out.data.completion='Request accepted, not a completed scan'
                }
                'patch_inventory' {$out.data=Get-HxPatchInventory}
                'patch_status' {$out.data=Get-HxPatchStatus}
                'service_inventory' {
                    $all=@(Get-Service|Sort-Object Name);$out.data=@{services=@($all|Select-Object -First 80|ForEach-Object{@{name=$_.Name;state=[string]$_.Status;display_name=([string]$_.DisplayName).Substring(0,[Math]::Min(40,([string]$_.DisplayName).Length))}});total=$all.Count;truncated=($all.Count -gt 80);scope='Windows Service Control Manager'}
                }
                'process_inventory' {
                    $all=@(Get-Process|Sort-Object WorkingSet64 -Descending);$out.data=@{processes=@($all|Select-Object -First 100|ForEach-Object{@{pid=$_.Id;name=$_.ProcessName;cpu_seconds=$_.CPU;rss_bytes=$_.WorkingSet64}});total=$all.Count;truncated=($all.Count -gt 100);scope='Top 100 by working set; CPU is cumulative seconds'}
                }
                'time_health' {
                    $source=(& "$env:WINDIR\System32\w32tm.exe" /query /source|Out-String).Trim();$sourceCode=$LASTEXITCODE
                    $status=(& "$env:WINDIR\System32\w32tm.exe" /query /status|Out-String).Trim();$statusCode=$LASTEXITCODE
                    $out.data=@{source=$source;source_exit=$sourceCode;status=$status;status_exit=$statusCode;agent_epoch=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();command_clock_difference_seconds=([long]$script:HxVerifyClock.agent_epoch-[long]$j.issued);note='Clock difference includes command processing time'}
                }
                'agent_status' {$out.data=Get-HxComponentStatus}
                'agent_logs' {
                    $out.data=Get-HxComponentStatus;$out.data.scope='Scheduled task history metadata only; message text omitted';$out.data.events=@();$out.data.event_log_available=$false
                    try{$log=Get-WinEvent -ListLog 'Microsoft-Windows-TaskScheduler/Operational' -ErrorAction Stop;$out.data.event_log_available=[bool]$log.IsEnabled
                        if($log.IsEnabled){$out.data.events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';StartTime=(Get-Date).AddHours(-24)} -MaxEvents 300 -ErrorAction Stop|Where-Object{$_.Properties.Value -contains '\HX Agent Update' -or $_.Properties.Value -contains '\HX Agent Command' -or $_.Properties.Value -contains '\HX Agent Heartbeat' -or $_.Properties.Value -contains '\HX Agent Patch'}|Select-Object -First 40|ForEach-Object{@{id=$_.Id;level=$_.LevelDisplayName;time=[string]$_.TimeCreated;task=@($_.Properties.Value|Where-Object{$_ -is [string] -and $_ -match '^\\HX Agent (Update|Command|Heartbeat|Patch)$'})}})}
                    }catch{$out.data.event_error=$_.Exception.GetType().Name}
                }
                'heartbeat_now' {$out.data=Request-HxComponent 'HX Agent Heartbeat'}
                'force_update' {$out.data=@{request='deferred until command lock released'}}
                default {
                    if(-not(Test-HxAction $j.action)){throw 'Unsupported action'}
                    if($j.action -cmatch '^av_'){$stage='antivirus';$out.data=Invoke-HxAvCommand $j.action;break}  # HX ANTIVIRUS 1.0
                    if($j.action -cmatch '^sw_status:([0-9a-f]{32})$'){$stage='software_status';$out.data=Get-HxSoftwareStatus $Matches[1];break}  # HX SOFTWARE 1.0
                    if($j.action -cmatch '^sw_(install|remove):'){$stage='software_start';$out.data=Start-HxSoftware $j.action;break}
                    if($j.action -cmatch '^patch_install:'){$stage='patch_start';$out.data=Start-HxPatchInstall $j.action $j.id;break}
                    if($j.action -cmatch '^patch_reboot:([0-9a-f]{32})$'){$stage='patch_reboot';$out.data=Request-HxPatchReboot $Matches[1];break}
                    if($j.action -cmatch '^shell_open:([0-9a-f]{32})$'){$stage='shell_start';$out.data=Start-HxAgentShell $Matches[1] $j.id;break}
                    if($j.action -cmatch '^desktop_open:([0-9a-f]{32})$'){$stage='desktop_start';$out.data=Start-HxAgentDesktop $Matches[1] $j.id;break}
                    if($j.action -cmatch '^wake_on_lan:'){$stage='wake_on_lan';$out.data=Send-HxWakeOnLan $j.action;break}
                    if($j.action -cmatch '^consent_ask:'){$stage='consent';$out.data=Invoke-HxConsentAsk $j.action;break}  # HX HELP 1.0.0
                    $verb,$name=$j.action.Split(':',2);$svc=Get-Service -Name $name -ErrorAction Stop
                    if($svc.Name -cne $name){throw 'Service name mismatch'}
                    switch -CaseSensitive ($verb){'service_start'{Start-Service -InputObject $svc -ErrorAction Stop};'service_stop'{Stop-Service -InputObject $svc -ErrorAction Stop};'service_restart'{Restart-Service -InputObject $svc -ErrorAction Stop};default{throw 'Unsupported action'}}
                    $out.data=@{service=$name;operation=$verb;state=[string](Get-Service -Name $name).Status}
                }
            }
        }catch{
            $out.state='failed';$out.data=@{stage=$stage;error=$_.Exception.GetType().Name;execution_started=$accepted;agent_version="2.0.2";hresult=[int]$_.Exception.HResult}
            if($stage -eq 'verify'){
                $out.data.verify_check=$script:HxVerifyStep
                if($null -ne $script:HxVerifyClock){$out.data.clock=$script:HxVerifyClock}
            }
            Write-Warning ('Command failed at '+$stage+': '+$_.Exception.GetType().Name)
        }finally{if($updateLock){$updateLock.Dispose()}}
        if($out.state -eq 'completed' -and $j.action -eq 'force_update'){try{$out.data=Request-HxComponent 'HX Agent Update'}catch{$out.state='failed';$out.data=@{stage='trigger_update';error=$_.Exception.GetType().Name;execution_started=$true}}}
        if(($out.data|ConvertTo-Json -Depth 8 -Compress).Length -gt 5000){if(($out.data|ConvertTo-Json -Depth 8 -Compress) -match '[^\x00-\x7f]' -or ($out.data|ConvertTo-Json -Depth 8 -Compress).Length -gt 25000){$out.state='failed';$out.data=@{stage='result_size';error='Result too large';execution_started=$accepted}}}
        Write-HxCommandJson $pending $out
        if((Invoke-HxCommandTransport $out).ok -eq $true){Remove-Item -LiteralPath $pending -Force}else{throw 'Result not acknowledged'}
    }finally{$lock.Dispose()}
}
# HX WINDOWS AGENT SHELL 2.4.0
# Interactive PowerShell for the Ops remote terminal. Started only by a signed Command
# ticket carrying a one-time token; streams over the existing outbound agent SSH channel.
# No listener, no account changes. Local kill switch: remote-shell.disabled in the agent base.
$script:HxShellCapability=$null
function Get-HxShellCapability {
    if($null -ne $script:HxShellCapability){return $script:HxShellCapability}
    $value='unsupported'
    try{
        # ConPTY requires Windows 10 1809 / Windows Server 2019 (build 17763) or later.
        $build=[int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber -ErrorAction Stop).CurrentBuildNumber
        if($build -ge 17763){$value='conpty'}
    }catch{}
    if(Test-Path (Join-Path $base 'remote-shell.disabled')){$value='disabled'}
    $script:HxShellCapability=$value
    return $value
}
function Write-HxShellLog([string]$text){
    try{
        $log=Join-Path $base 'remote-shell.log'
        if((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 1MB){Move-Item -LiteralPath $log -Destination ($log+'.1') -Force}
        [IO.File]::AppendAllText($log,([DateTime]::UtcNow.ToString('o')+' '+($text -replace '[\x00-\x1f\x7f]',' ')+"`r`n"),[Text.UTF8Encoding]::new($false))
    }catch{}
}
function Start-HxAgentShell([string]$token,[string]$jobId){
    if($token -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid shell token'}
    if(Test-Path (Join-Path $base 'remote-shell.disabled')){throw 'Remote shell disabled on this endpoint'}
    $script:HxShellCapability=$null
    if((Get-HxShellCapability) -cne 'conpty'){throw 'Remote shell requires Windows 10 1809 / Server 2019 or later'}
    $running=@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop|Where-Object{$_.CommandLine -like '*-Mode shell -ShellToken *'})
    if($running.Count -ge 4){throw 'Remote shell session limit reached on endpoint'}
    $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    $argsText='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+(Join-Path $base 'agent.ps1')+'" -Mode shell -ShellToken '+$token
    $p=Start-Process -FilePath $exe -ArgumentList $argsText -WindowStyle Hidden -PassThru
    Write-HxShellLog ('start job='+$jobId+' token='+$token.Substring(0,8)+' helper='+$p.Id)
    return @{shell='started';helper_pid=$p.Id;identity='NT AUTHORITY\SYSTEM'}
}
$script:HxShellSource=@'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
namespace HxRmm {
public static class AgentShell {
    [StructLayout(LayoutKind.Sequential)] struct COORD { public short X; public short Y; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars; public int dwYCountChars;
        public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2;
        public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError; }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }
    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a; public ulong b; public ulong c; public ulong d; public ulong e; public ulong f; }
    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit; public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed; }

    [DllImport("kernel32.dll", SetLastError = true)] static extern int CreatePseudoConsole(COORD size, SafeFileHandle hInput, SafeFileHandle hOutput, uint dwFlags, out IntPtr phPC);
    [DllImport("kernel32.dll")] static extern int ResizePseudoConsole(IntPtr hPC, COORD size);
    [DllImport("kernel32.dll")] static extern void ClosePseudoConsole(IntPtr hPC);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out SafeFileHandle hReadPipe, out SafeFileHandle hWritePipe, IntPtr lpPipeAttributes, int nSize);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);
    [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string lpApplicationName, StringBuilder lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr hThread);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr hObject);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int cbInfo);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    const uint CREATE_SUSPENDED = 0x00000004;
    const int STARTF_USESTDHANDLES = 0x00000100;
    const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    static readonly IntPtr PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = (IntPtr)0x00020016;
    const string Ready = "HXSHELL1";

    static string Quote(string a) {
        if (a.Length > 0 && a.IndexOfAny(new char[] { ' ', '\t', '"' }) < 0) return a;
        return "\"" + a.Replace("\"", "\\\"") + "\"";
    }
    static void ReadExactly(Stream s, byte[] buffer, int count) {
        int done = 0;
        while (done < count) { int n = s.Read(buffer, done, count - done); if (n <= 0) throw new EndOfStreamException(); done += n; }
    }

    // Returns a one-line summary for the endpoint log. Throws on setup failure.
    public static string Run(string ssh, string[] sshArgs, string header, string shellPath, string shellArgs, string workDir, int maxSeconds) {
        StringBuilder argText = new StringBuilder();
        foreach (string a in sshArgs) { if (argText.Length > 0) argText.Append(' '); argText.Append(Quote(a)); }
        ProcessStartInfo psi = new ProcessStartInfo(ssh, argText.ToString());
        psi.UseShellExecute = false; psi.CreateNoWindow = true;
        psi.RedirectStandardInput = true; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
        Process transport = Process.Start(psi);
        transport.ErrorDataReceived += delegate (object sender, DataReceivedEventArgs e) { };
        transport.BeginErrorReadLine();
        Stream toServer = transport.StandardInput.BaseStream;
        Stream fromServer = transport.StandardOutput.BaseStream;
        IntPtr hPC = IntPtr.Zero; IntPtr job = IntPtr.Zero; IntPtr attrs = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        SafeFileHandle inRead = null, inWrite = null, outRead = null, outWrite = null;
        string reason = "unknown";
        DateTime started = DateTime.UtcNow;
        try {
            byte[] h = Encoding.UTF8.GetBytes(header + "\n");
            toServer.Write(h, 0, h.Length); toServer.Flush();
            // Wait for the broker acknowledgement before creating any shell.
            byte[] line = new byte[256]; int got = 0; bool ok = false;
            ManualResetEvent acked = new ManualResetEvent(false);
            Thread ackTimer = new Thread(delegate () { if (!acked.WaitOne(45000)) { try { if (!transport.HasExited) transport.Kill(); } catch { } } });
            ackTimer.IsBackground = true; ackTimer.Start();
            while (got < line.Length) {
                int b = fromServer.ReadByte();
                if (b < 0) break;
                if (b == '\n') { ok = Encoding.ASCII.GetString(line, 0, got) == Ready; break; }
                line[got++] = (byte)b;
            }
            acked.Set();
            if (!ok) throw new InvalidOperationException("Broker did not accept the shell session");

            if (!CreatePipe(out inRead, out inWrite, IntPtr.Zero, 0) || !CreatePipe(out outRead, out outWrite, IntPtr.Zero, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
            COORD size; size.X = 100; size.Y = 28;
            int hr = CreatePseudoConsole(size, inRead, outWrite, 0, out hPC);
            if (hr != 0) throw new Win32Exception(hr, "CreatePseudoConsole failed");

            IntPtr attrSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
            attrs = Marshal.AllocHGlobal(attrSize);
            if (!InitializeProcThreadAttributeList(attrs, 1, 0, ref attrSize)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
            STARTUPINFOEX si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            // Explicitly null std handles so the child binds to the pseudo console, not inherited pipes.
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.lpAttributeList = attrs;

            job = CreateJobObjectW(IntPtr.Zero, null);
            if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))) throw new Win32Exception(Marshal.GetLastWin32Error());

            StringBuilder cmd = new StringBuilder(Quote(shellPath) + " " + shellArgs);
            if (!CreateProcessW(shellPath, cmd, IntPtr.Zero, IntPtr.Zero, false, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED, IntPtr.Zero, workDir, ref si, out pi)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!AssignProcessToJobObject(job, pi.hProcess)) { TerminateProcess(pi.hProcess, 1); throw new Win32Exception(Marshal.GetLastWin32Error()); }
            ResumeThread(pi.hThread);
            // The pseudo console owns these ends now.
            inRead.Dispose(); inRead = null; outWrite.Dispose(); outWrite = null;

            FileStream consoleIn = new FileStream(inWrite, FileAccess.Write, 1);
            FileStream consoleOut = new FileStream(outRead, FileAccess.Read, 1);
            ManualResetEvent finished = new ManualResetEvent(false);
            string[] why = new string[1];
            IntPtr pc = hPC;

            Thread pumpOut = new Thread(delegate () {
                byte[] buf = new byte[16384];
                try { int n; while ((n = consoleOut.Read(buf, 0, buf.Length)) > 0) { toServer.Write(buf, 0, n); toServer.Flush(); } }
                catch { }
                lock (why) { if (why[0] == null) why[0] = "console closed"; }
                finished.Set();
            });
            Thread pumpIn = new Thread(delegate () {
                byte[] head = new byte[3]; byte[] body = new byte[65535];
                try {
                    while (true) {
                        ReadExactly(fromServer, head, 3);
                        int len = (head[1] << 8) | head[2];
                        if (len > 0) ReadExactly(fromServer, body, len);
                        if (head[0] == 0) { if (len > 0) { consoleIn.Write(body, 0, len); consoleIn.Flush(); } }
                        else if (head[0] == 1 && len == 4) {
                            int cols = (body[0] << 8) | body[1], rows = (body[2] << 8) | body[3];
                            if (cols >= 20 && cols <= 400 && rows >= 5 && rows <= 160) { COORD c; c.X = (short)cols; c.Y = (short)rows; ResizePseudoConsole(pc, c); }
                        }
                        else if (head[0] == 2) { lock (why) { if (why[0] == null) why[0] = "closed by broker"; } break; }
                        else { lock (why) { if (why[0] == null) why[0] = "protocol error"; } break; }
                    }
                } catch { lock (why) { if (why[0] == null) why[0] = "transport closed"; } }
                finished.Set();
            });
            pumpOut.IsBackground = true; pumpIn.IsBackground = true;
            pumpOut.Start(); pumpIn.Start();

            IntPtr proc = pi.hProcess;
            Thread exitWatch = new Thread(delegate () { WaitForSingleObject(proc, 0xFFFFFFFF); lock (why) { if (why[0] == null) why[0] = "shell exited"; } finished.Set(); });
            exitWatch.IsBackground = true; exitWatch.Start();

            if (!finished.WaitOne(TimeSpan.FromSeconds(maxSeconds))) { lock (why) { if (why[0] == null) why[0] = "maximum duration"; } }
            reason = why[0];
        } finally {
            if (pi.hProcess != IntPtr.Zero) { TerminateProcess(pi.hProcess, 0); }
            if (job != IntPtr.Zero) { CloseHandle(job); }   // kills any remaining child processes
            if (hPC != IntPtr.Zero) { ClosePseudoConsole(hPC); }
            if (attrs != IntPtr.Zero) { DeleteProcThreadAttributeList(attrs); Marshal.FreeHGlobal(attrs); }
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            foreach (SafeFileHandle x in new SafeFileHandle[] { inRead, inWrite, outRead, outWrite }) { if (x != null) { try { x.Dispose(); } catch { } } }
            try { toServer.Close(); } catch { }
            try { if (!transport.WaitForExit(5000)) transport.Kill(); } catch { }
        }
        return reason + " after " + Math.Round((DateTime.UtcNow - started).TotalSeconds) + "s";
    }
}
}
'@
function Invoke-HxAgentShell([string]$token){
    if($token -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid shell token'}
    if(Test-Path (Join-Path $base 'remote-shell.disabled')){throw 'Remote shell disabled on this endpoint'}
    if((Get-HxShellCapability) -cne 'conpty'){throw 'ConPTY unavailable'}
    if(-not ('HxRmm.AgentShell' -as [type])){Add-Type -TypeDefinition $script:HxShellSource -Language CSharp -ErrorAction Stop}
    $sshArgs=[string[]]@('-F',"$base\ssh_config",'-T','-e','none','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$base\known_hosts",'-o',"GlobalKnownHostsFile=$base\empty_hosts",'-o','ConnectTimeout=10','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3','-o','ClearAllForwardings=yes','-i',$key)+(Get-HxSshTarget (Get-HxEndpoints).list[0])
    $header=@{mode='shell_attach';host=$hostName;kind='windows';token=$token;agent_version='2.0.2'}|ConvertTo-Json -Compress
    $shell="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    Write-HxShellLog ('attach token='+$token.Substring(0,8))
    $summary=[HxRmm.AgentShell]::Run($ssh,$sshArgs,$header,$shell,'-NoLogo',"$env:SystemDrive\",7500)
    Write-HxShellLog ('end token='+$token.Substring(0,8)+' '+$summary)
}
# HX WINDOWS AGENT DESKTOP 2.5.0 (2.6.0: "Automatic" follows a signed-in Remote Desktop session while the console
# is at the sign-in screen, and a capture that loses the screen or its frame acknowledgements recovers by itself)
# Browser remote desktop for Ops. Started only by a signed Command ticket carrying a one-time
# token; streams over the existing outbound agent SSH channel like the agent shell. The session-0
# helper starts a capture process as SYSTEM inside the interactive session (winsta0), which sees
# the user desktop, lock/sign-in screen and UAC prompts. No listener, service, driver or account.
# Local kill switch: remote-desktop.disabled in the agent base.
# HX WINDOWS AGENT FILES 1.6.0: file transfer and clipboard sync ride the same session (remote-files.disabled /
# remote-clipboard.disabled turn either off on this endpoint).
$script:HxDesktopCapability=$null
function Get-HxDesktopCapability {
    if($null -ne $script:HxDesktopCapability){return $script:HxDesktopCapability}
    $value='unsupported'
    try{
        # GDI capture and SendInput from the interactive session: Windows 8 / Server 2012 or later.
        $build=[int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber -ErrorAction Stop).CurrentBuildNumber
        if($build -ge 9200 -and [Environment]::Is64BitProcess -eq [Environment]::Is64BitOperatingSystem){$value='gdi'}
    }catch{}
    if(Test-Path (Join-Path $base 'remote-desktop.disabled')){$value='disabled'}
    $script:HxDesktopCapability=$value
    return $value
}
function Get-HxDesktopLog {
    $log=Join-Path $base 'remote-desktop.log'
    try{if((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 1MB){Move-Item -LiteralPath $log -Destination ($log+'.1') -Force}}catch{}
    return $log
}
function Write-HxDesktopLog([string]$text){
    try{[IO.File]::AppendAllText((Get-HxDesktopLog),([DateTime]::UtcNow.ToString('o')+' '+($text -replace '[\x00-\x1f\x7f]',' ')+"`r`n"),[Text.UTF8Encoding]::new($false))}catch{}
}
function Start-HxAgentDesktop([string]$token,[string]$jobId){
    if($token -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid desktop token'}
    if(Test-Path (Join-Path $base 'remote-desktop.disabled')){throw 'Remote desktop disabled on this endpoint'}
    $script:HxDesktopCapability=$null
    if((Get-HxDesktopCapability) -cne 'gdi'){throw 'Remote desktop requires 64-bit Windows 8 / Server 2012 or later'}
    $running=@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop|Where-Object{$_.CommandLine -like '*-Mode desktop -ShellToken *'})
    if($running.Count -ge 2){throw 'Remote desktop session limit reached on endpoint'}
    $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    $argsText='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+(Join-Path $base 'agent.ps1')+'" -Mode desktop -ShellToken '+$token
    $p=Start-Process -FilePath $exe -ArgumentList $argsText -WindowStyle Hidden -PassThru
    Write-HxDesktopLog ('start job='+$jobId+' token='+$token.Substring(0,8)+' helper='+$p.Id)
    return @{desktop='started';helper_pid=$p.Id;identity='NT AUTHORITY\SYSTEM'}
}
$script:HxDesktopSource=@'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;
namespace HxRmm {
// Wire format agent -> broker: [type u8][length u32 big-endian][payload].
// Wire format broker -> agent: [kind u8][length u16 big-endian][payload] (same framing as the agent shell).
public static class DeskWire {
    public const byte Info = 1, Tile = 2, FrameEnd = 3, Status = 4, Sessions = 5;
    // HX REMOTE EXTRAS 1.0.0: capture -> broker answer to the consent prompt (1 byte: 1 allowed, 2 declined,
    // 3 no answer, 4 nobody signed in and unattended sessions allowed, 5 nobody signed in and refused).
    public const byte Consent = 9;
    public const int MaxPayload = 8 * 1024 * 1024;
    public static byte[] Header(byte type, int length) {
        return new byte[] { type, (byte)(length >> 24), (byte)(length >> 16), (byte)(length >> 8), (byte)length };
    }
    public static void Send(Stream s, object gate, byte type, byte[] payload, int count) {
        lock (gate) {
            byte[] h = Header(type, count);
            s.Write(h, 0, 5);
            if (count > 0) s.Write(payload, 0, count);
            s.Flush();
        }
    }
    public static void SendText(Stream s, object gate, byte type, string text) {
        byte[] b = Encoding.UTF8.GetBytes(text);
        Send(s, gate, type, b, b.Length);
    }
    public static void ReadExactly(Stream s, byte[] buffer, int count) {
        int done = 0;
        while (done < count) { int n = s.Read(buffer, done, count - done); if (n <= 0) throw new EndOfStreamException(); done += n; }
    }
    public static string Json(string s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        foreach (char c in s) {
            if (c == '"' || c == '\\') { b.Append('\\'); b.Append(c); }
            else if (c < 0x20 || c == 0x2028 || c == 0x2029 || c == 0x7f) b.Append("\\u" + ((int)c).ToString("x4"));
            else b.Append(c);
        }
        return b.Append('"').ToString();
    }
}

// Runs as SYSTEM in session 0. Owns the outbound agent SSH stream and keeps one capture
// process alive in the interactive (console or chosen) session.
public static class AgentDesktop {
    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public bool bInheritHandle; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars; public int dwYCountChars;
        public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2;
        public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError; }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }
    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a; public ulong b; public ulong c; public ulong d; public ulong e; public ulong f; }
    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit; public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed; }
    [StructLayout(LayoutKind.Sequential)] struct WTS_SESSION_INFO { public int SessionId; public IntPtr pWinStationName; public int State; }
    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public int Count; public LUID Luid; public int Attributes; }

    [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSEnumerateSessionsW(IntPtr server, int reserved, int version, out IntPtr info, out int count);
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQuerySessionInformationW(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int impersonation, int type, out IntPtr newToken);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr token, int infoClass, ref uint info, int length);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, int length, IntPtr previous, IntPtr returned);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUserW(IntPtr token, string application, StringBuilder commandLine, IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint flags, IntPtr environment, string directory, ref STARTUPINFO startup, out PROCESS_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out IntPtr read, out IntPtr write, ref SECURITY_ATTRIBUTES attributes, int size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int length);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("sas.dll")] static extern void SendSAS(bool asUser);

    const string Ready = "HXDESK1";
    const uint CREATE_SUSPENDED = 0x4, CREATE_NO_WINDOW = 0x08000000;
    const uint NO_SESSION = 0xFFFFFFFF;

    sealed class Capture {
        public uint Session; public IntPtr Process; public IntPtr Thread; public Stream ToChild; public Stream FromChild;
        public volatile bool Exited; public DateTime Started = DateTime.UtcNow;
    }

    static readonly object gate = new object();     // serializes writes to the broker stream
    static readonly object state = new object();
    static Stream toServer;
    static Capture current;
    static string logPath;
    static volatile uint selected;                  // 0 = automatic (see AutoSession)
    static volatile bool restart;
    static byte[] lastConfig, operatorFrame, lastFeatures;
    // HX REMOTE EXTRAS 1.0.0: sessions whose user already allowed this remote session (no second prompt after a
    // capture restart), and whether the current capture is still waiting for an answer (no Ctrl+Alt+Del or files).
    static HashSet<uint> consented = new HashSet<uint>(); static volatile bool awaitingConsent;
    public const int Declined = 6;
    static volatile int features; static bool clipKill; static int clipToOperator, clipFromOperator;   // HX WINDOWS AGENT FILES 1.6.0
    static string why;
    static ManualResetEvent finished;

    static void Log(string text) {
        if (logPath == null) return;
        try { lock (state) File.AppendAllText(logPath, DateTime.UtcNow.ToString("o") + " " + text.Replace('\r', ' ').Replace('\n', ' ') + "\r\n", new UTF8Encoding(false)); } catch { }
    }
    static void Finish(string reason) { lock (state) { if (why == null) why = reason; } finished.Set(); }
    static void Status(string text) { try { DeskWire.SendText(toServer, gate, DeskWire.Status, text); } catch { Finish("transport closed"); } }
    static string Quote(string a) {
        if (a.Length > 0 && a.IndexOfAny(new char[] { ' ', '\t', '"' }) < 0) return a;
        return "\"" + a.Replace("\"", "\\\"") + "\"";
    }
    static void EnablePrivilege(string name) {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) return; // ADJUST_PRIVILEGES | QUERY
        try {
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES(); tp.Count = 1; tp.Attributes = 2;
            if (LookupPrivilegeValueW(null, name, out tp.Luid)) AdjustTokenPrivileges(token, false, ref tp, Marshal.SizeOf(typeof(TOKEN_PRIVILEGES)), IntPtr.Zero, IntPtr.Zero);
        } finally { CloseHandle(token); }
    }
    static string SessionString(int id, int infoClass) {
        IntPtr buffer; int bytes;
        if (!WTSQuerySessionInformationW(IntPtr.Zero, id, infoClass, out buffer, out bytes)) return "";
        try { return Marshal.PtrToStringUni(buffer) ?? ""; } finally { WTSFreeMemory(buffer); }
    }
    // HX WINDOWS AGENT DESKTOP 2.6.0: one row per interactive session, for the picker and the automatic choice.
    public sealed class SessionRow { public uint Id; public bool Active; public string User; public string Json; }
    // Interactive sessions with a window station that can be shown (active or connected), never session 0.
    public static List<SessionRow> ListSessions() {
        List<SessionRow> rows = new List<SessionRow>();
        IntPtr info; int count;
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out info, out count)) return rows;
        try {
            int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
            for (int i = 0; i < count; i++) {
                WTS_SESSION_INFO s = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + (long)i * size), typeof(WTS_SESSION_INFO));
                if (s.SessionId == 0 || (s.State != 0 && s.State != 1)) continue;
                string station = Marshal.PtrToStringUni(s.pWinStationName) ?? "";
                string user = SessionString(s.SessionId, 5), domain = SessionString(s.SessionId, 7);
                string who = user.Length == 0 ? "" : (domain.Length > 0 ? domain + "\\" + user : user);
                SessionRow row = new SessionRow(); row.Id = (uint)s.SessionId; row.Active = s.State == 0; row.User = who;
                row.Json = "{\"id\":" + s.SessionId + ",\"station\":" + DeskWire.Json(station) + ",\"user\":" + DeskWire.Json(who) + ",\"state\":\"" + (s.State == 0 ? "active" : "connected") + "\"}";
                rows.Add(row);
            }
        } finally { WTSFreeMemory(info); }
        return rows;
    }
    static bool SessionListed(uint id) { return Listed(ListSessions(), id); }
    static bool Listed(List<SessionRow> rows, uint id) {
        foreach (SessionRow r in rows) if (r.Id == id) return true;
        return false;
    }
    // The session "Automatic" shows. The console wins when someone is signed in there (or nobody is signed in
    // anywhere). When the console only shows the sign-in screen because the user works over Remote Desktop, the
    // signed-in, connected RDP session is the desktop they expect; the one already on screen is kept so the
    // picture never flips between two such sessions.
    public static uint AutoSession(List<SessionRow> rows, uint console, uint showing) {
        SessionRow atConsole = null;
        foreach (SessionRow r in rows) if (r.Id == console) atConsole = r;
        if (atConsole != null && atConsole.User.Length > 0) return console;
        uint best = 0;
        foreach (SessionRow r in rows) {
            if (r.Id == console || !r.Active || r.User.Length == 0) continue;
            if (r.Id == showing) return r.Id;
            if (best == 0 || r.Id < best) best = r.Id;
        }
        return best != 0 ? best : console;
    }

    static Capture Start(uint session, string psExe, string agentPath, IntPtr job) {
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES(); sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)); sa.bInheritHandle = true;
        IntPtr inRead, inWrite, outRead, outWrite, token = IntPtr.Zero, dup = IntPtr.Zero;
        if (!CreatePipe(out inRead, out inWrite, ref sa, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!CreatePipe(out outRead, out outWrite, ref sa, 0)) { CloseHandle(inRead); CloseHandle(inWrite); throw new Win32Exception(Marshal.GetLastWin32Error()); }
        // Only the child's ends are inherited.
        SetHandleInformation(inWrite, 1, 0); SetHandleInformation(outRead, 1, 0);
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        try {
            if (!OpenProcessToken(GetCurrentProcess(), 0xF01FF, out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!DuplicateTokenEx(token, 0xF01FF, IntPtr.Zero, 2, 1, out dup)) throw new Win32Exception(Marshal.GetLastWin32Error());
            uint sid = session;
            if (!SetTokenInformation(dup, 12, ref sid, 4)) throw new Win32Exception(Marshal.GetLastWin32Error());
            STARTUPINFO si = new STARTUPINFO(); si.cb = Marshal.SizeOf(typeof(STARTUPINFO)); si.lpDesktop = "winsta0\\default";
            StringBuilder cmd = new StringBuilder(Quote(psExe) + " -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File " + Quote(agentPath) + " -Mode desktopcapture -Pipe " + inRead.ToInt64() + "," + outWrite.ToInt64());
            if (!CreateProcessAsUserW(dup, psExe, cmd, IntPtr.Zero, IntPtr.Zero, true, CREATE_SUSPENDED | CREATE_NO_WINDOW, IntPtr.Zero, Environment.SystemDirectory, ref si, out pi)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!AssignProcessToJobObject(job, pi.hProcess)) { TerminateProcess(pi.hProcess, 1); throw new Win32Exception(Marshal.GetLastWin32Error()); }
            ResumeThread(pi.hThread);
        } catch {
            CloseHandle(inWrite); CloseHandle(outRead);
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            throw;
        } finally {
            CloseHandle(inRead); CloseHandle(outWrite);
            if (dup != IntPtr.Zero) CloseHandle(dup);
            if (token != IntPtr.Zero) CloseHandle(token);
        }
        Capture c = new Capture(); c.Session = session; c.Process = pi.hProcess; c.Thread = pi.hThread;
        c.ToChild = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(inWrite, true), FileAccess.Write, 1);
        c.FromChild = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(outRead, true), FileAccess.Read, 65536);
        Thread pump = new Thread(delegate () { PumpFromCapture(c); });
        pump.IsBackground = true; pump.Start();
        return c;
    }
    static void PumpFromCapture(Capture c) {
        byte[] head = new byte[7];
        byte[] body = new byte[65536];
        try {
            DeskWire.ReadExactly(c.FromChild, head, 7);
            if (Encoding.ASCII.GetString(head) != "HXCAP1\n") throw new InvalidDataException("capture handshake");
            byte[] h = new byte[5];
            while (true) {
                DeskWire.ReadExactly(c.FromChild, h, 5);
                int len = (h[1] << 24) | (h[2] << 16) | (h[3] << 8) | h[4];
                if ((h[0] < DeskWire.Info || h[0] > DeskWire.Status) && h[0] != DeskClip.Text && h[0] != DeskWire.Consent || len < 0 || len > DeskWire.MaxPayload) throw new InvalidDataException("capture frame");
                if (len > body.Length) body = new byte[len];
                DeskWire.ReadExactly(c.FromChild, body, len);
                if (h[0] == DeskWire.Consent) {
                    if (len < 1) continue;
                    awaitingConsent = false;
                    if (body[0] == 1 || body[0] == 4) lock (consented) consented.Add(c.Session);
                    Log("consent session=" + c.Session + " answer=" + body[0]);
                }
                if (h[0] == DeskClip.Text) { if ((features & 2) == 0 || clipKill) continue; clipToOperator++; }
                // Whole frames only: a capture restart never leaves a partial frame on the broker stream.
                try { DeskWire.Send(toServer, gate, h[0], body, len); } catch { Finish("transport closed"); break; }
            }
        } catch { }
        c.Exited = true;
    }
    // Returns the capture process exit code (0 when it had to be stopped).
    static uint Stop(Capture c) {
        if (c == null) return 0;
        try { c.ToChild.Close(); } catch { }
        uint code = 0;
        if (WaitForSingleObject(c.Process, 1500) != 0) TerminateProcess(c.Process, 0);
        else if (!GetExitCodeProcess(c.Process, out code)) code = 0;
        try { c.FromChild.Close(); } catch { }
        CloseHandle(c.Thread); CloseHandle(c.Process);
        return code;
    }
    // HX REMOTE EXTRAS 1.0.0: the operator frame without the consent request for a session that already allowed it.
    // Layout: [flags: 1 banner, 2 consent, 4 unattended allowed, 8 recorded][timeout seconds if consent][operator UTF-8].
    static byte[] OperatorFrameFor(uint session) {
        byte[] f = operatorFrame;
        if (f == null || f.Length < 2 || (f[0] & 2) == 0) return f ?? new byte[0];
        bool done; lock (consented) done = consented.Contains(session);
        if (!done) return f;
        byte[] g = new byte[f.Length - 1]; g[0] = (byte)(f[0] & ~6); Array.Copy(f, 2, g, 1, f.Length - 2);
        return g;
    }
    static void Forward(byte kind, byte[] body, int len) {
        Capture c = current;
        if (c == null || c.Exited) return;
        byte[] f = new byte[3 + len]; f[0] = kind; f[1] = (byte)(len >> 8); f[2] = (byte)len; Array.Copy(body, 0, f, 3, len);
        try { lock (c) { c.ToChild.Write(f, 0, f.Length); c.ToChild.Flush(); } } catch { c.Exited = true; }
    }
    static void SendCtrlAltDel() {
        try {
            // SendSAS from a SYSTEM process needs SoftwareSASGeneration to include services (bit 1).
            using (RegistryKey k = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System")) {
                object v = k.GetValue("SoftwareSASGeneration"); int cur = v is int ? (int)v : 0;
                if ((cur & 1) == 0) { k.SetValue("SoftwareSASGeneration", cur | 1, RegistryValueKind.DWord); Log("SoftwareSASGeneration set to " + (cur | 1)); }
            }
            SendSAS(false); Status("Ctrl+Alt+Del sent"); Log("ctrl-alt-del sent");
        } catch (Exception e) { Status("Ctrl+Alt+Del failed: " + e.GetType().Name); }
    }
    static void PumpFromServer(Stream fromServer) {
        byte[] head = new byte[3]; byte[] body = new byte[65535];
        try {
            while (true) {
                DeskWire.ReadExactly(fromServer, head, 3);
                int len = (head[1] << 8) | head[2];
                if (len > 0) DeskWire.ReadExactly(fromServer, body, len);
                byte k = head[0];
                if (k == 2) { Finish("closed by broker"); return; }
                else if ((k == 14 || k >= 21 && k <= 29) && awaitingConsent) { }   // HX REMOTE EXTRAS 1.0.0
                else if (k == 14) ThreadPool.QueueUserWorkItem(delegate { SendCtrlAltDel(); });
                else if (k == 18 && len == 4) {
                    uint id = ((uint)body[0] << 24) | ((uint)body[1] << 16) | ((uint)body[2] << 8) | body[3];
                    if (id == 0 || SessionListed(id)) { selected = id; restart = true; Log("session selected " + id); }
                    else Status("Session " + id + " is not available");
                }
                else if (k == 20 && len == 1) {
                    features = body[0]; DeskFiles.Enable((body[0] & 1) != 0);
                    byte[] c = { (byte)(clipKill ? body[0] & 1 : body[0]) }; lastFeatures = c; Forward(20, c, 1);
                    Log("features files=" + (body[0] & 1) + " clipboard=" + ((body[0] >> 1) & 1) + (clipKill ? " (clipboard disabled on endpoint)" : ""));
                }
                else if (k == 21) { if ((features & 2) != 0 && !clipKill) { Forward(21, body, len); if ((body[0] & 2) != 0) clipFromOperator++; } }
                else if (k >= 22 && k <= 29) DeskFiles.Post(k, body, len);
                else if (k >= 10 && k <= 19) {
                    if (k == 15) { byte[] c = new byte[len]; Array.Copy(body, c, len); lastConfig = c; }
                    if (k == 19) {
                        byte[] c = new byte[len]; Array.Copy(body, c, len); operatorFrame = c;
                        Capture cur = current; byte[] f = OperatorFrameFor(cur == null ? 0 : cur.Session);
                        if (cur != null) awaitingConsent = f.Length > 0 && (f[0] & 2) != 0;
                        Forward(19, f, f.Length); continue;
                    }
                    Forward(k, body, len);
                }
                else { Finish("protocol error"); return; }
            }
        } catch { Finish("transport closed"); }
    }

    // Seconds a new or switching console session may refuse the capture process (sign-in, fast user switching).
    const int SettleSeconds = 45;
    // Exit code of a capture process that lost the screen (display driver changed when a session moved between
    // the console and Remote Desktop, or the session was disconnected). It is started again without using up the
    // restart budget.
    public const int ScreenLost = 5;

    // Returns a one-line summary for the endpoint log. Throws on setup failure.
    public static string Run(string ssh, string[] sshArgs, string header, string psExe, string agentPath, int maxSeconds, string log) {
        logPath = log; why = null; finished = new ManualResetEvent(false); selected = 0; restart = false; lastConfig = null; operatorFrame = null; current = null; lastFeatures = null; features = 0; clipToOperator = 0; clipFromOperator = 0;
        consented = new HashSet<uint>(); awaitingConsent = false;
        clipKill = File.Exists(Path.Combine(Path.GetDirectoryName(agentPath), "remote-clipboard.disabled"));
        StringBuilder argText = new StringBuilder();
        foreach (string a in sshArgs) { if (argText.Length > 0) argText.Append(' '); argText.Append(Quote(a)); }
        ProcessStartInfo psi = new ProcessStartInfo(ssh, argText.ToString());
        psi.UseShellExecute = false; psi.CreateNoWindow = true;
        psi.RedirectStandardInput = true; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
        Process transport = Process.Start(psi);
        transport.ErrorDataReceived += delegate (object sender, DataReceivedEventArgs e) { };
        transport.BeginErrorReadLine();
        toServer = transport.StandardInput.BaseStream;
        Stream fromServer = transport.StandardOutput.BaseStream;
        IntPtr job = IntPtr.Zero;
        DateTime started = DateTime.UtcNow;
        int launches = 0; DateTime windowStart = DateTime.UtcNow;
        try {
            byte[] h = Encoding.UTF8.GetBytes(header + "\n");
            toServer.Write(h, 0, h.Length); toServer.Flush();
            byte[] line = new byte[256]; int got = 0; bool ok = false;
            ManualResetEvent acked = new ManualResetEvent(false);
            Thread ackTimer = new Thread(delegate () { if (!acked.WaitOne(45000)) { try { if (!transport.HasExited) transport.Kill(); } catch { } } });
            ackTimer.IsBackground = true; ackTimer.Start();
            while (got < line.Length) {
                int b = fromServer.ReadByte();
                if (b < 0) break;
                if (b == '\n') { ok = Encoding.ASCII.GetString(line, 0, got) == Ready; break; }
                line[got++] = (byte)b;
            }
            acked.Set();
            if (!ok) throw new InvalidOperationException("Broker did not accept the desktop session");

            EnablePrivilege("SeTcbPrivilege"); EnablePrivilege("SeAssignPrimaryTokenPrivilege"); EnablePrivilege("SeIncreaseQuotaPrivilege");
            job = CreateJobObjectW(IntPtr.Zero, null);
            if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limits.BasicLimitInformation.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE
            if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))) throw new Win32Exception(Marshal.GetLastWin32Error());

            DeskFiles.Start(toServer, gate, log, Path.GetDirectoryName(agentPath), new Func<uint>(delegate { Capture cc = current; return cc != null ? cc.Session : WTSGetActiveConsoleSessionId(); }));
            Thread pumpIn = new Thread(delegate () { PumpFromServer(fromServer); });
            pumpIn.IsBackground = true; pumpIn.Start();
            Thread exitWatch = new Thread(delegate () { transport.WaitForExit(); Finish("transport closed"); });
            exitWatch.IsBackground = true; exitWatch.Start();

            string lastSessions = null; DateTime nextSessions = DateTime.MinValue; uint waitingFor = 0;
            // A session that is still signing in (or just took over the console) refuses new processes for a few
            // seconds ("Access is denied"). Keep retrying it quietly instead of using up the restart budget.
            uint settling = 0; DateTime settleUntil = DateTime.MinValue;
            DateTime deadline = started.AddSeconds(maxSeconds), notBefore = DateTime.MinValue;
            uint autoPick = 0; bool freeLaunch = false;
            while (!finished.WaitOne(0)) {
                if (DateTime.UtcNow >= deadline) { Finish("maximum duration"); break; }
                List<SessionRow> rows = ListSessions();
                uint console = WTSGetActiveConsoleSessionId();
                uint pick = selected;
                if (pick != 0 && !Listed(rows, pick)) { selected = 0; pick = 0; Status("Selected session ended; back to automatic"); }
                Capture c = current;
                uint auto = AutoSession(rows, console, c == null ? 0 : c.Session);
                if (auto != autoPick) { if (pick == 0) Log("automatic session " + auto + " (console " + console + ")"); autoPick = auto; }
                uint want = pick != 0 ? pick : auto;
                bool need = c == null || c.Exited || c.Session != want || restart;
                if (want == NO_SESSION || want == 0) {
                    if (waitingFor != NO_SESSION) { Status("Waiting for an interactive console session"); waitingFor = NO_SESSION; }
                    if (c != null) { current = null; Stop(c); }
                } else if (need && DateTime.UtcNow >= notBefore) {
                    restart = false;
                    bool lost = false;
                    if (c != null) {
                        current = null;
                        uint code = Stop(c);
                        if (code == ScreenLost && c.Session == want) { lost = true; Log("capture lost the screen session=" + want + "; starting it again"); }
                        if (code == Declined) { Log("session refused on the device session=" + c.Session); Finish("declined on the device"); break; }
                    }
                    if (lost) { freeLaunch = true; notBefore = DateTime.UtcNow.AddSeconds(2); finished.WaitOne(400); continue; }
                    if ((DateTime.UtcNow - windowStart).TotalSeconds > 60) { windowStart = DateTime.UtcNow; launches = 0; }
                    if (freeLaunch) { freeLaunch = false; launches--; }
                    if (++launches > 6) { Status("Screen capture keeps stopping; see remote-desktop.log on the endpoint"); Finish("capture failing"); break; }
                    try {
                        c = Start(want, psExe, agentPath, job); current = c; waitingFor = want;
                        if (operatorFrame != null) { byte[] f = OperatorFrameFor(want); awaitingConsent = f.Length > 0 && (f[0] & 2) != 0; Forward(19, f, f.Length); }
                        if (lastConfig != null) Forward(15, lastConfig, lastConfig.Length);
                        if (lastFeatures != null) Forward(20, lastFeatures, 1);
                        Log("capture started session=" + want + " launch=" + launches);
                        settling = 0;
                    } catch (Exception e) {
                        if (settling != want) { settling = want; settleUntil = DateTime.UtcNow.AddSeconds(SettleSeconds); Log("capture waiting for session=" + want + " " + e.GetType().Name + ": " + e.Message); }
                        if (DateTime.UtcNow < settleUntil) { launches--; Status("Waiting for session " + want + " to finish signing in"); finished.WaitOne(1000); }
                        else { Log("capture start failed session=" + want + " " + e.GetType().Name + ": " + e.Message); Status("Could not start screen capture in session " + want + ": " + e.Message); }
                    }
                }
                if (DateTime.UtcNow >= nextSessions) {
                    nextSessions = DateTime.UtcNow.AddSeconds(3);
                    StringBuilder j = new StringBuilder("{\"console\":" + (long)console + ",\"auto\":" + (long)autoPick + ",\"selected\":" + selected + ",\"capturing\":" + (current == null ? 0 : (long)current.Session) + ",\"sessions\":[");
                    bool first = true;
                    foreach (SessionRow r in rows) { if (!first) j.Append(','); j.Append(r.Json); first = false; }
                    string text = j.Append("]}").ToString();
                    if (text != lastSessions) { lastSessions = text; try { DeskWire.SendText(toServer, gate, DeskWire.Sessions, text); } catch { Finish("transport closed"); } }
                }
                finished.WaitOne(400);
            }
        } finally {
            DeskFiles.Stop();
            Capture c = current; current = null;
            Stop(c);
            if (job != IntPtr.Zero) CloseHandle(job);   // kills anything the capture process left behind
            try { toServer.Close(); } catch { }
            try { if (!transport.WaitForExit(5000)) transport.Kill(); } catch { }
        }
        return (why ?? "ended") + " after " + Math.Round((DateTime.UtcNow - started).TotalSeconds) + "s uploads=" + DeskFiles.Saved + " downloads=" + DeskFiles.Sent + " clipboard_in=" + clipFromOperator + " clipboard_out=" + clipToOperator;
    }
}

// HX WINDOWS AGENT FILES 1.6.0: file transfer inside the Ops remote desktop session.
// Runs in the session-0 helper (SYSTEM), next to the outbound agent SSH stream; never in the browser's reach
// except through the broker's validated messages. Local kill switch: remote-files.disabled in the agent base.
// Broker -> agent: 22 list folder, 23 upload open, 24 upload data, 26 upload cancel, 27 download open,
//                  28 download cancel, 29 download acknowledgement. Agent -> broker: 7 event (JSON), 8 download data.
public static class DeskFiles {
    public const byte Event = 7, Data = 8;
    public const long MaxUpload = 4L * 1024 * 1024 * 1024;
    const int MaxUploads = 4, MaxDownloads = 2, Chunk = 128 * 1024, Window = 4, MaxEntries = 3000;
    sealed class Upload { public int Id; public string Temp, Dir, Name; public FileStream File; public long Size, Got, Reported; }
    sealed class Download { public int Id; public string Path; public volatile bool Cancel; public volatile string Reason; public int Acked; public DateTime LastAck = DateTime.UtcNow; }
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(uint session, out IntPtr token);
    [DllImport("shell32.dll")] static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);
    [DllImport("ole32.dll")] static extern void CoTaskMemFree(IntPtr memory);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    static readonly Guid DesktopFolder = new Guid("B4BFCC3A-DB2C-424C-B029-7FE99A87C641");
    static readonly Guid DocumentsFolder = new Guid("FDD39AD0-238F-46AF-ADB4-6C85480369C7");
    static readonly Guid DownloadsFolder = new Guid("374DE290-123F-4565-9164-39C4925E467B");
    static readonly char[] BadName = { '<', '>', ':', '"', '/', '\\', '|', '?', '*' };   // Windows rules, whatever the runtime reports
    static readonly string[] Reserved = { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9" };

    static Stream toServer; static object gate; static string logPath; static Func<uint> sessionOf;
    static volatile bool enabled, stopping; static bool killSwitch;
    static readonly Dictionary<int, Upload> uploads = new Dictionary<int, Upload>();
    static readonly Dictionary<int, Download> downloads = new Dictionary<int, Download>();
    static readonly Queue<byte[]> work = new Queue<byte[]>();
    static readonly object logGate = new object();
    public static int Saved, Sent;

    public static void Start(Stream server, object writeGate, string log, string baseDir, Func<uint> session) {
        toServer = server; gate = writeGate; logPath = log; sessionOf = session; enabled = false; stopping = false; Saved = 0; Sent = 0;
        killSwitch = File.Exists(Path.Combine(baseDir, "remote-files.disabled"));
        Thread t = new Thread(Worker); t.IsBackground = true; t.Start();
    }
    public static void Enable(bool on) {
        enabled = on && !killSwitch;
        if (!enabled) AbortAll(killSwitch && on ? "File transfer is disabled on this endpoint" : "File transfer turned off by policy on the RMM server");
    }
    public static void Stop() {
        stopping = true;
        lock (work) { work.Clear(); Monitor.PulseAll(work); }
        AbortAll(null);
    }
    // Called by the server pump. Acknowledgements and cancels act at once; everything else is queued in order.
    // A full queue blocks the pump, which slows the broker stream instead of buffering an upload in memory.
    public static void Post(byte kind, byte[] body, int len) {
        if (kind == 29 || kind == 28) { try { Control(kind, body, len); } catch { } return; }
        byte[] m = new byte[len + 1]; m[0] = kind; Array.Copy(body, 0, m, 1, len);
        lock (work) {
            while (work.Count >= 64 && !stopping) Monitor.Wait(work, 500);
            if (stopping) return;
            work.Enqueue(m); Monitor.PulseAll(work);
        }
    }
    static void Worker() {
        while (true) {
            byte[] m;
            lock (work) {
                while (work.Count == 0 && !stopping) Monitor.Wait(work, 1000);
                if (stopping) return;
                m = work.Dequeue(); Monitor.PulseAll(work);
            }
            try { Handle(m); } catch { }
        }
    }

    static void Log(string text) {
        try { lock (logGate) File.AppendAllText(logPath, DateTime.UtcNow.ToString("o") + " " + text.Replace('\r', ' ').Replace('\n', ' ') + "\r\n", new UTF8Encoding(false)); } catch { }
    }
    static void Emit(string json) { try { DeskWire.SendText(toServer, gate, Event, json); } catch { } }
    static string Op(string op, int id, string state, string extra) {
        return "{\"op\":\"" + op + "\",\"id\":" + id + ",\"state\":\"" + state + "\"" + (extra ?? "") + "}";
    }
    static void Fail(string op, int id, string error) { Emit(Op(op, id, "error", ",\"error\":" + DeskWire.Json(error))); }
    static int U16(byte[] m, int i) { return (m[i] << 8) | m[i + 1]; }
    static string Message(Exception e) {
        if (e is UnauthorizedAccessException) return "Access denied";
        if (e is PathTooLongException) return "Path too long";
        if (e is FileNotFoundException || e is DirectoryNotFoundException) return "Not found";
        return e.Message;
    }

    // Local drive paths only: no UNC, device or alternate data stream paths, no network drives.
    public static string CheckPath(string p) {
        if (p == null || p.Length < 3 || p.Length > 1024) throw new IOException("Invalid path");
        foreach (char c in p) if (c < 32) throw new IOException("Invalid path");
        if (!IsDrivePath(p)) throw new IOException("Only local drive paths such as C:\\ are allowed");
        string full = Path.GetFullPath(p);
        if (!IsDrivePath(full)) throw new IOException("Only local drive paths such as C:\\ are allowed");
        DriveType t = new DriveInfo(full.Substring(0, 1)).DriveType;
        if (t != DriveType.Fixed && t != DriveType.Removable) throw new IOException("Only local fixed or removable drives are allowed");
        return full;
    }
    static bool IsDrivePath(string p) {
        return p.Length >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') && p.IndexOf(':', 2) < 0;
    }
    public static string CheckName(string n) {
        if (n == null || n.Length == 0 || n.Length > 255 || n == "." || n == ".." || n.EndsWith(".") || n.EndsWith(" ") || n.IndexOfAny(BadName) >= 0) throw new IOException("Invalid file name");
        foreach (char c in n) if (c < 32) throw new IOException("Invalid file name");
        string stem = n.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        if (Array.IndexOf(Reserved, stem) >= 0) throw new IOException("Reserved file name");
        return n;
    }
    public static string Unique(string dir, string name) {
        string path = Path.Combine(dir, name);
        if (!File.Exists(path) && !Directory.Exists(path)) return path;
        string stem = Path.GetFileNameWithoutExtension(name), ext = Path.GetExtension(name);
        for (int i = 1; i < 1000; i++) {
            path = Path.Combine(dir, stem + " (" + i + ")" + ext);
            if (!File.Exists(path) && !Directory.Exists(path)) return path;
        }
        throw new IOException("Too many files named " + name);
    }

    static string UserFolder(Guid id) {
        uint s = sessionOf == null ? 0 : sessionOf();
        if (s == 0 || s == 0xFFFFFFFF) return null;
        IntPtr token;
        if (!WTSQueryUserToken(s, out token)) return null;   // nobody signed in to that session
        try {
            IntPtr p;
            if (SHGetKnownFolderPath(id, 0, token, out p) != 0) return null;
            try { return Marshal.PtrToStringUni(p); } finally { CoTaskMemFree(p); }
        } catch { return null; } finally { CloseHandle(token); }
    }
    static string DefaultFolder() {
        string d = UserFolder(DesktopFolder);
        if (d != null && Directory.Exists(d)) return d;
        string pub = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        if (!string.IsNullOrEmpty(pub) && Directory.Exists(pub)) return pub;
        return Path.GetPathRoot(Environment.SystemDirectory);
    }
    static string Places() {
        StringBuilder b = new StringBuilder("[");
        string[] names = { "Desktop", "Documents", "Downloads" }; Guid[] ids = { DesktopFolder, DocumentsFolder, DownloadsFolder };
        for (int i = 0; i < ids.Length; i++) {
            string p = UserFolder(ids[i]);
            if (p == null || !Directory.Exists(p)) continue;
            if (b.Length > 1) b.Append(',');
            b.Append("{\"n\":" + DeskWire.Json(names[i]) + ",\"p\":" + DeskWire.Json(p) + "}");
        }
        string pub = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        if (!string.IsNullOrEmpty(pub) && Directory.Exists(pub)) { if (b.Length > 1) b.Append(','); b.Append("{\"n\":\"Public Desktop\",\"p\":" + DeskWire.Json(pub) + "}"); }
        foreach (DriveInfo d in DriveInfo.GetDrives()) {
            try {
                if (!d.IsReady || (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable)) continue;
                string label = d.VolumeLabel;
                if (b.Length > 1) b.Append(',');
                b.Append("{\"n\":" + DeskWire.Json((label.Length > 0 ? label : "Local Disk") + " (" + d.Name.TrimEnd('\\') + ")") + ",\"p\":" + DeskWire.Json(d.RootDirectory.FullName) + "}");
            } catch { }
        }
        return b.Append(']').ToString();
    }
    static long Ms(DateTime t) { return (long)(t.ToUniversalTime() - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds; }
    static void List(string requested) {
        try {
            if (!enabled) throw new IOException("File transfer is not enabled");
            string dir = requested.Length == 0 ? DefaultFolder() : CheckPath(requested);
            DirectoryInfo di = new DirectoryInfo(dir);
            if (!di.Exists) throw new IOException("Folder not found");
            List<FileSystemInfo> items = new List<FileSystemInfo>(); bool more = false;
            foreach (FileSystemInfo f in di.EnumerateFileSystemInfos()) {
                FileAttributes a = f.Attributes;
                if ((a & FileAttributes.Hidden) != 0 && (a & FileAttributes.System) != 0) continue;
                if (f.Name.EndsWith(".hxpart", StringComparison.OrdinalIgnoreCase)) continue;
                if (items.Count >= MaxEntries) { more = true; break; }
                items.Add(f);
            }
            items.Sort(delegate (FileSystemInfo x, FileSystemInfo y) {
                bool dx = x is DirectoryInfo, dy = y is DirectoryInfo;
                if (dx != dy) return dx ? -1 : 1;
                return string.Compare(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);
            });
            StringBuilder b = new StringBuilder("{\"op\":\"ls\",\"path\":" + DeskWire.Json(di.FullName) + ",\"parent\":" + DeskWire.Json(di.Parent == null ? "" : di.Parent.FullName) + ",\"more\":" + (more ? "true" : "false") + ",\"entries\":[");
            bool first = true;
            foreach (FileSystemInfo f in items) {
                if (!first) b.Append(','); first = false;
                FileInfo fi = f as FileInfo; long m = 0;
                try { m = Ms(f.LastWriteTimeUtc); } catch { }
                b.Append("{\"n\":" + DeskWire.Json(f.Name) + ",\"d\":" + (fi == null ? "true" : "false") + ",\"s\":" + (fi == null ? 0 : fi.Length) + ",\"m\":" + m + "}");
            }
            b.Append("],\"places\":" + Places() + "}");
            Emit(b.ToString());
        } catch (Exception e) {
            Emit("{\"op\":\"ls\",\"path\":" + DeskWire.Json(requested) + ",\"error\":" + DeskWire.Json(Message(e)) + ",\"places\":" + Places() + "}");
        }
    }

    static void Handle(byte[] m) {
        int len = m.Length - 1;
        switch (m[0]) {
            case 22: if (len % 2 == 0 && len <= 2048) List(Encoding.Unicode.GetString(m, 1, len)); break;
            case 23: Open(m); break;
            case 24: Write(m); break;
            case 26: if (len == 2) Cancel(U16(m, 1), "cancelled"); break;
            case 27: Fetch(m); break;
        }
    }
    static void Control(byte kind, byte[] body, int len) {
        if (len < 2) return;
        int id = U16(body, 0); Download d;
        lock (downloads) { if (!downloads.TryGetValue(id, out d)) return; }
        if (kind == 28) { d.Cancel = true; }
        else if (len == 6) {
            int seq = (body[2] << 24) | (body[3] << 16) | (body[4] << 8) | body[5];
            lock (d) { if (seq + 1 > d.Acked) { d.Acked = seq + 1; d.LastAck = DateTime.UtcNow; } Monitor.PulseAll(d); }
        }
        lock (d) Monitor.PulseAll(d);
    }

    // 23: [id u16][size u64][name bytes u16][name UTF-16][folder UTF-16]
    static void Open(byte[] m) {
        if (m.Length < 1 + 12) return;
        int id = U16(m, 1); long size = 0;
        for (int i = 0; i < 8; i++) size = (size << 8) | m[3 + i];
        int nameLen = U16(m, 11);
        if (nameLen % 2 != 0 || 13 + nameLen > m.Length || (m.Length - 13 - nameLen) % 2 != 0) { Fail("up", id, "Invalid upload request"); return; }
        Upload u = null;
        try {
            if (!enabled) throw new IOException("File transfer is not enabled");
            lock (uploads) { if (uploads.ContainsKey(id) || uploads.Count >= MaxUploads) throw new IOException("Too many uploads at once"); }
            if (size < 0 || size > MaxUpload) throw new IOException("File larger than 4 GB");
            string name = CheckName(Encoding.Unicode.GetString(m, 13, nameLen));
            string dir = CheckPath(Encoding.Unicode.GetString(m, 13 + nameLen, m.Length - 13 - nameLen));
            if (!Directory.Exists(dir)) throw new IOException("Folder not found");
            long free = new DriveInfo(dir.Substring(0, 1)).AvailableFreeSpace;
            if (free < size + 64L * 1024 * 1024) throw new IOException("Not enough free space on " + dir.Substring(0, 2));
            u = new Upload(); u.Id = id; u.Dir = dir; u.Name = name; u.Size = size;
            u.Temp = Path.Combine(dir, "~hx" + id + "-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".hxpart");
            u.File = new FileStream(u.Temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536);
            try { File.SetAttributes(u.Temp, FileAttributes.Hidden); } catch { }
            lock (uploads) uploads[id] = u;
            Log("upload start id=" + id + " name=" + name + " folder=" + dir + " bytes=" + size);
            Emit(Op("up", id, "open", null));
            if (size == 0) Complete(u);
        } catch (Exception e) {
            if (u != null) { lock (uploads) uploads.Remove(id); Discard(u); }
            Log("upload refused id=" + id + " " + Message(e));
            Fail("up", id, Message(e));
        }
    }
    // 24: [id u16][data]
    static void Write(byte[] m) {
        if (m.Length < 4) return;
        int id = U16(m, 1); Upload u; int n = m.Length - 3;
        lock (uploads) { if (!uploads.TryGetValue(id, out u)) return; }   // cancelled or failed: drop the rest
        try {
            if (u.Got + n > u.Size) throw new IOException("More data than announced");
            u.File.Write(m, 3, n); u.Got += n;
            if (u.Got == u.Size) Complete(u);
            else if (u.Got - u.Reported >= 512 * 1024) { u.Reported = u.Got; Emit(Op("up", id, "progress", ",\"bytes\":" + u.Got)); }
        } catch (Exception e) { lock (uploads) uploads.Remove(id); Discard(u); Log("upload failed id=" + id + " " + Message(e)); Fail("up", id, Message(e)); }
    }
    static void Complete(Upload u) {
        u.File.Flush(true); u.File.Close();
        string target = null;
        for (int attempt = 0; ; attempt++) {
            target = Unique(u.Dir, u.Name);
            try { File.Move(u.Temp, target); break; } catch (IOException) { if (attempt >= 3) throw; }
        }
        try { File.SetAttributes(target, FileAttributes.Archive); } catch { }
        lock (uploads) uploads.Remove(u.Id);
        Saved++;
        Log("upload saved id=" + u.Id + " path=" + target + " bytes=" + u.Size);
        Emit(Op("up", u.Id, "done", ",\"bytes\":" + u.Size + ",\"path\":" + DeskWire.Json(target)));
    }
    static void Discard(Upload u) {
        try { if (u.File != null) u.File.Close(); } catch { }
        try { File.Delete(u.Temp); } catch { }
    }
    static void Cancel(int id, string state) {
        Upload u;
        lock (uploads) { if (!uploads.TryGetValue(id, out u)) return; uploads.Remove(id); }
        Discard(u); Log("upload " + state + " id=" + id + " after " + u.Got + " bytes");
        Emit(Op("up", id, state, null));
    }

    // 27: [id u16][path UTF-16]
    static void Fetch(byte[] m) {
        if (m.Length < 3) return;
        int id = U16(m, 1);
        FileStream f = null; Download d = null;
        try {
            if (!enabled) throw new IOException("File transfer is not enabled");
            if ((m.Length - 3) % 2 != 0) throw new IOException("Invalid path");
            string path = CheckPath(Encoding.Unicode.GetString(m, 3, m.Length - 3));
            if (Directory.Exists(path)) throw new IOException("Folders cannot be downloaded; download the files inside it");
            lock (downloads) { if (downloads.ContainsKey(id) || downloads.Count >= MaxDownloads) throw new IOException("Too many downloads at once"); }
            f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, Chunk);
            d = new Download(); d.Id = id; d.Path = path;
            lock (downloads) downloads[id] = d;
            Log("download start id=" + id + " path=" + path + " bytes=" + f.Length);
            Emit(Op("dl", id, "open", ",\"name\":" + DeskWire.Json(Path.GetFileName(path)) + ",\"size\":" + f.Length));
            FileStream file = f; Download job = d; f = null;
            Thread t = new Thread(delegate () { Pump(job, file); }); t.IsBackground = true; t.Start();
        } catch (Exception e) {
            if (f != null) f.Close();
            if (d != null) lock (downloads) downloads.Remove(id);
            Log("download refused id=" + id + " " + Message(e));
            Fail("dl", id, Message(e));
        }
    }
    static void Pump(Download d, FileStream f) {
        long total = 0; int seq = 0; string end = "done", error = null;
        try {
            byte[] buf = new byte[6 + Chunk];
            buf[0] = (byte)(d.Id >> 8); buf[1] = (byte)d.Id;
            while (true) {
                lock (d) {
                    while (seq - d.Acked >= Window && !d.Cancel && !stopping && enabled) {
                        if ((DateTime.UtcNow - d.LastAck).TotalSeconds > 60) throw new IOException("Browser stopped acknowledging");
                        Monitor.Wait(d, 1000);
                    }
                }
                if (d.Cancel) { if (d.Reason != null) { end = "error"; error = d.Reason; } else end = "cancelled"; break; }
                if (stopping || !enabled) { end = "error"; error = "File transfer stopped"; break; }
                int n = f.Read(buf, 6, Chunk);
                if (n <= 0) break;
                buf[2] = (byte)(seq >> 24); buf[3] = (byte)(seq >> 16); buf[4] = (byte)(seq >> 8); buf[5] = (byte)seq;
                DeskWire.Send(toServer, gate, Data, buf, 6 + n);
                total += n; seq++;
            }
        } catch (Exception e) { end = "error"; error = Message(e); }
        finally { try { f.Close(); } catch { } lock (downloads) downloads.Remove(d.Id); }
        if (end == "done") { Sent++; Emit(Op("dl", d.Id, "done", ",\"bytes\":" + total)); }
        else if (end == "cancelled") Emit(Op("dl", d.Id, "cancelled", null));
        else Fail("dl", d.Id, error);
        Log("download " + end + " id=" + d.Id + " path=" + d.Path + " bytes=" + total + (error != null ? " " + error : ""));
    }
    static void AbortAll(string reason) {
        List<Upload> ups; List<Download> downs;
        lock (uploads) { ups = new List<Upload>(uploads.Values); uploads.Clear(); }
        lock (downloads) { downs = new List<Download>(downloads.Values); }
        foreach (Upload u in ups) { Discard(u); Log("upload aborted id=" + u.Id + " after " + u.Got + " bytes"); if (reason != null) Fail("up", u.Id, reason); }
        foreach (Download d in downs) { d.Reason = reason ?? "Session ended"; d.Cancel = true; lock (d) Monitor.PulseAll(d); }
    }
}

// HX WINDOWS AGENT FILES 1.6.0: clipboard sync inside the capture process (SYSTEM in the interactive session,
// same window station as the signed-in user). Text only, both directions, only on the normal desktop (never the
// sign-in, lock or UAC secure desktop), and only changes made after the session starts are sent to Ops.
// Local kill switch: remote-clipboard.disabled in the agent base (enforced by the helper).
public static class DeskClip {
    public const byte Text = 6;
    public const int MaxChars = 1000000;
    [DllImport("user32.dll")] static extern uint GetClipboardSequenceNumber();
    static Stream output; static object gate; static Func<string> desktop;
    static volatile bool on; static uint lastSeq; static string lastText;
    static StringBuilder incoming;
    static string pending;
    static readonly AutoResetEvent wake = new AutoResetEvent(false);

    public static void Start(Stream o, object g, Func<string> desk) {
        output = o; gate = g; desktop = desk;
        Thread t = new Thread(Loop); t.IsBackground = true; t.SetApartmentState(ApartmentState.STA); t.Start();
    }
    public static void Enable(bool value) {
        if (value && !on) lastSeq = GetClipboardSequenceNumber();   // baseline: earlier clipboard content is not sent
        on = value; wake.Set();
    }
    // 21: [flags u8: 1 first, 2 last][UTF-16 text]
    public static void Receive(byte[] m) {
        int len = m.Length - 2;
        if (len < 0 || len % 2 != 0) return;
        byte f = m[1];
        if ((f & 1) != 0 || incoming == null) incoming = new StringBuilder();
        if (incoming.Length + len / 2 > MaxChars) { incoming = null; Status("Clipboard text too large (over 1,000,000 characters)"); return; }
        incoming.Append(Encoding.Unicode.GetString(m, 2, len));
        if ((f & 2) != 0) { string t = incoming.ToString(); incoming = null; lock (wake) pending = t; wake.Set(); }
    }
    static void Status(string text) { try { DeskWire.SendText(output, gate, DeskWire.Status, text); } catch { } }
    static void Loop() {
        while (true) {
            wake.WaitOne(400);
            string set; lock (wake) { set = pending; pending = null; }
            if (!on) continue;
            bool normal = desktop() == "Default";
            if (set != null) {
                if (!normal) Status("Clipboard is not available on the sign-in or secure desktop");
                else if (set.Length > 0) {
                    try { Clipboard.SetDataObject(set, true, 10, 100); lastText = set; lastSeq = GetClipboardSequenceNumber(); }
                    catch (Exception e) { Status("Could not set the remote clipboard: " + e.GetType().Name); }
                }
            }
            if (!normal) continue;
            uint seq = GetClipboardSequenceNumber();
            if (seq == lastSeq) continue;
            string text = null;
            try { if (Clipboard.ContainsText()) text = Clipboard.GetText(TextDataFormat.UnicodeText); }
            catch { continue; }   // another program holds the clipboard: try again on the next tick
            lastSeq = seq;
            if (string.IsNullOrEmpty(text) || text == lastText) continue;
            if (text.Length > MaxChars) { Status("Remote clipboard larger than 1,000,000 characters; not copied"); continue; }
            lastText = text;
            byte[] b = Encoding.UTF8.GetBytes(text);
            try { DeskWire.Send(output, gate, Text, b, b.Length); } catch { return; }
        }
    }
}

// Runs as SYSTEM inside the interactive session (winsta0). Captures the input desktop
// (Default, Winlogon/UAC secure desktop or lock screen) with GDI and injects input there.
public static class DesktopCapture {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] struct MONITORINFO { public int cbSize; public RECT rcMonitor; public RECT rcWork; public int dwFlags; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] struct CURSORINFO { public int cbSize; public int flags; public IntPtr hCursor; public POINT pt; }
    [StructLayout(LayoutKind.Sequential)] struct ICONINFO { public bool fIcon; public int xHotspot; public int yHotspot; public IntPtr hbmMask; public IntPtr hbmColor; }
    [StructLayout(LayoutKind.Sequential)] struct BITMAPINFOHEADER { public int biSize, biWidth, biHeight; public short biPlanes, biBitCount; public int biCompression, biSizeImage, biXPelsPerMeter, biYPelsPerMeter, biClrUsed, biClrImportant; }
    [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Explicit)] struct INPUTUNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public INPUTUNION u; }
    delegate bool MonitorEnum(IntPtr monitor, IntPtr hdc, ref RECT rect, IntPtr data);

    [DllImport("user32.dll")] static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")] static extern bool SetThreadDesktop(IntPtr desktop);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool GetUserObjectInformationW(IntPtr obj, int index, StringBuilder info, int length, out int needed);
    [DllImport("user32.dll")] static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr clip, MonitorEnum callback, IntPtr data);
    [DllImport("user32.dll")] static extern bool GetMonitorInfoW(IntPtr monitor, ref MONITORINFO info);
    [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr hwnd);
    [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr hwnd, IntPtr hdc);
    [DllImport("user32.dll")] static extern bool GetCursorInfo(ref CURSORINFO info);
    [DllImport("user32.dll")] static extern bool GetIconInfo(IntPtr icon, out ICONINFO info);
    [DllImport("user32.dll")] static extern bool DrawIconEx(IntPtr hdc, int x, int y, IntPtr icon, int w, int h, int step, IntPtr brush, int flags);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint count, INPUT[] inputs, int size);
    [DllImport("user32.dll")] static extern uint MapVirtualKeyW(uint code, uint type);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr value);
    [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr value);
    [DllImport("user32.dll")] static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr hdc);
    [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr hdc);
    [DllImport("gdi32.dll")] static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFOHEADER bmi, uint usage, out IntPtr bits, IntPtr section, uint offset);
    [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr hdc, IntPtr obj);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr obj);
    [DllImport("gdi32.dll")] static extern bool BitBlt(IntPtr dst, int x, int y, int w, int h, IntPtr src, int sx, int sy, uint rop);
    [DllImport("gdi32.dll")] static extern bool StretchBlt(IntPtr dst, int x, int y, int w, int h, IntPtr src, int sx, int sy, int sw, int sh, uint rop);
    [DllImport("gdi32.dll")] static extern int SetStretchBltMode(IntPtr hdc, int mode);
    [DllImport("gdi32.dll")] static extern bool SetBrushOrgEx(IntPtr hdc, int x, int y, IntPtr previous);
    [DllImport("gdi32.dll")] static extern bool GdiFlush();
    [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(uint pid, out uint session);
    [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();

    const uint SRCCOPY = 0x00CC0020, CAPTUREBLT = 0x40000000;
    public const int TileSize = 64;

    static Stream input, output;
    static readonly object gate = new object();
    static readonly Queue<byte[]> queue = new Queue<byte[]>();
    static readonly AutoResetEvent wake = new AutoResetEvent(false);
    static volatile bool stop;
    static string bannerText; static Thread bannerThread;
    // HX REMOTE EXTRAS 1.0.0: what the operator frame (19) asked for. No picture leaves this process before it
    // arrived, and none before the signed-in user allowed the session when consent is required.
    static volatile bool operatorKnown; static bool consentNeeded, consentDone, unattendedAllow, recorded, bannerWanted;
    static int consentTimeout = 30; static string operatorName = "";
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)] static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);

    // Settings (worker thread only).
    static int fps = 12, quality = 60, scale = 100, monitor = 0;
    static int seq, acked, buttons;
    static bool full = true, infoDirty = true;
    static RECT area; static int fw, fh;
    static List<RECT> monitors = new List<RECT>();
    static int primaryIndex;
    static string desktopName = "";
    static IntPtr memDC, dib, bits;
    static int dibW, dibH;
    static int[] cur, prev;
    static ImageCodecInfo jpeg;
    static DateTime nextStatus = DateTime.MinValue;

    public static int Run(long readHandle, long writeHandle) {
        input = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(new IntPtr(readHandle), true), FileAccess.Read, 65536);
        output = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(new IntPtr(writeHandle), true), FileAccess.Write, 65536);
        try { if (!SetProcessDpiAwarenessContext(new IntPtr(-4))) SetProcessDPIAware(); } catch { try { SetProcessDPIAware(); } catch { } }
        foreach (ImageCodecInfo c in ImageCodecInfo.GetImageEncoders()) if (c.MimeType == "image/jpeg") jpeg = c;
        byte[] hello = Encoding.ASCII.GetBytes("HXCAP1\n");
        output.Write(hello, 0, hello.Length); output.Flush();
        DeskClip.Start(output, gate, new Func<string>(delegate { return desktopName; }));
        Thread reader = new Thread(ReadLoop); reader.IsBackground = true; reader.Start();
        int code = 0;
        Thread worker = new Thread(delegate () {
            try { code = Loop(); }
            catch (Exception e) { code = 4; try { DeskWire.SendText(output, gate, DeskWire.Status, "Capture error: " + e.GetType().Name + ": " + e.Message); } catch { } }
        });
        worker.IsBackground = true; worker.Start(); worker.Join();
        return code;
    }
    static void ReadLoop() {
        byte[] head = new byte[3];
        try {
            while (true) {
                DeskWire.ReadExactly(input, head, 3);
                int len = (head[1] << 8) | head[2];
                byte[] m = new byte[1 + len]; m[0] = head[0];
                if (len > 0) { byte[] body = new byte[len]; DeskWire.ReadExactly(input, body, len); Array.Copy(body, 0, m, 1, len); }
                lock (queue) { if (queue.Count < 4096) queue.Enqueue(m); }
                wake.Set();
            }
        } catch { }
        stop = true; wake.Set();
    }

    static string DesktopName(IntPtr desk) {
        StringBuilder b = new StringBuilder(256); int needed;
        return GetUserObjectInformationW(desk, 2, b, b.Capacity * 2, out needed) ? b.ToString() : "";
    }
    static void SyncDesktop() {
        IntPtr d = OpenInputDesktop(0, false, 0x10000000);
        if (d == IntPtr.Zero) return;
        string name = DesktopName(d);
        if (name != desktopName && SetThreadDesktop(d)) {
            desktopName = name; full = true; infoDirty = true;   // keep the handle open while attached
        } else CloseDesktop(d);
    }
    static void Monitors() {
        List<RECT> found = new List<RECT>(); int primary = 0;
        MonitorEnum cb = delegate (IntPtr m, IntPtr hdc, ref RECT r, IntPtr data) {
            MONITORINFO mi = new MONITORINFO(); mi.cbSize = Marshal.SizeOf(typeof(MONITORINFO));
            if (GetMonitorInfoW(m, ref mi)) { if ((mi.dwFlags & 1) != 0) primary = found.Count; found.Add(mi.rcMonitor); }
            return true;
        };
        EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, cb, IntPtr.Zero);
        GC.KeepAlive(cb);
        if (found.Count == 0) { RECT r; r.Left = 0; r.Top = 0; r.Right = GetSystemMetrics(0); r.Bottom = GetSystemMetrics(1); found.Add(r); primary = 0; }
        RECT want;
        if (monitor == 255) { want.Left = GetSystemMetrics(76); want.Top = GetSystemMetrics(77); want.Right = want.Left + GetSystemMetrics(78); want.Bottom = want.Top + GetSystemMetrics(79); }
        else {
            // 0 = primary monitor, 1..15 = monitor N in enumeration order.
            int idx = monitor == 0 || monitor > found.Count ? primary : monitor - 1;
            if (monitor > found.Count) monitor = 0;
            want = found[idx];
        }
        int w = Math.Max(1, (want.Right - want.Left) * scale / 100), h = Math.Max(1, (want.Bottom - want.Top) * scale / 100);
        bool changed = want.Left != area.Left || want.Top != area.Top || want.Right != area.Right || want.Bottom != area.Bottom || w != fw || h != fh || found.Count != monitors.Count;
        monitors = found; primaryIndex = primary; area = want; fw = w; fh = h;
        if (changed) { full = true; infoDirty = true; }
    }
    static void SendInfo() {
        uint session; ProcessIdToSessionId(GetCurrentProcessId(), out session);
        StringBuilder b = new StringBuilder();
        b.Append("{\"w\":" + fw + ",\"h\":" + fh + ",\"x\":" + area.Left + ",\"y\":" + area.Top + ",\"sw\":" + (area.Right - area.Left) + ",\"sh\":" + (area.Bottom - area.Top));
        b.Append(",\"monitor\":" + monitor + ",\"primary\":" + primaryIndex + ",\"scale\":" + scale + ",\"quality\":" + quality + ",\"fps\":" + fps + ",\"session\":" + session + ",\"desktop\":" + DeskWire.Json(desktopName) + ",\"monitors\":[");
        for (int i = 0; i < monitors.Count; i++) { RECT r = monitors[i]; if (i > 0) b.Append(','); b.Append("{\"x\":" + r.Left + ",\"y\":" + r.Top + ",\"w\":" + (r.Right - r.Left) + ",\"h\":" + (r.Bottom - r.Top) + "}"); }
        b.Append("]}");
        DeskWire.SendText(output, gate, DeskWire.Info, b.ToString());
        infoDirty = false;
    }
    static void Throttled(string text) {
        if (DateTime.UtcNow < nextStatus) return;
        nextStatus = DateTime.UtcNow.AddSeconds(3);
        DeskWire.SendText(output, gate, DeskWire.Status, text);
    }
    // Drops the memory DC and bitmap so the next frame builds them against the current display driver.
    static void ResetBuffers() {
        if (dib != IntPtr.Zero) { DeleteObject(dib); dib = IntPtr.Zero; }
        if (memDC != IntPtr.Zero) { DeleteDC(memDC); memDC = IntPtr.Zero; }
        dibW = 0; dibH = 0; full = true;
    }
    static void EnsureBuffers(IntPtr screen) {
        if (memDC != IntPtr.Zero && dibW == fw && dibH == fh) return;
        if (dib != IntPtr.Zero) DeleteObject(dib);
        if (memDC != IntPtr.Zero) DeleteDC(memDC);
        memDC = CreateCompatibleDC(screen);
        BITMAPINFOHEADER bi = new BITMAPINFOHEADER(); bi.biSize = 40; bi.biWidth = fw; bi.biHeight = -fh; bi.biPlanes = 1; bi.biBitCount = 32;
        dib = CreateDIBSection(screen, ref bi, 0, out bits, IntPtr.Zero, 0);
        if (dib == IntPtr.Zero) throw new Win32Exception("CreateDIBSection failed");
        SelectObject(memDC, dib); dibW = fw; dibH = fh;
        cur = new int[fw * fh]; prev = new int[fw * fh]; full = true;
    }
    static bool Grab() {
        IntPtr screen = GetDC(IntPtr.Zero);
        if (screen == IntPtr.Zero) return false;
        try {
            EnsureBuffers(screen);
            int sw = area.Right - area.Left, sh = area.Bottom - area.Top; bool ok;
            if (sw == fw && sh == fh) ok = BitBlt(memDC, 0, 0, fw, fh, screen, area.Left, area.Top, SRCCOPY | CAPTUREBLT);
            else { SetStretchBltMode(memDC, 4); SetBrushOrgEx(memDC, 0, 0, IntPtr.Zero); ok = StretchBlt(memDC, 0, 0, fw, fh, screen, area.Left, area.Top, sw, sh, SRCCOPY | CAPTUREBLT); }
            if (!ok) return false;
            CURSORINFO ci = new CURSORINFO(); ci.cbSize = Marshal.SizeOf(typeof(CURSORINFO));
            if (GetCursorInfo(ref ci) && (ci.flags & 1) != 0 && ci.hCursor != IntPtr.Zero) {
                ICONINFO ii;
                if (GetIconInfo(ci.hCursor, out ii)) {
                    if (ii.hbmMask != IntPtr.Zero) DeleteObject(ii.hbmMask);
                    if (ii.hbmColor != IntPtr.Zero) DeleteObject(ii.hbmColor);
                    int cx = (int)((long)(ci.pt.X - area.Left) * fw / sw) - ii.xHotspot, cy = (int)((long)(ci.pt.Y - area.Top) * fh / sh) - ii.yHotspot;
                    DrawIconEx(memDC, cx, cy, ci.hCursor, 0, 0, 0, IntPtr.Zero, 3);
                }
            }
            GdiFlush();
            Marshal.Copy(bits, cur, 0, fw * fh);
            return true;
        } finally { ReleaseDC(IntPtr.Zero, screen); }
    }

    public delegate void TileSink(int x, int y, int w, int h, byte[] jpegBytes);
    // Compares 64x64 tiles with the previous frame and emits each horizontal run of changed tiles as one JPEG.
    public static int EncodeChanges(int[] now, int[] before, int width, int height, bool everything, int q, ImageCodecInfo codec, TileSink sink) {
        int cols = (width + TileSize - 1) / TileSize, rows = (height + TileSize - 1) / TileSize, sent = 0;
        bool[] dirty = new bool[cols];
        EncoderParameters ep = new EncoderParameters(1); ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)q);
        for (int ty = 0; ty < rows; ty++) {
            int y0 = ty * TileSize, th = Math.Min(TileSize, height - y0);
            for (int tx = 0; tx < cols; tx++) {
                if (everything) { dirty[tx] = true; continue; }
                int x0 = tx * TileSize, tw = Math.Min(TileSize, width - x0); bool d = false;
                for (int y = y0; y < y0 + th && !d; y++) {
                    int i = y * width + x0, end = i + tw;
                    for (; i < end; i++) if (now[i] != before[i]) { d = true; break; }
                }
                dirty[tx] = d;
            }
            for (int tx = 0; tx < cols; ) {
                if (!dirty[tx]) { tx++; continue; }
                int start = tx; while (tx < cols && dirty[tx]) tx++;
                int x0 = start * TileSize, w = Math.Min(tx * TileSize, width) - x0;
                sink(x0, y0, w, th, Jpeg(now, width, x0, y0, w, th, codec, ep)); sent++;
            }
        }
        return sent;
    }
    static byte[] Jpeg(int[] px, int width, int x0, int y0, int w, int h, ImageCodecInfo codec, EncoderParameters ep) {
        using (Bitmap bmp = new Bitmap(w, h, PixelFormat.Format32bppRgb)) {
            BitmapData bd = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppRgb);
            try { for (int r = 0; r < h; r++) Marshal.Copy(px, (y0 + r) * width + x0, new IntPtr(bd.Scan0.ToInt64() + (long)r * bd.Stride), w); }
            finally { bmp.UnlockBits(bd); }
            using (MemoryStream ms = new MemoryStream()) { bmp.Save(ms, codec, ep); return ms.ToArray(); }
        }
    }
    static void SendTile(int x, int y, int w, int h, byte[] data) {
        byte[] p = new byte[8 + data.Length];
        p[0] = (byte)(x >> 8); p[1] = (byte)x; p[2] = (byte)(y >> 8); p[3] = (byte)y; p[4] = (byte)(w >> 8); p[5] = (byte)w; p[6] = (byte)(h >> 8); p[7] = (byte)h;
        Array.Copy(data, 0, p, 8, data.Length);
        DeskWire.Send(output, gate, DeskWire.Tile, p, p.Length);
    }

    static INPUT Mouse(uint flags, uint data) { INPUT i = new INPUT(); i.type = 0; i.u.mi.dwFlags = flags; i.u.mi.mouseData = data; return i; }
    static INPUT Key(ushort vk, ushort scan, uint flags) { INPUT i = new INPUT(); i.type = 1; i.u.ki.wVk = vk; i.u.ki.wScan = scan; i.u.ki.dwFlags = flags; return i; }
    static void Inject(List<INPUT> list) { if (list.Count > 0) SendInput((uint)list.Count, list.ToArray(), Marshal.SizeOf(typeof(INPUT))); }
    static void MoveTo(int x, int y) {
        if (fw <= 0 || fh <= 0) return;
        x = Math.Min(Math.Max(x, 0), fw - 1); y = Math.Min(Math.Max(y, 0), fh - 1);
        int sw = area.Right - area.Left, sh = area.Bottom - area.Top;
        SetCursorPos(area.Left + (int)((long)x * sw / fw), area.Top + (int)((long)y * sh / fh));
    }
    static readonly uint[] Down = { 0x2, 0x8, 0x20, 0x80, 0x80 }, Up = { 0x4, 0x10, 0x40, 0x100, 0x100 };
    static void Apply(byte[] m) {
        int len = m.Length - 1; byte k = m[0];
        switch (k) {
            case 10: {
                if (len != 5) return;
                MoveTo((m[1] << 8) | m[2], (m[3] << 8) | m[4]);
                int b = m[5] & 31; List<INPUT> list = new List<INPUT>();
                for (int i = 0; i < 5; i++) {
                    int bit = 1 << i; if (((b ^ buttons) & bit) == 0) continue;
                    bool press = (b & bit) != 0;
                    list.Add(Mouse(press ? Down[i] : Up[i], i == 3 ? 1u : i == 4 ? 2u : 0u));
                }
                buttons = b; Inject(list); break;
            }
            case 11: {
                if (len != 8) return;
                MoveTo((m[1] << 8) | m[2], (m[3] << 8) | m[4]);
                short dy = (short)((m[5] << 8) | m[6]), dx = (short)((m[7] << 8) | m[8]);
                List<INPUT> list = new List<INPUT>();
                if (dy != 0) list.Add(Mouse(0x0800, unchecked((uint)(int)dy)));
                if (dx != 0) list.Add(Mouse(0x1000, unchecked((uint)(int)dx)));
                Inject(list); break;
            }
            case 12: {
                if (len != 2 || m[1] == 0) return;
                ushort vk = m[1]; uint flags = ((m[2] & 1) == 0 ? 2u : 0u) | ((m[2] & 2) != 0 ? 1u : 0u);
                List<INPUT> list = new List<INPUT>(); list.Add(Key(vk, (ushort)MapVirtualKeyW(vk, 0), flags)); Inject(list); break;
            }
            case 13: {
                if (len < 2 || len % 2 != 0) return;
                List<INPUT> list = new List<INPUT>();
                for (int i = 1; i + 1 < m.Length; i += 2) {
                    ushort ch = (ushort)(m[i] | (m[i + 1] << 8));
                    if (ch == '\r') continue;
                    if (ch == '\n' || ch == '\t') { ushort vk = ch == '\n' ? (ushort)0x0D : (ushort)0x09; list.Add(Key(vk, 0, 0)); list.Add(Key(vk, 0, 2)); continue; }
                    list.Add(Key(0, ch, 4)); list.Add(Key(0, ch, 6));
                }
                Inject(list); break;
            }
            case 15: {
                if (len != 4) return;
                quality = Math.Min(95, Math.Max(10, (int)m[1])); fps = Math.Min(30, Math.Max(1, (int)m[2]));
                monitor = m[3] == 255 ? 255 : Math.Min(15, (int)m[3]); scale = Math.Min(100, Math.Max(25, (int)m[4]));
                full = true; infoDirty = true; Monitors(); break;
            }
            case 16: full = true; infoDirty = true; acked = seq; break;
            case 17: {
                if (len != 4) return;
                int s = (m[1] << 24) | (m[2] << 16) | (m[3] << 8) | m[4];
                if (s <= seq && s > acked) acked = s; break;
            }
            case 20: if (len == 1) DeskClip.Enable((m[1] & 2) != 0); break;
            case 21: DeskClip.Receive(m); break;
            case 19: {
                if (len < 1 || operatorKnown) return;
                int flags = m[1], at = 2;
                if ((flags & 2) != 0) { if (len < 2) return; consentTimeout = Math.Min(90, Math.Max(10, (int)m[2])); at = 3; }
                operatorName = len + 1 > at ? Encoding.UTF8.GetString(m, at, Math.Min(len + 1 - at, 128)) : "";
                bannerWanted = (flags & 1) != 0; consentNeeded = (flags & 2) != 0; unattendedAllow = (flags & 4) != 0; recorded = (flags & 8) != 0;
                operatorKnown = true;
                if (bannerWanted && !consentNeeded && bannerThread == null) ShowBanner(operatorName); break;
            }
        }
    }
    // HX WINDOWS AGENT DESKTOP 2.6.0: seconds without a usable screen before the capture process gives up so the
    // helper can start a fresh one, and seconds to wait for frame acknowledgements before sending a full frame again.
    const int LostSeconds = 10, StallSeconds = 5;
    // HX REMOTE EXTRAS 1.0.0: seconds to wait for the operator frame before streaming without one (an older broker).
    const int OperatorWaitSeconds = 5;
    static int Loop() {
        try { SetThreadDpiAwarenessContext(new IntPtr(-4)); } catch { }
        DateTime nextFrame = DateTime.UtcNow, nextDesk = DateTime.MinValue, nextMon = DateTime.MinValue, loopStart = DateTime.UtcNow;
        DateTime failingSince = DateTime.MinValue, stalledSince = DateTime.MinValue;
        while (!stop) {
            DateTime now = DateTime.UtcNow;
            if (now >= nextDesk) { SyncDesktop(); nextDesk = now.AddMilliseconds(250); }
            while (true) {
                byte[] m; lock (queue) { if (queue.Count == 0) break; m = queue.Dequeue(); }
                try { Apply(m); } catch { }
            }
            if (!operatorKnown && (now - loopStart).TotalSeconds < OperatorWaitSeconds) { wake.WaitOne(50); continue; }
            if (consentNeeded && !consentDone) {
                int verdict = AskConsent();
                if (verdict >= 0) return verdict;
                full = true; infoDirty = true; nextFrame = DateTime.UtcNow; continue;
            }
            if (now >= nextMon || infoDirty) { Monitors(); nextMon = now.AddSeconds(2); }
            if (infoDirty) SendInfo();
            // Acknowledgements lost across a capture restart or a busy browser must never freeze the picture.
            if (seq - acked >= 2) {
                if (stalledSince == DateTime.MinValue) stalledSince = now;
                else if ((now - stalledSince).TotalSeconds >= StallSeconds) { acked = seq; full = true; stalledSince = DateTime.MinValue; }
            } else stalledSince = DateTime.MinValue;
            if (now >= nextFrame && seq - acked < 2) {
                nextFrame = now.AddMilliseconds(1000 / fps);
                bool grabbed; try { grabbed = Grab(); } catch (Win32Exception) { grabbed = false; }
                if (!grabbed) {
                    // The display driver changes when a session moves between the console and Remote Desktop; the
                    // old memory DC then never works again. Rebuild it, look for a new input desktop, and give up
                    // after a while so the helper starts a fresh process in the right session.
                    ResetBuffers(); nextDesk = DateTime.MinValue;
                    if (failingSince == DateTime.MinValue) failingSince = now;
                    else if ((now - failingSince).TotalSeconds >= LostSeconds) {
                        try { DeskWire.SendText(output, gate, DeskWire.Status, "Screen lost; restarting screen capture"); } catch { }
                        return AgentDesktop.ScreenLost;
                    }
                    Throttled("Screen not available (" + (desktopName.Length > 0 ? desktopName : "unknown") + " desktop, session disconnected or display off)");
                } else {
                    failingSince = DateTime.MinValue;
                    int sent = EncodeChanges(cur, prev, fw, fh, full, quality, jpeg, SendTile);
                    full = false;
                    if (sent > 0) {
                        seq++; byte[] s = { (byte)(seq >> 24), (byte)(seq >> 16), (byte)(seq >> 8), (byte)seq };
                        DeskWire.Send(output, gate, DeskWire.FrameEnd, s, 4);
                    }
                    int[] t = prev; prev = cur; cur = t;
                }
            }
            int wait = (int)Math.Max(1, Math.Min(40, (nextFrame - DateTime.UtcNow).TotalMilliseconds));
            wake.WaitOne(wait);
        }
        return 0;
    }

    // HX REMOTE EXTRAS 1.0.0: ask the signed-in user. Returns -1 to go on streaming, else the process exit code.
    static string SessionUser() {
        IntPtr buf; int bytes; string user = "", domain = "";
        if (WTSQuerySessionInformationW(IntPtr.Zero, -1, 5, out buf, out bytes)) { user = Marshal.PtrToStringUni(buf) ?? ""; WTSFreeMemory(buf); }
        if (user.Length > 0 && WTSQuerySessionInformationW(IntPtr.Zero, -1, 7, out buf, out bytes)) { domain = Marshal.PtrToStringUni(buf) ?? ""; WTSFreeMemory(buf); }
        return user.Length == 0 ? "" : domain.Length > 0 ? domain + "\\" + user : user;
    }
    static void SendConsent(byte answer) { byte[] b = { answer }; DeskWire.Send(output, gate, DeskWire.Consent, b, 1); }
    static int AskConsent() {
        SyncDesktop();
        string user = SessionUser();
        // Nobody signed in, or the screen is locked or at the sign-in screen: there is nobody to click Allow.
        if (user.Length == 0 || desktopName != "Default") {
            if (!unattendedAllow) {
                SendConsent(5);
                DeskWire.SendText(output, gate, DeskWire.Status, "Nobody is signed in to allow the session, and the policy refuses unattended sessions");
                return AgentDesktop.Declined;
            }
            SendConsent(4); consentDone = true;
            if (bannerWanted && bannerThread == null) ShowBanner(operatorName);
            return -1;
        }
        DeskWire.SendText(output, gate, DeskWire.Status, "Waiting for " + user + " to allow the session (" + consentTimeout + " s)");
        int answer = ShowConsent(operatorName, consentTimeout, recorded);
        if (answer == 0) return 0;   // the operator left while the prompt was open
        SendConsent((byte)answer);
        if (answer != 1) {
            DeskWire.SendText(output, gate, DeskWire.Status, answer == 2 ? user + " declined the session" : "No answer from " + user + " within " + consentTimeout + " s");
            return AgentDesktop.Declined;
        }
        consentDone = true;
        // Input the operator sent while the prompt was open is dropped, never replayed.
        lock (queue) { byte[][] rest = queue.ToArray(); queue.Clear(); foreach (byte[] q in rest) if (q[0] < 10 || q[0] > 13) queue.Enqueue(q); }
        if (bannerWanted && bannerThread == null) ShowBanner(operatorName);
        return -1;
    }
    // 1 allowed, 2 declined, 3 no answer in time, 0 the session ended while asking.
    static int ShowConsent(string who, int seconds, bool rec) {
        ConsentForm form = null;
        Thread t = new Thread(delegate () { try { form = new ConsentForm(who, seconds, rec); Application.Run(form); } catch { } });
        t.IsBackground = true; t.SetApartmentState(ApartmentState.STA); t.Start(); t.Join();
        return form == null ? 3 : form.Answer;
    }
    sealed class ConsentForm : Form {
        public int Answer = 3;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        int left;
        public ConsentForm(string who, int seconds, bool rec) {
            left = seconds;
            Text = "HX remote session request"; FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false;
            TopMost = true; StartPosition = FormStartPosition.CenterScreen; ShowInTaskbar = true; ControlBox = false;
            Font = new Font("Segoe UI", 10f); ClientSize = new Size(460, 190); BackColor = Color.White;
            Label msg = new Label(); msg.Location = new Point(18, 16); msg.Size = new Size(424, 92);
            msg.Text = (who.Length > 0 ? who : "An administrator") + " (HX RMM) wants to see and control this screen." + (rec ? "\n\nThis session will be recorded." : "") + "\n\nAllow the remote session?";
            Label count = new Label(); count.Location = new Point(18, 112); count.Size = new Size(424, 22); count.ForeColor = Color.DimGray;
            Button allow = new Button(); allow.Text = "Allow"; allow.Location = new Point(244, 142); allow.Size = new Size(96, 32);
            Button deny = new Button(); deny.Text = "Deny"; deny.Location = new Point(346, 142); deny.Size = new Size(96, 32);
            allow.Click += delegate { Answer = 1; Close(); };
            deny.Click += delegate { Answer = 2; Close(); };
            Controls.Add(msg); Controls.Add(count); Controls.Add(allow); Controls.Add(deny);
            AcceptButton = deny; CancelButton = deny;   // Enter or Esc never allows by accident
            count.Text = "Denied automatically in " + left + " s";
            timer.Interval = 1000;
            timer.Tick += delegate {
                if (stop) { Answer = 0; Close(); return; }
                if (--left <= 0) { Answer = 3; Close(); return; }
                count.Text = "Denied automatically in " + left + " s";
                SetWindowPos(Handle, new IntPtr(-1), 0, 0, 0, 0, 0x13);
            };
            timer.Start();
        }
        protected override void OnShown(EventArgs e) { base.OnShown(e); Activate(); }
    }
    static void ShowBanner(string who) {
        bannerText = "HX remote session" + (who.Length > 0 ? " · " + who : "") + " can see and control this screen" + (recorded ? " · recorded" : "");
        bannerThread = new Thread(delegate () { try { Application.Run(new Banner(bannerText)); } catch { } });
        bannerThread.IsBackground = true; bannerThread.SetApartmentState(ApartmentState.STA); bannerThread.Start();
    }
    sealed class Banner : Form {
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        public Banner(string text) {
            FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; TopMost = true; StartPosition = FormStartPosition.Manual;
            BackColor = Color.FromArgb(150, 28, 28); Opacity = 0.88;
            Label l = new Label(); l.Text = text; l.ForeColor = Color.White; l.Font = new Font("Segoe UI", 9f, FontStyle.Bold); l.Dock = DockStyle.Fill; l.TextAlign = ContentAlignment.MiddleCenter;
            Controls.Add(l);
            Size s = TextRenderer.MeasureText(text, l.Font);
            Rectangle screen = Screen.PrimaryScreen.Bounds;
            Size = new Size(s.Width + 28, s.Height + 10);
            Location = new Point(screen.Left + (screen.Width - Width) / 2, screen.Top);
            timer.Interval = 2000; timer.Tick += delegate { SetWindowPos(Handle, new IntPtr(-1), 0, 0, 0, 0, 0x13); }; timer.Start();
        }
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams {
            get { CreateParams cp = base.CreateParams; cp.ExStyle |= 0x08000000 | 0x80 | 0x8 | 0x20 | 0x80000; return cp; }
        }
        protected override void OnHandleCreated(EventArgs e) {
            base.OnHandleCreated(e);
            // Keep the notice out of the operator's picture where Windows supports it (2004+).
            try { SetWindowDisplayAffinity(Handle, 0x11); } catch { }
        }
    }
}
}
'@
function Import-HxDesktop {
    if(-not ('HxRmm.AgentDesktop' -as [type])){Add-Type -TypeDefinition $script:HxDesktopSource -Language CSharp -ReferencedAssemblies System.Drawing,System.Windows.Forms -ErrorAction Stop}
}
function Invoke-HxAgentDesktop([string]$token){
    if($token -cnotmatch '^[0-9a-f]{32}$'){throw 'Invalid desktop token'}
    if(Test-Path (Join-Path $base 'remote-desktop.disabled')){throw 'Remote desktop disabled on this endpoint'}
    if((Get-HxDesktopCapability) -cne 'gdi'){throw 'Remote desktop unsupported'}
    Import-HxDesktop
    $sshArgs=[string[]]@('-F',"$base\ssh_config",'-T','-e','none','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$base\known_hosts",'-o',"GlobalKnownHostsFile=$base\empty_hosts",'-o','ConnectTimeout=10','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3','-o','ClearAllForwardings=yes','-o','Compression=no','-i',$key)+(Get-HxSshTarget (Get-HxEndpoints).list[0])
    $header=@{mode='shell_attach';host=$hostName;kind='windows';token=$token;agent_version='2.0.2'}|ConvertTo-Json -Compress
    $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    Write-HxDesktopLog ('attach token='+$token.Substring(0,8))
    $summary=[HxRmm.AgentDesktop]::Run($ssh,$sshArgs,$header,$exe,(Join-Path $base 'agent.ps1'),7500,(Get-HxDesktopLog))
    Write-HxDesktopLog ('end token='+$token.Substring(0,8)+' '+$summary)
}
function Invoke-HxDesktopCapture([string]$pipe){
    if($pipe -cnotmatch '^([1-9][0-9]{0,9}),([1-9][0-9]{0,9})$'){throw 'Invalid capture pipe'}
    $read=[long]$Matches[1];$write=[long]$Matches[2]
    Import-HxDesktop
    return [HxRmm.DesktopCapture]::Run($read,$write)
}
function Start-HxCommandWorker {
    $expected=(Get-FileHash -LiteralPath (Join-Path $base 'agent.ps1')).Hash
    while((Get-FileHash -LiteralPath (Join-Path $base 'agent.ps1')).Hash -ceq $expected){
        if(Test-Path (Join-Path $base 'commands.disabled')){Start-Sleep -Seconds 5;continue}
        try{Invoke-HxCommandCycle $expected}catch{Write-Warning ('Command channel: '+$_.Exception.GetType().Name);Start-Sleep -Seconds 3}
        Start-Sleep -Milliseconds 200
    }
}
function Initialize-HxCommandWorker($report) {
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){return}
    if(-not(Test-Path (Join-Path $base 'updates.disabled'))){try{Set-HxUpdateFallback}catch{Write-Warning ('Recovery schedule unchanged: '+$_.Exception.GetType().Name)}}
    $cache=@{};foreach($k in @('sampled','cpu','memory','uptime','disks','network','checks','services')){$cache[$k]=$report[$k]}
    Write-HxCommandJson (Join-Path $base 'command-heartbeat.json') $cache
    $name='HX Agent Command';$exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe";$argsText='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+(Join-Path $base 'agent.ps1')+'" -Mode command'
    $task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
    if(!$task){
        $action=New-ScheduledTaskAction -Execute $exe -Argument $argsText
        $trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
        $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
        Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -ErrorAction Stop|Out-Null
        $task=Get-ScheduledTask -TaskName $name -TaskPath '\'
    }
    if(@($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ine $exe -or $task.Actions[0].Arguments -cne $argsText -or $task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')){throw 'Existing command task differs; not overwritten'}
    if($task.State -ne 'Running'){Start-ScheduledTask -TaskName $name -TaskPath '\'}
}
# HX ANTIVIRUS 1.0: HX Anti-Virus, the protection engine built into this agent. It runs only while the server turns
# it on for this computer (mode av_status), as the SYSTEM scheduled task "HX Anti-Virus" (agent.ps1 -Mode av):
# real-time file scanning (FileSystemWatcher), known-bad programs ended as they start and behaviour rules on new
# processes (WMI process creation events), ransomware canaries, quick and full scans (-Mode avscan, below normal
# priority), an encrypted quarantine and network isolation (Windows Firewall block rules that leave only the HX RMM
# servers, DNS and DHCP). Detections go to the server as mode "av" reports. Signatures and rules come from the server.
# Local release of an isolation (console access): powershell -File "C:\ProgramData\HXAgent\agent.ps1" -Mode avrelease
$avRoot=Join-Path $base 'av'
$avTask='HX Anti-Virus'
$avAgentVersion="2.0.2"   # the same as this agent's version (kept out of the payload version marker)
$avExt=@('.exe','.dll','.scr','.com','.pif','.cpl','.sys','.msi','.msp','.bat','.cmd','.ps1','.psm1','.vbs','.vbe','.js','.jse','.wsf','.wsh','.hta','.lnk','.jar','.iso','.img','.vhd','.vhdx','.docm','.xlsm','.pptm','.dotm','.xlam','.one','.php','.aspx','.ashx','.asmx','.asp','.jsp','.txt','.html','.htm','.rtf','.url','.zip','.7z','.rar')
$avSystem=@("$env:WINDIR\".ToLowerInvariant(),"$env:ProgramFiles\".ToLowerInvariant(),"${env:ProgramFiles(x86)}\".ToLowerInvariant())
$avTemp=@('\appdata\local\temp\','\windows\temp\','\users\public\','\$recycle.bin\','\appdata\roaming\microsoft\windows\start menu\programs\startup\')
$avNoKill=@('system','idle','csrss','smss','wininit','winlogon','services','lsass','lsaiso','fontdrvhost','dwm','msmpeng','registry','memory compression')
$avChecks=@{'temp-exec'=@('Program started from a temporary folder','medium','T1204.002');'known-bad'=@('Known malware running','critical','T1204');'canary'=@('Ransomware canary changed','high','T1486');'canary-burst'=@('Several ransomware canaries changed (ransomware likely)','critical','T1486')}
$script:HxAvNativeSource=@'
using System; using System.IO; using System.Collections.Generic; using System.Net; using System.Numerics; using System.Runtime.InteropServices; using System.Security.Cryptography; using System.Text;
namespace HxRmm {
public static class AvNative {
    static readonly byte[] Key = SHA256.Create().ComputeHash(Encoding.ASCII.GetBytes("HyperX Anti-Virus quarantine 1"));
    public static string Hash(string path, long limit, int keep, out byte[] head, out long size) {
        head = new byte[0]; size = -1;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan)) {
            size = fs.Length;
            if (size == 0 || size > limit) return null;
            using (var sha = SHA256.Create()) {
                var buf = new byte[1 << 20]; MemoryStream ms = keep > 0 ? new MemoryStream() : null; int n;
                while ((n = fs.Read(buf, 0, buf.Length)) > 0) {
                    sha.TransformBlock(buf, 0, n, null, 0);
                    if (ms != null && ms.Length < keep) ms.Write(buf, 0, (int)Math.Min(n, keep - ms.Length));
                }
                sha.TransformFinalBlock(buf, 0, 0);
                if (ms != null) head = ms.ToArray();
                return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            }
        }
    }
    static byte Low(byte b) { return (b >= 65 && b <= 90) ? (byte)(b + 32) : b; }
    public static bool Contains(byte[] hay, byte[] needle, bool nocase) {
        if (needle.Length == 0 || hay.Length < needle.Length) return false;
        byte f = nocase ? Low(needle[0]) : needle[0]; int last = hay.Length - needle.Length;
        for (int i = 0; i <= last; i++) {
            byte h = nocase ? Low(hay[i]) : hay[i];
            if (h != f) continue;
            int j = 1;
            if (nocase) { while (j < needle.Length && Low(hay[i + j]) == Low(needle[j])) j++; }
            else { while (j < needle.Length && hay[i + j] == needle[j]) j++; }
            if (j == needle.Length) return true;
        }
        return false;
    }
    // groups[g] = alternatives of one rule string; a rule matches when at least min strings are found.
    public static bool Match(byte[] hay, byte[][][] groups, bool[] nocase, int min) {
        int n = 0;
        for (int g = 0; g < groups.Length; g++) {
            foreach (var x in groups[g]) { if (Contains(hay, x, nocase[g])) { n++; break; } }
            if (n >= min) return true;
        }
        return false;
    }
    // Files are moved, deleted and restored through handles, never by path a second time: a local user who swaps a folder
    // for a junction or symbolic link between the check and the change gets a refusal, not a delete or a write as SYSTEM.
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle h, StringBuilder buf, uint len, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h, int cls, ref uint info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
    [StructLayout(LayoutKind.Sequential)] struct BY_HANDLE_FILE_INFORMATION { public uint Attr; public long C, A, W; public uint Vol, SizeHi, SizeLo, Links, IdxHi, IdxLo; }
    const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000, DELETE = 0x00010000, FILE_SHARE_READ = 1;
    const uint OPEN_EXISTING = 3, CREATE_NEW = 1, OPEN_REPARSE_POINT = 0x00200000, ATTR_REPARSE = 0x400, ATTR_DIRECTORY = 0x10;
    // The plain full path: drive letter, no "\\?\", no "..", no alternate data stream.
    public static string Plain(string path) {
        if (string.IsNullOrEmpty(path) || path.Length > 1000 || path.IndexOf('\0') >= 0 || path.IndexOf(':', 2) >= 0) throw new IOException("Not a plain path");
        if (path.Length < 4 || !char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\' || path.EndsWith("\\") || path.Contains("\\\\")) throw new IOException("Not a plain path");
        foreach (var part in path.Substring(3).Split('\\')) if (part == "." || part == ".." || part.Trim() != part || part.EndsWith(".")) throw new IOException("Not a plain path");
        return path;
    }
    // Every folder of the path is a real folder: none is a junction, symbolic link or other reparse point.
    public static void NoReparse(string full, bool includeLeaf) {
        string[] parts = full.Split('\\'); string cur = parts[0];
        int last = includeLeaf ? parts.Length : parts.Length - 1;
        for (int i = 1; i < last; i++) {
            cur = cur + "\\" + parts[i];
            var a = File.GetAttributes(cur);
            if ((a & FileAttributes.ReparsePoint) != 0) throw new IOException("A folder in the path is a junction or link: refused");
            if (i < parts.Length - 1 && (a & FileAttributes.Directory) == 0) throw new IOException("Not a folder: " + cur);
        }
    }
    static string Final(Microsoft.Win32.SafeHandles.SafeFileHandle h) {
        var sb = new StringBuilder(1100); uint n = GetFinalPathNameByHandleW(h, sb, 1100, 0);
        if (n == 0 || n >= 1100) throw new IOException("Cannot read where the file is");
        string f = sb.ToString(); if (f.StartsWith("\\\\?\\")) f = f.Substring(4);
        return f;
    }
    static void Same(Microsoft.Win32.SafeHandles.SafeFileHandle h, string full) {
        if (!string.Equals(Final(h), full, StringComparison.OrdinalIgnoreCase)) throw new IOException("The file is not where it was detected (a folder was swapped for a link): refused");
    }
    static void DeleteByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h) {
        uint flags = 0x1 | 0x2 | 0x10;   // DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE (FileDispositionInfoEx, Windows 10 1809)
        if (SetFileInformationByHandle(h, 21, ref flags, 4)) return;
        uint del = 1;                     // older Windows: FileDispositionInfo (a read-only file cannot be deleted this way)
        if (!SetFileInformationByHandle(h, 4, ref del, 4)) throw new IOException("The file cannot be deleted (in use or read-only): error " + Marshal.GetLastWin32Error());
    }
    // Opens the file itself (never a link at its place), checks it is where the path says, reads it and checks its SHA-256.
    static Microsoft.Win32.SafeHandles.SafeFileHandle OpenChecked(string path, long limit, string expect, out byte[] data, out string sha) {
        if (string.IsNullOrEmpty(expect)) throw new IOException("The detection has no SHA-256: refused");
        string full = Plain(path); NoReparse(full, false);
        var h = CreateFileW(full, GENERIC_READ | DELETE, FILE_SHARE_READ, IntPtr.Zero, OPEN_EXISTING, OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("The file cannot be opened (gone or in use): error " + Marshal.GetLastWin32Error());
        try {
            BY_HANDLE_FILE_INFORMATION fi;
            if (!GetFileInformationByHandle(h, out fi) || (fi.Attr & (ATTR_REPARSE | ATTR_DIRECTORY)) != 0) throw new IOException("Not a regular file");
            if (fi.Links != 1) throw new IOException("The file has other names (hard links): refused");
            Same(h, full);
            long size = ((long)fi.SizeHi << 32) | fi.SizeLo;
            if (size > limit) throw new IOException("Larger than 1 GB");
            data = new byte[size];
            using (var fs = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(h.DangerousGetHandle(), false), FileAccess.Read)) {
                int off = 0, n; while (off < data.Length && (n = fs.Read(data, off, data.Length - off)) > 0) off += n;
            }
            sha = BitConverter.ToString(SHA256.Create().ComputeHash(data)).Replace("-", "").ToLowerInvariant();
            if (sha != expect) throw new IOException("The file changed since it was detected");
            return h;
        } catch { h.Dispose(); throw; }
    }
    public static string Quarantine(string src, string dst, long limit, string expect) {
        byte[] data; string sha;
        using (var h = OpenChecked(src, limit, expect, out data, out sha)) {
            using (var aes = Aes.Create()) {
                aes.Key = Key; aes.GenerateIV();
                using (var outf = new FileStream(dst, FileMode.CreateNew, FileAccess.Write)) {
                    outf.Write(aes.IV, 0, 16);
                    using (var cs = new CryptoStream(outf, aes.CreateEncryptor(), CryptoStreamMode.Write)) cs.Write(data, 0, data.Length);
                }
            }
            try { DeleteByHandle(h); } catch { File.Delete(dst); throw; }
        }
        return sha;
    }
    public static string DeleteChecked(string path, string expect) {
        byte[] data; string sha;
        using (var h = OpenChecked(path, 1L << 30, expect, out data, out sha)) DeleteByHandle(h);
        return sha;
    }
    public static string Restore(string q, string dst) {
        byte[] all = File.ReadAllBytes(q); byte[] data;
        using (var aes = Aes.Create()) {
            aes.Key = Key; var iv = new byte[16]; Array.Copy(all, iv, 16); aes.IV = iv;
            using (var ms = new MemoryStream()) {
                using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Write)) cs.Write(all, 16, all.Length - 16);
                data = ms.ToArray();
            }
        }
        string full = Plain(dst); NoReparse(full, false);
        using (var h = CreateFileW(full, GENERIC_WRITE | DELETE, 0, IntPtr.Zero, CREATE_NEW, OPEN_REPARSE_POINT, IntPtr.Zero)) {
            if (h.IsInvalid) throw new IOException("The file cannot be created there (it exists again, or the folder is gone): error " + Marshal.GetLastWin32Error());
            try { Same(h, full); } catch { DeleteByHandle(h); throw; }   // nothing is written anywhere else: the new empty file goes
            using (var fs = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(h.DangerousGetHandle(), false), FileAccess.Write)) fs.Write(data, 0, data.Length);
        }
        return BitConverter.ToString(SHA256.Create().ComputeHash(data)).Replace("-", "").ToLowerInvariant();
    }
    static BigInteger Num(byte[] b) { var r = (byte[])b.Clone(); Array.Reverse(r); var x = new byte[r.Length + 1]; Array.Copy(r, x, r.Length); return new BigInteger(x); }
    static string Addr(BigInteger v, int len) {
        var b = v.ToByteArray(); var o = new byte[len];
        for (int i = 0; i < len && i < b.Length; i++) o[len - 1 - i] = b[i];
        return new IPAddress(o).ToString();
    }
    // Firewall ranges for everything except the allowed addresses and networks (IPv4 when v6 is false).
    public static string[] Complement(string[] allowed, bool v6) {
        int len = v6 ? 16 : 4; var max = (BigInteger.One << (len * 8)) - 1; var rs = new List<BigInteger[]>();
        foreach (var a in allowed) {
            string ip = a; int pre = len * 8;
            int k = a.IndexOf('/'); if (k > 0) { ip = a.Substring(0, k); pre = int.Parse(a.Substring(k + 1)); }
            IPAddress x; if (!IPAddress.TryParse(ip, out x)) continue;
            var b = x.GetAddressBytes(); if (b.Length != len) continue;
            var s = Num(b); var host = (BigInteger.One << (len * 8 - pre)) - 1; s = s & (max ^ host);
            rs.Add(new[] { s, s + host });
        }
        rs.Sort((p, q) => p[0].CompareTo(q[0]));
        var outl = new List<string>(); BigInteger next = 0;
        foreach (var r in rs) {
            if (r[0] > next) outl.Add(Addr(next, len) + "-" + Addr(r[0] - 1, len));
            if (r[1] + 1 > next) next = r[1] + 1;
        }
        if (next <= max) outl.Add(Addr(next, len) + "-" + Addr(max, len));
        return outl.ToArray();
    }
}}
'@
function Initialize-HxAvNative{if(-not('HxRmm.AvNative' -as [type])){Add-Type -TypeDefinition $script:HxAvNativeSource -Language CSharp -ReferencedAssemblies System.Numerics -ErrorAction Stop}}
function Get-HxAvNow{return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}
function Initialize-HxAvDirs{foreach($d in @($avRoot,"$avRoot\events","$avRoot\spool","$avRoot\quarantine","$avRoot\requests","$avRoot\scans")){if(-not(Test-Path -LiteralPath $d)){[void][IO.Directory]::CreateDirectory($d)}}}
function ConvertFrom-HxAvJson([string]$text){
    Add-Type -AssemblyName System.Web.Extensions
    $js=New-Object System.Web.Script.Serialization.JavaScriptSerializer;$js.MaxJsonLength=[int]::MaxValue;$js.RecursionLimit=64
    return $js.DeserializeObject($text)
}
function Get-HxAvJson([string]$name){try{return ConvertFrom-HxAvJson ([IO.File]::ReadAllText((Join-Path $avRoot $name)))}catch{return $null}}
function Save-HxAvJson([string]$name,$value){Initialize-HxAvDirs;Write-HxCommandJson (Join-Path $avRoot $name) $value}
function Save-HxAvRaw([string]$name,[string]$text){
    Initialize-HxAvDirs;$p=Join-Path $avRoot $name;$t=$p+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    [IO.File]::WriteAllText($t,$text,(New-Object Text.UTF8Encoding($false)));Move-Item -LiteralPath $t -Destination $p -Force
}
function Set-HxAvContact{try{Initialize-HxAvDirs;[IO.File]::WriteAllText((Join-Path $avRoot 'contact'),[string](Get-HxAvNow))}catch{}}
function Get-HxAvText($v,[int]$n){$t=([string]$v) -replace '[\x00-\x1f\x7f]',' ';if($t.Length -gt $n){$t=$t.Substring(0,$n)};return $t}
function Get-HxAvPolicy{
    $p=Get-HxAvJson 'policy.json'
    if($null -ne $p -and $p['enabled'] -eq $true -and $p['policy'] -is [Collections.IDictionary]){return $p['policy']}
    return $null
}
function Get-HxAvList($pol,[string]$k){if($null -eq $pol -or $null -eq $pol[$k]){return @()};return @($pol[$k])}
function Get-HxAvSetting($pol,[string]$k,$default){if($null -eq $pol -or -not $pol.ContainsKey($k) -or $null -eq $pol[$k]){return $default};return $pol[$k]}
function Update-HxAvServer{
    $have='';$sig=Get-HxAvJson 'signatures.json';if($sig -and $sig['revision'] -is [string]){$have=$sig['revision']}
    $raw=Invoke-HxSsh (@{mode='av_status';host=$hostName;kind='windows';have=$have}|ConvertTo-Json -Compress) $key 10 30
    Set-HxAvContact
    $d=ConvertFrom-HxAvJson $raw.Trim()
    if($d -isnot [Collections.IDictionary]){throw 'Invalid answer'}
    if($d['enabled'] -eq $true){
        $b=$d['bundle']
        if($b -is [Collections.IDictionary] -and $b['revision'] -is [string] -and $b['hashes'] -is [Collections.IDictionary]){
            $js=New-Object System.Web.Script.Serialization.JavaScriptSerializer;$js.MaxJsonLength=[int]::MaxValue;Save-HxAvRaw 'signatures.json' ($js.Serialize($b))
        }
        $pol=@{};if($d['policy'] -is [Collections.IDictionary]){$pol=$d['policy']}
        Save-HxAvJson 'policy.json' @{enabled=$true;policy=$pol;signatures=[string]$d['signatures'];fetched=(Get-HxAvNow)}
    }else{Save-HxAvJson 'policy.json' @{enabled=$false;fetched=(Get-HxAvNow)}}
    return $d
}
function New-HxAvSigs($b){
    $latin=[Text.Encoding]::GetEncoding(28591)
    $s=@{rev='';hashes=New-Object 'System.Collections.Generic.Dictionary[string,int]';names=@();allow=New-Object 'System.Collections.Generic.HashSet[string]';rules=@();behaviors=@()}
    if($b -isnot [Collections.IDictionary]){return $s}
    $s.rev=[string]$b['revision'];$s.names=@($b['names'])
    if($b['hashes'] -is [Collections.IDictionary]){foreach($kv in $b['hashes'].GetEnumerator()){if(([string]$kv.Key).Length -eq 64){$s.hashes[[string]$kv.Key]=[int]$kv.Value}}}
    foreach($a in @($b['allow'])){if($a -is [string]){[void]$s.allow.Add($a)}}
    $local=Get-HxAvJson 'allow-local.json';if($local){foreach($a in @($local['sha256'])){if($a -is [string]){[void]$s.allow.Add($a)}}}
    foreach($r in @($b['rules'])){
        try{
            if(@($r['platforms']) -notcontains 'windows'){continue}
            $groups=New-Object 'System.Collections.Generic.List[byte[][]]';$nc=New-Object 'System.Collections.Generic.List[bool]'
            foreach($x in @($r['strings'])){
                if($x.ContainsKey('h')){$h=[string]$x['h'];$bytes=New-Object byte[] ($h.Length/2);for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($h.Substring(2*$i,2),16)};$groups.Add([byte[][]]@(,$bytes));$nc.Add($false)}
                else{$t=[string]$x['t'];$alts=New-Object 'System.Collections.Generic.List[byte[]]';$alts.Add([Text.Encoding]::UTF8.GetBytes($t));if($x['w'] -eq $true){$alts.Add([Text.Encoding]::Unicode.GetBytes($t))};$groups.Add($alts.ToArray());$nc.Add($x['i'] -eq $true)}
            }
            $max=$null;if($r['max_kb']){$max=[long]$r['max_kb']*1024}
            $s.rules+=@{id=[string]$r['id'];name=[string]$r['name'];severity=[string]$r['severity'];min=[int]$r['min'];ext=@($r['ext']|Where-Object{$_});max=$max;groups=$groups.ToArray();nocase=$nc.ToArray()}
        }catch{}
    }
    foreach($r in @($b['behaviors'])){
        try{
            if($r['platform'] -ne 'windows'){continue}
            $rx=New-Object Text.RegularExpressions.Regex([string]$r['pattern'],([Text.RegularExpressions.RegexOptions]'IgnoreCase,CultureInvariant'),([TimeSpan]::FromMilliseconds(250)))
            $s.behaviors+=@{id=[string]$r['id'];name=[string]$r['name'];severity=[string]$r['severity'];kill=($r['kill'] -eq $true);technique=[string]$r['technique'];rx=$rx}
        }catch{}
    }
    return $s
}
function Test-HxAvBad($sigs,[string]$sha){
    if(-not $sha -or $sigs.allow.Contains($sha) -or -not $sigs.hashes.ContainsKey($sha)){return $null}
    $n=@($sigs.names[$sigs.hashes[$sha]]);$sev=[string]$n[1];if($sev -notin @('low','medium','high','critical')){$sev='high'}
    return @{rule='hash';name=(Get-HxAvText $n[0] 160);severity=$sev}
}
function Test-HxAvContent($sigs,[byte[]]$data,[string]$path,[long]$size){
    $p=$path.ToLowerInvariant()
    foreach($r in $sigs.rules){
        if($r.ext.Count -gt 0){$ok=$false;foreach($e in $r.ext){if($p.EndsWith([string]$e)){$ok=$true;break}};if(-not $ok){continue}}
        if($null -ne $r.max -and $size -gt $r.max){continue}
        if([HxRmm.AvNative]::Match($data,$r.groups,$r.nocase,$r.min)){return @{rule=$r.id;name=$r.name;severity=$r.severity}}
    }
    return $null
}
function Test-HxAvExcluded([string]$path,$pol){
    $p=$path.ToLowerInvariant()
    foreach($x in (Get-HxAvList $pol 'exclude_paths')){$e=([string]$x).ToLowerInvariant().TrimEnd('\');if($e -and ($p -eq $e -or $p.StartsWith($e+'\'))){return $true}}
    return $false
}
$script:HxAvCache=@{}
function Test-HxAvFile([string]$path,$sigs,$pol,[bool]$content){
    try{$fi=New-Object IO.FileInfo($path);if(-not $fi.Exists -or ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $fi.Length -eq 0){return $null}}catch{return $null}
    $limit=[long](Get-HxAvSetting $pol 'max_file_mb' 64)*1MB
    if($fi.Length -gt $limit -or (Test-HxAvExcluded $path $pol)){return $null}
    $ck=$path+'|'+$fi.Length+'|'+$fi.LastWriteTimeUtc.Ticks+'|'+$sigs.rev+'|'+$content
    if($script:HxAvCache.ContainsKey($ck)){return $script:HxAvCache[$ck]}
    $head=$null;$size=0L;$keep=0
    if($content -and $sigs.rules.Count -gt 0){$keep=16MB}
    try{$sha=[HxRmm.AvNative]::Hash($path,$limit,$keep,[ref]$head,[ref]$size)}catch{return $null}
    if(-not $sha){return $null}
    $v=Test-HxAvBad $sigs $sha
    if($null -eq $v -and $keep -gt 0 -and $head.Length -gt 0 -and -not $sigs.allow.Contains($sha)){$v=Test-HxAvContent $sigs $head $path $size}
    $out=@{sha256=$sha;size=$size;verdict=$v}
    if($script:HxAvCache.Count -gt 50000){$script:HxAvCache.Clear()}
    $script:HxAvCache[$ck]=$out;return $out
}
function New-HxAvEvent([string]$type,[string]$severity,[string]$rule,[string]$name,$extra){
    Initialize-HxAvDirs
    $e=@{id=[guid]::NewGuid().ToString('N');at=(Get-HxAvNow);type=$type;severity=$severity;rule=$rule;name=(Get-HxAvText $name 160);action='alerted'}
    foreach($k in $extra.Keys){if($null -ne $extra[$k]){$e[$k]=$extra[$k]}}
    foreach($k in @('path','process','cmdline','user','detail')){if($e.ContainsKey($k)){$n=@{path=1024;process=260;cmdline=2000;user=120;detail=500}[$k];$e[$k]=Get-HxAvText $e[$k] $n}}
    Save-HxAvEvent $e
    return $e
}
function Save-HxAvEvent($e){
    Write-HxCommandJson (Join-Path $avRoot ("events\"+$e.id+'.json')) $e
    $pub=@{};foreach($k in $e.Keys){if($k -ne 'pstart'){$pub[$k]=$e[$k]}}
    Write-HxCommandJson (Join-Path $avRoot ("spool\"+$e.id+'.json')) $pub
}
# Files the engine never quarantines or deletes, even when asked: the agent's own files, PowerShell, OpenSSH and the
# Windows processes the system cannot run without.
function Test-HxAvCritical([string]$path,[bool]$process=$false){
    $lp=$path.ToLowerInvariant()
    if(-not $lp){return $false}
    if($lp.StartsWith(($base+'\').ToLowerInvariant())){return $true}
    # A process of PowerShell or OpenSSH can be ended (a malicious script runs in one); their files are never moved.
    if(-not $process -and ($lp.StartsWith("$env:WINDIR\System32\WindowsPowerShell\".ToLowerInvariant()) -or $lp.StartsWith("$env:WINDIR\System32\OpenSSH\".ToLowerInvariant()))){return $true}
    foreach($c in @("$env:WINDIR\System32\svchost.exe","$env:WINDIR\System32\lsass.exe","$env:WINDIR\System32\winlogon.exe","$env:WINDIR\System32\services.exe","$env:WINDIR\System32\csrss.exe","$env:WINDIR\explorer.exe")){if($lp.StartsWith($c.ToLowerInvariant())){return $true}}
    return $false
}
function Get-HxAvOwner([string]$path){try{return [string](Get-Acl -LiteralPath $path -ErrorAction Stop).Owner}catch{return ''}}
function Invoke-HxAvQuarantine([string]$path,[string]$det,[string]$name,[string]$sha){
    Initialize-HxAvDirs;Initialize-HxAvNative
    $full=[HxRmm.AvNative]::Plain($path)
    if(Test-HxAvCritical $full){throw 'This file cannot be quarantined'}
    $q=Join-Path $avRoot ("quarantine\$det.bin")
    if(Test-Path -LiteralPath $q){Remove-Item -LiteralPath $q -Force}
    $fi=Get-Item -LiteralPath $full -Force
    $meta=@{id=$det;path=$full;sha256=$sha;size=[long]$fi.Length;mtime=$fi.LastWriteTimeUtc.Ticks;at=(Get-HxAvNow);name=(Get-HxAvText $name 160)}
    # Read, checked against the detection's SHA-256 and deleted through one handle (see AvNative.OpenChecked).
    try{$meta.sha256=[HxRmm.AvNative]::Quarantine($full,$q,1GB,$sha)}catch{$x=$_.Exception;if($x.InnerException){$x=$x.InnerException};throw ('The file stays where it is: '+$x.Message)}
    Write-HxCommandJson (Join-Path $avRoot ("quarantine\$det.json")) $meta
    $script:HxAvCache.Clear();return $meta
}
function Get-HxAvQuarantine{
    $out=@()
    if(-not(Test-Path -LiteralPath "$avRoot\quarantine")){return $out}
    foreach($f in @(Get-ChildItem -LiteralPath "$avRoot\quarantine" -Filter '*.json' -File|Select-Object -First 500)){
        try{$m=ConvertFrom-HxAvJson ([IO.File]::ReadAllText($f.FullName));if(Test-Path -LiteralPath (Join-Path $avRoot ("quarantine\"+$m['id']+'.bin'))){$out+=@{id=$m['id'];path=$m['path'];sha256=$m['sha256'];size=$m['size'];at=$m['at'];name=$m['name']}}}catch{}
    }
    return $out
}
function Invoke-HxAvRestore([string]$det){
    Initialize-HxAvNative
    $mp=Join-Path $avRoot ("quarantine\$det.json");$q=Join-Path $avRoot ("quarantine\$det.bin")
    $m=ConvertFrom-HxAvJson ([IO.File]::ReadAllText($mp));$path=[string]$m['path']
    if(-not(Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($path)))){throw 'The original folder no longer exists'}
    # Written as a new file through a handle, only where no folder of the path is a junction or link (AvNative.Restore).
    $got=[HxRmm.AvNative]::Restore($q,$path)
    if($got -ne $m['sha256']){throw 'Quarantined copy damaged'}
    $local=Get-HxAvJson 'allow-local.json';$lst=@();if($local){$lst=@($local['sha256'])};if($lst -notcontains $got){$lst+=$got}
    Save-HxAvJson 'allow-local.json' @{sha256=@($lst|Select-Object -Last 2000)}
    Remove-Item -LiteralPath $q,$mp -Force;$script:HxAvCache.Clear()
    return @{restored=$path;sha256=$got;note='Allowed on this computer from now on'}
}
function Stop-HxAvProcess($procId,$pstart){
    if($null -eq $procId -or [int]$procId -le 4 -or [int]$procId -eq $PID){throw 'This process cannot be ended'}
    $p=Get-Process -Id ([int]$procId) -ErrorAction Stop
    if($avNoKill -contains $p.ProcessName.ToLowerInvariant()){throw 'Windows system processes are never ended'}
    $cl='';try{$cl=[string](Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$procId) -OperationTimeoutSec 5 -ErrorAction Stop).CommandLine}catch{}
    if($cl.ToLowerInvariant().Contains($hxNewBase.ToLowerInvariant()) -or $cl.ToLowerInvariant().Contains($hxOldBase.ToLowerInvariant())){throw 'HX Agent processes are never ended'}
    if(Test-HxAvCritical ([string]$p.Path) $true){throw 'This Windows program is never ended'}
    if($null -ne $pstart -and [Math]::Abs($p.StartTime.ToUniversalTime().Ticks-[long]$pstart) -gt 20000000){throw 'The process is no longer running'}
    Stop-Process -Id ([int]$procId) -Force -ErrorAction Stop;return $true
}
function Invoke-HxAvFileAction([string]$det,[string]$op){
    $mp=Join-Path $avRoot ("quarantine\$det.json")
    if($op -eq 'restore'){if(-not(Test-Path -LiteralPath $mp)){throw 'Not in quarantine'};return Invoke-HxAvRestore $det}
    $e=$null;try{$e=ConvertFrom-HxAvJson ([IO.File]::ReadAllText((Join-Path $avRoot ("events\$det.json"))))}catch{}
    if($op -eq 'delete'){
        if(Test-Path -LiteralPath $mp){Remove-Item -LiteralPath (Join-Path $avRoot ("quarantine\$det.bin")),$mp -Force;return @{deleted='quarantined copy'}}
        if($null -eq $e -or -not $e['path'] -or -not $e['sha256']){throw 'No file for this detection'}
        Initialize-HxAvNative
        if(Test-HxAvCritical ([string]$e['path'])){throw 'This file cannot be deleted'}
        [void][HxRmm.AvNative]::DeleteChecked([string]$e['path'],[string]$e['sha256']);$script:HxAvCache.Clear();return @{deleted=$e['path']}
    }
    if($null -eq $e){throw 'Unknown detection on this computer'}
    $ev=@{};foreach($k in $e.Keys){$ev[$k]=$e[$k]}
    if($op -eq 'kill'){[void](Stop-HxAvProcess $ev['pid'] $ev['pstart']);$ev['action']='killed';Save-HxAvEvent $ev;return @{killed=$ev['pid']}}
    if($op -eq 'quarantine'){
        if(Test-Path -LiteralPath $mp){return @{quarantined='already'}}
        if(-not $ev['path']){throw 'No file for this detection'}
        if($ev['pid']){try{[void](Stop-HxAvProcess $ev['pid'] $ev['pstart']);Start-Sleep -Milliseconds 500}catch{}}
        $m=Invoke-HxAvQuarantine ([string]$ev['path']) $det ([string]$ev['name']) ([string]$ev['sha256']);$ev['action']='quarantined';Save-HxAvEvent $ev
        return @{quarantined=$m.path;sha256=$m.sha256}
    }
    throw 'Unsupported action'
}
function Invoke-HxAvAuto($e,$pol,[string]$path,[bool]$kill){
    $acts=@()
    if($kill -and $e.pid){try{[void](Stop-HxAvProcess $e.pid $e.pstart);$acts+='killed';Start-Sleep -Milliseconds 300}catch{}}
    if($path -and (Get-HxAvSetting $pol 'auto_quarantine' $true) -eq $true){
        $lp=$path.ToLowerInvariant();$sys=(Test-HxAvCritical $path);foreach($s in $avSystem){if($s.Length -gt 3 -and $lp.StartsWith($s)){$sys=$true}}
        if($sys){$e.detail=((''+$e.detail)+' System file: not moved automatically; quarantine it from HX RMM if you are sure.').Trim()}
        else{try{[void](Invoke-HxAvQuarantine $path $e.id $e.name ([string]$e.sha256));$acts+='quarantined'}catch{$e.detail=((''+$e.detail)+' Quarantine failed: '+$_.Exception.Message).Trim();if($acts.Count -eq 0){$acts+='failed'}}}
    }
    if($acts.Count){if($acts -contains 'quarantined'){$e.action='quarantined'}else{$e.action=$acts[0]};Save-HxAvEvent $e}
    return $e
}

# ---- isolation -------------------------------------------------------------------------------------------------------
function Get-HxAvAllowed($pol){
    $v4=New-Object 'System.Collections.Generic.List[string]';$v6=New-Object 'System.Collections.Generic.List[string]';$servers=@()
    $names=@((Get-HxEndpoints).list|ForEach-Object{$_.h})+@('__HX_SERVER__')
    foreach($n in ($names|Select-Object -Unique)){try{foreach($a in [Net.Dns]::GetHostAddresses($n)){$s=$a.ToString().Split('%')[0];$servers+=$s;if($a.AddressFamily -eq 'InterNetworkV6'){$v6.Add($s)}else{$v4.Add($s)}}}catch{}}
    if($servers.Count -eq 0){throw 'The HX RMM server address does not resolve; not isolating (it could not be released)'}
    foreach($x in (Get-HxAvList $pol 'isolation_allow')){if(([string]$x).Contains(':')){$v6.Add([string]$x)}else{$v4.Add([string]$x)}}
    try{foreach($d in @(Get-DnsClientServerAddress -ErrorAction Stop|ForEach-Object{$_.ServerAddresses})){if($d){if($d.Contains(':')){$v6.Add($d.Split('%')[0])}else{$v4.Add($d)}}}}catch{}
    try{foreach($c in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' -ErrorAction Stop)){if($c.DHCPServer){$v4.Add([string]$c.DHCPServer)}}}catch{}
    foreach($x in @('127.0.0.0/8','255.255.255.255','0.0.0.0')){$v4.Add($x)}
    foreach($x in @('::1','fe80::/10','ff00::/8')){$v6.Add($x)}
    return @{v4=@($v4|Select-Object -Unique);v6=@($v6|Select-Object -Unique);servers=@($servers|Select-Object -Unique)}
}
function Set-HxAvIsolationOn([string]$by,[string]$reason){
    if($hostName -match '__HX_PROTECTED_RE__'){throw 'Protected infrastructure hosts are never isolated'}
    Initialize-HxAvNative
    $pol=Get-HxAvPolicy;$a=Get-HxAvAllowed $pol
    $ranges=@([HxRmm.AvNative]::Complement([string[]]$a.v4,$false))+@([HxRmm.AvNative]::Complement([string[]]$a.v6,$true))
    $old=Get-HxAvJson 'isolation.json'
    $profiles=@{};if($old -and $old['on'] -eq $true -and $old['profiles'] -is [Collections.IDictionary]){$profiles=$old['profiles']}else{foreach($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore)){$profiles[[string]$p.Name]=[string]$p.Enabled}}
    foreach($g in 'HX Isolation','HyperX Isolation'){Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction SilentlyContinue}   # HyperX Isolation: HyperX RMM 1.x
    foreach($dir in @('Outbound','Inbound')){[void](New-NetFirewallRule -DisplayName ("HX Isolation ($dir)") -Group 'HX Isolation' -Direction $dir -Action Block -RemoteAddress $ranges -Profile Any -Enabled True -Description 'HX Anti-Virus network isolation: everything but the HX RMM servers, DNS and DHCP is blocked' -ErrorAction Stop)}
    Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop
    $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group 'HX Isolation' -ErrorAction SilentlyContinue)
    if($active.Count -lt 2){Get-NetFirewallRule -Group 'HX Isolation' -ErrorAction SilentlyContinue|Remove-NetFirewallRule;throw 'Group Policy does not let local firewall rules apply on this computer; it cannot be isolated'}
    $at=Get-HxAvNow;if($old -and $old['on'] -eq $true -and $old['at']){$at=$old['at']}
    Save-HxAvJson 'isolation.json' @{on=$true;at=$at;by=(Get-HxAvText $by 80);reason=(Get-HxAvText $reason 200);servers=$a.servers;profiles=$profiles;refreshed=(Get-HxAvNow)}
    Set-HxAvContact
    return @{isolated=$true;allowed=$a.servers}
}
function Set-HxAvIsolationOff([string]$why){
    foreach($g in 'HX Isolation','HyperX Isolation'){Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction SilentlyContinue}
    $old=Get-HxAvJson 'isolation.json'
    if($old -and $old['profiles'] -is [Collections.IDictionary]){foreach($k in @($old['profiles'].Keys)){if([string]$old['profiles'][$k] -eq 'False'){try{Set-NetFirewallProfile -Name $k -Enabled False}catch{}}}}
    $at=$null;if($old){$at=$old['at']}
    Save-HxAvJson 'isolation.json' @{on=$false;released=(Get-HxAvNow);why=(Get-HxAvText $why 200);at=$at}
    return @{isolated=$false}
}
function Test-HxAvIsolation{
    $st=Get-HxAvJson 'isolation.json'
    if($null -eq $st -or $st['on'] -ne $true){return}
    $pol=Get-HxAvPolicy;$fs=60;if($pol -and $null -ne $pol['isolation_failsafe_minutes']){$fs=[int]$pol['isolation_failsafe_minutes']}
    $contact=0;try{$contact=[long][IO.File]::ReadAllText((Join-Path $avRoot 'contact'))}catch{}
    $last=[Math]::Max($contact,[long]$st['at'])
    if($fs -gt 0 -and (Get-HxAvNow)-$last -gt $fs*60){[void](Set-HxAvIsolationOff ("Released by the fail-safe: no contact with HX RMM for $fs minutes"));return}
    $present=@(Get-NetFirewallRule -Group 'HX Isolation' -ErrorAction SilentlyContinue).Count -ge 2
    if(-not $present -or (Get-HxAvNow)-[long]$st['refreshed'] -gt 600){try{[void](Set-HxAvIsolationOn ([string]$st['by']) ([string]$st['reason']))}catch{$c=@{};foreach($k in $st.Keys){$c[$k]=$st[$k]};$c['error']=Get-HxAvText $_.Exception.Message 200;Save-HxAvJson 'isolation.json' $c}}
}

# ---- engine ----------------------------------------------------------------------------------------------------------
function Test-HxAvRemember($E,$k){
    $now=Get-HxAvNow
    if($E.alerted.ContainsKey($k) -and $now-$E.alerted[$k] -lt 600){return $false}
    if($E.alerted.Count -gt 5000){$E.alerted=@{}}
    $E.alerted[$k]=$now;return $true
}
function Test-HxAvInteresting([string]$path){
    $p=$path.ToLowerInvariant();foreach($x in $avExt){if($p.EndsWith($x)){return $true}}
    try{$fs=[IO.File]::Open($path,'Open','Read','ReadWrite,Delete');try{$b=New-Object byte[] 4;$n=$fs.Read($b,0,4)}finally{$fs.Dispose()};return ($n -ge 2 -and (($b[0] -eq 0x4d -and $b[1] -eq 0x5a) -or ($b[0] -eq 0x50 -and $b[1] -eq 0x4b) -or ($b[0] -eq 0x23 -and $b[1] -eq 0x21)))}catch{return $false}
}
function Invoke-HxAvScanPath($E,[string]$path,[string]$source){
    $r=Test-HxAvFile $path $E.sigs $E.pol $true
    if($null -eq $r -or $null -eq $r.verdict){return}
    if(-not (Test-HxAvRemember $E ('f|'+$path+'|'+$r.sha256))){return}
    $v=$r.verdict
    $e=New-HxAvEvent 'file' $v.severity $v.rule $v.name @{path=$path;sha256=$r.sha256;size=$r.size;user=(Get-HxAvOwner $path);detail=$source}
    [void](Invoke-HxAvAuto $e $E.pol $path $false)
}
function Get-HxAvProcUser($procId){try{$o=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction Stop) -MethodName GetOwner -ErrorAction Stop;if($o.User){return ([string]$o.Domain+'\'+[string]$o.User).Trim('\')}}catch{};return ''}
function Test-HxAvProcess($E,$ti){
    $procId=[int]$ti.ProcessId;if($procId -eq $PID){return}
    $exe=[string]$ti.ExecutablePath;$cmd=([string]$ti.CommandLine -replace '\s+',' ').Trim();if($cmd.Length -gt 4000){$cmd=$cmd.Substring(0,4000)}
    $name=[string]$ti.Name;if($exe){$name=[IO.Path]::GetFileName($exe)}
    if((Get-HxAvList $E.pol 'exclude_processes') -contains $name.ToLowerInvariant()){return}
    $pstart=$null;try{$pstart=([datetime]$ti.CreationDate).ToUniversalTime().Ticks}catch{}
    if((Get-HxAvSetting $E.pol 'behavior' $true) -eq $true -and $cmd){
        $low=$cmd.ToLowerInvariant()
        foreach($r in $E.sigs.behaviors){
            $hit=$false;try{$hit=$r.rx.IsMatch($low)}catch{}
            if($hit -and (Test-HxAvRemember $E ('b|'+$r.id+'|'+$procId+'|'+$pstart))){
                $e=New-HxAvEvent 'behavior' $r.severity $r.id $r.name @{pid=$procId;pstart=$pstart;process=$exe;cmdline=$cmd;user=(Get-HxAvProcUser $procId);technique=$r.technique}
                if($r.kill -and (Get-HxAvSetting $E.pol 'behavior_kill' $true) -eq $true){[void](Invoke-HxAvAuto $e $E.pol $null $true)}
                break
            }
        }
        if($exe){$le=$exe.ToLowerInvariant();foreach($t in $avTemp){if($le.Contains($t) -and (Test-HxAvRemember $E ('t|'+$le))){$c=$avChecks['temp-exec'];[void](New-HxAvEvent 'behavior' $c[1] 'hx-temp-exec' $c[0] @{pid=$procId;pstart=$pstart;process=$exe;cmdline=$cmd;user=(Get-HxAvProcUser $procId);technique=$c[2]});break}}}
    }
    if($exe){
        $r=Test-HxAvFile $exe $E.sigs $E.pol $false
        if($r -and $r.verdict -and (Test-HxAvRemember $E ('k|'+$procId+'|'+$pstart))){
            $v=$r.verdict;$c=$avChecks['known-bad']
            $e=New-HxAvEvent 'process' $v.severity $v.rule $v.name @{path=$exe;sha256=$r.sha256;size=$r.size;pid=$procId;pstart=$pstart;process=$exe;cmdline=$cmd;user=(Get-HxAvProcUser $procId);technique=$c[2]}
            # A Windows program or a critical one is only reported: a bad hash must never end or move it on every computer.
            $le=$exe.ToLowerInvariant();$sys=(Test-HxAvCritical $exe);foreach($s0 in $avSystem){if($s0.Length -gt 3 -and $le.StartsWith($s0)){$sys=$true}}
            if($sys){$e.detail='Windows or critical program: not ended or moved automatically; check the signature and act from HX RMM';Save-HxAvEvent $e}
            else{[void](Invoke-HxAvAuto $e $E.pol $exe ((Get-HxAvSetting $E.pol 'auto_quarantine' $true) -eq $true))}
        }
    }
}
function Start-HxAvWatchers($E){
    Stop-HxAvWatchers $E
    $E.state.realtime=$false;$E.state.realtime_error='';$E.state.watched=0
    if((Get-HxAvSetting $E.pol 'realtime' $true) -ne $true){return}
    $i=0
    foreach($p in (Get-HxAvList $E.pol 'watch_windows')){
        try{
            if(-not(Test-Path -LiteralPath $p -PathType Container)){continue}
            $w=New-Object IO.FileSystemWatcher;$w.Path=$p;$w.IncludeSubdirectories=$true;$w.InternalBufferSize=65536
            $w.NotifyFilter=[IO.NotifyFilters]'FileName,LastWrite,Size'
            foreach($ev in @('Created','Changed','Renamed')){[void](Register-ObjectEvent -InputObject $w -EventName $ev -SourceIdentifier ("HxAvFs$i$ev"))}
            [void](Register-ObjectEvent -InputObject $w -EventName Error -SourceIdentifier ("HxAvFsErr$i"))
            $w.EnableRaisingEvents=$true;$E.watchers+=$w;$i++
        }catch{$E.state.realtime_error=Get-HxAvText ('Cannot watch '+$p+': '+$_.Exception.Message) 200}
    }
    $E.state.realtime=($E.watchers.Count -gt 0);$E.state.watched=$E.watchers.Count
}
function Stop-HxAvWatchers($E){
    foreach($s in @(Get-EventSubscriber -ErrorAction SilentlyContinue|Where-Object{$_.SourceIdentifier -like 'HxAvFs*'})){Unregister-Event -SubscriptionId $s.SubscriptionId -ErrorAction SilentlyContinue}
    foreach($w in $E.watchers){try{$w.EnableRaisingEvents=$false;$w.Dispose()}catch{}}
    $E.watchers=@()
}
function Get-HxAvCanaryPlaces{
    $out=@()
    foreach($u in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue)){
        if($u.Name -in @('Default','Default User','All Users','Public') -or ($u.Attributes -band [IO.FileAttributes]::ReparsePoint)){continue}
        $d=Join-Path $u.FullName 'Documents';if(Test-Path -LiteralPath $d -PathType Container){$out+=$d}
    }
    $pub=Join-Path $env:SystemDrive 'Users\Public\Documents';if(Test-Path -LiteralPath $pub){$out+=$pub}
    return @($out|Select-Object -First 200)
}
function Update-HxAvCanaries($E){
    $known=@{};$k=Get-HxAvJson 'canaries.json';if($k -is [Collections.IDictionary]){foreach($x in $k.Keys){$known[$x]=$k[$x]}}
    if((Get-HxAvSetting $E.pol 'canaries' $true) -ne $true){foreach($p in @($known.Keys)){Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue};Save-HxAvJson 'canaries.json' @{};$E.state.canaries=0;$E.state.canaries_on=$false;return}
    $now=Get-HxAvNow;$changed=$false
    foreach($p in @($known.Keys|Where-Object{(Split-Path -Leaf $_) -eq '.hyperx-canary.docx'})){   # HyperX RMM 1.x name: replaced by .hx-canary.docx
        try{if((Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -eq $known[$p]){Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue}}catch{}
        $known.Remove($p);$changed=$true
    }
    foreach($d in (Get-HxAvCanaryPlaces)){
        $p=Join-Path $d '.hx-canary.docx';$sha=$known[$p]
        if($sha){
            $got=$sha
            if(-not(Test-Path -LiteralPath $p)){$got='deleted'}else{try{$got=(Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}catch{}}
            if($got -ne $sha){
                $E.trips=@($E.trips|Where-Object{$now-$_ -lt 120})+@($now)
                $c=$avChecks['canary'];$how='changed';if($got -eq 'deleted'){$how='deleted'}
                [void](New-HxAvEvent 'canary' $c[1] 'hx-canary' $c[0] @{path=$p;detail=('The decoy file was '+$how);technique=$c[2]})
                if($E.trips.Count -ge 2 -and (Test-HxAvRemember $E ('burst|'+[math]::Floor($now/120)))){
                    $c=$avChecks['canary-burst'];$e=New-HxAvEvent 'canary' $c[1] 'hx-canary-burst' $c[0] @{path=$p;detail=([string]$E.trips.Count+' decoy files changed within two minutes');technique=$c[2]}
                    if((Get-HxAvSetting $E.pol 'ransomware_isolate' $false) -eq $true){try{[void](Set-HxAvIsolationOn 'HX Anti-Virus' 'Ransomware canaries');$e.action='isolated';Save-HxAvEvent $e}catch{$e.detail+='; isolation failed: '+$_.Exception.Message;Save-HxAvEvent $e}}
                }
                $sha=$null
            }
        }
        if(-not $sha){
            try{
                if(Test-Path -LiteralPath $p){[IO.File]::SetAttributes($p,'Normal');Remove-Item -LiteralPath $p -Force}
                $bytes=[Text.Encoding]::ASCII.GetBytes("HX Anti-Virus decoy file. Changing or deleting it raises a ransomware alert.`r`n"+[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N'))
                [IO.File]::WriteAllBytes($p,$bytes);[IO.File]::SetAttributes($p,'Hidden')
                $known[$p]=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant();$changed=$true
            }catch{}
        }
    }
    foreach($p in @($known.Keys)){if(-not(Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($p)))){$known.Remove($p);$changed=$true}}
    if($changed){Save-HxAvJson 'canaries.json' $known}
    $E.state.canaries=$known.Count;$E.state.canaries_on=$true
}
function Get-HxAvScheduled($E){
    $sch=[string](Get-HxAvSetting $E.pol 'schedule' 'off');if($sch -notin @('daily','weekly')){return $null}
    $t=Get-Date;if($t.Hour -ne [int](Get-HxAvSetting $E.pol 'schedule_hour' 2)){return $null}
    $wd=([int]$t.DayOfWeek+6)%7;if($sch -eq 'weekly' -and $wd -ne [int](Get-HxAvSetting $E.pol 'schedule_day' 6)){return $null}
    $day=$t.ToString('yyyy-MM-dd');$last=Get-HxAvJson 'schedule.json';if($last -and $last['day'] -eq $day){return $null}
    Save-HxAvJson 'schedule.json' @{day=$day};return @{id=[guid]::NewGuid().ToString('N');type=[string](Get-HxAvSetting $E.pol 'schedule_type' 'quick');by='schedule'}
}
function Update-HxAvScans($E){
    if($E.scan){
        $st=Get-HxAvJson ("scans\"+$E.scan.id+'.json')
        if($E.scan.proc.HasExited){
            $s=@{};if($st){foreach($k in $st.Keys){$s[$k]=$st[$k]}}
            if($s['state'] -eq 'running' -or -not $s['state']){$s['state']='failed';$s['error']='The scan stopped (exit '+$E.scan.proc.ExitCode+')';$s['finished']=Get-HxAvNow}
            $E.state.last_scan=$s;$E.state.scan=$null;$E.scan=$null;$E.nextReport=0
        }elseif($st){$E.state.scan=$st}
        if($E.scan){return}
    }
    $req=$null
    foreach($f in @(Get-ChildItem -LiteralPath "$avRoot\requests" -Filter '*.json' -File -ErrorAction SilentlyContinue|Sort-Object LastWriteTimeUtc)){
        try{$r=ConvertFrom-HxAvJson ([IO.File]::ReadAllText($f.FullName))}catch{$r=$null}
        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        if($r -and [string]$r['id'] -cmatch '^[0-9a-f]{32}$' -and $r['type'] -in @('quick','full')){$req=@{id=[string]$r['id'];type=[string]$r['type'];by=[string]$r['by']};break}
    }
    if(-not $req){$req=Get-HxAvScheduled $E}
    if($req){
        Save-HxAvJson ("scans\"+$req.id+'.json') @{id=$req.id;type=$req.type;state='running';started=(Get-HxAvNow);files=0;detections=0;by=(Get-HxAvText $req.by 40)}
        $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
        $p=Start-Process -FilePath $exe -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+(Join-Path $base 'agent.ps1')+'" -Mode avscan -Run '+$req.id+':'+$req.type) -WindowStyle Hidden -PassThru
        try{$p.PriorityClass='BelowNormal'}catch{}
        $E.scan=@{id=$req.id;type=$req.type;proc=$p};$E.state.scan=@{id=$req.id;type=$req.type;state='running';started=(Get-HxAvNow)}
        foreach($old in @(Get-ChildItem -LiteralPath "$avRoot\scans" -Filter '*.json' -File|Sort-Object LastWriteTimeUtc -Descending|Select-Object -Skip 20)){Remove-Item -LiteralPath $old.FullName -Force -ErrorAction SilentlyContinue}
    }
}
function Send-HxAvReport($E,[bool]$force){
    $spool=@(Get-ChildItem -LiteralPath "$avRoot\spool" -Filter '*.json' -File -ErrorAction SilentlyContinue|Sort-Object LastWriteTimeUtc|Select-Object -First 200)
    if($spool.Count -eq 0 -and -not $force -and (Get-HxAvNow) -lt $E.nextReport){return}
    $events=@();foreach($f in $spool){try{$events+=(ConvertFrom-HxAvJson ([IO.File]::ReadAllText($f.FullName)))}catch{Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue}}
    $iso=Get-HxAvJson 'isolation.json';$isOn=($iso -and $iso['on'] -eq $true)
    $st=@{};foreach($k in $E.state.Keys){$st[$k]=$E.state[$k]}
    $st.engine='running';$st.signatures=$E.sigs.rev;$st.hashes=$E.sigs.hashes.Count;$st.rules=$E.sigs.rules.Count;$st.behaviors=$E.sigs.behaviors.Count
    $st.isolated=[bool]$isOn;$st.isolated_at=$null;if($isOn){$st.isolated_at=$iso['at']};$st.isolation_error='';if($iso){if($iso['error']){$st.isolation_error=[string]$iso['error']}elseif(-not $isOn -and $iso['why']){$st.isolation_error=[string]$iso['why']}}
    $st.quarantine=@(Get-HxAvQuarantine);$st.behavior=((Get-HxAvSetting $E.pol 'behavior' $true) -eq $true);$st.block_exec=$null
    Send-Report $key @{mode='av';host=$hostName;kind='windows';version=$avAgentVersion;sampled=(Get-HxAvNow);state=$st;events=$events}
    Set-HxAvContact
    foreach($f in $spool){Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue}
    $E.nextReport=(Get-HxAvNow)+300
}
function Update-HxAvEngine($E){
    try{$d=Update-HxAvServer}catch{$E.state.engine_error='Policy not fetched: '+$_.Exception.GetType().Name;return $true}
    if($d['enabled'] -ne $true){return $false}
    $pol=Get-HxAvPolicy;$b=Get-HxAvJson 'signatures.json'
    $js=New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $newPol=$js.Serialize($pol);$oldPol='';if($E.pol){$oldPol=$js.Serialize($E.pol)}
    $rev='';if($b){$rev=[string]$b['revision']}
    if($null -eq $E.sigs -or $rev -ne $E.sigs.rev -or $newPol -ne $oldPol){
        $watchChanged=($null -eq $E.pol) -or ($js.Serialize((Get-HxAvList $pol 'watch_windows')) -ne $js.Serialize((Get-HxAvList $E.pol 'watch_windows'))) -or ((Get-HxAvSetting $pol 'realtime' $true) -ne (Get-HxAvSetting $E.pol 'realtime' $true))
        $E.pol=$pol;$E.sigs=New-HxAvSigs $b;$script:HxAvCache.Clear()
        if($watchChanged){Start-HxAvWatchers $E}
    }
    $E.state.Remove('engine_error');return $true
}
function Invoke-HxAvEngine{
    $self=Join-Path $base 'agent.ps1';$expected=(Get-FileHash -LiteralPath $self).Hash
    Initialize-HxAvDirs;Initialize-HxAvNative
    try{[Diagnostics.Process]::GetCurrentProcess().PriorityClass='BelowNormal'}catch{}
    $E=@{state=@{engine='starting';started=(Get-HxAvNow)};pol=$null;sigs=$null;alerted=@{};queue=@{};scan=$null;trips=@();nextFetch=0;nextReport=0;nextCanary=0;nextIso=0;watchers=@()}
    if(-not(Update-HxAvEngine $E)){Write-Output 'HX Anti-Virus is off for this computer';return}
    $E.nextFetch=(Get-HxAvNow)+120
    try{[void](Register-CimIndicationEvent -Query "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'" -SourceIdentifier 'HxAvProc' -ErrorAction Stop);$E.state.process_events='wmi'}catch{$E.state.engine_error='Process events unavailable: '+$_.Exception.Message}
    $E.state.engine='running'
    try{
        while((Get-FileHash -LiteralPath $self).Hash -ceq $expected){
            try{
                $now=Get-HxAvNow
                if($now -ge $E.nextFetch){$E.nextFetch=$now+120;if(-not(Update-HxAvEngine $E)){Write-Output 'HX Anti-Virus turned off for this computer';break}}
                foreach($ev in @(Get-Event -ErrorAction SilentlyContinue)){
                    $sid=[string]$ev.SourceIdentifier;Remove-Event -EventIdentifier $ev.EventIdentifier -ErrorAction SilentlyContinue
                    if($sid -eq 'HxAvProc'){try{Test-HxAvProcess $E $ev.SourceEventArgs.NewEvent.TargetInstance}catch{}}
                    elseif($sid -like 'HxAvFsErr*'){$E.state.realtime_error='Too many changes at once; some files were not checked when written'}
                    elseif($sid -like 'HxAvFs*'){$fp=[string]$ev.SourceEventArgs.FullPath;if($fp){$E.queue[$fp]=[DateTime]::UtcNow}}
                }
                $due=@($E.queue.Keys|Where-Object{([DateTime]::UtcNow-$E.queue[$_]).TotalSeconds -ge 2}|Select-Object -First 200)
                foreach($p in $due){$E.queue.Remove($p);if((Test-Path -LiteralPath $p -PathType Leaf) -and -not ($p.StartsWith($avRoot)) -and (Test-HxAvInteresting $p)){Invoke-HxAvScanPath $E $p 'Real-time protection'}}
                if($now -ge $E.nextCanary){$E.nextCanary=$now+10;Update-HxAvCanaries $E}
                Update-HxAvScans $E
                if($now -ge $E.nextIso){$E.nextIso=$now+60;Test-HxAvIsolation}
                Send-HxAvReport $E $false
                $s=@{};foreach($k in $E.state.Keys){$s[$k]=$E.state[$k]};$s.at=$now;Save-HxAvJson 'state.json' $s
            }catch{$E.state.engine_error=Get-HxAvText ($_.Exception.GetType().Name+': '+$_.Exception.Message) 200;Write-Warning ('HX Anti-Virus: '+$E.state.engine_error)}
            [void](Wait-Event -Timeout 1)
        }
    }finally{
        Stop-HxAvWatchers $E
        Unregister-Event -SourceIdentifier 'HxAvProc' -ErrorAction SilentlyContinue
    }
}
function Get-HxAvScanRoots([string]$type,$pol){
    $roots=@()
    if($type -eq 'full'){foreach($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)){$roots+=($d.DeviceID+'\')};return $roots}
    foreach($u in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue)){
        if($u.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}
        foreach($s in @('Downloads','Desktop','Documents','AppData\Local\Temp','AppData\Roaming','AppData\Local\Microsoft\Windows\INetCache')){$roots+=(Join-Path $u.FullName $s)}
    }
    $roots+=@("$env:WINDIR\Temp",$env:ProgramData,(Join-Path $env:SystemDrive 'Users\Public'))
    $roots+=Get-HxAvList $pol 'watch_windows'
    return @($roots|Where-Object{$_ -and (Test-Path -LiteralPath $_)}|Select-Object -Unique)
}
function Invoke-HxAvScan([string]$run){
    if($run -cnotmatch '^([0-9a-f]{32}):(quick|full)$'){exit 2}
    $sid=$Matches[1];$type=$Matches[2]
    Initialize-HxAvNative
    $pol=Get-HxAvPolicy;$sigs=New-HxAvSigs (Get-HxAvJson 'signatures.json')
    $st=@{id=$sid;type=$type;state='running';started=(Get-HxAvNow);files=0;detections=0};$old=Get-HxAvJson ("scans\$sid.json");if($old -and $old['by']){$st.by=$old['by']}
    Save-HxAvJson ("scans\$sid.json") $st
    $E=@{alerted=@{};pol=$pol;sigs=$sigs}
    $last=[DateTime]::UtcNow
    $stack=New-Object 'System.Collections.Generic.Stack[string]'
    foreach($r in (Get-HxAvScanRoots $type $pol)){$stack.Push($r)}
    foreach($p in @(Get-Process -ErrorAction SilentlyContinue|ForEach-Object{try{$_.Path}catch{}}|Where-Object{$_}|Select-Object -Unique)){$stack.Push($p)}
    $avLower=$avRoot.ToLowerInvariant()
    while($stack.Count -gt 0){
        $p=$stack.Pop()
        if($p.ToLowerInvariant().StartsWith($avLower) -or (Test-HxAvExcluded $p $pol)){continue}
        try{$attr=[IO.File]::GetAttributes($p)}catch{continue}
        if($attr -band [IO.FileAttributes]::Directory){
            if($attr -band [IO.FileAttributes]::ReparsePoint){continue}
            try{foreach($c in [IO.Directory]::EnumerateFileSystemEntries($p)){$stack.Push($c)}}catch{}
            continue
        }
        $st.files++
        $r=Test-HxAvFile $p $sigs $pol (Test-HxAvInteresting $p)
        if($r -and $r.verdict){
            $st.detections++;$v=$r.verdict;$how='Quick scan';if($type -eq 'full'){$how='Full scan'}
            $e=New-HxAvEvent 'file' $v.severity $v.rule $v.name @{path=$p;sha256=$r.sha256;size=$r.size;user=(Get-HxAvOwner $p);detail=$how}
            [void](Invoke-HxAvAuto $e $pol $p $false)
        }
        if(([DateTime]::UtcNow-$last).TotalSeconds -gt 2){$last=[DateTime]::UtcNow;Save-HxAvJson ("scans\$sid.json") $st}
    }
    $st.state='completed';$st.finished=Get-HxAvNow;Save-HxAvJson ("scans\$sid.json") $st
}
function Test-HxAvRunning{try{$t=Get-ScheduledTask -TaskName $avTask -TaskPath '\' -ErrorAction Stop;return ($t.State -eq 'Running')}catch{return $false}}
function Set-HxAvTask([bool]$on){
    $t=Get-ScheduledTask -TaskName $avTask -TaskPath '\' -ErrorAction SilentlyContinue
    if($on){
        $exe="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe";$argsText='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+(Join-Path $base 'agent.ps1')+'" -Mode av'
        if($t -and (@($t.Actions).Count -ne 1 -or $t.Actions[0].Arguments -cne $argsText)){Unregister-ScheduledTask -TaskName $avTask -TaskPath '\' -Confirm:$false;$t=$null}
        if(-not $t){
            $action=New-ScheduledTaskAction -Execute $exe -Argument $argsText
            $triggers=@((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)))
            $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 7
            Register-ScheduledTask -TaskName $avTask -TaskPath '\' -Action $action -Trigger $triggers -Settings $settings -User 'SYSTEM' -RunLevel Highest -ErrorAction Stop|Out-Null
            $t=Get-ScheduledTask -TaskName $avTask -TaskPath '\'
        }
        if($t.State -ne 'Running'){Start-ScheduledTask -TaskName $avTask -TaskPath '\'}
    }elseif($t){
        try{Stop-ScheduledTask -TaskName $avTask -TaskPath '\'}catch{}
        Unregister-ScheduledTask -TaskName $avTask -TaskPath '\' -Confirm:$false
        $k=Get-HxAvJson 'canaries.json';if($k -is [Collections.IDictionary]){foreach($p in @($k.Keys)){Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue}};Save-HxAvJson 'canaries.json' @{}
    }
}
function Invoke-HxAvCycle{
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){return}
    Set-HxAvContact
    $p=Get-HxAvJson 'policy.json';$due=$true
    if($p -and $p['fetched']){$age=(Get-HxAvNow)-[long]$p['fetched'];$due=($age -lt 0 -or $age -ge 300 -or ($p['enabled'] -eq $true -and -not(Test-HxAvRunning)))}
    if($due){try{[void](Update-HxAvServer)}catch{Write-Warning ('HX Anti-Virus policy not fetched: '+$_.Exception.GetType().Name)}}
    $p=Get-HxAvJson 'policy.json'
    Set-HxAvTask ($null -ne $p -and $p['enabled'] -eq $true)
    Test-HxAvIsolation
}
function Invoke-HxAvCommand([string]$action){
    if($action -ceq 'av_status'){
        $st=Get-HxAvJson 'state.json';$iso=Get-HxAvJson 'isolation.json';$p=Get-HxAvJson 'policy.json'
        $i=@{};if($iso){foreach($k in @('on','at','by','reason','servers','released','why','error')){$i[$k]=$iso[$k]}}
        return @{enabled=($null -ne $p -and $p['enabled'] -eq $true);running=(Test-HxAvRunning);state=$st;isolation=$i;quarantine=@(Get-HxAvQuarantine|Select-Object -First 60)}
    }
    if($action -ceq 'av_update'){$d=Update-HxAvServer;return @{enabled=($d['enabled'] -eq $true);signatures=[string]$d['signatures']}}
    if($action -cmatch '^av_scan:([0-9a-f]{32}):(quick|full)$'){
        if(-not(Test-HxAvRunning)){throw 'HX Anti-Virus is not running on this computer'}
        Save-HxAvJson ("requests\"+$Matches[1]+'.json') @{id=$Matches[1];type=$Matches[2];by='HX RMM'}
        return @{scan=$Matches[1];type=$Matches[2];request='accepted';completion='The scan starts within seconds; its result shows on the device card'}
    }
    if($action -cmatch '^av_file:([0-9a-f]{32}):(quarantine|restore|delete|kill):([0-9a-f]{32})$'){$r=Invoke-HxAvFileAction $Matches[3] $Matches[2];$r.detection=$Matches[3];return $r}
    if($action -cmatch '^av_isolate:([0-9a-f]{32}):(on|off)$'){if($Matches[2] -eq 'on'){return Set-HxAvIsolationOn 'HX RMM' 'Isolated from HX RMM'};return Set-HxAvIsolationOff 'Released from HX RMM'}
    throw 'Unsupported action'
}

# HX HELP 1.0.0: the HX Help tray app for the people who sign in to this computer. Installed only while the
# server says an administrator turned it on (mode help_status, at most every 5 minutes or when the app asks). The app
# runs as the signed-in person and only drops files in HXHelp\outbox, where Users may create files but not list
# or read them (CREATOR OWNER gets the file). This agent names the account from each file's owner, never from its
# contents, sends the request and gives each account only its own requests (status\<SID>.json, that account alone).
$helpRoot=Join-Path $env:ProgramData 'HXHelp'
$helpApp=Join-Path $env:ProgramFiles 'HX RMM\Help'
$helpSource='__HX_HELP_WINDOWS_B64__'
function New-HxHelpRule([string]$sid,$rights,$inherit,$prop){return New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)),[Security.AccessControl.FileSystemRights]$rights,[Security.AccessControl.InheritanceFlags]$inherit,[Security.AccessControl.PropagationFlags]$prop,'Allow')}
function Set-HxHelpFolder([string]$path,$rules){
    if(-not(Test-Path -LiteralPath $path)){[void][IO.Directory]::CreateDirectory($path)}
    if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Help folder must not be a reparse point'}
    $acl=New-Object Security.AccessControl.DirectorySecurity;$acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule((New-HxHelpRule $sid 'FullControl' 'ContainerInherit,ObjectInherit' 'None'))}
    foreach($r in $rules){$acl.AddAccessRule($r)}
    [IO.Directory]::SetAccessControl($path,$acl)
}
function Get-HxHelpServer([bool]$force){
    $path=Join-Path $base 'help-status.json'
    if(-not $force -and (Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path).LastWriteTimeUtc -gt [DateTime]::UtcNow.AddSeconds(-300))){try{return ([IO.File]::ReadAllText($path)|ConvertFrom-Json)}catch{}}
    try{$raw=Invoke-HxSsh (@{mode='help_status';host=$hostName;kind='windows'}|ConvertTo-Json -Compress) $key 10 10}
    catch{if($_.Exception.Message -like '*could not reach*'){throw};$raw='{"schema":1,"enabled":false}'}   # a server without help requests: ask again in 5 minutes
    $st=$raw.Trim()|ConvertFrom-Json
    if($null -eq $st -or $st.enabled -isnot [bool]){throw 'Invalid help status'}
    Write-HxCommandJson $path $st
    return $st
}
function Install-HxHelp($cfg){
    $users='S-1-5-32-545'
    Set-HxHelpFolder $helpRoot @((New-HxHelpRule $users 'ReadAndExecute' 'ObjectInherit' 'None'))
    Set-HxHelpFolder (Join-Path $helpRoot 'outbox') @((New-HxHelpRule $users 'CreateFiles,Synchronize' 'None' 'None'),(New-HxHelpRule 'S-1-3-0' 'FullControl' 'ObjectInherit' 'InheritOnly'))
    Set-HxHelpFolder (Join-Path $helpRoot 'status') @()
    $settings=@{enabled=$true};if($cfg){foreach($p in $cfg.PSObject.Properties){$settings[$p.Name]=$p.Value}}
    $json=$settings|ConvertTo-Json -Depth 4 -Compress;$sp=Join-Path $helpRoot 'settings.json'
    if(-not(Test-Path -LiteralPath $sp) -or [IO.File]::ReadAllText($sp) -cne $json){[IO.File]::WriteAllText($sp,$json,(New-Object Text.UTF8Encoding($false)))}
    if($helpSource.StartsWith('__')){return}
    if(-not(Test-Path -LiteralPath $helpApp)){[void][IO.Directory]::CreateDirectory($helpApp)}
    if((Get-Item -LiteralPath $helpApp -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Help app folder must not be a reparse point'}
    $app=Join-Path $helpApp 'HXHelp.ps1';[byte[]]$bytes=[Convert]::FromBase64String($helpSource)
    $sha=[Security.Cryptography.SHA256]::Create();$want=[BitConverter]::ToString($sha.ComputeHash($bytes))
    if(-not(Test-Path -LiteralPath $app) -or [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($app))) -cne $want){[IO.File]::WriteAllBytes($app,$bytes)}
    $sha.Dispose()
    if(-not(Get-ScheduledTask -TaskName 'HX Help' -ErrorAction SilentlyContinue)){
        $group=(New-Object Security.Principal.SecurityIdentifier($users)).Translate([Security.Principal.NTAccount]).Value
        $action=New-ScheduledTaskAction -Execute "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -STA -File "'+$app+'"')
        $principal=New-ScheduledTaskPrincipal -GroupId $group -RunLevel Limited
        $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel
        Register-ScheduledTask -TaskName 'HX Help' -Action $action -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Principal $principal -Settings $settings -Force | Out-Null
        try{Start-ScheduledTask -TaskName 'HX Help'}catch{}   # people already signed in get it now, everyone else at sign-in
    }
}
function Remove-HxHelp{
    if(Get-ScheduledTask -TaskName 'HX Help' -ErrorAction SilentlyContinue){Unregister-ScheduledTask -TaskName 'HX Help' -Confirm:$false}
    foreach($p in @($helpApp,$helpRoot)){if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue}}   # a running app sees settings.json go and closes
}
function Remove-HxLegacyAgent{
    # After Move-HxLegacyAgent, from the new folder: the 1.x folder, Help app and Help task. Nothing while a 1.x task is
    # still there (the move did not finish).
    if($base -ne $hxNewBase -or $PSCommandPath -ne (Join-Path $hxNewBase 'agent.ps1')){return}
    # The 1.x heartbeat task is left by the move (it ran it), and goes once its new task runs this.
    if(Get-ScheduledTask -TaskName 'HX Agent Heartbeat' -TaskPath '\' -ErrorAction SilentlyContinue){Stop-HxOldTask 'HyperX Agent Heartbeat' $true}
    foreach($old in @($hxTaskMoves.Keys)+@('HyperX Agent Command','HyperX Anti-Virus')){if(Get-ScheduledTask -TaskName $old -TaskPath '\' -ErrorAction SilentlyContinue){return}}
    if(Test-Path -LiteralPath $hxOldBase){Remove-HxTree $hxOldBase}
    $oldHelp=Join-Path $env:ProgramData 'HyperXHelp';$oldApp=Join-Path $env:ProgramFiles 'HyperX RMM\Help'
    if(Get-ScheduledTask -TaskName 'HyperX Help' -TaskPath '\' -ErrorAction SilentlyContinue){Unregister-ScheduledTask -TaskName 'HyperX Help' -TaskPath '\' -Confirm:$false}
    $from=Join-Path $oldHelp 'outbox';$to=Join-Path $helpRoot 'outbox'
    if((Test-Path -LiteralPath $from) -and (Test-Path -LiteralPath $to)){foreach($f in @(Get-ChildItem -LiteralPath $from -File -Force)){try{Move-Item -LiteralPath $f.FullName -Destination $to -Force}catch{}}}   # requests not sent yet
    if(Test-Path -LiteralPath $oldHelp){Remove-HxTree $oldHelp}   # a running 1.x app sees its settings go and closes
    if(Test-Path -LiteralPath $oldApp){Remove-HxTree $oldApp}
}
function Get-HxHelpDevice{
    $d=@{}
    try{$os=Get-CimInstance Win32_OperatingSystem;$d.os=(([string]$os.Caption).Trim()+' '+[string]$os.BuildNumber).Substring(0,[Math]::Min(120,(([string]$os.Caption).Trim()+' '+[string]$os.BuildNumber).Length));$d.uptime=[long][Math]::Max(0,((Get-Date)-$os.LastBootUpTime).TotalSeconds)}catch{}
    try{$d.ip=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop|Where-Object{$_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*'}|Select-Object -First 8|ForEach-Object{[string]$_.IPAddress})}catch{}
    try{$dom=[string](Get-CimInstance Win32_ComputerSystem).Domain;if($dom){$d.domain=$dom.Substring(0,[Math]::Min(120,$dom.Length))}}catch{}
    return $d
}
function Send-HxHelpDrops($cfg,[string]$version){
    $out=Join-Path $helpRoot 'outbox';$asked=$false;$sent=0;$per=@{}
    foreach($f in @(Get-ChildItem -LiteralPath $out -Force -File -ErrorAction Stop|Sort-Object Name)){
        $name=$f.Name
        if($name -cmatch '^refresh-[0-9a-f]{32}\.json$'){Remove-Item -LiteralPath $f.FullName -Force;$asked=$true;continue}
        if($name.StartsWith('.new-')){if($f.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddHours(-1)){Remove-Item -LiteralPath $f.FullName -Force};continue}
        if($name -cmatch '^consent-[0-9a-f]{32}\.json$'){if($f.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddMinutes(-3)){Remove-Item -LiteralPath $f.FullName -Force};continue}   # an answer the command worker reads
        if($name -cnotmatch '^[0-9a-f]{32}\.json$' -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -gt 1100000){Remove-Item -LiteralPath $f.FullName -Force;continue}
        if($sent -ge 5){break}
        # The owner is the account that created the file (Users cannot give a file away). Only people's accounts count.
        $owner=(Get-Acl -LiteralPath $f.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if($owner -cnotmatch '^S-1-(5-21|12-1)(-[0-9]{1,10}){2,14}$'){Remove-Item -LiteralPath $f.FullName -Force;continue}
        if([int]$per[$owner] -ge 2){continue}   # two a minute per person; the rest wait for the next run
        try{$d=[IO.File]::ReadAllText($f.FullName,[Text.Encoding]::UTF8)|ConvertFrom-Json;if($null -eq $d -or $d -isnot [pscustomobject]){throw 'x'}}catch{Remove-Item -LiteralPath $f.FullName -Force;continue}
        $user=$owner;try{$user=(New-Object Security.Principal.SecurityIdentifier($owner)).Translate([Security.Principal.NTAccount]).Value}catch{}
        $sha=[Security.Cryptography.SHA256]::Create();$rid=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$hostName`:$owner`:$name`:"+$f.CreationTimeUtc.Ticks))).Replace('-','').ToLowerInvariant()).Substring(0,32);$sha.Dispose()
        $text={param($v,[int]$n)$t=if($v -is [string]){$v}else{''};if($t.Length -gt $n){$t=$t.Substring(0,$n)};return $t}
        $r=@{mode='help';host=$hostName;kind='windows';version=$version;id=$rid;user=$user;sid=$owner;subject=(& $text $d.subject 120);message=(& $text $d.message 4000);urgency='normal';contact=@{};device=(Get-HxHelpDevice);sampled=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}
        if(-not $r.subject.Trim()){$r.subject='Help request'}
        if(@('low','normal','high') -ccontains $d.urgency){$r.urgency=[string]$d.urgency}
        if($d.contact){$p=& $text $d.contact.phone 40;if($p.Trim()){$r.contact.phone=$p};$e=& $text $d.contact.email 120;if($e -match '^[^@\s]{1,64}@[^@\s]{1,120}$'){$r.contact.email=$e}}
        if($d.session -is [string] -and $d.session -match '^[A-Za-z0-9#-]{1,40}$'){$r.device.session=$d.session}
        if($cfg.screenshots -eq $true -and $d.screenshot -and @('jpeg','png') -ccontains $d.screenshot.type -and $d.screenshot.data -is [string] -and $d.screenshot.data.Length -le 950000){$r.screenshot=@{type=[string]$d.screenshot.type;data=$d.screenshot.data}}
        try{Send-Report $key $r}catch{if($_.Exception.Message -like '*could not reach*'){throw};Write-Warning 'Help request refused by the server; dropped'}
        Remove-Item -LiteralPath $f.FullName -Force;$sent++;$per[$owner]=[int]$per[$owner]+1;$asked=$true
    }
    return $asked
}
# A file in HXHelp\status that only SYSTEM, Administrators and one account (SID) can read.
function Write-HxHelpPrivate([string]$path,[string]$json,[string]$sid){
    $folder=Split-Path -Parent $path;$tmp=Join-Path $folder ('.'+[guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($tmp,$json,(New-Object Text.UTF8Encoding($false)))
    $acl=New-Object Security.AccessControl.FileSecurity;$acl.SetAccessRuleProtection($true,$false)
    foreach($s in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule((New-HxHelpRule $s 'FullControl' 'None' 'None'))}
    $acl.AddAccessRule((New-HxHelpRule $sid 'Read,Synchronize' 'None' 'None'))
    [IO.File]::SetAccessControl($tmp,$acl)
    if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}
    [IO.File]::Move($tmp,$path)
}
# HX HELP 1.0.0: Allow / Deny for a remote PowerShell session, shown by the HX Help app of the person signed in
# at the console. The answer is a file in the outbox owned by that person's account; nothing else counts.
function Invoke-HxConsentAsk([string]$action){
    if($action -cnotmatch '^consent_ask:([1-9][0-9]):([01]):([a-z][a-z0-9_.-]{1,31})$'){throw 'Invalid consent request'}
    $seconds=[int]$Matches[1];$recorded=$Matches[2] -eq '1';$who=$Matches[3]
    if(-not ('HxConsoleSession' -as [type])){Add-Type -TypeDefinition 'public static class HxConsoleSession{[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();}'}
    $session=[HxConsoleSession]::WTSGetActiveConsoleSessionId()
    if($session -eq [uint32]::MaxValue -or $session -eq 0){return @{answer='nobody'}}
    $shell=@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session")
    if(-not $shell.Count){return @{answer='nobody'}}
    $sid=[string](Invoke-CimMethod -InputObject $shell[0] -MethodName GetOwnerSid).Sid
    if($sid -cnotmatch '^S-1-(5-21|12-1)(-[0-9]{1,10}){2,14}$'){return @{answer='nobody'}}
    $user=$sid;try{$user=(New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value}catch{}
    if(@(Get-CimInstance Win32_Process -Filter "Name='LogonUI.exe' AND SessionId=$session").Count){return @{answer='nobody';user=$user}}   # locked
    $app=@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' AND SessionId=$session"|Where-Object{[string]$_.CommandLine -like '*\HX RMM\Help\HXHelp.ps1*'})
    $outbox=Join-Path $helpRoot 'outbox';$status=Join-Path $helpRoot 'status'
    if(-not $app.Count -or -not(Test-Path -LiteralPath $status) -or -not(Test-Path -LiteralPath $outbox)){return @{answer='unavailable';user=$user}}
    $id=[guid]::NewGuid().ToString('N');$ask=Join-Path $status ('consent-'+$sid+'.json')
    $expires=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+$seconds
    Write-HxHelpPrivate $ask (@{id=$id;who=$who;recorded=$recorded;expires=$expires}|ConvertTo-Json -Compress) $sid
    try{
        $deadline=(Get-Date).AddSeconds($seconds+3)
        while((Get-Date) -lt $deadline){
            foreach($f in @(Get-ChildItem -LiteralPath $outbox -Force -File -Filter 'consent-*.json')){
                if($f.Name -cnotmatch '^consent-[0-9a-f]{32}\.json$' -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -gt 4096){Remove-Item -LiteralPath $f.FullName -Force;continue}
                $owner=(Get-Acl -LiteralPath $f.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
                $d=$null;try{$d=[IO.File]::ReadAllText($f.FullName)|ConvertFrom-Json}catch{}
                Remove-Item -LiteralPath $f.FullName -Force
                if($owner -ceq $sid -and $d -and [string]$d.consent -ceq $id -and @('allowed','declined') -ccontains [string]$d.answer){return @{answer=[string]$d.answer;user=$user}}
            }
            Start-Sleep -Milliseconds 500
        }
        return @{answer='timeout';user=$user}
    }finally{Remove-Item -LiteralPath $ask -Force -ErrorAction SilentlyContinue}
}
function Publish-HxHelp($st){
    $folder=Join-Path $helpRoot 'status';$by=@{}
    foreach($q in @($st.requests|Where-Object{$null -ne $_})){
        if($q.sid -isnot [string] -or $q.sid -cnotmatch '^S-1-(5-21|12-1)(-[0-9]{1,10}){2,14}$'){continue}
        if(-not $by.ContainsKey($q.sid)){$by[$q.sid]=New-Object Collections.ArrayList}
        $copy=[ordered]@{};foreach($p in $q.PSObject.Properties){if($p.Name -cne 'sid'){$copy[$p.Name]=$p.Value}};[void]$by[$q.sid].Add($copy)
    }
    $keep=@{}
    foreach($sid in @($by.Keys)){
        $path=Join-Path $folder ($sid+'.json');$keep[$sid+'.json']=$true
        $json=@{requests=@($by[$sid]);published=$st.published}|ConvertTo-Json -Depth 8 -Compress
        if((Test-Path -LiteralPath $path) -and [IO.File]::ReadAllText($path) -ceq $json){continue}
        Write-HxHelpPrivate $path $json $sid
    }
    foreach($f in @(Get-ChildItem -LiteralPath $folder -Force -File)){if(-not $keep[$f.Name] -and -not($f.Name.StartsWith('consent-') -and $f.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddMinutes(-3))){Remove-Item -LiteralPath $f.FullName -Force}}
}
function Invoke-HxHelpCycle([string]$version){
    $st=Get-HxHelpServer $false
    if($st.enabled -ne $true){if((Test-Path -LiteralPath $helpRoot) -or (Get-ScheduledTask -TaskName 'HX Help' -ErrorAction SilentlyContinue)){Remove-HxHelp};return}
    Install-HxHelp $st.settings
    if(Send-HxHelpDrops $st.settings $version){$st=Get-HxHelpServer $true}
    Publish-HxHelp $st
}

if($Mode -eq 'av'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    try{Invoke-HxAvEngine;exit 0}catch{Write-Warning ('HX Anti-Virus stopped: '+$_.Exception.GetType().Name+': '+$_.Exception.Message);exit 1}
}
if($Mode -eq 'avscan'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    try{Invoke-HxAvScan $Run;exit 0}catch{exit 1}
}
if($Mode -eq 'avrelease'){Set-HxAvIsolationOff 'Released on the computer (agent.ps1 -Mode avrelease)'|ConvertTo-Json -Compress;exit 0}
if($Mode -eq 'command'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    Start-HxCommandWorker;exit 0
}
if($Mode -eq 'shell'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    try{Invoke-HxAgentShell $ShellToken;exit 0}catch{Write-HxShellLog ('failed token='+([string]$ShellToken).Substring(0,[Math]::Min(8,([string]$ShellToken).Length))+' '+$_.Exception.GetType().Name+': '+$_.Exception.Message);exit 1}
}
if($Mode -eq 'desktop'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    try{Invoke-HxAgentDesktop $ShellToken;exit 0}catch{Write-HxDesktopLog ('failed token='+([string]$ShellToken).Substring(0,[Math]::Min(8,([string]$ShellToken).Length))+' '+$_.Exception.GetType().Name+': '+$_.Exception.Message);exit 1}
}
if($Mode -eq 'desktopcapture'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    try{$code=Invoke-HxDesktopCapture $Pipe;exit ([int]$code)}catch{Write-HxDesktopLog ('capture failed '+$_.Exception.GetType().Name+': '+$_.Exception.Message);exit 4}
}

# HX SOFTWARE 1.0: the helper started by a signed sw_install / sw_remove ticket.
if($Mode -eq 'software'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    try{Invoke-HxSoftwareRun $Run;exit 0}catch{Write-HxPatchLog ('software failed '+$_.Exception.GetType().Name+': '+$_.Exception.Message);exit 1}
}

# HX PATCH CENTER 1.8.0: the install helper started by a signed patch_install ticket.
if($Mode -eq 'patchinstall'){
    if($PSCommandPath -ne (Join-Path $base 'agent.ps1')){exit 2}
    try{Invoke-HxPatchInstall;exit 0}catch{Write-HxPatchLog ('failed '+$_.Exception.GetType().Name+': '+$_.Exception.Message);exit 1}
}

if ($Mode -eq 'heartbeat') {
    if (-not (Test-Path $key)) {
        $p=Start-Process -FilePath $keygen -ArgumentList ('-q -t ed25519 -N "" -f "'+$key+'"') -NoNewWindow -Wait -PassThru
        if ($p.ExitCode -ne 0 -or -not (Test-Path $key)) { throw 'SSH key creation failed' }
        Protect-Key $key
    }
    if (Test-Path "$boot.next") { Move-Item -LiteralPath "$boot.next" -Destination $boot -Force }
    if (Test-Path $boot) {
        Protect-Key $boot
        $pub=(& $keygen -y -f $key | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw 'Public key derivation failed' }
        Send-Report $boot @{host=$hostName;kind='windows';public_key=$pub}
        Remove-Item $boot -Force
    }
    $r=@{mode='heartbeat';version='2.0.2';cpu=$null;memory=$null;uptime=$null;disks=@{};services=@{};checks=@{};network=@{}}
    try { $loads=@(Get-CimInstance Win32_Processor | Where-Object {$null -ne $_.LoadPercentage});if($loads.Count){$r.cpu=[double](($loads | Measure-Object LoadPercentage -Average).Average)} } catch {}
    try { $os=Get-CimInstance Win32_OperatingSystem; if($os.TotalVisibleMemorySize -gt 0){$r.memory=100*(1-$os.FreePhysicalMemory/$os.TotalVisibleMemorySize)}; $r.uptime=[math]::Max(0,((Get-Date)-$os.LastBootUpTime).TotalSeconds) } catch {}
    if($os){try { $r.os=@{caption=([string]$os.Caption).Trim();version=[string]$os.Version;build=[string]$os.BuildNumber};$dv=[string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).DisplayVersion;if($dv){$r.os.display_version=$dv} } catch {}}  # HX OS REPORT: operating system for All Devices
    try { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { if($_.Size -gt 0){$r.disks[[string]$_.DeviceID]=100*(1-$_.FreeSpace/$_.Size)} } } catch {}
    try { $n=Get-NetAdapterStatistics | Where-Object {$_.Name -notlike '*Loopback*'}; $r.network.rx=[double](($n | Measure-Object ReceivedBytes -Sum).Sum);$r.network.tx=[double](($n | Measure-Object SentBytes -Sum).Sum) } catch {}
    $names=@('EventLog','Schedule','LanmanServer')
    # HX RMM: roles are detected on the host (HyperX Ops chose them by lab host name).
    $isDomainController=$false; try { $isDomainController=[int](Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4 } catch {}
    if($isDomainController) { $names+=@('NTDS','DNS','Netlogon','DFSR','KDC') }
    if(Get-Service -Name CertSvc -ErrorAction SilentlyContinue) { $names+=@('CertSvc') }
    if(Get-WindowsFeature -Name RDS-RD-Server -ErrorAction SilentlyContinue | Where-Object Installed) { $names+=@('TermService') }
    foreach($name in $names) {
        try { $s=Get-Service -Name $name -ErrorAction Stop; $r.services[$name]=if($s.Status -eq 'Running'){'running'}elseif($s.Status -eq 'Stopped'){'stopped'}else{'unknown'} } catch { $r.services[$name]='not-installed' }
    }
    if($isDomainController) {
        $r.checks['AD replication']='unknown'; $r.checks['AD DNS SRV']='unknown'; $r.checks['SYSVOL and NETLOGON shares']='unknown'
        try { Import-Module ActiveDirectory -ErrorAction Stop; $rep=@(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -Scope Server -ErrorAction Stop); if($rep.Count -gt 0){$r.checks['AD replication']=if(@($rep | Where-Object {$_.LastReplicationResult -ne 0 -or $_.ConsecutiveReplicationFailures -gt 0}).Count){'critical'}else{'healthy'}} } catch {}
        try { $domain=(Get-CimInstance Win32_ComputerSystem).Domain; $ans=@(Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$domain" -Type SRV -Server 127.0.0.1 -DnsOnly -ErrorAction Stop); $r.checks['AD DNS SRV']=if(@($ans | Where-Object {$_.Type -eq 'SRV'}).Count){'healthy'}else{'critical'} } catch { $r.checks['AD DNS SRV']='unknown' }
        try { $shares=@(Get-SmbShare -ErrorAction Stop | Select-Object -ExpandProperty Name); $r.checks['SYSVOL and NETLOGON shares']=if('SYSVOL' -in $shares -and 'NETLOGON' -in $shares){'healthy'}else{'critical'} } catch {}
    }
} else {
    $r=@{mode='patch';ok=$false}
    try{Save-HxAppInventory}catch{Write-Warning 'Application update list not saved'}
    try {
        $session=New-Object -ComObject Microsoft.Update.Session; $searcher=$session.CreateUpdateSearcher(); $searcher.Online=$true
        $result=$searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        if([int]$result.ResultCode -ne 2){throw 'Incomplete WUA scan'}
        $titles=@(); foreach($u in $result.Updates){if($titles.Count -lt 300){$t=[string]$u.Title; $t=$t -replace '[\x00-\x1f\x7f]',' '; $titles+= $t.Substring(0,[Math]::Min(400,$t.Length))}}
        try{Save-HxPatchInventory $result}catch{Write-Warning 'Detailed patch inventory not saved'}
        $sys=New-Object -ComObject Microsoft.Update.SystemInfo
        $r.ok=$true; $r.pending=[int]$result.Updates.Count; $r.reboot=[bool]($sys.RebootRequired -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'));$r.items=$titles
    } catch {Write-Warning 'WUA scan unsuccessful';try{Save-HxPatchScanFailure ($_.Exception.GetType().Name+': '+$_.Exception.Message)}catch{}}
}
if($Mode -eq 'heartbeat'){
    $r.checks['Time synchronization']='unknown'
    try{$ts=(& "$env:WINDIR\System32\w32tm.exe" /query /status|Out-String);if($LASTEXITCODE -eq 0){if($ts -match 'Free-running System Clock|Local CMOS Clock|(?m)^Stratum:\s+0\b|(?m)^Leap Indicator:\s+3\b'){$r.checks['Time synchronization']='warning'}elseif($ts -match '(?m)^Stratum:\s+(?:[1-9]|1[0-5])\b' -and $ts -match '(?m)^Leap Indicator:\s+0\b' -and $ts -match '(?m)^Source:\s+\S'){$r.checks['Time synchronization']='healthy'}}}catch{}
}
if($Mode -eq 'heartbeat'){try{$r.advanced=Get-HxAdvanced}catch{}}
if($Mode -eq 'heartbeat'){try{$r.nics=@(Get-HxNics)}catch{}}  # HX REMOTE EXTRAS 1.0.0: Wake-on-LAN
if($Mode -eq 'heartbeat'){try{Test-HxAvIsolation}catch{Write-Warning ('HX Anti-Virus isolation: '+$_.Exception.GetType().Name)}}  # HX ANTIVIRUS 1.0: also when the server cannot be reached (the fail-safe)
$r.host=$hostName;$r.kind='windows';$r.sampled=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
Send-Report $key $r
if($Mode -eq 'patch'){
    try{$inv=Get-HxInventory;$inv.host=$hostName;$inv.kind='windows';$inv.sampled=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();Send-Report $key $inv}catch{Write-Warning ('Inventory not sent: '+$_.Exception.GetType().Name)}
}
if($Mode -eq 'heartbeat'){[IO.File]::WriteAllText((Join-Path $base 'heartbeat.ok'),[string]$r.sampled)}elseif(-not $r.ok){exit 1}

if($Mode -eq 'heartbeat' -and $PSCommandPath -eq (Join-Path $base 'agent.ps1')){
    try {Initialize-HxCommandWorker $r}catch{Write-Warning ('Command channel setup failed: '+$_.Exception.GetType().Name)}
}
if($Mode -eq 'heartbeat'){
    try{Send-HxPosture ([string]$r.version)}catch{Write-Warning ('Posture not sent: '+$_.Exception.GetType().Name)}
    try{Send-HxFacts ([string]$r.version)}catch{Write-Warning ('Configuration facts not sent: '+$_.Exception.GetType().Name)}
    try{Invoke-HxHelpCycle ([string]$r.version)}catch{Write-Warning ('HX Help: '+$_.Exception.GetType().Name+': '+$_.Exception.Message)}   # HX HELP 1.0.0
    try{Invoke-HxAvCycle}catch{Write-Warning ('HX Anti-Virus: '+$_.Exception.GetType().Name+': '+$_.Exception.Message)}   # HX ANTIVIRUS 1.0
    try{Remove-HxLegacyAgent}catch{Write-Warning ('Old agent folder: '+$_.Exception.GetType().Name)}   # HX RMM 2.0
    try{Send-HxHyperV ([string]$r.version)}catch{Write-Warning ('Hyper-V inventory not sent: '+$_.Exception.GetType().Name)}
}

# HyperX Ops ran a native-OpenSSH password pilot on one named Windows Server host. HX RMM uses the agent shell on
# every Windows host, so the pilot is off; the function stays so callers keep working.
function Invoke-HxWindowsSshPilot {
    return
}
if ($Mode -eq 'heartbeat' -and $PSCommandPath -eq (Join-Path $base 'agent.ps1')) {
    try { Invoke-HxWindowsSshPilot } catch { Write-Warning ('Windows SSH pilot: '+$_.Exception.Message) }
}
