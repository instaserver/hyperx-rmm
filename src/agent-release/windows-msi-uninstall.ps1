# HX RMM Agent MSI: removing the MSI removes the agent from this computer (Intune "Uninstall" assignments, Group
# Policy "Remove", msiexec /x). It does not run when a newer HX RMM Agent MSI replaces this one. The device then
# shows as offline in HX RMM, where it can be deleted. Logs to C:\Windows\Temp\HX-Agent-Setup.log.
$ErrorActionPreference='Continue'
$log=Join-Path $env:WINDIR 'Temp\HX-Agent-Setup.log'
function Say($text){"$((Get-Date).ToString('s')) $text"|Out-File -LiteralPath $log -Encoding utf8 -Append}
Say "HX RMM Agent removal started on $env:COMPUTERNAME"
# Every task the installer and the agent create sits in the root folder: these names, or "HyperX ..." from HyperX RMM 1.x.
$hxTasks=@('HX Agent Heartbeat','HX Agent Patch','HX Agent Update','HX Agent Command','HX Anti-Virus','HX Help')
foreach($task in @(Get-ScheduledTask -TaskPath '\' -ErrorAction SilentlyContinue|Where-Object{$_.TaskName -like 'HyperX *' -or $hxTasks -contains $_.TaskName})){
    Stop-ScheduledTask -TaskName $task.TaskName -TaskPath '\' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
    Say "Removed scheduled task $($task.TaskName)"
}
# Network isolation (HX Anti-Virus) must not outlive the agent that could lift it.
foreach($g in @('HX Isolation','HyperX Isolation')){Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction SilentlyContinue}
# Stop agent and Help app scripts that are still running (never this script).
foreach($p in @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue)){
    if($p.ProcessId -ne $PID -and "$($p.CommandLine)" -match '\\(HX|HyperX)Agent\\|\\(HX|HyperX) RMM\\Help\\'){Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue}
}
foreach($dir in @('HXAgent','HXHelp','HyperXAgent','HyperXHelp'|ForEach-Object{Join-Path $env:ProgramData $_})+@('HX RMM\Help','HyperX RMM\Help'|ForEach-Object{Join-Path $env:ProgramFiles $_})){
    if(Test-Path -LiteralPath $dir){
        # Never follow a link out of the folder.
        if((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){Say "Skipped $dir (reparse point)";continue}
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Say "Removed $dir"
    }
}
Say 'HX RMM Agent removal finished'
exit 0
