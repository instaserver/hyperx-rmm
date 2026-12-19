# HyperX RMM Agent MSI: removing the MSI removes the agent from this computer (Intune "Uninstall" assignments, Group
# Policy "Remove", msiexec /x). It does not run when a newer HyperX RMM Agent MSI replaces this one. The device then
# shows as offline in HyperX RMM, where it can be deleted. Logs to C:\Windows\Temp\HyperX-Agent-Setup.log.
$ErrorActionPreference='Continue'
$log=Join-Path $env:WINDIR 'Temp\HyperX-Agent-Setup.log'
function Say($text){"$((Get-Date).ToString('s')) $text"|Out-File -LiteralPath $log -Encoding utf8 -Append}
Say "HyperX RMM Agent removal started on $env:COMPUTERNAME"
# Every task the installer and the agent create sits in the root folder and starts with "HyperX ".
foreach($task in @(Get-ScheduledTask -TaskPath '\' -ErrorAction SilentlyContinue|Where-Object{$_.TaskName -like 'HyperX *'})){
    Stop-ScheduledTask -TaskName $task.TaskName -TaskPath '\' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
    Say "Removed scheduled task $($task.TaskName)"
}
# Network isolation (HyperX Anti-Virus) must not outlive the agent that could lift it.
Get-NetFirewallRule -Group 'HyperX Isolation' -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction SilentlyContinue
# Stop agent and Help app scripts that are still running (never this script).
foreach($p in @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue)){
    if($p.ProcessId -ne $PID -and "$($p.CommandLine)" -match '\\HyperXAgent\\|\\HyperX RMM\\Help\\'){Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue}
}
foreach($dir in @((Join-Path $env:ProgramData 'HyperXAgent'),(Join-Path $env:ProgramData 'HyperXHelp'),(Join-Path $env:ProgramFiles 'HyperX RMM\Help'))){
    if(Test-Path -LiteralPath $dir){
        # Never follow a link out of the folder.
        if((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){Say "Skipped $dir (reparse point)";continue}
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Say "Removed $dir"
    }
}
Say 'HyperX RMM Agent removal finished'
exit 0
