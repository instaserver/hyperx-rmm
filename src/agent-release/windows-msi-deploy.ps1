# HyperX RMM Agent MSI: runs the enrollment installer that sits next to this file, as SYSTEM (a deferred, not
# impersonated custom action), writes what it printed to C:\Windows\Temp\HyperX-Agent-Setup.log and exits non-zero
# when it failed, so msiexec, Intune and Group Policy report the failure. The installer carries this server's enrollment
# key, so it is deleted after the run whatever the outcome; the MSI keeps only this file and the uninstaller.
$ErrorActionPreference='Stop'
$log=Join-Path $env:WINDIR 'Temp\HyperX-Agent-Setup.log'
$installer=Join-Path $PSScriptRoot 'Install-HyperXAgent.ps1'
$code=0
try{
    "HyperX RMM Agent setup started $((Get-Date).ToString('s')) on $env:COMPUTERNAME"|Out-File -LiteralPath $log -Encoding utf8
    & $installer *>&1|ForEach-Object{"$_"}|Out-File -LiteralPath $log -Encoding utf8 -Append
}catch{
    $code=1603
    "FAILED: $($_.Exception.Message)"|Out-File -LiteralPath $log -Encoding utf8 -Append
}finally{
    Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue
}
"HyperX RMM Agent setup finished $((Get-Date).ToString('s')) with exit code $code"|Out-File -LiteralPath $log -Encoding utf8 -Append
exit $code
