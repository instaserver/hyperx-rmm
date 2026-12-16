param([ValidateSet('heartbeat','patch')][string]$Mode='heartbeat')
$ErrorActionPreference='Stop'
$base=Join-Path $env:ProgramData 'HyperXAgent'
$lock=$null
try {
    # Shared reader lock: heartbeat and patch scan remain independent.
    for($i=0;$i -lt 12;$i++) {try {$lock=[IO.File]::Open("$base\update.lock",'Open','Read','Read');break}catch [IO.IOException]{Start-Sleep -Seconds 5}}
    if($null -eq $lock){throw 'Agent update busy'}
    & "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "$base\agent.ps1" -Mode $Mode
    exit $LASTEXITCODE
} finally {if($lock){$lock.Dispose()}}
