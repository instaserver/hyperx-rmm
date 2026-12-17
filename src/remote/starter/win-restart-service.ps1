# Restarts one Windows service (by its service name or display name) and waits until it runs again.
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $svc) { $svc = Get-Service -DisplayName $ServiceName -ErrorAction SilentlyContinue }
if (-not $svc) { Write-Output "No service named '$ServiceName' on this device."; Write-Output 'HX_RESULT status=not found'; exit 2 }
if (@($svc).Count -gt 1) { Write-Output "'$ServiceName' matches more than one service: $(($svc.Name) -join ', ')"; exit 2 }
Write-Output ("{0} ({1}) is {2}; restarting..." -f $svc.DisplayName, $svc.Name, $svc.Status)
try {
    if ($svc.Status -eq 'Running') { Restart-Service -InputObject $svc -Force -ErrorAction Stop } else { Start-Service -InputObject $svc -ErrorAction Stop }
    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds($WaitSeconds))
} catch {
    Write-Output ('Could not restart it: ' + $_.Exception.Message)
}
$svc.Refresh()
Write-Output ("Now: {0}" -f $svc.Status)
Write-Output ('HX_RESULT status=' + $svc.Status)
if ($svc.Status -ne 'Running') { exit 1 }
