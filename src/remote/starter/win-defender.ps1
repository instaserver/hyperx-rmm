# Microsoft Defender Antivirus health: real-time protection and signature age, optionally a quick scan.
# Exits 1 when protection is off or the signatures are older than MaxSignatureAgeDays.
try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { Write-Output 'Microsoft Defender is not available (another antivirus may be in charge).'; Write-Output 'HX_RESULT defender=unavailable'; exit 1 }
$age = [int]$s.AntivirusSignatureAge
Write-Output ('Antivirus enabled:        {0}' -f $s.AntivirusEnabled)
Write-Output ('Real-time protection:     {0}' -f $s.RealTimeProtectionEnabled)
Write-Output ('Signature version:        {0} ({1} days old)' -f $s.AntivirusSignatureVersion, $age)
Write-Output ('Last quick scan:          {0}' -f $s.QuickScanEndTime)
Write-Output ('Last full scan:           {0}' -f $s.FullScanEndTime)
$threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-30) })
Write-Output ('Detections, last 30 days: {0}' -f $threats.Count)
if ($StartQuickScan) { Write-Output 'Starting a quick scan...'; Start-MpScan -ScanType QuickScan; Write-Output 'Quick scan finished.' }
$ok = $s.AntivirusEnabled -and $s.RealTimeProtectionEnabled -and $age -le $MaxSignatureAgeDays
Write-Output ('HX_RESULT realtime=' + $(if ($s.RealTimeProtectionEnabled) { 'on' } else { 'off' }))
Write-Output "HX_RESULT signature_age_days=$age"
Write-Output ('HX_RESULT detections_30d=' + $threats.Count)
if (-not $ok) { exit 1 }
