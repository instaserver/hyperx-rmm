# Free space on every fixed drive. Exits 1 when a drive has less free space than MinFreePercent.
$low = @()
$drives = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3'
foreach ($d in $drives | Sort-Object DeviceID) {
    if (-not $d.Size) { continue }
    $pct = [math]::Round(100 * $d.FreeSpace / $d.Size, 1)
    $line = '{0}  {1,8:N1} GB free of {2,8:N1} GB  ({3}% free)  {4}' -f $d.DeviceID, ($d.FreeSpace / 1GB), ($d.Size / 1GB), $pct, $d.VolumeName
    Write-Output $line
    if ($pct -lt $MinFreePercent) { $low += $d.DeviceID }
}
$lowest = ($drives | Where-Object { $_.Size } | ForEach-Object { 100 * $_.FreeSpace / $_.Size } | Measure-Object -Minimum).Minimum
Write-Output ''
Write-Output ('HX_RESULT lowest_free_pct={0}' -f [math]::Round($lowest, 1))
Write-Output ('HX_RESULT low_drives={0}' -f $(if ($low) { $low -join ' ' } else { 'none' }))
if ($low) { Write-Output ("Below $MinFreePercent% free: " + ($low -join ', ')); exit 1 }
Write-Output "Every drive has at least $MinFreePercent% free."
