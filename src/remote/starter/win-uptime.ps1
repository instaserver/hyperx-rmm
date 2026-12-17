# Time since the last restart, and the last few shutdowns and restarts. Exits 1 when up longer than MaxDays.
$os = Get-CimInstance Win32_OperatingSystem
$up = (Get-Date) - $os.LastBootUpTime
Write-Output ('Up for {0} days {1} h {2} min (since {3:yyyy-MM-dd HH:mm})' -f $up.Days, $up.Hours, $up.Minutes, $os.LastBootUpTime)
Write-Output ''
Write-Output 'Recent restarts and shutdowns:'
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1074, 6008, 41 } -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object {
    $text = ($_.Message -split "`r?`n")[0]
    Write-Output ('  {0:yyyy-MM-dd HH:mm}  {1}  {2}' -f $_.TimeCreated, $_.Id, $text.Substring(0, [math]::Min(140, $text.Length)))
}
Write-Output ('HX_RESULT uptime_days={0}' -f [math]::Round($up.TotalDays, 1))
if ($up.TotalDays -gt $MaxDays) { Write-Output "Up longer than $MaxDays days."; exit 1 }
