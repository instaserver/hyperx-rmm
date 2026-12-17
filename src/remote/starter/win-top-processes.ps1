# The processes using the most CPU time or memory right now.
$procs = Get-Process | Where-Object { $_.Id -ne 0 }
$sorted = if ($SortBy -eq 'cpu') { $procs | Sort-Object CPU -Descending } else { $procs | Sort-Object WorkingSet64 -Descending }
$sorted | Select-Object -First $Count Id, ProcessName,
    @{ n = 'CPU(s)'; e = { [math]::Round($_.CPU, 1) } },
    @{ n = 'Memory(MB)'; e = { [math]::Round($_.WorkingSet64 / 1MB, 1) } },
    @{ n = 'Started'; e = { try { $_.StartTime.ToString('MM-dd HH:mm') } catch { '' } } } | Format-Table -AutoSize | Out-String -Width 200
$os = Get-CimInstance Win32_OperatingSystem
Write-Output ('HX_RESULT top_process=' + ($sorted | Select-Object -First 1).ProcessName)
Write-Output ('HX_RESULT mem_used_pct={0:N0}' -f (100 * ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize))
