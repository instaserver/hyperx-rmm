# The most recent Windows updates that were installed (or failed), newest first, from the Windows Update history.
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$total = $searcher.GetTotalHistoryCount()
$result = @{1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'Failed'; 5 = 'Aborted'}
$rows = @()
if ($total -gt 0) {
    $rows = $searcher.QueryHistory(0, [math]::Min($total, 200)) | Where-Object { $_.Operation -eq 1 -and $_.Title } |
        Sort-Object Date -Descending | Select-Object -First $Count |
        ForEach-Object { [pscustomobject]@{ Date = $_.Date.ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Result = $result[[int]$_.ResultCode]; Update = $_.Title } }
}
if (-not $rows) { Write-Output 'No updates in the Windows Update history.'; Write-Output 'HX_RESULT last_installed=never'; exit 0 }
$rows | Format-Table -AutoSize -Wrap | Out-String -Width 220
$last = $rows | Where-Object { $_.Result -like 'Succeeded*' } | Select-Object -First 1
Write-Output ('HX_RESULT last_installed=' + $(if ($last) { $last.Date.Substring(0, 10) } else { 'never' }))
Write-Output ('HX_RESULT failed_recently=' + @($rows | Where-Object { $_.Result -eq 'Failed' }).Count)
