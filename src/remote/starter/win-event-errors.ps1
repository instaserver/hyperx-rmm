# Errors and critical events in one event log over the last Hours hours, grouped by source and event ID.
$since = (Get-Date).AddHours(-$Hours)
$events = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Level = 1, 2; StartTime = $since } -ErrorAction SilentlyContinue)
Write-Output ("{0} errors in the {1} log over the last {2} hours." -f $events.Count, $LogName, $Hours)
if ($events.Count) {
    $events | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First $Show |
        ForEach-Object {
            $e = $_.Group[0]
            $text = ($e.Message -split "`r?`n")[0]
            [pscustomobject]@{ Count = $_.Count; Source = $e.ProviderName; Id = $e.Id; Last = $e.TimeCreated.ToString('MM-dd HH:mm'); Message = $text.Substring(0, [math]::Min(120, $text.Length)) }
        } | Format-Table -AutoSize -Wrap | Out-String -Width 240
}
Write-Output ('HX_RESULT errors=' + $events.Count)
