# Certificates with a private key in the computer's Personal store that expire within Days days (or already did).
# Exits 1 when one is found.
$now = Get-Date
$soon = @(Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey -and $_.NotAfter -lt $now.AddDays($Days) } | Sort-Object NotAfter)
foreach ($c in $soon) {
    $left = [int][math]::Floor(($c.NotAfter - $now).TotalDays)
    $name = if ($c.FriendlyName) { $c.FriendlyName } else { $c.Subject }
    Write-Output ('{0:yyyy-MM-dd}  {1,5} days  {2}  ({3})' -f $c.NotAfter, $left, $name, $c.Thumbprint.Substring(0, 12))
}
$all = @(Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt $now })
$next = $all | Sort-Object NotAfter | Select-Object -First 1
Write-Output ("{0} valid certificates with a private key; {1} expire within {2} days or already expired." -f $all.Count, $soon.Count, $Days)
Write-Output ('HX_RESULT expiring=' + $soon.Count)
Write-Output ('HX_RESULT next_expiry=' + $(if ($next) { $next.NotAfter.ToString('yyyy-MM-dd') } else { 'none' }))
if ($soon.Count) { exit 1 }
