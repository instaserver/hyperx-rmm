# Members of the local Administrators group (found by its well-known SID, so it works in every language).
$group = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=TRUE AND SID='S-1-5-32-544'"
$members = Get-CimAssociatedInstance -InputObject $group -ResultClassName Win32_Account -ErrorAction SilentlyContinue
$rows = foreach ($m in $members) {
    [pscustomobject]@{ Member = "$($m.Domain)\$($m.Name)"; Type = $m.CimClass.CimClassName -replace '^Win32_', ''; Local = [bool]$m.LocalAccount; Disabled = $m.Disabled }
}
$rows | Sort-Object Member | Format-Table -AutoSize | Out-String -Width 200
Write-Output ('HX_RESULT admins=' + @($rows).Count)
Write-Output ('HX_RESULT members=' + (($rows | Sort-Object Member | ForEach-Object Member) -join ', '))
