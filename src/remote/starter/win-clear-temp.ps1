# Deletes temporary files older than OlderThanDays from the Windows temp folder and, if chosen, every user's temp
# folder. Files in use are left alone. Reports how much space was freed.
$cut = (Get-Date).AddDays(-$OlderThanDays)
$folders = @(Join-Path $env:windir 'Temp')
if ($IncludeUserProfiles) {
    $folders += Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' } | Where-Object { Test-Path -LiteralPath $_ }
}
$freed = 0; $count = 0; $failed = 0
foreach ($f in $folders) {
    $before = $freed
    Get-ChildItem -LiteralPath $f -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cut } | ForEach-Object {
        $size = $_.Length
        try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $freed += $size; $count++ } catch { $failed++ }
    }
    # Remove folders left empty (deepest first).
    Get-ChildItem -LiteralPath $f -Recurse -Force -Directory -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending |
        Where-Object { $_.LastWriteTime -lt $cut -and -not (Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue) } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    Write-Output ('{0,10:N1} MB  {1}' -f (($freed - $before) / 1MB), $f)
}
Write-Output ''
Write-Output ("Deleted $count files older than $OlderThanDays days; $failed were in use and kept.")
Write-Output ('HX_RESULT freed_mb={0}' -f [math]::Round($freed / 1MB, 1))
Write-Output "HX_RESULT files_deleted=$count"
