# HX DEVICE TOOLS 1.0.0: runs one device tool (device_tools_windows.ps1) inside the agent PowerShell session
# (NT AUTHORITY\SYSTEM), like the Script Library's script_runner.ps1, but keeps the whole answer (up to 8 MB) instead
# of the first and last part, because the answer is JSON that the broker reads back. The tool arrives in $hxS
# (Base64 UTF-8); its answer goes to a file, then back to the broker as numbered, checksummed Base64 lines that the
# broker requests in batches. __NONCE__ and __TIMEOUT__ are filled in by the broker.
$n = '__NONCE__'; $limit = [int]'__TIMEOUT__'; $max = 8MB
$state = 'done'; $code = -1; $payload = [byte[]]@(); $total = 0
$utf8 = New-Object Text.UTF8Encoding $false
$base = if ($env:ProgramData -and (Test-Path -LiteralPath (Join-Path $env:ProgramData 'HXAgent'))) { Join-Path $env:ProgramData 'HXAgent' } elseif ($env:ProgramData -and (Test-Path -LiteralPath (Join-Path $env:ProgramData 'HyperXAgent'))) { Join-Path $env:ProgramData 'HyperXAgent' } elseif ($env:windir) { Join-Path $env:windir 'Temp' } else { [IO.Path]::GetTempPath() }
$stem = Join-Path $base ('hx-tool-' + $n)
$files = @{ script = $stem + '.ps1'; wrap = $stem + '-run.ps1'; out = $stem + '.out'; err = $stem + '.err'; in = $stem + '.in' }
try {
    $ProgressPreference = 'SilentlyContinue'
    # HX SEALED HAND-OVER 1.0 (win_seal.py): secrets arrive as encrypted input lines, never in the script text.
    __SEALED_BLOCK__
    [IO.File]::WriteAllText($files.script, $utf8.GetString([Convert]::FromBase64String($hxS)), (New-Object Text.UTF8Encoding $true))
    $q = $files.script.Replace("'", "''")
    $wrap = "`$ProgressPreference='SilentlyContinue'`r`ntry{[Console]::OutputEncoding=New-Object Text.UTF8Encoding `$false}catch{}`r`n" +
            "& '" + $q + "' *> `$null`r`nexit 0`r`n"
    [IO.File]::WriteAllText($files.wrap, $wrap, (New-Object Text.UTF8Encoding $true))
    [IO.File]::WriteAllText($files.in, '')
    $exe = if ($env:windir) { Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { (Get-Process -Id $PID).Path }
    __SEALED_SET__
    try {
        $p = Start-Process -FilePath $exe -ArgumentList ('-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $files.wrap + '"') -RedirectStandardOutput $files.out -RedirectStandardError $files.err -RedirectStandardInput $files.in -NoNewWindow -PassThru
    } finally { __SEALED_CLEAR__ }
    $null = $p.Handle
    if (-not $p.WaitForExit($limit * 1000)) {
        $state = 'timeout'
        if ($env:windir) { & (Join-Path $env:windir 'System32\taskkill.exe') /T /F /PID $p.Id *> $null } else { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        $null = $p.WaitForExit(15000)
    } else { $code = $p.ExitCode }
    if (Test-Path -LiteralPath $files.out) {
        $total = (Get-Item -LiteralPath $files.out).Length
        if ($total -le $max) { $payload = [IO.File]::ReadAllBytes($files.out) }
        else { $state = 'error'; $payload = $utf8.GetBytes('The answer from the device was larger than 8 MB') }
    }
} catch {
    $state = 'error'; $payload = $utf8.GetBytes('Could not run the tool on this device: ' + $_.Exception.Message)
} finally {
    foreach ($f in $files.Values) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}
$sha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($payload)).Replace('-', '').ToLowerInvariant()
$b64 = [Convert]::ToBase64String($payload)
$chunks = New-Object Collections.Generic.List[string]
for ($i = 0; $i -lt $b64.Length; $i += 240) { $chunks.Add($b64.Substring($i, [Math]::Min(240, $b64.Length - $i))) }
[Console]::Out.WriteLine('[HXE' + $n + '|' + $code + '|' + $state + '|' + $chunks.Count + '|' + $sha + '|' + $total + ']'); [Console]::Out.Flush()
# Answer "first-last" batch requests until the broker sends Q (or the stream ends).
while ($true) {
    $req = [Console]::In.ReadLine()
    if ($null -eq $req -or $req.Trim() -eq 'Q') { break }
    if ($req.Trim() -match '^(\d{1,6})-(\d{1,6})$') {
        $a = [int]$Matches[1]; $b = [Math]::Min([int]$Matches[2], $chunks.Count - 1)
        $sb = New-Object Text.StringBuilder
        for ($i = $a; $i -le $b; $i++) { $null = $sb.Append('[HXO' + $n + '|' + $i + '|' + $chunks[$i] + "]`n") }
        [Console]::Out.Write($sb.ToString())
        [Console]::Out.WriteLine('[HXB' + $n + '|' + $Matches[1] + '-' + $Matches[2] + ']'); [Console]::Out.Flush()
    }
}
