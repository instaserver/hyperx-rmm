# HX SCRIPT LIBRARY 1.0.0: runs one saved script inside the agent PowerShell session (NT AUTHORITY\SYSTEM).
# Sent by the the RMM server Remote broker as Base64 and started with [ScriptBlock]::Create, so nothing below is
# echoed in plain text. The script itself arrives in $hxS (Base64 UTF-8). Its output goes to a file, then back
# to the broker as numbered, checksummed Base64 lines that the broker requests in small batches, so nothing is
# lost to console redrawing. __NONCE__ and __TIMEOUT__ are filled in by the broker.
$n = '__NONCE__'; $limit = [int]'__TIMEOUT__'
$state = 'done'; $code = -1; $payload = [byte[]]@(); $total = 0
$utf8 = New-Object Text.UTF8Encoding $false
$base = if ($env:ProgramData -and (Test-Path -LiteralPath (Join-Path $env:ProgramData 'HXAgent'))) { Join-Path $env:ProgramData 'HXAgent' } elseif ($env:ProgramData -and (Test-Path -LiteralPath (Join-Path $env:ProgramData 'HyperXAgent'))) { Join-Path $env:ProgramData 'HyperXAgent' } elseif ($env:windir) { Join-Path $env:windir 'Temp' } else { [IO.Path]::GetTempPath() }
$stem = Join-Path $base ('hx-script-' + $n)
$files = @{ script = $stem + '.ps1'; wrap = $stem + '-run.ps1'; out = $stem + '.out'; err = $stem + '.err'; in = $stem + '.in' }
try {
    $ProgressPreference = 'SilentlyContinue'
    # HX SEALED HAND-OVER 1.0 (win_seal.py): secrets arrive as encrypted input lines, never in the script text.
    __SEALED_BLOCK__
    [IO.File]::WriteAllText($files.script, $utf8.GetString([Convert]::FromBase64String($hxS)), (New-Object Text.UTF8Encoding $true))
    $q = $files.script.Replace("'", "''")
    $wrap = "`$ProgressPreference='SilentlyContinue'`r`ntry{[Console]::OutputEncoding=New-Object Text.UTF8Encoding `$false}catch{}`r`n`$global:LASTEXITCODE=0`r`n" +
            "try{& '" + $q + "' *>&1 | Out-String -Stream -Width 250}catch{`$_ | Out-String -Width 250;exit 1}`r`nexit `$LASTEXITCODE`r`n"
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
    $parts = New-Object IO.MemoryStream
    foreach ($f in @($files.out, $files.err)) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite')
        try {
            $len = $fs.Length
            if ($f -eq $files.err -and $len -gt 0) {
                $head = New-Object byte[] ([Math]::Min(9, $len)); $null = $fs.Read($head, 0, $head.Length); $fs.Position = 0
                if ([Text.Encoding]::ASCII.GetString($head) -eq '#< CLIXML') { continue }
            }
            $total += $len
            # Keep the first 32 KB and the last 96 KB of each stream; the broker stores at most 128 KB per host.
            if ($len -le 131072) { $fs.CopyTo($parts) } else {
                $buf = New-Object byte[] 32768; $null = $fs.Read($buf, 0, 32768); $parts.Write($buf, 0, 32768)
                $mid = $utf8.GetBytes("`n[... " + ($len - 131072) + " bytes not kept ...]`n"); $parts.Write($mid, 0, $mid.Length)
                $fs.Position = $len - 98304; $buf = New-Object byte[] 98304; $got = 0
                while ($got -lt 98304) { $r = $fs.Read($buf, $got, 98304 - $got); if ($r -le 0) { break }; $got += $r }
                $parts.Write($buf, 0, $got)
            }
        } finally { $fs.Dispose() }
    }
    $payload = $parts.ToArray()
} catch {
    $state = 'error'; $payload = $utf8.GetBytes('Could not run the script on this device: ' + $_.Exception.Message)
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
        for ($i = $a; $i -le $b; $i++) { [Console]::Out.WriteLine('[HXO' + $n + '|' + $i + '|' + $chunks[$i] + ']') }
        [Console]::Out.WriteLine('[HXB' + $n + '|' + $Matches[1] + '-' + $Matches[2] + ']'); [Console]::Out.Flush()
    }
}
