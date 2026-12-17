# Whether this device can open a TCP connection to Target on Port (and how long it took).
if ($Target -notmatch '^[A-Za-z0-9._:-]+$') { Write-Output "Not a valid host name or address: $Target"; exit 2 }
$client = New-Object Net.Sockets.TcpClient
$watch = [Diagnostics.Stopwatch]::StartNew()
try {
    $task = $client.ConnectAsync($Target, $Port)
    $ok = $task.Wait($TimeoutSeconds * 1000) -and $client.Connected
} catch { $ok = $false; $err = $_.Exception.InnerException.Message }
finally { $watch.Stop(); $client.Dispose() }
if ($ok) {
    Write-Output ("Connected to {0}:{1} in {2} ms." -f $Target, $Port, $watch.ElapsedMilliseconds)
    Write-Output 'HX_RESULT reachable=yes'
    Write-Output ('HX_RESULT ms=' + $watch.ElapsedMilliseconds)
} else {
    Write-Output ("Could not connect to {0}:{1}{2}" -f $Target, $Port, $(if ($err) { ": $err" } else { " within $TimeoutSeconds s." }))
    Write-Output 'HX_RESULT reachable=no'
    exit 1
}
