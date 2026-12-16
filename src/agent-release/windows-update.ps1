$ErrorActionPreference='Stop'
$base=Join-Path $env:ProgramData 'HyperXAgent'
if(Test-Path "$base\updates.disabled"){return}
if((-not(Test-Path "$base\id_ed25519")) -or (Test-Path "$base\bootstrap") -or (Test-Path "$base\bootstrap.next")){return}
$lock=$null;$candidate=$null;$backup=$null
function CodeVersion([string]$code){$m=[regex]::Matches($code,"\bversion='([0-9]+\.[0-9]+\.[0-9]+)'");if($m.Count -ne 1){throw 'Invalid agent version'};return [version]$m[0].Groups[1].Value}
try {
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $req=[Net.HttpWebRequest]::Create('__HX_OPS_URL__/agents/stable/windows.json');$req.AllowAutoRedirect=$false;$req.Proxy=$null;$req.Timeout=15000;$req.ReadWriteTimeout=15000
    # While the server has its installer's self-signed certificate, accept exactly that certificate (SHA-256 pin)
    # next to normal validation. Empty once the URL has a publicly trusted certificate.
    $pin='__HX_TLS_SHA256__'
    # The agent keeps the server's current certificate in tls.json (received over its SSH channel).
    if(Test-Path -LiteralPath "$base\tls.json"){try{$tj=[IO.File]::ReadAllText("$base\tls.json")|ConvertFrom-Json;if($tj.sha256 -is [string]){$pin=$tj.sha256}}catch{}}
    if($pin){
        if(-not ('HxRmmPin' -as [type])){Add-Type -TypeDefinition 'public static class HxRmmPin{public static string Hash;static bool Check(object s,System.Security.Cryptography.X509Certificates.X509Certificate c,System.Security.Cryptography.X509Certificates.X509Chain ch,System.Net.Security.SslPolicyErrors e){if(e==System.Net.Security.SslPolicyErrors.None)return true;if(c==null||string.IsNullOrEmpty(Hash))return false;using(var h=System.Security.Cryptography.SHA256.Create()){return System.BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-","")==Hash;}}public static System.Net.Security.RemoteCertificateValidationCallback Callback{get{return Check;}}}'}
        [HxRmmPin]::Hash=$pin;$req.ServerCertificateValidationCallback=[HxRmmPin]::Callback
    }
    $resp=$req.GetResponse();$mem=New-Object IO.MemoryStream
    try {if([int]$resp.StatusCode -ne 200){throw 'Unexpected HTTP status'};$stream=$resp.GetResponseStream();$buf=New-Object byte[] 8192;while(($n=$stream.Read($buf,0,$buf.Length)) -gt 0){$mem.Write($buf,0,$n);if($mem.Length -gt 2097152){throw 'Release too large'}};$envl=[Text.Encoding]::UTF8.GetString($mem.ToArray())|ConvertFrom-Json}finally{$resp.Dispose();$mem.Dispose()}
    $raw=[Convert]::FromBase64String($envl.manifest);$sig=[Convert]::FromBase64String($envl.signature)
    if($raw.Length -gt 2097152 -or $sig.Length -ne 384){throw 'Invalid release envelope'}
    $csp=[Security.Cryptography.CspParameters]::new(24)
    $rsa=[Security.Cryptography.RSACryptoServiceProvider]::new(3072,$csp)
    try {$rsa.PersistKeyInCsp=$false;$rsa.FromXmlString([IO.File]::ReadAllText("$base\release-signing.xml"));if(-not $rsa.VerifyData($raw,[Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256'),$sig)){throw 'Release signature invalid'}}finally{$rsa.Dispose()}
    $m=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json
    if($m.schema -ne 1 -or $m.platform -cne 'windows' -or $m.version -notmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$'){throw 'Invalid release metadata'}
    $version=[version]$m.version;$current=CodeVersion ([IO.File]::ReadAllText("$base\agent.ps1"))
    if($version -le $current){return}
    $bytes=[Convert]::FromBase64String($m.payload)
    if($bytes.Length -gt 524288 -or (CodeVersion ([Text.Encoding]::UTF8.GetString($bytes))) -ne $version){throw 'Payload/version mismatch'}
    # Only a verified newer candidate needs an exclusive lock.
    try {$lock=[IO.File]::Open("$base\update.lock",'Open','ReadWrite','None')}catch [IO.IOException]{Write-Output 'New release available; agent busy, retry next minute';return}
    if((Test-Path "$base\updates.disabled") -or (Test-Path "$base\bootstrap") -or (Test-Path "$base\bootstrap.next")){return}
    if($version -le (CodeVersion ([IO.File]::ReadAllText("$base\agent.ps1")))){return}
    $candidate=Join-Path $base ('candidate-'+[guid]::NewGuid().ToString()+'.ps1');[IO.File]::WriteAllBytes($candidate,$bytes)
    $tokens=$null;$errs=$null;[void][Management.Automation.Language.Parser]::ParseFile($candidate,[ref]$tokens,[ref]$errs);if($errs.Count){throw 'Candidate syntax invalid'}
    $p=Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$candidate+'" -Mode heartbeat') -PassThru -WindowStyle Hidden
    if(-not $p.WaitForExit(180000)){$p.Kill();throw 'Candidate heartbeat timed out'}
    if($p.ExitCode -ne 0){throw 'Candidate heartbeat failed'}
    $backup=Join-Path $base ('previous-'+[guid]::NewGuid().ToString()+'.ps1')
    [IO.File]::Replace($candidate,"$base\agent.ps1",$backup,$false)
    Move-Item -LiteralPath $backup -Destination "$base\agent.previous.ps1" -Force
    Write-Output "Agent updated to $version"
} finally {if($candidate -and (Test-Path $candidate)){Remove-Item -LiteralPath $candidate -Force};if($lock){$lock.Dispose()}}
