# HX SSL AUTOMATION 1.0.0: the Windows side of Certificate Management. Sent by the Remote broker through the agent's
# signed PowerShell channel and run once as NT AUTHORITY\SYSTEM by device_tools_runner.ps1 (Windows PowerShell 5.1 or
# later). The broker puts one line in front of this file: $hxA = '<Base64 JSON>', the operation and its data, which
# are only ever used as data. The answer is one line, @@HXTOOL@@ + JSON.
#
# discover      certificates in LocalMachine\My and \WebHosting, IIS HTTPS bindings (http.sys), the Remote Desktop
#               listener certificate. Only public certificates leave the device.
# deploy        import the PFX into LocalMachine (private key not exportable), then: bind it to an IIS site (creating
#               the HTTPS binding when needed, SNI optional), make it the Remote Desktop certificate, leave it in the
#               store, or write PFX/PEM files. Earlier HX copies of the same certificate are removed when nothing
#               uses them any more. A failed binding puts the previous certificate back.
# http01_put    an ACME HTTP-01 answer in <web root>\.well-known\acme-challenge (with a web.config so IIS serves
#               files without an extension); http01_remove deletes it again
# trust_ca      the internal CA in LocalMachine\Root; untrust_ca removes it
# adcs_find     the enterprise CAs of the device's Active Directory forest (Enrollment Services), with their templates
# adcs_test     reaches a Windows Server CA and reads its name and published templates
# adcs_submit   sends a CSR made on the server to a Windows Server CA with a template (CertificateAuthority.Request, as the
#               device's computer account); the answer is the certificate and chain, or the request ID when a CA manager
#               must approve it. adcs_retrieve asks again for such a request; adcs_revoke revokes a serial number
#               (CertificateAuthority.Admin: the computer account needs Issue and Manage Certificates on the CA)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
$IisAppId = '{4dc3e181-e14b-4a21-b022-59fc669b0914}'

class Refused : Exception { Refused([string]$m) : base($m) {} }
function Need($ok, [string]$message) { if (-not $ok) { throw [Refused]::new($message) } }
function Unix($d) { if ($null -eq $d -or $d -isnot [DateTime] -or $d.Year -lt 1971) { return $null } [Math]::Round(($d.ToUniversalTime() - $Epoch).TotalSeconds) }
function Str($v, [int]$n) { if ($null -eq $v) { return '' } $s = ([string]$v) -replace '[\x00-\x1f\x7f]', ' '; $s = $s.Trim(); if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
function Arg([string]$k) { if ($A.PSObject.Properties.Name -contains $k) { $A.$k } else { $null } }
function Opt([string]$k) { $o = Arg 'options'; if ($o -and $o.PSObject.Properties.Name -contains $k) { $o.$k } else { $null } }
function Pem($cert) { "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----`n" }
function Sha256($cert) { $h = [Security.Cryptography.SHA256]::Create(); try { ([BitConverter]::ToString($h.ComputeHash($cert.RawData))) -replace '-', '' } finally { $h.Dispose() } }
function CheckPath([string]$p, [string]$what) {
    Need ($p -and $p.Length -le 255 -and $p -match '^[A-Za-z]:\\' -and $p -notmatch '(^|\\)\.\.(\\|$)' -and $p.IndexOfAny([IO.Path]::GetInvalidPathChars()) -lt 0) "$what must be a full path such as C:\Certificates\site.pfx"
    $win = [Environment]::GetFolderPath('Windows')
    Need (-not $p.StartsWith($win + '\', [StringComparison]::OrdinalIgnoreCase)) "$what is in the Windows folder"
    # HX SECURITY REVIEW 1.7.0: never the agent's own folder, programs or anyone's start-up folder
    foreach ($no in @((Join-Path $env:ProgramData 'HXAgent'), (Join-Path $env:ProgramData 'HyperXAgent'), $env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu'))) {
        if ($no) { Need (-not $p.StartsWith($no.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) "$what is in a program or start-up folder" }
    }
    Need ($p -notmatch '\\Start Menu\\') "$what is in a start-up folder"
    $p
}

function Replaceable([string]$path) {
    # A file that is already there is replaced only when it holds a certificate, a key or a PFX (or is empty)
    if (-not (Test-Path -LiteralPath $path)) { return $true }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
    if ($item.Length -eq 0) { return $true }
    $fs = [IO.File]::OpenRead($path)
    try { $buf = New-Object byte[] ([Math]::Min(65536, $item.Length)); $n = $fs.Read($buf, 0, $buf.Length) } finally { $fs.Close() }
    if ($n -ge 2 -and $buf[0] -eq 0x30 -and $buf[1] -ge 0x82 -and $buf[1] -le 0x84) { return $true }
    return ([Text.Encoding]::ASCII.GetString($buf, 0, $n)).Contains('-----BEGIN ')
}

function Protect-Secret([string]$path) {
    # Administrators and SYSTEM only
    $acl = New-Object Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}

# ------------------------------------------------------------------------------------------------------------ http.sys
function SslBindings {
    # netsh http show sslcert: one block per binding (IP:port, Hostname:port or Central Certificate Store)
    $out = @()
    $cur = $null
    foreach ($line in @(& netsh.exe http show sslcert 2>$null)) {
        if ($line -match '^\s*(IP:port|Hostname:port|Central Certificate Store)\s*:\s*(.+)$') {
            if ($cur) { $out += $cur }
            $cur = @{ kind = $(if ($Matches[1] -eq 'Hostname:port') { 'hostnameport' } elseif ($Matches[1] -eq 'IP:port') { 'ipport' } else { 'ccs' }); binding = $Matches[2].Trim(); hash = ''; store = 'MY'; appid = '' }
        } elseif ($cur -and $line -match '^\s*Certificate Hash\s*:\s*([0-9a-fA-F]+)') { $cur.hash = $Matches[1].ToUpper() }
        elseif ($cur -and $line -match '^\s*Certificate Store Name\s*:\s*(\S+)') { $cur.store = $Matches[1] }
        elseif ($cur -and $line -match '^\s*Application ID\s*:\s*(\S+)') { $cur.appid = $Matches[1] }
    }
    if ($cur) { $out += $cur }
    $out
}
function RdpHash {
    try { (Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" -OperationTimeoutSec 15).SSLCertificateSHA1Hash } catch { $null }
}
function IisSites {
    try { Import-Module WebAdministration -ErrorAction Stop } catch { return @() }
    $rows = @()
    foreach ($s in @(Get-ChildItem IIS:\Sites)) {
        $b = @($s.Bindings.Collection | Where-Object { $_.protocol -eq 'https' } | ForEach-Object { @{ binding = [string]$_.bindingInformation; sni = (([int]$_.sslFlags -band 1) -ne 0); hash = [string]$_.certificateHash } })
        $rows += @{ name = [string]$s.Name; state = [string]$s.State; https = $b; root = [Environment]::ExpandEnvironmentVariables([string]$s.physicalPath) }
    }
    $rows
}

# ----------------------------------------------------------------------------------------------------------- discovery
function Discover {
    $found = New-Object Collections.ArrayList
    $bind = @(SslBindings)
    $rdp = RdpHash
    $sites = @(IisSites)
    $use = @{}
    foreach ($b in $bind) { if ($b.hash) { $use[$b.hash] = @($use[$b.hash]) + ('https ' + $b.binding) } }
    if ($rdp) { $use[$rdp.ToUpper()] = @($use[$rdp.ToUpper()]) + 'Remote Desktop' }
    foreach ($s in $sites) { foreach ($h in $s.https) { if ($h.hash) { $use[$h.hash.ToUpper()] = @($use[$h.hash.ToUpper()]) + ('IIS ' + $s.name + ' ' + $h.binding) } } }
    foreach ($store in 'My', 'WebHosting') {
        $st = New-Object Security.Cryptography.X509Certificates.X509Store($store, 'LocalMachine')
        try { $st.Open('ReadOnly') } catch { continue }
        try {
            foreach ($c in @($st.Certificates | Select-Object -First 300)) {
                $u = @($use[$c.Thumbprint] | Where-Object { $_ } | Select-Object -Unique)
                $kind = if ($u | Where-Object { $_ -like 'IIS*' -or $_ -like 'https*' }) { 'iis' } elseif ($u -contains 'Remote Desktop') { 'rdp' } else { 'store' }
                [void]$found.Add(@{ location = "Cert:\LocalMachine\$store\" + $c.Thumbprint; kind = $kind; usage = (Str (($u + @($c.FriendlyName)) -join ', ') 400)
                    pem = (Pem $c); paths = @{ store = $store; thumbprint = $c.Thumbprint; has_key = [bool]$c.HasPrivateKey } })
            }
        } finally { $st.Close() }
    }
    $winrm = @()
    try { $winrm = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction Stop | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | ForEach-Object { 'WinRM HTTPS' }) } catch { }
    @{ found = @($found); sites = @($sites | ForEach-Object { @{ name = $_.name; state = $_.state; https = $_.https; root = $_.root } }); bindings = @($bind)
       rdp = $rdp; winrm = ($winrm.Count -gt 0); servers = @(@{ server = 'iis'; running = ($sites.Count -gt 0); sites = @() }); platform = 'windows' }
}

# ----------------------------------------------------------------------------------------------------------- install
function Import-Pfx {
    $bytes = [Convert]::FromBase64String([string](Arg 'pfx'))
    $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet, PersistKeySet'
    $all = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
    $all.Import($bytes, [string](Arg 'password'), $flags)
    $leaf = $null
    foreach ($c in $all) { if ($c.HasPrivateKey) { $leaf = $c } }
    Need $leaf 'The PFX holds no certificate with a private key'
    $leaf.FriendlyName = 'HX ' + (Str (Arg 'name') 60) + ' ' + $leaf.NotAfter.ToString('yyyy-MM-dd')
    $storeName = $(if ((Opt 'store') -eq 'WebHosting') { 'WebHosting' } else { 'My' })
    $st = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, 'LocalMachine')
    $st.Open('ReadWrite'); try { $st.Add($leaf) } finally { $st.Close() }
    # Intermediates go to LocalMachine\CA so clients get the whole chain.
    $ca = New-Object Security.Cryptography.X509Certificates.X509Store('CA', 'LocalMachine')
    $ca.Open('ReadWrite')
    try { foreach ($c in $all) { if (-not $c.HasPrivateKey -and $c.Subject -ne $c.Issuer) { $ca.Add($c) } } } finally { $ca.Close() }
    @{ cert = $leaf; store = $storeName }
}

function Grant-KeyRead($cert, [string]$account) {
    # The Remote Desktop service (NETWORK SERVICE) must read the private key.
    $file = $null
    try {
        $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
        if ($rsa -is [Security.Cryptography.RSACng]) { $file = Join-Path $env:ProgramData ('Microsoft\Crypto\Keys\' + $rsa.Key.UniqueName) }
        elseif ($rsa) { $file = Join-Path $env:ProgramData ('Microsoft\Crypto\RSA\MachineKeys\' + $rsa.CspKeyContainerInfo.UniqueKeyContainerName) }
    } catch { }
    if (-not $file) {
        try { $ec = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert); if ($ec -is [Security.Cryptography.ECDsaCng]) { $file = Join-Path $env:ProgramData ('Microsoft\Crypto\Keys\' + $ec.Key.UniqueName) } } catch { }
    }
    Need ($file -and (Test-Path -LiteralPath $file)) 'The private key file could not be found to give the Remote Desktop service access'
    $acl = Get-Acl -LiteralPath $file
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($account, 'Read', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $file -AclObject $acl
}

function Bind-Iis($cert, [string]$store, $steps) {
    $site = [string](Opt 'site'); $port = [int](Opt 'port'); $hostname = [string](Opt 'hostname'); $ip = [string](Opt 'ip'); $sni = [bool](Opt 'sni')
    Need ($site) 'Enter the IIS site'
    if (-not $ip) { $ip = '*' }
    $info = '{0}:{1}:{2}' -f $ip, $port, $hostname
    $haveModule = $true
    try { Import-Module WebAdministration -ErrorAction Stop } catch { $haveModule = $false }
    if ($haveModule) {
        Need (Test-Path -LiteralPath ('IIS:\Sites\' + $site)) "IIS has no site named $site"
        $b = Get-WebBinding -Name $site -Protocol https | Where-Object { $_.bindingInformation -eq $info }
        if (-not $b) {
            New-WebBinding -Name $site -Protocol https -IPAddress $ip -Port $port -HostHeader $hostname -SslFlags $(if ($sni) { 1 } else { 0 })
            [void]$steps.Add("Added the HTTPS binding $info to $site")
        }
    } else {
        $appcmd = Join-Path $env:windir 'system32\inetsrv\appcmd.exe'
        Need (Test-Path -LiteralPath $appcmd) 'IIS is not installed (no WebAdministration module or appcmd)'
    }
    $addr = $(if ($sni) { 'hostnameport=' + $hostname + ':' + $port } else { 'ipport=' + $(if ($ip -eq '*') { '0.0.0.0' } else { $ip }) + ':' + $port })
    $key = $addr.Split('=')[1]
    $old = SslBindings | Where-Object { $_.binding -eq $key } | Select-Object -First 1
    if ($old) { & netsh.exe http delete sslcert $addr | Out-Null }
    $out = & netsh.exe http add sslcert $addr ('certhash=' + $cert.Thumbprint) ('appid=' + $IisAppId) ('certstorename=' + $store) 2>&1
    if ($LASTEXITCODE -ne 0) {
        if ($old) { & netsh.exe http add sslcert $addr ('certhash=' + $old.hash) ('appid=' + $(if ($old.appid) { $old.appid } else { $IisAppId })) ('certstorename=' + $old.store) | Out-Null }
        throw [Refused]::new('netsh could not bind the certificate, so the previous one was put back: ' + (Str ($out -join ' ') 300))
    }
    $now = SslBindings | Where-Object { $_.binding -eq $key } | Select-Object -First 1
    Need ($now -and $now.hash -eq $cert.Thumbprint.ToUpper()) 'The binding does not show the new certificate'
    [void]$steps.Add("Bound to $site ($key)")
}

function Remove-Old($keep, [string]$store, $steps) {
    $prefixes = @('HX ', 'HyperX ') | ForEach-Object { $_ + (Str (Arg 'name') 60) + ' ' }   # HyperX: copies installed by HyperX RMM 1.x
    $inUse = @{}
    foreach ($b in SslBindings) { if ($b.hash) { $inUse[$b.hash.ToUpper()] = $true } }
    $r = RdpHash; if ($r) { $inUse[$r.ToUpper()] = $true }
    $st = New-Object Security.Cryptography.X509Certificates.X509Store($store, 'LocalMachine')
    $st.Open('ReadWrite')
    try {
        foreach ($c in @($st.Certificates)) {
            if ($c.Thumbprint -ne $keep.Thumbprint -and @($prefixes | Where-Object { $c.FriendlyName.StartsWith($_) }).Count -and -not $inUse[$c.Thumbprint.ToUpper()]) {
                $st.Remove($c); [void]$steps.Add('Removed the earlier copy ' + $c.Thumbprint.Substring(0, 8))
            }
        }
    } finally { $st.Close() }
}

function Write-Bytes([string]$path, [byte[]]$data, [bool]$secret) {
    Need (Replaceable $path) "$path already exists and is not a certificate, key or PFX file; choose another path"
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    if (Test-Path -LiteralPath $path) {
        # HX SECURITY REVIEW 1.7.0: a copy takes the folder's permissions, so the previous key is locked down first
        $bak = $path + '.hxbak'
        if ($secret) { [IO.File]::WriteAllBytes($bak, [byte[]]@()); Protect-Secret $bak; [IO.File]::WriteAllBytes($bak, [IO.File]::ReadAllBytes($path)) }
        else { Copy-Item -LiteralPath $path -Destination $bak -Force }
    }
    if ($secret) {
        # Locked down while it is still empty: the key is never readable through the folder's permissions
        [IO.File]::WriteAllBytes($path, [byte[]]@())
        Protect-Secret $path
    }
    [IO.File]::WriteAllBytes($path, $data)
}

function Deploy {
    $target = [string](Arg 'target')
    Need ($target -in 'iis', 'rdp', 'store', 'winfile') 'This place is not available on Windows'
    $steps = New-Object Collections.ArrayList
    if ($target -eq 'winfile') {
        $u8 = New-Object Text.UTF8Encoding($false)
        if (Opt 'pfx_path') { Write-Bytes (CheckPath (Opt 'pfx_path') 'PFX path') ([Convert]::FromBase64String([string](Arg 'pfx'))) $true; [void]$steps.Add('Wrote the PFX file (its password stays on the server; export as PFX to choose your own)') }
        if (Opt 'cert_path') { Write-Bytes (CheckPath (Opt 'cert_path') 'Certificate path') ($u8.GetBytes([string](Arg 'cert'))) $false; [void]$steps.Add('Wrote the certificate') }
        if (Opt 'fullchain_path') { Write-Bytes (CheckPath (Opt 'fullchain_path') 'Full chain path') ($u8.GetBytes([string](Arg 'cert') + [string](Arg 'chain'))) $false; [void]$steps.Add('Wrote the full chain') }
        if (Opt 'key_path') { Write-Bytes (CheckPath (Opt 'key_path') 'Key path') ($u8.GetBytes([string](Arg 'key'))) $true; [void]$steps.Add('Wrote the private key') }
        return @{ ok = $true; sha256 = [string](Arg 'sha256'); steps = @($steps); message = ($steps -join '; ') }
    }
    $imp = Import-Pfx
    $cert = $imp.cert
    [void]$steps.Add('Imported into LocalMachine\' + $imp.store)
    if ($target -eq 'iis') { Bind-Iis $cert $imp.store $steps }
    if ($target -eq 'rdp') {
        Grant-KeyRead $cert 'NT AUTHORITY\NETWORK SERVICE'
        $ts = Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
        Set-CimInstance -InputObject $ts -Property @{ SSLCertificateSHA1Hash = $cert.Thumbprint } | Out-Null
        Need ((RdpHash) -eq $cert.Thumbprint) 'Remote Desktop still shows the previous certificate'
        [void]$steps.Add('Remote Desktop uses the new certificate (new connections)')
    }
    if ((Opt 'remove_old') -ne $false) { Remove-Old $cert $imp.store $steps }
    @{ ok = $true; sha256 = (Sha256 $cert); thumbprint = $cert.Thumbprint; steps = @($steps); message = ($steps -join '; ') }
}

# ------------------------------------------------------------------------------------------------------------ HTTP-01
function ChallengeDir {
    $root = CheckPath ([string](Arg 'webroot')) 'Web root'
    Need (Test-Path -LiteralPath $root -PathType Container) "The web root $root does not exist on the device"
    Join-Path $root '.well-known\acme-challenge'
}
function Http01-Put {
    $d = ChallengeDir
    $tok = [string](Arg 'token'); $content = [string](Arg 'content')
    Need ($tok -match '^[A-Za-z0-9_-]{16,256}$') 'Invalid token'
    Need ($content -match '^[A-Za-z0-9_.-]{20,600}$') 'Invalid content'
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $cfg = Join-Path $d 'web.config'
    if (-not (Test-Path -LiteralPath $cfg)) {
        [IO.File]::WriteAllText($cfg, '<?xml version="1.0" encoding="UTF-8"?><configuration><!-- HX RMM ACME --><system.webServer><staticContent><mimeMap fileExtension="." mimeType="text/plain" /></staticContent><handlers><clear /><add name="StaticFile" path="*" verb="*" modules="StaticFileModule" resourceType="Either" requireAccess="Read" /></handlers></system.webServer></configuration>')
    }
    [IO.File]::WriteAllText((Join-Path $d $tok), $content)
    @{ ok = $true; message = 'Challenge file written' }
}
function Http01-Remove {
    $d = ChallengeDir
    $tok = [string](Arg 'token')
    Need ($tok -match '^[A-Za-z0-9_-]{16,256}$') 'Invalid token'
    Remove-Item -LiteralPath (Join-Path $d $tok) -Force -ErrorAction SilentlyContinue
    $cfg = Join-Path $d 'web.config'
    if ((Test-Path -LiteralPath $cfg) -and ([IO.File]::ReadAllText($cfg) -like '*HX RMM ACME*') -and -not (Get-ChildItem -LiteralPath $d -Exclude 'web.config')) { Remove-Item -LiteralPath $cfg -Force }
    @{ ok = $true; message = 'Challenge file removed' }
}

# ------------------------------------------------------------------------------------------------------------- trust
function Trust([bool]$remove) {
    $pem = [string](Arg 'pem')
    Need ($pem -match '^-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*$') 'Invalid CA certificate'
    $b64 = ($pem -replace '-----[A-Z ]+-----', '') -replace '\s', ''
    $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2(,[Convert]::FromBase64String($b64))
    $st = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
    $st.Open('ReadWrite')
    try {
        $have = @($st.Certificates | Where-Object { $_.Thumbprint -eq $c.Thumbprint })
        if ($remove) { foreach ($x in $have) { $st.Remove($x) }; $msg = $(if ($have) { 'Removed from LocalMachine\Root' } else { 'The internal CA was not in LocalMachine\Root' }) }
        else { if (-not $have) { $st.Add($c) }; $msg = 'Added to LocalMachine\Root (trusted by Windows, Edge and Chrome on this device)' }
    } finally { $st.Close() }
    @{ ok = $true; message = $msg }
}

# ------------------------------------------------------------------------------------- Windows Server CA (AD CS)
# Every call is by number (dispositions, flags and property IDs from certcli.h), so the answer does not depend on the
# language of Windows.
function CaConfig {
    $c = [string](Arg 'config')
    Need ($c -match '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\\[^\\"\x00-\x1f]{1,64}$') 'Invalid CA (host name\CA name)'
    $c
}
function CaTemplate {
    $t = [string](Arg 'template')
    Need ($t -match '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$') 'Invalid certificate template name'
    $t
}
function CaCom([string]$progId) {
    try { New-Object -ComObject $progId } catch { throw [Refused]::new("Certificate Services client ($progId) is not available on this device") }
}
function CaAnswer($req, [int]$disp) {
    $id = 0; try { $id = [int]$req.GetRequestId() } catch { }
    $msg = ''; try { $msg = Str $req.GetDispositionMessage() 300 } catch { }
    if ($disp -eq 3 -or $disp -eq 4) {                                  # CR_DISP_ISSUED, CR_DISP_ISSUED_OUT_OF_BAND
        $cert = [string]$req.GetCertificate(0)                          # CR_OUT_BASE64HEADER
        $chain = @()
        try {
            $p7 = [string]$req.GetCertificate(0x101)                    # CR_OUT_BASE64 | CR_OUT_CHAIN (PKCS #7)
            $col = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
            $col.Import([Convert]::FromBase64String(($p7 -replace '\s', '')))
            foreach ($x in $col) { $chain += (Pem $x) }
        } catch { }
        return @{ ok = $true; disposition = 'issued'; request_id = $id; cert = $cert; chain = $chain; message = $msg }
    }
    if ($disp -eq 5) { return @{ ok = $true; disposition = 'pending'; request_id = $id; message = $msg } }   # CR_DISP_UNDER_SUBMISSION
    $st = 0; try { $st = [int]$req.GetLastStatus() } catch { }
    $what = switch ($disp) { 2 { 'denied' } 6 { 'revoked' } default { 'failed' } }
    @{ ok = $true; disposition = $what; request_id = $id; message = $msg; status = ('0x{0:X8}' -f $st) }
}
function Adcs-Submit {
    $config = CaConfig; $template = CaTemplate
    $csr = [string](Arg 'csr')
    Need ($csr -match '^-----BEGIN CERTIFICATE REQUEST-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE REQUEST-----\s*$') 'Invalid CSR'
    $req = CaCom 'CertificateAuthority.Request'
    $disp = $req.Submit(0x100, $csr, "CertificateTemplate:$template", $config)    # CR_IN_PKCS10 | CR_IN_BASE64HEADER
    CaAnswer $req $disp
}
function Adcs-Retrieve {
    $config = CaConfig
    $id = [int](Arg 'request_id')
    Need ($id -gt 0) 'Invalid request ID'
    $req = CaCom 'CertificateAuthority.Request'
    $disp = $req.RetrievePending($id, $config)
    CaAnswer $req $disp
}
function Adcs-Test {
    $config = CaConfig
    $req = CaCom 'CertificateAuthority.Request'
    $name = Str ($req.GetCAProperty($config, 6, 0, 4, 0)) 200                   # CR_PROP_CANAME, PROPTYPE_STRING
    $templates = @()
    try {
        $parts = ([string]$req.GetCAProperty($config, 29, 0, 4, 0)) -split "`n"  # CR_PROP_TEMPLATES: name, OID, name, OID...
        for ($i = 0; $i -lt $parts.Count; $i += 2) { $t = Str $parts[$i] 64; if ($t) { $templates += $t } }
    } catch { }
    @{ ok = $true; name = $name; templates = $templates; message = "Connected to $name" }
}
function Adcs-Find {
    $root = [ADSI]'LDAP://RootDSE'
    $nc = [string]$root.configurationNamingContext
    Need $nc 'This device is not in an Active Directory domain'
    $base = [ADSI]("LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services," + $nc)
    $s = New-Object DirectoryServices.DirectorySearcher($base, '(objectClass=pKIEnrollmentService)')
    [void]$s.PropertiesToLoad.Add('cn'); [void]$s.PropertiesToLoad.Add('dnshostname'); [void]$s.PropertiesToLoad.Add('certificatetemplates')
    $cas = @()
    foreach ($r in $s.FindAll()) {
        $cn = Str ($r.Properties['cn'] | Select-Object -First 1) 64
        $dns = Str ($r.Properties['dnshostname'] | Select-Object -First 1) 253
        if (-not $cn -or -not $dns) { continue }
        $cas += @{ config = "$dns\$cn"; name = $cn; host = $dns; templates = @($r.Properties['certificatetemplates'] | ForEach-Object { Str $_ 64 } | Sort-Object) }
    }
    @{ ok = $true; cas = $cas; message = ('{0} certificate authorit{1} found' -f $cas.Count, $(if ($cas.Count -eq 1) { 'y' } else { 'ies' })) }
}
function Adcs-Revoke {
    $config = CaConfig
    $serial = [string](Arg 'serial')
    Need ($serial -match '^[0-9A-Fa-f]{2,64}$') 'Invalid serial number'
    $reason = [int](Arg 'reason')
    Need ($reason -in 0, 1, 4, 5) 'Invalid reason'
    $adm = CaCom 'CertificateAuthority.Admin'
    $adm.RevokeCertificate($config, $serial, $reason, [DateTime]::Now)
    @{ ok = $true; message = 'Revoked on the CA' }
}

$Ops = @{
    'discover'      = { Discover }
    'deploy'        = { Deploy }
    'http01_put'    = { Http01-Put }
    'http01_remove' = { Http01-Remove }
    'trust_ca'      = { Trust $false }
    'untrust_ca'    = { Trust $true }
    'adcs_find'     = { Adcs-Find }
    'adcs_test'     = { Adcs-Test }
    'adcs_submit'   = { Adcs-Submit }
    'adcs_retrieve' = { Adcs-Retrieve }
    'adcs_revoke'   = { Adcs-Revoke }
}
try {
    $A = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($hxA)) | ConvertFrom-Json
    $op = [string]$A.action
    Need ($A.tool -eq 'certs' -and $Ops.ContainsKey($op)) 'This action is not available on Windows'
    $answer = & $Ops[$op]
} catch [Refused] {
    $answer = @{ error = $_.Exception.Message }
} catch [UnauthorizedAccessException] {
    $answer = @{ error = 'Access denied: ' + (Str $_.Exception.Message 300) }
} catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    $answer = @{ error = (Str $e.Message 400) }
}
[Console]::Out.Write("`n@@HXTOOL@@" + (ConvertTo-Json -InputObject $answer -Compress -Depth 6) + "`n")
