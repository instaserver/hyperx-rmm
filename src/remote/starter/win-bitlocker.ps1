# BitLocker state of every volume. Exits 1 when the operating system drive is not protected.
$vols = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction SilentlyContinue
if (-not $vols) { Write-Output 'BitLocker is not available on this device.'; Write-Output 'HX_RESULT os_drive=unavailable'; exit 1 }
$prot = @{0 = 'Off'; 1 = 'On'; 2 = 'Unknown'}
$conv = @{0 = 'Fully decrypted'; 1 = 'Fully encrypted'; 2 = 'Encrypting'; 3 = 'Decrypting'; 4 = 'Encryption paused'; 5 = 'Decryption paused'}
$os = 'Off'
foreach ($v in $vols | Sort-Object DriveLetter) {
    $c = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus
    $p = $prot[[int]$v.ProtectionStatus]
    Write-Output ('{0,-4} protection {1,-8} {2} ({3}%)' -f $v.DriveLetter, $p, $conv[[int]$c.ConversionStatus], $c.EncryptionPercentage)
    if ($v.DriveLetter -eq $env:SystemDrive) { $os = $p }
}
Write-Output "HX_RESULT os_drive=$os"
if ($os -ne 'On') { exit 1 }
