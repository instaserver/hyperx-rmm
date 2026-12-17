# Whether Windows is waiting for a restart, and why. Exits 1 when a restart is pending.
$why = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $why += 'Component servicing' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $why += 'Windows Update' }
$pfr = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($pfr) { $why += 'Pending file renames' }
$active = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ErrorAction SilentlyContinue).ComputerName
$pending = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction SilentlyContinue).ComputerName
if ($active -and $pending -and $active -ne $pending) { $why += 'Computer rename' }
try {
    $ccm = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
    if ($ccm.RebootPending -or $ccm.IsHardRebootPending) { $why += 'Configuration Manager client' }
} catch { }
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Output ('Last restart: {0:yyyy-MM-dd HH:mm}' -f $boot)
if ($why) {
    Write-Output ('Restart pending: ' + ($why -join ', '))
    Write-Output 'HX_RESULT restart_pending=yes'
    Write-Output ('HX_RESULT reason=' + ($why -join ', '))
    exit 1
}
Write-Output 'No restart pending.'
Write-Output 'HX_RESULT restart_pending=no'
