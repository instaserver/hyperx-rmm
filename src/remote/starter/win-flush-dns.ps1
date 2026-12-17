# Clears the DNS client cache and, if chosen, re-registers this computer in DNS.
Clear-DnsClientCache
Write-Output 'DNS client cache cleared.'
if ($RegisterDns) { Register-DnsClient; Write-Output 'DNS registration requested.' }
$servers = Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } |
    ForEach-Object { '{0}: {1}' -f $_.InterfaceAlias, ($_.ServerAddresses -join ', ') }
Write-Output 'DNS servers:'
$servers | ForEach-Object { Write-Output "  $_" }
Write-Output 'HX_RESULT flushed=yes'
