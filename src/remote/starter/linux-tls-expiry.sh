# Days until the TLS certificate that Target:Port presents expires, as seen from this device.
# Exits 1 when it expires within WarnDays days, 2 when no certificate could be read.
if [[ ! $Target =~ ^[A-Za-z0-9._:-]+$ ]]; then echo "Not a valid host name or address: $Target"; exit 2; fi
if ! command -v openssl >/dev/null 2>&1; then echo "openssl is not installed on this device."; exit 2; fi
cert=$(timeout 15 openssl s_client -connect "$Target:$Port" -servername "$Target" </dev/null 2>/dev/null | openssl x509 2>/dev/null)
if [ -z "$cert" ]; then echo "No certificate from $Target:$Port."; echo "HX_RESULT days_left=unreachable"; exit 2; fi
end=$(printf '%s\n' "$cert" | openssl x509 -noout -enddate | cut -d= -f2)
printf '%s\n' "$cert" | openssl x509 -noout -subject -issuer -enddate
left=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
echo "Expires in $left days."
echo "HX_RESULT days_left=$left"
echo "HX_RESULT expires=$(date -d "$end" +%F)"
[ "$left" -ge "$WarnDays" ]
