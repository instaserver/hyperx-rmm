# Updates waiting to be installed (apt, dnf or yum), with security updates counted separately. Nothing is installed.
# Exits 1 when security updates are waiting.
total=0; security=0
if command -v apt-get >/dev/null 2>&1; then
    [ "$Refresh" = true ] && apt-get -qq update
    list=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst ')
    total=$(printf '%s\n' "$list" | grep -c '^Inst ')
    security=$(printf '%s\n' "$list" | grep -ci 'securi')
    printf '%s\n' "$list" | awk '{print "  " $2 "  " $3 " -> " $4}' | tr -d '[]()' | head -n 100
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    pm=$(command -v dnf || command -v yum)
    [ "$Refresh" = true ] && "$pm" -q makecache >/dev/null 2>&1
    list=$("$pm" -q check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./')
    total=$(printf '%s\n' "$list" | grep -c .)
    security=$("$pm" -q updateinfo list --security 2>/dev/null | awk 'NF>=3' | wc -l)
    printf '%s\n' "$list" | sed 's/^/  /' | head -n 100
else
    echo "No supported package manager (apt, dnf, yum) on this device."; exit 2
fi
echo
echo "$total updates waiting, $security of them security updates."
echo "HX_RESULT updates=$total"
echo "HX_RESULT security=$security"
[ "$security" -eq 0 ]
