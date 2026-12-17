# Shrinks the systemd journal to the last KeepDays days and cleans the package cache (apt or dnf/yum).
before=$(journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[KMGT]?B?' | head -n 1)
echo "Journal before: ${before:-unknown}"
journalctl --vacuum-time="${KeepDays}d" 2>&1 | tail -n 3
after=$(journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[KMGT]?B?' | head -n 1)
echo "Journal after:  ${after:-unknown}"
if [ "$CleanPackageCache" = true ]; then
    if command -v apt-get >/dev/null 2>&1; then
        apt-get clean && echo "apt package cache cleaned."
    elif command -v dnf >/dev/null 2>&1; then
        dnf -q clean packages && echo "dnf package cache cleaned."
    elif command -v yum >/dev/null 2>&1; then
        yum -q clean packages && echo "yum package cache cleaned."
    fi
fi
echo "HX_RESULT journal_size=${after:-unknown}"
