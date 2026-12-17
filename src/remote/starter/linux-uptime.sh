# Time since the last restart, load and memory, and the last restarts. Exits 1 when up longer than MaxDays.
secs=$(cut -d. -f1 /proc/uptime)
days=$((secs / 86400))
echo "Up for $days days $(( (secs % 86400) / 3600 )) h (since $(uptime -s 2>/dev/null))"
echo "Load average: $(cut -d' ' -f1-3 /proc/loadavg) on $(nproc) CPUs"
free -h | head -n 2
echo
echo "Recent restarts:"
last -x reboot 2>/dev/null | head -n 5 | sed 's/^/  /'
echo "HX_RESULT uptime_days=$(awk -v s="$secs" 'BEGIN{printf "%.1f", s/86400}')"
echo "HX_RESULT load1=$(cut -d' ' -f1 /proc/loadavg)"
if [ "$days" -gt "$MaxDays" ]; then echo "Up longer than $MaxDays days."; exit 1; fi
