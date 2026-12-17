# Whether the system needs a restart (Debian/Ubuntu flag file, or needs-restarting on RHEL-like systems).
# Exits 1 when a restart is pending.
pending=no; why=""
if [ -f /var/run/reboot-required ]; then
    pending=yes
    why=$(tr '\n' ' ' < /var/run/reboot-required.pkgs 2>/dev/null | cut -c1-180)
    [ -n "$why" ] || why="reboot-required flag"
elif command -v needs-restarting >/dev/null 2>&1; then
    if ! needs-restarting -r >/dev/null 2>&1; then pending=yes; why="needs-restarting -r"; fi
fi
running=$(uname -r)
newest=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's|/boot/vmlinuz-||' | sort -V | tail -n 1)
echo "Running kernel:   $running"
[ -n "$newest" ] && echo "Newest installed: $newest"
if [ -n "$newest" ] && [ "$newest" != "$running" ] && [ "$pending" = no ]; then
    pending=yes; why="newer kernel installed ($newest)"
fi
echo "Up since: $(uptime -s 2>/dev/null)"
echo "HX_RESULT restart_pending=$pending"
if [ "$pending" = yes ]; then
    echo "HX_RESULT reason=$why"
    echo "Restart pending: $why"
    exit 1
fi
echo "No restart pending."
