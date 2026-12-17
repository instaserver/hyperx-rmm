# systemd units that failed, with the last lines each one logged. Exits 1 when any unit failed.
failed=$(systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}')
count=$(printf '%s\n' "$failed" | grep -c .)
if [ "$count" -eq 0 ]; then
    echo "No failed units."
    echo "HX_RESULT failed_units=0"
    exit 0
fi
for u in $failed; do
    echo "== $u"
    journalctl -u "$u" -n 5 --no-pager -o short-iso 2>/dev/null | sed 's/^/   /'
done
echo
echo "HX_RESULT failed_units=$count"
echo "HX_RESULT units=$(echo $failed)"
exit 1
