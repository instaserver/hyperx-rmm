# Restarts one systemd service and shows its state afterwards.
if [[ ! $ServiceName =~ ^[A-Za-z0-9@._:-]+$ ]]; then
    echo "Not a valid unit name: $ServiceName"; exit 2
fi
unit=$ServiceName
[[ $unit == *.* ]] || unit="$unit.service"
if ! systemctl cat -- "$unit" >/dev/null 2>&1; then
    echo "No unit named $unit on this device."; echo "HX_RESULT status=not found"; exit 2
fi
echo "Restarting $unit (was $(systemctl is-active -- "$unit"))..."
systemctl restart -- "$unit"
sleep "$WaitSeconds"
state=$(systemctl is-active -- "$unit")
systemctl --no-pager --lines=10 status -- "$unit"
echo
echo "HX_RESULT status=$state"
[ "$state" = active ]
