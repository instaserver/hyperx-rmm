# The last logins (and who is logged in now).
echo "Logged in now:"
who | sed 's/^/  /'
echo
echo "Last $Count logins:"
last -n "$Count" -w -F 2>/dev/null | grep -vE '^(reboot|wtmp|$)' | sed 's/^/  /'
echo
echo "Failed logins (last 24 h): $(journalctl -q --since '-24h' _COMM=sshd 2>/dev/null | grep -c 'Failed password')"
echo "HX_RESULT logged_in=$(who | wc -l)"
echo "HX_RESULT failed_ssh_24h=$(journalctl -q --since '-24h' _COMM=sshd 2>/dev/null | grep -c 'Failed password')"
