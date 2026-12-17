# Accounts that can become root: members of sudo / wheel / admin, sudoers entries, and keys allowed to log in as root.
admins=()
for g in sudo wheel admin; do
    members=$(getent group "$g" | cut -d: -f4)
    if [ -n "$members" ]; then
        echo "Group $g: $members"
        IFS=, read -ra list <<< "$members"; admins+=("${list[@]}")
    fi
done
echo
echo "sudoers entries (users and groups):"
grep -hvE '^\s*(#|Defaults|$)' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -E 'ALL' | sed 's/^/  /'
echo
keys=0
if [ -f /root/.ssh/authorized_keys ]; then
    keys=$(grep -cvE '^\s*(#|$)' /root/.ssh/authorized_keys)
    echo "Keys that may log in as root: $keys"
    grep -vE '^\s*(#|$)' /root/.ssh/authorized_keys | awk '{print "  " $NF}'
fi
unique=$(printf '%s\n' "${admins[@]}" | sort -u | grep -v '^$' | tr '\n' ' ')
echo "HX_RESULT admins=$(printf '%s\n' "${admins[@]}" | sort -u | grep -c .)"
echo "HX_RESULT members=${unique% }"
echo "HX_RESULT root_keys=$keys"
