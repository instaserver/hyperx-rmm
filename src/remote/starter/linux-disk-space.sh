# Free space on every local file system. Exits 1 when one has less free space than MinFreePercent.
skip=(-x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs)
low=()
lowest=100
df -h -T "${skip[@]}"
while read -r fs type size used avail pct mount; do
    used_pct=${pct%\%}
    free_pct=$((100 - used_pct))
    (( free_pct < lowest )) && lowest=$free_pct
    (( free_pct < MinFreePercent )) && low+=("$mount")
done < <(df -P -T "${skip[@]}" | tail -n +2)
echo
echo "HX_RESULT lowest_free_pct=$lowest"
if (( ${#low[@]} )); then
    echo "HX_RESULT low_mounts=${low[*]}"
    echo "Below ${MinFreePercent}% free: ${low[*]}"
    exit 1
fi
echo "HX_RESULT low_mounts=none"
echo "Every file system has at least ${MinFreePercent}% free."
