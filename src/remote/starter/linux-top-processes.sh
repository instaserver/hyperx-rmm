# The processes using the most CPU or memory right now.
case "$SortBy" in
    cpu) key=-pcpu ;;
    *) key=-rss ;;
esac
ps -eo pid,user:16,pcpu,pmem,rss,etime,comm --sort="$key" | head -n $((Count + 1)) |
    awk 'NR==1{printf "%7s %-16s %5s %5s %9s %12s %s\n", $1, $2, "%CPU", "%MEM", "RSS(MB)", $6, $7; next}
         {printf "%7s %-16s %5s %5s %9.1f %12s %s\n", $1, $2, $3, $4, $5/1024, $6, $7}'
top=$(ps -eo comm --sort="$key" --no-headers | head -n 1)
echo
echo "Load average: $(cut -d' ' -f1-3 /proc/loadavg)"
echo "HX_RESULT top_process=$top"
echo "HX_RESULT mem_used_pct=$(free | awk '/^Mem:/{printf "%.0f", ($2-$7)*100/$2}')"
