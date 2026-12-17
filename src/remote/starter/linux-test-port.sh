# Whether this device can open a TCP connection to Target on Port (and how long it took).
if [[ ! $Target =~ ^[A-Za-z0-9._:-]+$ ]]; then echo "Not a valid host name or address: $Target"; exit 2; fi
start=$(date +%s%N)
if timeout "$TimeoutSeconds" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$Target" "$Port" 2>/dev/null; then
    ms=$(( ($(date +%s%N) - start) / 1000000 ))
    echo "Connected to $Target:$Port in $ms ms."
    echo "HX_RESULT reachable=yes"
    echo "HX_RESULT ms=$ms"
else
    echo "Could not connect to $Target:$Port within $TimeoutSeconds s."
    echo "HX_RESULT reachable=no"
    exit 1
fi
