#!/usr/bin/env bash
# Klartextjagaren (MVP)
# Letar efter telnet-inloggningar i klartext i en pcap-fil.
# Anvandning: ./klartextjagaren.sh fil.pcap

pcap="$1"
csv="resultat.csv"

echo "protokoll,server,anvandare,losenord" > "$csv"

antal=0
buffert=""
server=""
rader=()

while IFS=$'\t' read -r dst data; do
    server="$dst"
    if [[ "$data" == *'\r'* ]]; then
        buffert+="${data%%\\r*}"
        rader+=("$buffert")
        buffert=""
    else
        buffert+="$data"
    fi
done < <(tshark -r "$pcap" -Y "telnet && tcp.dstport == 23" \
         -T fields -e ip.dst -e telnet.data 2>/dev/null)

if [[ ${#rader[@]} -ge 2 ]]; then
    echo "[!] telnet  server=$server  anvandare=${rader[0]}  losenord=${rader[1]}"
    echo "telnet,$server,${rader[0]},${rader[1]}" >> "$csv"
    antal=$(( antal + 1 ))
fi

echo "Klart: $antal fynd. Sparat i $csv"
