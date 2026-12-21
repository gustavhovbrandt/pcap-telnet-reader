#!/usr/bin/env bash
# Klartextjägaren
# Läser en pcap-fil och letar efter telnet-inloggningar som skickats i
# klartext. Fynd skrivs ut i terminalen och sparas i en CSV-fil.

# Avbryt vid oansatta variabler (-u) och fånga fel i pipes (pipefail).
set -uo pipefail

VERSION="0.2.0"

# usage: skriver ut hjälptexten (visas med -h/--help eller vid fel).
usage() {
    cat << 'HJALP'
Klartextjägaren - hittar telnet-inloggningar i klartext i en pcap-fil.

Användning:
    ./Klartextjagaren.sh [FLAGGA] <fil.pcap>

Flaggor:
    -h, --help       Visa den här hjälptexten
    -v, --version    Visa version
    -s, --session    Skriv ut hela telnet-sessionen (båda riktningar)
    -i, --info       Förklara varför telnet är osäkert
    (ingen flagga)   Leta efter klartextinloggningar och spara till CSV

Exit-koder: 0 = ok, 1 = filproblem, 2 = användningsfel, 3 = tshark saknas.
HJALP
}

# info: förklarar kort varför telnet är osäkert (visas med -i/--info).
info() {
    cat << 'INFO'
Varför ska man inte använda telnet?

Telnet skickar all trafik i klartext, inklusive användarnamn och lösenord.
Den som kan avlyssna nätet kan läsa inloggningen rakt av - precis som det
här skriptet gör.

Säkrare alternativ:
    - SSH i stället för telnet
    - SFTP/FTPS i stället för FTP
    - HTTPS i stället för HTTP
INFO
}

# Läs av vilka flaggor och vilken fil användaren angav.
mode="detect"
pcap=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)    usage; exit 0 ;;
        -v|--version) echo "Klartextjägaren $VERSION"; exit 0 ;;
        -i|--info)    info; exit 0 ;;
        -s|--session) mode="session"; shift ;;
        -*)           echo "Fel: okänd flagga '$1'" >&2; usage >&2; exit 2 ;;
        *)            pcap="$1"; shift ;;
    esac
done

# Kontrollera indata innan vi kör: fil angiven, finns, inte tom, tshark finns.
if [[ -z "$pcap" ]]; then
    echo "Fel: ingen pcap-fil angavs." >&2
    usage >&2
    exit 2
fi
if [[ ! -f "$pcap" ]]; then
    echo "Fel: hittar inte filen '$pcap'." >&2
    exit 1
fi
if [[ ! -s "$pcap" ]]; then
    echo "Fel: filen '$pcap' är tom." >&2
    exit 1
fi
if ! command -v tshark >/dev/null 2>&1; then
    echo "Fel: tshark saknas. Installera med: sudo apt install tshark" >&2
    exit 3
fi

# visa_session: skriver ut hela telnet-samtalet (båda riktningar), likt
# "Follow TCP Stream" i Wireshark. Loopar över varje telnet-ström.
visa_session() {
    local strommar nr
    strommar=$(tshark -r "$pcap" -Y telnet -T fields -e tcp.stream 2>/dev/null | sort -un)
    if [[ -z "$strommar" ]]; then
        echo "Ingen telnet-trafik hittades i $pcap."
        return
    fi
    while IFS= read -r nr; do
        [[ -z "$nr" ]] && continue
        echo "===== Telnet-session (ström $nr) ====="
        tshark -r "$pcap" -q -z follow,tcp,ascii,"$nr" 2>/dev/null
        echo
    done <<< "$strommar"
}

# Om --session valdes: visa hela flödet och avsluta.
if [[ "$mode" == "session" ]]; then
    visa_session
    exit 0
fi

# Standardläge: leta efter inloggningar och spara till CSV.
# Skriv rubrikraden i CSV-filen (> skriver över en gammal fil).
csv="resultat.csv"
echo "protokoll,server,anvandare,losenord" > "$csv"

antal=0
buffert=""
server=""
rader=()

# Telnet skickar ofta ett tecken per paket. Vi bygger ihop tecknen i
# 'buffert' tills tshark visar \r (Enter) och sparar då raden.
# Filtret tar bara trafik TILL port 23 (det klienten skriver).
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

# Enkel (medveten) förenkling: anta rad 1 = användare, rad 2 = lösenord.
if [[ ${#rader[@]} -ge 2 ]]; then
    echo "[!] telnet  server=$server  anvandare=${rader[0]}  losenord=${rader[1]}"
    echo "telnet,$server,${rader[0]},${rader[1]}" >> "$csv"
    antal=$(( antal + 1 ))
fi

echo "Klart: $antal fynd. Sparat i $csv"
