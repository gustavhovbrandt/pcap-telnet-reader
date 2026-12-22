#!/usr/bin/env bash
# Klartextjägaren
# Läser en pcap-fil och letar efter telnet-inloggningar som skickats i
# klartext. Fynd skrivs ut i terminalen och sparas i en CSV-fil.

# Avbryt vid oansatta variabler (-u) och fånga fel i pipes (pipefail).
set -uo pipefail

VERSION="0.3.0"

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

# Kontrollera att filen verkligen är en pcap/pcapng innan analysen.
# Vi tittar på filens första 4 byte (filsignaturen), inte på filnamnet.
signatur=$(head -c 4 "$pcap" | od -An -tx1 | tr -d ' \n')
case "$signatur" in
    d4c3b2a1|a1b2c3d4|4d3cb2a1|a1b23c4d|0a0d0d0a) ;;
    *) echo "Fel: '$pcap' är inte en giltig pcap-fil." >&2; exit 1 ;;
esac
# tshark måste också kunna öppna filen (fångar t.ex. trasiga filer).
if ! tshark -r "$pcap" -c 1 >/dev/null 2>&1; then
    echo "Fel: tshark kan inte läsa '$pcap'. Filen kan vara skadad." >&2
    exit 1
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
# Skriv bara rubrikraden om CSV-filen saknas eller är tom, så att
# resultat från tidigare körningar inte skrivs över.
csv="resultat.csv"
if [[ ! -s "$csv" ]]; then
    echo "protokoll,server,anvandare,losenord,fil" > "$csv"
fi

antal=0

# rapportera: skriver ut ett fynd och sparar det i CSV-filen.
rapportera() {
    echo "[!] $1  server=$2  anvandare=$3  losenord=$4  fil=$pcap"
    echo "$1,$2,$3,$4,$pcap" >> "$csv"
    antal=$(( antal + 1 ))
}

# Prompt-styrd detektering: vi läser trafiken i BÅDA riktningarna.
# Servern (port 23) frågar "login:" eller "Password:", och klientens
# nästa rad är svaret. Då spelar det ingen roll var i sessionen
# inloggningen sker, och flera försök i rad hittas också.
serverbuffert=""   # vad servern har skickat sedan klientens senaste rad
klientbuffert=""   # tecken som klienten skrivit på den pågående raden
vantar=""          # "user" eller "pass" när servern just frågat
anvandare=""
server=""
serverdata="nej"   # blir "ja" om filen innehåller text från servern
klientrader=()     # alla klientrader, används bara som reserv (se nedan)

while IFS=$'\t' read -r srcport src dst data; do
    if [[ "$srcport" == "23" ]]; then
        # Paket FRÅN servern: samla texten och leta efter en prompt.
        [[ -n "$data" ]] && serverdata="ja"
        serverbuffert+="$data"
        server="$src"
        lag="${serverbuffert,,}"   # ,, = gör om till små bokstäver
        # Prompten måste stå SIST i texten (bara mellanslag efter).
        # Därför ger "Last login: Sat Nov 27..." ingen falsk träff.
        if [[ "$lag" =~ (login|username):[[:space:]]*$ ]]; then
            vantar="user"
        elif [[ "$lag" =~ (password|passwort):[[:space:]]*$ ]]; then
            vantar="pass"
        fi
        continue
    fi

    # Paket FRÅN klienten: bygg ihop tecken tills Enter (\r) kommer.
    server="$dst"
    if [[ "$data" != *'\r'* ]]; then
        klientbuffert+="$data"
        continue
    fi
    rad="$klientbuffert${data%%\\r*}"
    klientbuffert=""
    serverbuffert=""   # nästa prompt ska matchas mot ny servertext
    klientrader+=("$rad")

    if [[ "$vantar" == "user" ]]; then
        anvandare="$rad"
    elif [[ "$vantar" == "pass" ]]; then
        # Lösenord utan användarnamn före (t.ex. su eller en router).
        rapportera "telnet" "$server" "${anvandare:-(okänd)}" "$rad"
        anvandare=""
    fi
    vantar=""
done < <(tshark -r "$pcap" -Y "telnet" -T fields -E aggregator=' ' \
         -e tcp.srcport -e ip.src -e ip.dst -e telnet.data 2>/dev/null)

# Reserv: vissa testfiler innehåller bara klientens trafik, utan
# några prompter. Då gissar vi som förut att rad 1 = användare och
# rad 2 = lösenord, och märker fyndet som en gissning.
if [[ "$serverdata" == "nej" && ${#klientrader[@]} -ge 2 ]]; then
    echo "OBS: inga serverprompter i filen, gissar på rad 1 och 2."
    rapportera "telnet(gissning)" "$server" "${klientrader[0]}" "${klientrader[1]}"
fi

echo "Klart: $antal fynd. Sparat i $csv"
