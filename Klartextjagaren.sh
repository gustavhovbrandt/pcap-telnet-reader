#!/usr/bin/env bash
# Klartextjägaren
# Läser en pcap-fil och letar efter telnet-inloggningar som skickats i
# klartext. Fynd skrivs ut i terminalen och sparas i en CSV-fil.
# Lösenord maskeras i utskriften som standard (se --visa-losenord).

# Avbryt vid oansatta variabler (-u) och fånga fel i pipes (pipefail).
set -uo pipefail

VERSION="0.4.0"

# Värdet som visas i stället för ett lösenord när maskering är aktiv.
MASK="********"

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
    --visa-losenord  Visa lösenord i klartext (maskeras annars)
    (ingen flagga)   Leta efter klartextinloggningar och spara till CSV

Lösenord maskeras som standard i både terminalen och resultat.csv.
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
visa_losenord="nej"

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)    usage; exit 0 ;;
        -v|--version) echo "Klartextjägaren $VERSION"; exit 0 ;;
        -i|--info)    info; exit 0 ;;
        -s|--session)    mode="session"; shift ;;
        --visa-losenord) visa_losenord="ja"; shift ;;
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
# Varna tydligt om användaren valt att visa lösenord i klartext.
if [[ "$visa_losenord" == "ja" ]]; then
    echo "VARNING: --visa-losenord är aktivt. Lösenord skrivs i klartext." >&2
fi

# maska_session: filtrerar tshark:s follow-utskrift och döljer lösenord.
# Efter en lösenordsprompt ("password:"/"passwort:") maskas allt som skickas
# fram till Enter (\r). Saknas prompt antas den andra avslutade raden vara
# lösenordet - samma antagande som reservregeln i standardläget.
maska_session() {
    # Med --visa-losenord skickas utskriften vidare oförändrad.
    if [[ "$visa_losenord" == "ja" ]]; then
        cat
        return
    fi
    awk -v mask="$MASK" '
        { rader[NR] = $0 }
        END {
            # Finns någon lösenordsprompt i strömmen?
            for (n = 1; n <= NR; n++) {
                lag = tolower(rader[n])
                if (index(lag, "password:") > 0 || index(lag, "passwort:") > 0) {
                    prompt = 1
                    break
                }
            }

            vantar = 0
            klara = 0
            for (n = 1; n <= NR; n++) {
                rad = rader[n]
                lag = tolower(rad)

                # Inne i lösenordet: hoppa över raderna och skriv en enda
                # mask när Enter (\r) dyker upp.
                if (vantar) {
                    if (index(rad, "\r") > 0) {
                        print mask
                        vantar = 0
                    }
                    continue
                }

                # Prompt och lösenord på samma rad.
                p = index(lag, "password:")
                if (p == 0) {
                    p = index(lag, "passwort:")
                }
                if (p > 0) {
                    slut = p + 8          # sista tecknet i prompten
                    rest = substr(rad, slut + 1)
                    if (rest ~ /^[ \t\r]*$/) {
                        # Bara blanksteg efter prompten: lösenordet kommer härnäst.
                        print rad
                        vantar = 1
                    } else {
                        print substr(rad, 1, slut) " ********"
                    }
                    continue
                }

                # Reservregel: utan prompt antas rad 2 vara lösenordet.
                if (index(rad, "\r") > 0) {
                    klara++
                    if (!prompt && klara == 2) {
                        print mask
                        continue
                    }
                }
                print rad
            }

            # Prompt utan avslutande Enter: skriv ändå ut en mask.
            if (vantar) {
                print mask
            }
        }
    '
}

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
        tshark -r "$pcap" -q -z follow,tcp,ascii,"$nr" 2>/dev/null | maska_session
        echo
    done <<< "$strommar"
}

# Om --session valdes: visa hela flödet och avsluta.
if [[ "$mode" == "session" ]]; then
    visa_session
    exit 0
fi

# Standardläge: leta efter inloggningar och spara till CSV.
# Kontrollera CSV-formatet utan att skriva över tidigare resultat.
csv="resultat.csv"
csv_rubrik="protokoll,server,anvandare,losenord,fil"

if [[ ! -s "$csv" ]]; then
    printf '%s\n' "$csv_rubrik" > "$csv" || exit 1
else
    if ! IFS= read -r befintlig_rubrik < "$csv"; then
        echo "Fel: kunde inte läsa rubriken i '$csv'." >&2
        exit 1
    fi

    if [[ "$befintlig_rubrik" != "$csv_rubrik" ]]; then
        echo "Fel: '$csv' har ett annat CSV-format. Spara undan filen och kör igen." >&2
        exit 1
    fi
fi

antal=0

# rapportera: skriver ut ett fynd och sparar det i CSV-filen.
# Lösenordet maskeras om inte --visa-losenord används.
rapportera() {
    local protokoll="$1" server="$2" anvandare="$3" losenord="$4" utskrift csvvarde
    if [[ "$visa_losenord" == "ja" ]]; then
        utskrift="$losenord"
        csvvarde="$losenord"
    else
        utskrift="$MASK (${#losenord} tecken)"
        csvvarde="$MASK"
    fi
    echo "[!] $protokoll  server=$server  anvandare=$anvandare  losenord=$utskrift  fil=$pcap"
    echo "$protokoll,$server,$anvandare,$csvvarde,$pcap" >> "$csv"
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
