# Klartextjägaren

## Syfte och mål
Klartextjägaren är ett Bash-skript som läser en pcap-fil och letar efter
telnet-inloggningar som skickats i klartext. Målet är att snabbt kunna
upptäcka om inloggningsuppgifter skickats oskyddat, utan djup vana vid
Wireshark. Fynd skrivs ut i terminalen och sparas i en CSV-fil.

Pedagogiskt övningsskript. Kör endast mot egen/syntetisk testdata, aldrig
mot riktig trafik eller riktiga personuppgifter (GDPR).

## Flödesschema

    pcap-fil
       |
       v
    Läs flaggor + validera indata (fil finns? tshark finns?)
       |
       +--> --help / --version / --info  -> skriv ut och avsluta
       |
       +--> --session -> följ hela TCP-strömmen (tshark follow,tcp) -> skriv ut
       |
       +--> (standard) -> filtrera telnet till port 23
                              |
                              v
                       bygg ihop tecken till rader
                              |
                              v
                       rad 1 = användare, rad 2 = lösenord
                              |
                              v
                       skriv ut + spara till resultat.csv

## Systemkrav, installation och användning
Systemkrav:
    - Linux (testat på Kali Linux)
    - tshark (del av Wireshark): sudo apt install tshark

Installation:
    git clone https://github.com/gustavhovbrandt/pcap-telnet-reader.git
    cd pcap-telnet-reader
    chmod +x Klartextjagaren.sh

Användning:
    ./Klartextjagaren.sh <fil.pcap>

Exempel:
    ./Klartextjagaren.sh test/telnet-sample.pcap
    ./Klartextjagaren.sh --session test/riktig-telnet.pcap

## Flaggor
    -h, --help       Visa hjälptext
    -v, --version    Visa version
    -s, --session    Skriv ut hela telnet-sessionen (båda riktningar),
                     likt Follow TCP Stream i Wireshark
    -i, --info       Förklara varför telnet är osäkert
    (ingen flagga)   Leta efter klartextinloggningar och spara till CSV

Exit-koder: 0 = ok, 1 = filproblem, 2 = användningsfel, 3 = tshark saknas.
)
## Kända begränsningar
- Hanterar bara telnet (inte FTP/HTTP/SNMP).
- Lösenord visas/sparas i klartext (maskering är en planerad förbättring).
- Antar att rad 1 = användare och rad 2 = lösenord, vilket inte alltid
  stämmer om inloggningen ligger längre in i sessionen. En robustare
  lösning är prompt-styrd detektering (planerad).
