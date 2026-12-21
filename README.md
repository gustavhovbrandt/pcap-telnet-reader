# Klartextjägaren

Ett litet Bash-skript som läser en pcap-fil och letar efter telnet-inloggningar
som skickats i klartext. Fynden skrivs ut i terminalen och sparas i en vsv fil

⚠️ Pedagogiskt övningsskript (MVP). Kör alltid mot egen / syntetisk test data och alldrig mot publik data

## Miljökrav

- Linux (testat på Kali Linux)
- tshark (del av Wireshark): sudo apt install tshark

## Installation

    git clone https://github.com/gustavhovbrandt/pcap-telnet-reader.git
    cd pcap-telnet-reader
    chmod +x Klartextjagaren.sh

## Användning

    ./Klartextjagaren.sh <fil.pcap>

Exempel:

    ./Klartextjagaren.sh test/telnet-sample.pcap

Resultatet skrivs i terminalen och sparas i resultat.csv.

## Så fungerar det

1. tshark filtrerar fram telnet-trafik till port 23 (det klienten skriver).
2. Tecknen byggs ihop till rader (bryts vid Enter).
3. Rad 1 antas vara användarnamn, rad 2 lösenord.

## Kända begränsningar (MVP)

- Hanterar bara telnet (inte FTP/HTTP/SNMP).
- Ingen kontroll om filen saknas eller är tom.
- Lösenord visas/sparas i klartext.
- Antar rad 1 = användare, rad 2 = lösenord — stämmer inte alltid.
