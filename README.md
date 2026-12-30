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
       +--> (standard) -> läs telnet i båda riktningar
                              |
                              v
                       servern frågar "login:" / "Password:"?
                              |
                              v
                       klientens nästa rad = användare / lösenord
                       (inga prompter i filen -> gissa rad 1 och 2)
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
    ./Klartextjagaren.sh test/telnet-prompter.pcap
    ./Klartextjagaren.sh --session test/riktig-telnet.pcap

För att köra en hel mapp:

    cd ~/kod/pcap-telnet-reader
    for f in test/*.pcap; do ./Klartextjagaren.sh "$f" | grep '^\[!'; done
## Flaggor
    -h, --help       Visa hjälptext
    -v, --version    Visa version
    -s, --session    Skriv ut hela telnet-sessionen (båda riktningar),
                     likt Follow TCP Stream i Wireshark
    -i, --info       Förklara varför telnet är osäkert
    --visa-losenord  Visa lösenord i klartext (maskeras annars)
    (ingen flagga)   Leta efter klartextinloggningar och spara till CSV

Exit-koder: 0 = ok, 1 = filproblem, 2 = användningsfel, 3 = tshark saknas.

## Maskering av lösenord
Lösenord maskeras som standard, både i terminalen och i `resultat.csv`.
I terminalen visas `********` följt av lösenordets längd, och i CSV-filen
sparas bara `********`. Formatet på CSV-filen är oförändrat.

    ./Klartextjagaren.sh test/telnet-prompter.pcap
    [!] telnet  server=10.0.0.23  anvandare=elsa  losenord=******** (6 tecken)  fil=...

Även `--session` maskerar lösenord: efter en lösenordsprompt skrivs en
maskerad rad i stället för det klienten skickade, fram till Enter. Saknas
prompter i filen maskas den andra raden, samma antagande som reservregeln.

Behöver du se det faktiska värdet (t.ex. för att verifiera ett fynd) kan du
använda `--visa-losenord`. Då varnar skriptet i terminalen, eftersom lösenordet
då hamnar i klartext både i utskriften och i CSV-filen.

    ./Klartextjagaren.sh --visa-losenord test/telnet-prompter.pcap

## Kända begränsningar
- Hanterar bara telnet (inte FTP/HTTP/SNMP).
- Maskeringen i `--session` bygger på att servern frågar efter lösenord med
  `password:` eller `passwort:`. Saknas prompten maskas i stället den andra
  raden, vilket kan dölja fel rad om filen saknar inloggning.
- Inloggningen hittas via serverns prompter (login:, username:,
  password:, passwort:). Ovanliga prompter som inte finns i listan
  kan missas.
- Varje försök rapporteras, även misslyckade. Skriptet kan inte se om
  inloggningen lyckades.
- Om filen saknar servertrafik gissar skriptet att rad 1 = användare
  och rad 2 = lösenord, och märker fyndet "telnet(gissning)".

  === Klartextjägaren: klistra in längst ner i README.md ===
## Skärmdumpar
Körning mot en mapp med testfiler:
![Körning av Klartextjägaren](Dump1.png)
Fynden i resultat.csv:
![Fynd i resultat.csv](Dump2.png)
