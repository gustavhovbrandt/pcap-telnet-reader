# VISION.md

## Problemområde
Äldre protokoll som telnet, FTP och HTTP skickar användarnamn och lösenord i klartext. Om
trafiken fångas upp går inloggningarna att läsa direkt, och många nätverk använder fortfarande
sådana protokoll utan att det uppmärksammas.

## Mål och syfte
Målet med Klartextjägaren är att på ett enkelt sätt visa om det finns klartextinloggningar i
en nätverksfångst (pcap), utan att det kräver djup vana vid Wireshark. Verktyget riktar sig
till nätverks- och säkerhetstekniker samt till studenter inom området.

## Nuläge
I nuvarande version läses telnet-inloggningar ur en pcap-fil, och resultatet skrivs ut i
terminalen och sparas i en CSV-fil.

## Framtida utveckling
Projektet är tänkt att växa med stöd för fler protokoll, i första hand FTP, HTTP och SNMP.
Därutöver finns planer på maskering av lösenord i all utskrift, fler flaggor som --version och
--help, samt möjlighet att spara resultatet i andra format, exempelvis JSON eller en enkel
rapport.
