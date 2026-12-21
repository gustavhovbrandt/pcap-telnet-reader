# AGENTS.md

Den här filen beskriver hur en AI-agent (till exempel Claude Code) förväntas arbeta i
projektet, så att ändringar följer samma struktur och riktlinjer oavsett vem eller vad som
gör dem.

## Om projektet
Klartextjägaren är ett Bash-skript som läser en pcap-fil och letar efter telnet-inloggningar
som skickats i klartext. Fynd skrivs ut i terminalen och sparas i en CSV-fil. Repot innehåller
själva skriptet (Klartextjagaren.sh), en mapp med egna testfiler (test/) samt en README som
beskriver användningen.

## Kodstandard
Koden skrivs i Bash och ska hålla sig ren från ShellCheck-varningar. Kommentarer skrivs på
svenska och indrag görs med fyra mellanslag.

## Begränsningar
Riktiga personuppgifter eller riktig nätverkstrafik får aldrig läggas i repot, utan endast
påhittad testdata, i enlighet med GDPR. Kod får inte pushas direkt till main, utan ska gå via
en separat branch och en pull request. Lösenord ska maskeras i utskriften där det är möjligt,
och inga hemligheter som API-nycklar eller tokens hör hemma i repot.

## Arbetsflöde
Nya ändringar utvecklas i branches med prefixen feat/, fix/, security/ eller docs/, beroende
på typ av ändring. Skriptet testas mot filerna i test/ innan en pull request skapas. Varje
pull request beskriver syftet med ändringen, om och hur AI har använts, samt vilka tester som
genomförts.
