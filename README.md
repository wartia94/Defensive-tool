# Defensive-tool

Toolkit da riga di comando per il **blue team**: triage live degli host, analisi forense e
automazione dei principali strumenti difensivi open source, con **catena di custodia**,
**citazioni verificabili** delle prove e **report HTML/JSON** per ogni caso.

Funziona su **Linux, Windows e macOS** (Python 3.10+).

> I rilevamenti sono indicatori da verificare, non verdetti. Usare il tool solo su sistemi
> che si e' autorizzati ad analizzare.

## Cosa fa

| Comando | Cosa fa | Dipendenze |
|---|---|---|
| `dtool triage` | Sistema, utenti, processi, connessioni di rete e persistenze, con euristiche (PowerShell codificato, macro Office che lanciano shell, eseguibili cancellati o in cartelle temporanee, reverse shell) | integrato |
| `dtool persistence` | Cron, systemd, profili shell, chiavi SSH, `ld.so.preload` (Linux); LaunchAgents/Daemons (macOS); chiavi Run, Winlogon, Esecuzione automatica, attivita' pianificate, servizi (Windows) | integrato |
| `dtool logs` | Log di autenticazione: brute force SSH, **accesso riuscito dopo brute force**, login root, sudo sospetti, nuovi utenti, aggiunte a gruppi privilegiati (anche file `.gz`) | integrato |
| `dtool ioc` | Estrae IP, domini, URL, email e hash da qualsiasi testo (anche "defanged"), li confronta con le tue liste e li arricchisce con VirusTotal e AbuseIPDB | integrato |
| `dtool hash` / `dtool verify` | Hash MD5/SHA1/SHA256 con manifest verificabile; `verify --case` ricontrolla custodia **e citazioni** | integrato |
| `dtool yara` | Scansione YARA di file e cartelle; severita' letta dal campo `meta.severity` delle regole | `yara-python` o `yara` |
| `dtool evtx` | Log Windows EVTX: **parser nativo** con oltre 30 regole (brute force e spraying, accessi RDP da IP pubblici, log cancellati, servizi e task nuovi, gruppi privilegiati, Kerberoasting, PowerShell, Sysmon, Defender) oppure regole Sigma con Hayabusa/Chainsaw | integrato (nativo) / Hayabusa, Chainsaw |
| `dtool graph` | **Grafo del caso**: unisce IP, utenti, file, hash e domini citati da moduli diversi, segnala le entita' che compaiono in piu' fonti e scrive `graph.html` (autonomo) | integrato |
| `dtool memory` | Analisi di dump di memoria con un set di plugin di triage, segnala `malfind` | Volatility 3 |
| `dtool timeline` | Super-timeline (Plaso) o bodyfile del file system (Sleuth Kit) | Plaso / The Sleuth Kit |
| `dtool osquery` | Pacchetto di query di triage (porte in ascolto, processi senza binario, ...) | osquery |
| `dtool playbook` | Sequenze di analisi con un **controllo dopo ogni fase**; 5 playbook integrati | integrato |
| `dtool redact` | Cerca segreti e frasi riservate nei report; `--write` crea copie redatte da condividere | integrato |
| `dtool report` | Report HTML autonomo + JSON con rilevamenti, integrita' della custodia e citazioni | integrato |
| `dtool tools` | Mostra quali tool esterni sono installati | integrato |

## Installazione

```bash
git clone https://github.com/wartia94/Defensive-tool.git
cd Defensive-tool
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[yara]"           # oppure: pip install -e .  (senza YARA)
dtool tools
```

I tool esterni vanno installati a parte e messi nel `PATH`:
[Hayabusa](https://github.com/Yamato-Security/hayabusa),
[Chainsaw](https://github.com/WithSecureLabs/chainsaw),
[Volatility 3](https://github.com/volatilityfoundation/volatility3) (`pip install volatility3`),
[Plaso](https://github.com/log2timeline/plaso),
[osquery](https://osquery.io),
[The Sleuth Kit](https://sleuthkit.org).

## Esempi

```bash
# Triage completo dell'host con report finale (eseguire come root/amministratore)
sudo dtool triage --case cases/IR-2026-001 --analyst "Mario Rossi" --hash-exe --report

# Brute force e abusi di sudo nei log di autenticazione
dtool logs /var/log/auth.log* --case cases/IR-2026-001

# IOC da un alert o da un'email, confrontati con un feed e arricchiti
export VT_API_KEY=...  ABUSEIPDB_API_KEY=...
dtool ioc alert.eml --list rules/ioc/example_iocs.txt --enrich --case cases/IR-2026-001

# YARA su una cartella sospetta
dtool yara /home/utente/Downloads --rules rules/yara --case cases/IR-2026-001

# Log di Windows: parser nativo (default, nessuna installazione), poi Hayabusa o Chainsaw come seconda opinione
dtool evtx C:\Windows\System32\winevt\Logs --case cases\IR-2026-001
dtool evtx ./evtx --engine hayabusa --case cases/IR-2026-001
dtool evtx ./evtx --engine chainsaw --sigma ./sigma/rules --mapping ./chainsaw/mappings/sigma-event-logs-all.yml

# Regole Sigma con il motore integrato (nessun programma esterno; per i file .yml serve: pip install "defensive-tool[sigma]")
dtool evtx ./evtx --engine sigma --sigma rules/sigma --min-level medium --case cases/IR-2026-001

# Correlazione fra i risultati di moduli diversi, con pagina interattiva
dtool graph --case cases/IR-2026-001

# Dump di memoria
dtool memory memdump.raw --os windows --case cases/IR-2026-001

# Tutto in un colpo, con un controllo dopo ogni fase
dtool playbook run linux-ir --case cases/IR-2026-001

# Report, controllo d'integrita' e preparazione alla condivisione
dtool report --case cases/IR-2026-001
dtool verify --case cases/IR-2026-001
dtool redact --case cases/IR-2026-001 --keep-out clienti.txt --write
```

## Log Windows senza strumenti esterni

`core/evtx.py` legge i file `.evtx` con la sola libreria standard (intestazione, chunk, record,
XML binario con template e tipi di valore) e tollera file danneggiati: i record illeggibili
vengono contati e segnalati, non bloccano l'analisi. `modules/winevents.py` applica regole scritte
a mano sugli ID evento piu' utili in un incidente; ogni rilevamento riporta la tecnica MITRE
ATT&CK e cita il primo record che lo motiva.

Validazione: il parser e' stato confrontato record per record con `python-evtx` su 6 file reali
(circa 6.000 record: ID evento, canale, computer, provider e campi dati coincidono). Quel confronto
gira come test solo se si indica una cartella di campioni
(`DTOOL_EVTX_SAMPLES=/percorso pytest tests/test_evtx.py`, serve `pip install python-evtx`); in CI
girano test con file EVTX sintetici costruiti dai test. Le regole coprono i casi frequenti e non
sostituiscono un motore Sigma completo: per un'indagine importante conviene incrociare con
`--engine sigma` (regole della comunita') o `--engine hayabusa`.

## Motore Sigma integrato

`core/sigma.py` valuta regole [Sigma](https://github.com/SigmaHQ/sigma) direttamente sugli eventi
letti dal parser nativo, senza Hayabusa o Chainsaw. Le regole possono essere YAML (serve l'extra
opzionale `sigma`, cioe' PyYAML) o JSON, in un file o in una cartella:
`dtool evtx ./evtx --engine sigma --sigma ./sigma/rules --min-level medium`.
Il resto dello strumento non dipende da PyYAML.

Supportato: selezioni e `condition` con `and`/`or`/`not`, parentesi, `1 of`/`all of` su `them` o su
un prefisso; modificatori `contains`, `startswith`, `endswith`, `all`, `re` (con `i`, `m`, `s`),
`cidr`, `windash`, `base64`, `base64offset`, `utf16le`/`wide`, `lt`/`lte`/`gt`/`gte`, `exists`;
caratteri jolly `*` e `?` con le stesse regole di escape di pySigma; mappa fra `logsource` e
canale/ID evento (per esempio `process_creation` = Security 4688 e Sysmon 1).

Non supportato, e dichiarato: le regole con aggregazioni o `timeframe`, le regole di correlazione,
`fieldref`, i modificatori sconosciuti, le regole non Windows e le categorie senza mappatura
vengono **saltate con il motivo** (compare in un rilevamento informativo, non in silenzio).

Validazione: su un checkout di SigmaHQ 2.413 regole Windows su 2.426 si caricano e 445 su 445
esempi verificabili (eventi di prova inclusi nelle regole) vengono riconosciuti; la prova gira con
`DTOOL_SIGMA_REPO=/percorso/sigma pytest tests/test_sigma.py`. In CI girano test con regole e log sintetici.

### Falsi positivi misurati su log puliti

Lo script `scripts/measure_false_positives.py` esegue le regole sui log di
[NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (installazione di software
e uso normale di Windows 10, Windows 11 e Windows Server 2022: 6 raccolte, 2.110 file, circa 8 GB). Ogni
rilevamento su quei log e' un falso positivo o un'attivita' legittima di installazione.

- **Sigma** (2.249 regole Windows di livello medium o superiore): scattano da 3 a 33 regole per raccolta (da
  meno dell'1% a circa l'1,5%), quasi tutte di livello medium. Esempi: un installer in `Temp` che apre Sysmon,
  cancellazione della chiave RunMRU, EVTX creati in cartelle insolite, TeamViewer, modifiche alla configurazione di
  Sysmon. Sono per lo piu' attivita' vere dell'installazione, non errori del motore: con `--min-level high`
  il rumore scende. La misura ha trovato due difetti del motore, corretti: i valori `base64` venivano confrontati
  senza distinguere maiuscole e minuscole (falsi positivi su righe di comando normali) e le forme
  `base64offset` per pattern di lunghezza non multipla di 3 includevano caratteri instabili (mancati
  rilevamenti, che la regressione da 445 esempi non vedeva).
- **Regole native**: le prime misure erano rumorose (fino a migliaia di rilevamenti `LSASS` per raccolta).
  Le regole ora riconoscono per percorso completo i comportamenti normali (`csrss.exe` che crea thread,
  `wininit.exe`/Defender/Sysmon che leggono LSASS, installer da `Temp`, servizi di driver e `svchost -k`) e
  abbassano a `low` ("informazione, non allarme") quelli che vengono da `Program Files` o `System32`; lo stesso
  nome da una cartella utente resta un allarme. Taratura su 5 raccolte; sulla sesta (`win11-client`),
  tenuta da parte per la verifica (ne conoscevo solo i totali, non gli eventi), gli eventi di gravita' media o superiore sono passati da 210 a 32 (-85%).
  Cio' che resta e' quasi tutto "nuovo servizio installato" da programmi reali (Dropbox, Zoom, TeamViewer,
  Chrome) e attivita' pianificate create dagli installer: eventi veri, ma attesi quando si installa software.

Limiti: la baseline e' un laboratorio con poche macchine, non un'azienda; un sistema reale produrra' altro
rumore. Abbassare a `low` gli accessi a LSASS da `Program Files`/`System32` riduce la sensibilita' verso uno
strumento di dump messo in quelle cartelle (resta critico se la `CallTrace` contiene `dbghelp`/`dbgcore`, o se
parte da una cartella diversa). Il tasso di *mancati* rilevamenti sugli attacchi non e' stato misurato su
raccolte di attacchi (solo test sintetici, l'esempio reale di WannaCry e i 445 esempi Sigma).

## Grafo del caso

`dtool graph` estrae le entita' dai rilevamenti (campi strutturati dell'evidenza e testo: IP, utenti,
host, percorsi, hash, domini, URL, email) e le collega quando compaiono insieme; i dati grezzi degli
artefatti aggiungono legami fra entita' gia' note (per esempio utente e IP di un login). Un'entita'
citata da **due o piu' moduli** con gravita' almeno media diventa un rilevamento `correlate`
(la gravita' sale di un livello se due fonti indipendenti sono almeno "medium"). Le correlazioni
ereditano una citazione verificabile. Ogni nuova esecuzione sostituisce le correlazioni precedenti.
Due motori sull'*stesso* log (per esempio nativo e Sigma) contano come una sola fonte.

**Alberi dei processi.** Dal triage live (pid/ppid) e dagli eventi di creazione processo
(Security 4688, Sysmon 1) il grafo ricostruisce le frecce padre -> figlio dei processi coinvolti in un
rilevamento, con fino a 6 antenati (`conhost.exe` e' ignorato); le connessioni del triage collegano
un processo agli IP gia' noti.

**Sequenze temporali.** Se sullo stesso host, IP, utente, hash, dominio o file compaiono rilevamenti
di almeno medio livello in **tre o piu' fasi ATT&CK in ordine** entro 24 ore, nasce un rilevamento
"Sequenza sospetta" (critico se include accesso alle credenziali o impatto, o ha 4+ passaggi). La fase
deriva dalle tecniche MITRE del rilevamento o, in mancanza, dal modulo; la pagina mostra anche la
cronologia. Limite: servono rilevamenti con un orario completo: i log di autenticazione Linux non
riportano l'anno, quindi non entrano nelle sequenze. L'ordine delle fasi e' un'euristica, non la
prova di un unico attacco.

`reports/graph.html` e' una pagina sola, senza librerie ne' rete: filtri per tipo e gravita',
ricerca, trascinamento, pannello con i rilevamenti collegati. I dati dei log sono controllati
dall'attaccante, quindi la pagina inserisce ogni testo con `textContent`, neutralizza il JSON
incorporato e dichiara una Content-Security-Policy restrittiva.

## Playbook: automazione con controlli

Un playbook e' un file JSON che elenca le fasi di un'analisi. Ogni fase esegue un passo (gli
stessi dei comandi sopra), **termina con un verdetto scritto su disco** e, se fallisce, ferma la
corsa: un errore non viene amplificato dalle fasi successive.

```bash
dtool playbook list                                   # playbook integrati e loro variabili
dtool playbook validate memory-forensics --var image=mem.raw
dtool playbook run memory-forensics --case cases/IR-7 --var image=mem.raw --var os=linux
```

| Integrato | Cosa fa |
|---|---|
| `quick-triage` | triage, persistenze, grafo e report su qualsiasi sistema |
| `linux-ir` | triage, persistenze, log di autenticazione, osquery, grafo e report |
| `windows-ir` | triage, persistenze, EVTX (nativo; `--var evtx_engine=hayabusa` per Hayabusa), grafo e report |
| `memory-forensics` | Volatility 3 su un dump, grafo e report (`--var image=...`) |
| `ioc-sweep` | IOC da un file confrontati con una lista, grafo e report (`--var source=... --var ioc_list=...`) |

Formato di un playbook proprio (`dtool playbook run mio.json --case ...`):

```json
{
  "name": "sospetto-webserver",
  "description": "Log e IOC di un web server compromesso",
  "vars": {"logdir": "/var/log", "feed": null},
  "steps": [
    {"id": "01_logs", "module": "logs", "params": {"files": ["${logdir}/auth.log"], "threshold": 5},
     "check": {"fail_on_severity": "critical"}, "on_fail": "stop"},
    {"id": "02_ioc", "module": "ioc", "params": {"files": ["${logdir}/access.log"], "ioc_list": "${feed}"},
     "optional": true, "on_fail": "continue"},
    {"id": "03_report", "module": "report"}
  ]
}
```

- `vars`: variabili usate come `${nome}`; `null` = obbligatoria (`--var nome=valore`).
- `module`: `triage`, `persistence`, `osquery`, `logs`, `ioc`, `hash`, `yara`, `evtx`, `memory`,
  `timeline`, `report`. I `params` sono quelli dei comandi corrispondenti.
- `check.fail_on_severity`: la fase fallisce se produce un rilevamento di quella severita' o superiore
  (utile per fermarsi e far intervenire una persona prima di una fase costosa).
- `optional: true`: se manca un tool o un file la fase risulta `skipped` e non `fail`. Un errore
  imprevisto resta sempre un fallimento.
- `on_fail`: `stop` (default) o `continue`.

Il playbook viene **validato per intero prima di eseguire qualsiasi cosa**: refusi nei parametri,
moduli inesistenti, id duplicati e variabili mancanti vengono riportati tutti insieme.
Il verdetto di ogni fase sta in `playbook/<nome>/<fase>/check.md`; la prima riga e' `pass`,
`fail: <motivo>`, `skipped: <motivo>` o `pending` (non ancora eseguita). Codice di uscita 3 se una
fase fallisce.

## Struttura di un caso

```
cases/IR-2026-001/
├── AGENTS.md        entry file generato: stato letto dal disco, rilevamenti principali, dove cercare
├── case.json        metadati: id, nome, analista, host, data di apertura
├── custody.jsonl    registro append-only di ogni azione con SHA-256 dei file
├── artifacts/       risultato JSON di ogni modulo (dati + rilevamenti) e _index.md generato
├── external/        output grezzi dei tool esterni (CSV Hayabusa, JSON Volatility, ...) e _index.md
├── playbook/        copia del playbook eseguito e check.md di ogni fase
├── reports/         report.html, report.json, graph.html e graph.json
└── redacted/        copie dei report con i segreti oscurati (dtool redact --write)
```

Il caso si legge **a freddo**: `AGENTS.md` dice a una persona (o a un assistente che apre la
cartella) a che punto e' l'analisi, quali rilevamenti sono gravi e cosa non toccare. Si riscrive
a ogni esecuzione e, come gli `_index.md`, non e' una prova: non entra nella catena di custodia.

## Prove verificabili

Due controlli complementari, entrambi in `dtool verify --case` e nel report:

1. **Catena di custodia**: ogni artefatto, output esterno, report e file di input analizzato
   (log, sorgenti IOC) e' registrato con il suo SHA-256. Se un file cambia o sparisce, `verify` lo dice.
2. **Citazioni**: i rilevamenti basati su un file (log di autenticazione, persistenze, IOC) citano
   la riga sorgente in `evidence.cite`. `verify` rilegge il file e controlla che la riga ci sia
   davvero (spazi normalizzati; gli IOC "defanged" tornano alla forma normale). Per gli EVTX la
   citazione e' file + numero di record + ID evento e `verify` rilegge il file con il parser nativo.
   Una sorgente non piu' disponibile risulta "non verificabile", non "falsa".

Codice di uscita 2 se qualcosa non corrisponde.

## Condividere un report: `dtool redact`

Il triage raccoglie righe di comando, URL e log che possono contenere password, token e chiavi,
e un report con quelle evidenze finisce spesso in un ticket o in una mail.

```bash
dtool redact --case cases/IR-7                          # solo controllo: tipo, file e riga, mai il valore
dtool redact --case cases/IR-7 --keep-out clienti.txt   # + frasi riservate (una per riga, # per i commenti)
dtool redact --case cases/IR-7 --write                  # copie redatte in redacted/, poi nuova scansione
dtool redact --case cases/IR-7 --all                    # controlla anche artifacts/, external/ e playbook/
```

Riconosce chiavi private, chiavi AWS, token GitHub e Slack, header `Authorization`, credenziali in URL,
`mysql -pPASSWORD`, `sshpass -p`, coppie `password=`/`token=`/`api_key=` (anche dentro JSON e HTML) e
le frasi della lista keep-out (parola intera, senza distinzione fra maiuscole e minuscole).
**Non e' una garanzia**: uno schema non riconosciuto passa, quindi rileggere sempre le copie prima di inviarle.
`custody.jsonl` e `case.json` non vengono copiati (contengono percorsi, nome host e analista).

## Principi

- **Sola lettura** sui sistemi analizzati: nessun comando modifica l'host.
- **Nessuna shell**: i tool esterni sono eseguiti con argomenti espliciti e timeout.
- **Rilevamenti spiegabili**: ogni regola dice perche' ha scattato e porta con se' le evidenze.
- **Ogni fase finisce con un controllo**, scritto su disco e leggibile da una persona.
- **Dati sensibili fuori dal repository**: la cartella `cases/` e i dump sono in `.gitignore`.

Il metodo di lavoro (fasi con controlli, caso leggibile a freddo, citazioni verificate, lista di
frasi da non lasciare uscire) e' ispirato al pacchetto `icm-architect` (MIT). Il codice e' scritto
da zero per questo progetto.

## Sviluppo

```bash
pip install -e ".[dev]"
pytest
```

I test girano in CI su Linux, Windows e macOS. I wrapper dei tool esterni sono testati con
eseguibili finti che verificano gli argomenti e il parsing dell'output.

Struttura del codice:

```
defensive_tool/
├── cli.py                 comandi dtool
├── steps.py               i passi di analisi, condivisi da CLI e playbook
├── playbook.py            validazione ed esecuzione dei playbook
├── playbooks/             playbook integrati (JSON)
├── core/                  caso, custodia, indici, citazioni, redazione, report, parser EVTX, motore Sigma, grafo
└── modules/               triage, persistence, logs, winevents, sigma_scan, ioc, hashing, yara_scan, integrations
rules/                     regole YARA, Sigma di esempio e lista IOC
tests/
```

Per aggiungere un passo: scrivere `run_<nome>(case, emit, **parametri)` in `steps.py`, registrarlo in
`STEPS` e, se serve, un sottocomando in `cli.py`: i parametri della firma diventano quelli
validati dei playbook. Per far citare una riga a un rilevamento: `evidence["cite"] = cite(file, riga)`.

## Prossimi passi possibili

- aggregazioni e regole di correlazione Sigma (oggi saltate), misura dei falsi positivi sulle regole
- raccolta artefatti offline (KAPE-like) da immagini montate
- integrazione MISP/OpenCTI e invio dei rilevamenti a un SIEM
- containment opzionale (isolamento di rete, kill di processi) con conferma esplicita
