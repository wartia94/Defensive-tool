# Defensive-tool

Toolkit da riga di comando per il **blue team**: triage live degli host, analisi forense e
automazione dei principali strumenti difensivi open source, con **catena di custodia** e
**report HTML/JSON** per ogni caso.

Funziona su **Linux, Windows e macOS** (Python 3.9+).

> I rilevamenti sono indicatori da verificare, non verdetti. Usare il tool solo su sistemi
> che si e' autorizzati ad analizzare.

## Cosa fa

| Comando | Cosa fa | Dipendenze |
|---|---|---|
| `dtool triage` | Sistema, utenti, processi, connessioni di rete e persistenze, con euristiche (PowerShell codificato, macro Office che lanciano shell, eseguibili cancellati o in cartelle temporanee, reverse shell) | integrato |
| `dtool persistence` | Cron, systemd, profili shell, chiavi SSH, `ld.so.preload` (Linux); LaunchAgents/Daemons (macOS); chiavi Run, Winlogon, Esecuzione automatica, attivita' pianificate, servizi (Windows) | integrato |
| `dtool logs` | Log di autenticazione: brute force SSH, **accesso riuscito dopo brute force**, login root, sudo sospetti, nuovi utenti, aggiunte a gruppi privilegiati (anche file `.gz`) | integrato |
| `dtool ioc` | Estrae IP, domini, URL, email e hash da qualsiasi testo (anche "defanged"), li confronta con le tue liste e li arricchisce con VirusTotal e AbuseIPDB | integrato |
| `dtool hash` / `dtool verify` | Hash MD5/SHA1/SHA256 di file e cartelle con manifest verificabile | integrato |
| `dtool yara` | Scansione YARA di file e cartelle; severita' letta dal campo `meta.severity` delle regole | `yara-python` o `yara` |
| `dtool evtx` | Hunting sui log Windows EVTX con regole Sigma | Hayabusa e/o Chainsaw |
| `dtool memory` | Analisi di dump di memoria con un set di plugin di triage, segnala `malfind` | Volatility 3 |
| `dtool timeline` | Super-timeline (Plaso) o bodyfile del file system (Sleuth Kit) | Plaso / The Sleuth Kit |
| `dtool osquery` | Pacchetto di query di triage (porte in ascolto, processi senza binario, ...) | osquery |
| `dtool report` | Report HTML autonomo + JSON con tutti i rilevamenti e il controllo d'integrita' | integrato |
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

# Log di Windows con Hayabusa, oppure Chainsaw con regole Sigma
dtool evtx C:\Windows\System32\winevt\Logs --case cases\IR-2026-001
dtool evtx ./evtx --engine chainsaw --sigma ./sigma/rules --mapping ./chainsaw/mappings/sigma-event-logs-all.yml

# Dump di memoria
dtool memory memdump.raw --os windows --case cases/IR-2026-001

# Report e controllo d'integrita'
dtool report --case cases/IR-2026-001
dtool verify --case cases/IR-2026-001
```

## Struttura di un caso

```
cases/IR-2026-001/
├── case.json        metadati: id, nome, analista, host, data di apertura
├── custody.jsonl    registro append-only di ogni azione con SHA-256 dei file
├── artifacts/       risultato JSON di ogni modulo (dati + rilevamenti)
├── external/        output grezzi dei tool esterni (CSV Hayabusa, JSON Volatility, ...)
└── reports/         report.html e report.json
```

Ogni artefatto, output esterno e prova acquisita viene registrato con il suo hash.
`dtool verify --case` ricalcola gli hash e segnala file modificati o mancanti;
lo stesso controllo compare nel report.

## Principi

- **Sola lettura** sui sistemi analizzati: nessun comando modifica l'host.
- **Nessuna shell**: i tool esterni sono eseguiti con argomenti espliciti e timeout.
- **Rilevamenti spiegabili**: ogni regola dice perche' ha scattato e porta con se' le evidenze.
- **Dati sensibili fuori dal repository**: la cartella `cases/` e i dump sono in `.gitignore`.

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
├── core/                  caso, catena di custodia, esecuzione tool, report, modello dei rilevamenti
└── modules/               triage, persistence, logs, ioc, hashing, yara_scan, integrations
rules/                     regole YARA e lista IOC di esempio
tests/
```

Per aggiungere un modulo: scrivere una funzione che restituisce `(dati, [Finding, ...])`,
salvarla con `case.save_artifact(...)` e collegarla a un sottocomando in `cli.py`.

## Prossimi passi possibili

- parser EVTX nativo per lavorare senza Hayabusa/Chainsaw
- raccolta artefatti offline (KAPE-like) da immagini montate
- integrazione MISP/OpenCTI e invio dei rilevamenti a un SIEM
- containment opzionale (isolamento di rete, kill di processi) con conferma esplicita
