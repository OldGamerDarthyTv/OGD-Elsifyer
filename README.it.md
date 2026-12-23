# #OGD Elsifyer — SafeEngine

[English](README.md) · **Italiano**

Uno strumento ESL prudente per **Fallout 4 Anniversary Edition**. Controlla tutti i plugin installati, rende light (ESL) solo quelli adatti e può annullare un'intera operazione in un colpo solo.

> **Alpha 0.2.1.** Il motore ha test automatici, ma nessun controllo statico può garantire come si comporta una mod nel gioco. Prova prima il risultato con un salvataggio di prova.

## A cosa serve

Fallout 4 carica al massimo **254 plugin normali**. I plugin light non occupano quei posti: hanno uno spazio separato che ne contiene fino a 4096. Convertire i plugin adatti libera quindi posto per altre mod. Convertire quelli sbagliati può causare volti scuri, preset di LooksMenu che non si caricano od oggetti mancanti.

Nel dubbio, Elsifyer lascia il plugin com'è.

## Cosa fa

| Funzione | Descrizione | Scrive in `Data` |
|---|---|---|
| **Audit** | Legge tutti i plugin e crea un report CSV e JSON con il motivo di ogni risultato | No |
| **OGD Elsify** | Audit, backup, R88 Fixer ed ESL per i plugin sicuri, tutto insieme | Sì, con backup |
| **R88 Fixer** | Toglie il flag ESL messo da R88 ESLify | Sì, con backup |
| **Rendi ESL** | Converte un candidato sicuro, come copia o installandolo | Solo se scegli di installare |
| **Backup / Ripristino** | Salva i plugin, ne ripristina uno o annulla un'intera operazione | Solo il ripristino |

## Requisiti

- Windows e Fallout 4 Anniversary Edition
- [Python](https://www.python.org/downloads/) 3.10 o successivo; nessun pacchetto aggiuntivo

## Per iniziare

1. Scarica lo ZIP dalla pagina Releases ed estrailo in una nuova cartella **dentro quella di Fallout 4**, accanto a `Data`:

   ```text
   Fallout 4\
   ├─ Data\
   └─ OGD_Elsifyer\
      ├─ OGD_Elsifyer.cmd
      └─ ogd_elsifyer.py
   ```

2. Chiudi Fallout 4, FO4Edit e il Creation Kit. Se usi Vortex, non fare Deploy mentre il programma lavora.
3. Apri `OGD_Elsifyer.cmd` e scegli la lingua.
4. Comincia da **[3] Audit completo**: non modifica nulla.
5. Quando sei pronto, usa **[1] OGD ELSIFY**.
6. Prova il gioco con un salvataggio separato. Se qualcosa non va, usa **[8] Ripristino** e poi **[1]**.

Se il programma si trova altrove, cerca il gioco nel registro di Windows. Puoi anche indicare tu il percorso:

```powershell
.\OGD_Elsifyer.cmd "D:\Giochi\Fallout 4\Data"
```

## Quali plugin converte

Un plugin è un candidato sicuro solo se rispetta **tutte** queste condizioni:

- è un `.esp` che modifica solo oggetti esistenti e non aggiunge record nuovi;
- contiene solo questi tipi di record: `GMST`, `GLOB`, `LVLI`, `LVLN`, `LVSP`, `FLST`, `COBJ`, `MISC`, `AMMO`, `INGR`, `ALCH`, `BOOK`, `AVIF`;
- tutti i suoi master sono installati e nessun altro plugin installato dipende da lui;
- non ha archivi BA2, file INI o dati FaceGen propri, e nessun file JSON di LooksMenu lo nomina;
- non è localizzato.

La conversione cambia solo il flag ESL (`0x200`) nell'intestazione del file. I FormID non vengono mai compattati e i plugin non vengono mai rinominati.

### Risultati dell'audit

| Stato | Significato |
|---|---|
| `CANDIDATE_OVERRIDE_ONLY` | Candidato sicuro: si può rendere ESL |
| `BLOCK` | Lasciato com'è; il report spiega il motivo |
| `ALREADY_LIGHT` | Già light |
| `LIGHT_REVIEW` | Già light, con anomalie da controllare a mano; non è per forza rotto |
| `R88_RISK` | Flag ESL messo da R88 su un plugin con fattori di rischio |

## Come protegge i tuoi file

- **Prima il backup.** Ogni file viene copiato e verificato con SHA-256 prima di essere modificato.
- **Controllo dei programmi.** Non scrive se Fallout 4, xEdit o il Creation Kit sono aperti.
- **Annullamento sicuro.** Se una mod è stata aggiornata o disinstallata dopo l'operazione, viene saltata e segnalata: così una versione vecchia non sostituisce quella nuova.
- **Limite dei 254.** Togliere un flag ESL occupa un posto normale. R88 Fixer conta i plugin attivi e si ferma quando i posti finiscono, partendo dai plugin a rischio.
- **Vortex.** I plugin collegati da Vortex vengono scritti sul posto, quindi la sua copia resta uguale a quella in `Data`.

> **Prima di usare R88 Fixer con un salvataggio già iniziato:** se un plugin aggiunge oggetti nuovi, togliere il flag ESL ne cambia gli ID. Quegli oggetti possono sparire dai salvataggi esistenti. Il programma elenca i plugin interessati.

## Riga di comando

```powershell
python .\ogd_elsifyer.py audit
python .\ogd_elsifyer.py elsify --confirm
python .\ogd_elsifyer.py make-copy "Esempio.esp" --confirm
python .\ogd_elsifyer.py r88-unflag --all --risk-only --install --confirm
python .\ogd_elsifyer.py restore "Esempio.esp" --confirm
python .\ogd_elsifyer.py restore-batch ".\OGD_Elsify_<data>\ogd_elsify_report.json" --confirm
```

| Opzione | Effetto |
|---|---|
| `--data <percorso>` | Usa un'altra cartella `Data`; va prima del comando |
| `--install` | Sostituisce anche il file in `Data` (`make-copy`, `r88-unflag`) |
| `--ignore-limit` | Non si ferma a 254 plugin normali (`r88-unflag`) |
| `--force` | Annulla anche i plugin cambiati o rimossi dopo l'operazione (`restore-batch`) |

Codici di uscita: `0` completato, `1` fermato da un errore, `2` finito con errori o plugin saltati, oppure opzioni del comando sbagliate.

## File che crea

Resta tutto nella cartella del programma, fuori da `Data`:

- `OGD_Elsifyer_Backups\`: i backup. **Non cancellarla se vuoi poter annullare.**
- `OGD_Elsifyer_Registry.json`: elenco di tutte le operazioni.
- `Audit_*`, `OGD_Elsify_*`, `R88_Unflagged_*`, `Staged_*`: report e copie.

## Limiti

- Non avvia il gioco e non analizza script (PEX), DLL, mesh o il contenuto degli archivi BA2.
- Non ripara volti scuri o skin: toglie soltanto il flag ESL, che può essere una delle cause.
- R88 sovrascrive il suo log a ogni avvio, quindi si conosce solo l'ultima passata.
- Il conteggio dei plugin attivi si basa su `plugins.txt`. Se non viene trovato, conta tutti quelli installati.

## Test

```powershell
python .\test_engine.py
```

I test usano cartelle temporanee e non toccano mai il gioco.

## Segnalare un problema

Apri una issue indicando versione, messaggio esatto e cosa stavi facendo. È utile anche la riga corrispondente di `audit.csv`. Non allegare plugin di altri autori.

## Crediti e licenza

Creato da **OldGamerDarthy / #OGD PRODUCTIONS**, con sviluppo assistito da ChatGPT e Claude.

L'idea originale è di **R88 ESLify, di Ruddy88**. Elsifyer è un motore indipendente: non contiene codice o file di R88 e legge soltanto il log che R88 lascia in `Data`.

Distribuito con licenza [GPL-3.0](LICENSE). Fallout 4 è un marchio del rispettivo proprietario; questo progetto non è affiliato a Bethesda.
