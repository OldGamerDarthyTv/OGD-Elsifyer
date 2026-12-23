# #OGD Elsifyer — SafeEngine

**English** · [Italiano](README.it.md)

A cautious ESL tool for **Fallout 4 Anniversary Edition**. It checks every plugin you have installed, makes light (ESL) only the ones that are safe to convert, and can undo a whole run in one go.

> **Alpha 0.2.1.** The engine has automated tests, but no static check can guarantee how a mod behaves in game. Try the result with a test save first.

## Why

Fallout 4 loads at most **254 normal plugins**. Light plugins do not use those slots: they share a separate space that holds up to 4096. Converting suitable plugins frees slots for other mods. Converting the wrong ones can cause dark faces, LooksMenu presets that do not load, or missing objects.

Elsifyer prefers to leave a plugin alone rather than convert a doubtful one.

## What it does

| Function | Description | Writes in `Data` |
|---|---|---|
| **Audit** | Reads all plugins and writes a CSV and JSON report with the reason for each result | No |
| **OGD Elsify** | Audit, backup, R88 Fixer and ESL for safe plugins, in one run | Yes, with backups |
| **R88 Fixer** | Removes the ESL flag set by R88 ESLify | Yes, with backups |
| **Make ESL** | Converts one safe candidate, as a copy or installed | Only if you choose to install |
| **Backup / Restore** | Saves plugins, restores one, or undoes a whole run | Restore only |

## Requirements

- Windows and Fallout 4 Anniversary Edition
- [Python](https://www.python.org/downloads/) 3.10 or later; no extra packages

## Quick start

1. Download the ZIP from the Releases page and extract it into a new folder **inside the Fallout 4 folder**, next to `Data`:

   ```text
   Fallout 4\
   ├─ Data\
   └─ OGD_Elsifyer\
      ├─ OGD_Elsifyer.cmd
      └─ ogd_elsifyer.py
   ```

2. Close Fallout 4, FO4Edit and the Creation Kit. If you use Vortex, do not deploy while the tool is running.
3. Open `OGD_Elsifyer.cmd` and choose the language.
4. Start with **[3] Full audit**: it changes nothing.
5. When you are ready, use **[1] OGD ELSIFY**.
6. Test the game with a separate save. If something is wrong, use **[8] Restore**, then **[1]**.

If the tool is somewhere else, it looks for the game in the Windows registry. You can also give the path yourself:

```powershell
.\OGD_Elsifyer.cmd "D:\Games\Fallout 4\Data"
```

## Which plugins are converted

A plugin is a safe candidate only if **all** of these are true:

- it is an `.esp` that only edits existing objects and adds no new records;
- it contains only these record types: `GMST`, `GLOB`, `LVLI`, `LVLN`, `LVSP`, `FLST`, `COBJ`, `MISC`, `AMMO`, `INGR`, `ALCH`, `BOOK`, `AVIF`;
- all its masters are installed, and no other installed plugin depends on it;
- it has no BA2 archive, INI file or FaceGen data of its own, and no LooksMenu JSON file names it;
- it is not localized.

The conversion changes only the ESL flag (`0x200`) in the file header. FormIDs are never compacted and plugins are never renamed.

### Audit results

| Status | Meaning |
|---|---|
| `CANDIDATE_OVERRIDE_ONLY` | Safe candidate: it can be made ESL |
| `BLOCK` | Left alone; the report says why |
| `ALREADY_LIGHT` | Already light |
| `LIGHT_REVIEW` | Already light, with anomalies to check by hand; not necessarily broken |
| `R88_RISK` | ESL flag set by R88 on a plugin with risk factors |

## How your files are protected

- **Backup first.** Every file is copied and verified with SHA-256 before it is changed.
- **Programs checked.** It refuses to write while Fallout 4, xEdit or the Creation Kit is open.
- **Safe undo.** If a mod was updated or uninstalled after the run, undo skips it and tells you, so an old version does not replace a newer one.
- **254 limit.** Removing an ESL flag uses a normal slot. R88 Fixer counts your active plugins and stops when the slots run out, starting with the plugins at risk.
- **Vortex.** Plugins linked by Vortex are written in place, so its staging copy stays the same as the one in `Data`.

> **Before using R88 Fixer on an existing save:** if a plugin adds new objects, removing its ESL flag changes their IDs. Those objects can disappear from saves you already have. The tool lists the plugins involved.

## Command line

```powershell
python .\ogd_elsifyer.py --lang en audit
python .\ogd_elsifyer.py --lang en elsify --confirm
python .\ogd_elsifyer.py --lang en make-copy "Example.esp" --confirm
python .\ogd_elsifyer.py --lang en r88-unflag --all --risk-only --install --confirm
python .\ogd_elsifyer.py --lang en restore "Example.esp" --confirm
python .\ogd_elsifyer.py --lang en restore-batch ".\OGD_Elsify_<date>\ogd_elsify_report.json" --confirm
```

| Option | Effect |
|---|---|
| `--data <path>` | Use another `Data` folder; goes before the command |
| `--install` | Also replace the file in `Data` (`make-copy`, `r88-unflag`) |
| `--ignore-limit` | Do not stop at 254 normal plugins (`r88-unflag`) |
| `--force` | Also undo plugins changed or removed since the run (`restore-batch`) |

Exit codes: `0` done, `1` stopped by an error, `2` finished with errors or skipped plugins, or wrong command options.

## Files it creates

Everything stays in the tool folder, outside `Data`:

- `OGD_Elsifyer_Backups\`: backups. **Do not delete it if you want to be able to undo.**
- `OGD_Elsifyer_Registry.json`: list of every operation.
- `Audit_*`, `OGD_Elsify_*`, `R88_Unflagged_*`, `Staged_*`: reports and copies.

## Limitations

- It does not run the game, and does not analyze scripts (PEX), DLLs, meshes or the contents of BA2 archives.
- It does not repair dark faces or skins; it only removes the ESL flag that may be one of the causes.
- R88 overwrites its log at every run, so only its last run is known.
- The active plugin count comes from `plugins.txt`. If it cannot be found, every installed plugin is counted.

## Tests

```powershell
python .\test_engine.py
```

The tests use temporary folders and never touch the game.

## Report a problem

Open an issue with the version, the exact message and what you were doing. The relevant line of `audit.csv` helps. Please do not attach plugins made by other authors.

## Credits and license

Created by **OldGamerDarthy / #OGD PRODUCTIONS**, with development assistance from ChatGPT and Claude.

The original idea belongs to **R88 ESLify by Ruddy88**. Elsifyer is an independent engine: it contains none of R88's code or files and only reads the log R88 leaves in `Data`.

Released under the [GPL-3.0](LICENSE). Fallout 4 is a trademark of its respective owner; this project is not affiliated with Bethesda.
