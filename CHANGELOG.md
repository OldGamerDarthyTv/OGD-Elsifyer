# Changelog

## 0.2.1 Alpha — 2026-12-23

First public release.

- **Safe undo:** mods updated or uninstalled after a run are skipped instead of being replaced by the old version. `--force` overrides this.
- **254 normal plugin limit:** R88 Fixer counts active plugins and stops when no slot is free, starting with the plugins at risk. `--ignore-limit` overrides this.
- Undo warns when it brings the load order over the limit.
- Warning when removing an ESL flag changes the IDs of objects used by existing saves.
- Normal, light and total plugin counts are shown.
- The `Data` folder is found automatically.
