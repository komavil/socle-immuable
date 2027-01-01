# Changelog

## socle 0.0.3

First public version.

- Read-only, signed system
- Updates with automatic return to the previous version
- Settings and data on their own disk
- Local console: network, state, restart, reset
- Console keyboard follows the language until one is chosen
- Repair from the installation ISO
- ISO, OVA and USB image for Intel and AMD machines
- English and French
- Closing system access, or reaching its time limit, ends open root sessions
- Erasing all data also removes leftovers from earlier versions
- A key file holding more than one key is rejected at build time
- Commands run over SSH without a terminal are logged
- Root password can be set again from the installation media, with the right keyboard layout
- SSH can be opened again after being closed
- The console screen comes back at once after switching terminals
- The installer writes nothing to an existing disk before you agree
- Signing key and publishing token are kept apart; unlisted files are never published
- The audit log records the verified administrator, or says what was not verified
