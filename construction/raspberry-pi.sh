#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Fichiers de démarrage du Raspberry Pi 4 : micrologiciel UEFI pftf/RPi4 (BSD-2-Clause-Patent) et micrologiciels de Raspberry Pi (licence jointe).
#   raspberry-pi.sh telecharger RACINE FICHIER.zip     par le curl de l'image, dans RACINE
#   raspberry-pi.sh preparer FICHIER.zip SORTIE.tar    empreinte du paquet puis de chaque fichier, archive posée ensuite par « socle-disque »
# Nouvelle version : V et ZIP_SHA ci-dessous, et ses lignes ajoutées à raspberry-pi/empreintes.
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"
V=1.53
ZIP_SHA=ca9973e2a7a546b3df871cfb7382e656829114b6dfa424f40dc67cc90a217d88
case "${1:-}" in
  telecharger)
    chroot "$2" curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --max-time 300 -o /tmp/raspberry-pi.zip \
      "https://github.com/pftf/RPi4/releases/download/v$V/RPi4_UEFI_Firmware_v$V.zip"
    mv "$2/tmp/raspberry-pi.zip" "$3" ;;
  preparer)
    echo "$ZIP_SHA  $2" | sha256sum --quiet -c - || { echo "micrologiciel du Raspberry Pi : empreinte inattendue" >&2; exit 1; }
    T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
    python3 -I - "$2" "$T" "$ICI/raspberry-pi/empreintes" "$V" <<'PY'
import hashlib, os, sys, zipfile
zip_, sortie, liste, version = sys.argv[1:]
garder, ici = {}, False
for l in open(liste, encoding='utf-8'):
    if l.startswith('# '):
        ici = l.split()[1:3] == ['version', version]
    elif ici and not l.startswith('#') and l.strip():
        h, n = l.split()
        garder[n] = h
if not garder:
    sys.exit(f'{liste} : aucune ligne pour la version {version}')
with zipfile.ZipFile(zip_) as z:
    for n, h in garder.items():
        b = z.read(n)
        if hashlib.sha256(b).hexdigest() != h:
            sys.exit(f'{n} : empreinte différente de celle de {liste}')
        os.makedirs(os.path.dirname(f'{sortie}/{n}') or sortie, exist_ok=True)
        with open(f'{sortie}/{n}', 'wb') as f:
            f.write(b)
PY
    cp "$ICI/raspberry-pi/LICENCE.broadcom" "$T/LICENCE.broadcom"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --mtime="@${SOURCE_DATE_EPOCH:-0}" -C "$T" -cf "$3" . ;;
  *) echo "usage : $0 telecharger RACINE FICHIER.zip | preparer FICHIER.zip SORTIE.tar" >&2; exit 2 ;;
esac
