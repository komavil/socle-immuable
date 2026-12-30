#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Noms des fichiers de mise à jour dans une source (release GitHub, miroir https, fichiers envoyés). Les deux architectures y sont ensemble,
# sous un seul numéro de version : les fichiers d'arm64 portent « arm64_ » devant, ceux d'amd64 gardent leur nom. Une machine arm64 ne lit
# que les noms préfixés et une machine amd64 que les autres (« publie » de bin/socle_couches.py) ; l'architecture est ensuite contrôlée dans
# les fichiers signés. Les livrables qui disent déjà leur architecture (<app>-<v>-arm64.iso…) ne changent pas.
#   noms-publies.sh amd64|arm64 DOSSIER      renomme sur place, juste avant la publication ; relancé : sans effet
# Vérification à la main d'un socle arm64 : gpgv --keyring socle.gpg arm64_SHA256SUMS.gpg arm64_SHA256SUMS, puis les empreintes de la liste,
# qui donne les noms sans préfixe.
set -euo pipefail
ARCH="${1:-}" D="${2:-}"
case "$ARCH" in amd64|arm64) ;; *) echo "usage : $0 amd64|arm64 DOSSIER" >&2; exit 2 ;; esac
[ -d "$D" ] || { echo "$D : dossier attendu" >&2; exit 2; }
[ "$ARCH" = arm64 ] || exit 0
for f in "$D"/*; do
  n="${f##*/}"
  case "$n" in arm64_*|*-arm64.*) continue ;; esac
  [ -f "$f" ] || continue
  mv -n "$f" "$D/arm64_$n"
  [ ! -e "$f" ] || { echo "$D/arm64_$n existe déjà" >&2; exit 1; }
done
