#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Paquet Debian refait sans une de ses dépendances : même nom, mêmes fichiers, même licence, version « +0socle1 ». Sert à
# python3-qrcode, qui dépend de python3-pillow pour les seules images PNG ; le socle ne produit que du SVG et du texte.
#
#   refaire-paquet.sh <paquet.deb d'origine> <dépendance à retirer> <dossier de sortie>      → chemin du paquet refait
#
# Le paquet d'origine est celui qu'apt a téléchargé, donc vérifié par la signature de l'archive Debian. « Source: python-qrcode
# (8.2-1) » garde la version d'origine : la veille Debian et le scan de failles la suivent comme avant. Une nouvelle version
# Debian (8.2-2, 8.2-1+deb13u1…) reste plus récente que « 8.2-1+0socle1 » (« +socle1 » passerait devant « +deb13u1 ») : la
# veille la signale.
# Reproductible : dates bornées par SOURCE_DATE_EPOCH, fichiers à root, compression fixée.
set -euo pipefail
umask 022
[ $# = 3 ] && [ -f "$1" ] && [ -d "$3" ] || { echo "usage : refaire-paquet.sh <paquet.deb> <dépendance> <dossier>" >&2; exit 2; }
DEB="$1" DEP="$2" OUT="$(cd "$3" && pwd)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH requis (construction reproductible)}" LC_ALL=C
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
dpkg-deb -R "$DEB" "$T/p"
C="$T/p/DEBIAN/control"
champ() { sed -n "s/^$1: //p" "$C"; }
P="$(champ Package)"; V="$(champ Version)"; S="$(champ Source)"; A="$(champ Architecture)"
AVANT="$(champ Depends)"
APRES="$(printf '%s' "$AVANT" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -vx -- "$DEP" | paste -sd, | sed 's/,/, /g')"
[ "$AVANT" != "$APRES" ] && [ -n "$APRES" ] || { echo "$P $V : dépendance « $DEP » introuvable (« $AVANT ») : paquet Debian changé, à revoir" >&2; exit 1; }
case "${S:-$P}" in *"("*) ;; *) S="${S:-$P} ($V)" ;; esac
[ -s "$T/p/usr/share/doc/$P/copyright" ] || { echo "$P : licence absente du paquet" >&2; exit 1; }
sed -i -e "s/^Version: .*/Version: $V+0socle1/" -e "s/^Depends: .*/Depends: $APRES/" -e '/^Source: /d' "$C"
sed -i "s/^Package: .*/&\nSource: $S/" "$C"
find "$T/p" -newermt "@$SOURCE_DATE_EPOCH" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
F="$OUT/${P}_${V}+0socle1_$A.deb"
dpkg-deb --root-owner-group --uniform-compression -Zxz -b "$T/p" "$F" > /dev/null
echo "$F"
