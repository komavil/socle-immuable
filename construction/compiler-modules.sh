#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Socle « OS immuable » — modules noyau d'une appli (ZFS, mhVTL…), compilés pour le noyau EXACT de chaque socle accepté.
#
# La compilation se fait dans un atelier Debian 13 jetable, à part : ni compilateur ni en-têtes n'entrent dans une image.
# Les en-têtes du noyau sont ceux publiés avec le socle (entetes-noyau-<v>/ ou .tar), contrôlés par empreinte : ceux d'un
# socle précédent ne sont souvent plus dans les dépôts Debian.
#
# Usage (root) :
#   compiler-modules.sh --socle DIR [--socle-precedent DIR] --recette SCRIPT --travail DIR --sortie DIR
#                       --cle-socle CLE.gpg [--source DIR]
#     --recette   script bash du produit, lancé dans l'atelier : une première fois avec « preparer » (paquets, sources ;
#                 réseau disponible), puis une fois par noyau avec « compiler » et KVER, KDIR (en-têtes), SORTIE (dossier
#                 où déposer les .ko). Les fichiers de --source sont dans /source.
#     --sortie    reçoit <noyau>/*.ko, pour « construire-couche.sh modules --depuis »
# Paquets hôtes : mmdebstrap gpgv
set -euo pipefail
umask 022
DS="" PREC="" RECETTE="" W="" OUT="" CLE="" SRC=""
while [ $# -gt 0 ]; do
  case "$1" in
    --socle) DS="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --recette) RECETTE="$2"; shift 2 ;;
    --travail) W="$2"; shift 2 ;;
    --sortie) OUT="$2"; shift 2 ;;
    --cle-socle) CLE="$2"; shift 2 ;;
    --source) SRC="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
[ -f "$DS/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
[ -z "$PREC" ] || [ -f "$PREC/socle.env" ] || { echo "$PREC : socle.env absent" >&2; exit 2; }
[ -f "$RECETTE" ] || { echo "--recette <script> requis" >&2; exit 2; }
[ -s "$CLE" ] || { echo "--cle-socle <clé publique du socle> requis" >&2; exit 2; }
[ -n "$W" ] && [ -d "$W" ] && [ -n "$OUT" ] || { echo "--travail <dossier existant> et --sortie requis" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root" >&2; exit 1; }
command -v mmdebstrap >/dev/null || { echo "mmdebstrap absent" >&2; exit 1; }
val() { sed -n "s/^$1=//p" "$2" | tr -d '"'; }
A="$W/atelier"
demonter() {
  for m in sortie source dev/pts dev proc sys; do ! mountpoint -q "$A/$m" || umount "$A/$m"; done
}
trap demonter EXIT

entetes() {   # $1 = dossier publié d'un socle → en-têtes contrôlés copiés dans l'atelier (/entetes)
  local v l t="$W/entetes"
  v="$(val VERSION "$1/socle.env")"; l="entetes-noyau-$v.sha256"
  gpgv --keyring "$CLE" "$1/SHA256SUMS.gpg" "$1/SHA256SUMS" || { echo "signature du socle $v refusée" >&2; exit 1; }
  (cd "$1" && grep " $l\$" SHA256SUMS | sha256sum -c - >/dev/null) || { echo "$l : absent de SHA256SUMS ou différent" >&2; exit 1; }
  rm -rf "$t"; install -d "$t"
  if [ -d "$1/entetes-noyau-$v" ]; then cp "$1/entetes-noyau-$v"/*.deb "$t/"
  else tar -C "$t" --strip-components=1 -xf "$1/entetes-noyau-$v.tar"; fi
  (cd "$t" && sha256sum --quiet -c "$(cd "$1" && pwd)/$l") || { echo "en-têtes du socle $v différents de $l" >&2; exit 1; }
  # rien d'autre que les fichiers inscrits : un paquet ajouté serait installé en root dans l'atelier
  [ "$(cd "$t" && find . -mindepth 1 -printf '%P\n' | sort)" = "$(sed 's/^[0-9a-f]* [ *]//; s|^\./||' "$1/$l" | sort)" ] \
    || { echo "en-têtes du socle $v : fichier absent de $l ou en trop" >&2; exit 1; }
  rm -rf "$A/entetes"; mv "$t" "$A/entetes"
}

echo "== atelier (Debian 13)"
rm -rf --one-file-system "$A"
mmdebstrap --mode=root --variant=apt --components=main,contrib --include=build-essential,kmod,ca-certificates trixie "$A" \
  "deb http://deb.debian.org/debian trixie main contrib" \
  "deb http://deb.debian.org/debian trixie-updates main contrib" \
  "deb http://security.debian.org/debian-security trixie-security main contrib"
for m in dev dev/pts proc sys; do install -d "$A/$m"; mount --bind "/$m" "$A/$m"; done
cp /etc/resolv.conf "$A/etc/resolv.conf"
install -d "$A/sortie" "$A/source" "$OUT"
OUT="$(cd "$OUT" && pwd)"
mount --bind "$OUT" "$A/sortie"
[ -z "$SRC" ] || mount --bind "$SRC" "$A/source"
install -m 0755 "$RECETTE" "$A/recette"
# mmdebstrap vide les listes d'apt à la fin : sans elles, la recette ne trouve aucun paquet
chroot "$A" env LC_ALL=C.UTF-8 apt-get update
chroot "$A" env LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive bash /recette preparer

FAITS=""
for D in "$DS" $PREC; do
  K="$(val NOYAU "$D/socle.env")"
  case " $FAITS " in *" $K "*) continue ;; esac          # même noyau dans les deux socles : une seule compilation
  echo "== modules pour le noyau $K (socle $(val VERSION "$D/socle.env"))"
  entetes "$D"
  chroot "$A" env LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive sh -c 'apt-get install -y --no-install-recommends /entetes/*.deb'
  [ -d "$A/usr/src/linux-headers-$K" ] || { echo "en-têtes du noyau $K absents après installation" >&2; exit 1; }
  rm -rf "${OUT:?}/$K"; install -d "$OUT/$K"
  chroot "$A" env LC_ALL=C.UTF-8 KVER="$K" KDIR="/usr/src/linux-headers-$K" SORTIE="/sortie/$K" bash /recette compiler
  n=0
  for f in "$OUT/$K"/*.ko*; do
    [ -f "$f" ] || continue
    v="$(chroot "$A" modinfo -F vermagic "/sortie/$K/$(basename "$f")" | cut -d' ' -f1)"
    [ "$v" = "$K" ] || { echo "$(basename "$f") : compilé pour « $v », $K attendu" >&2; exit 1; }
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || { echo "aucun module produit pour le noyau $K" >&2; exit 1; }
  echo "$n module(s) pour $K"
  FAITS="$FAITS $K"
done
