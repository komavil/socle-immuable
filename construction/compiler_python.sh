#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Socle « OS immuable » — code Python de l'image d'une appli compilé à la construction. L'image est en lecture seule :
# sans cela, chaque service recompile son code à chaque démarrage (moteur de kstore : 1,6 s au lieu de 0,5 s).
#
#   compiler_python.sh --haut W/haut --bas W/socle --racine W/racine      (appelé par « construire-couche.sh finir »)
#   compiler_python.sh --socle RACINE                                     (appelé par « build-socle.sh »)
#
# Seuls les fichiers apportés par l'appli sont compilés, par le Python de l'image ; « --socle » : ceux du socle lui-même
# (/usr/lib/socle-immuable), tous, sans exception permise — ceux des paquets Debian le sont déjà. Un .pyc est validé par l'empreinte
# de sa source (checked-hash, PEP 552), jamais par une date : les dates sont ramenées à SOURCE_DATE_EPOCH, un .pyc daté
# y serait périmé, ou pris pour celui d'une autre version. Ordre trié, un seul processus, environnement vide : deux
# constructions donnent les mêmes octets. Un fichier que Python ne sait pas compiler (modèle livré par une
# bibliothèque) est nommé et laissé tel quel : il serait refusé de la même façon à l'exécution.
set -euo pipefail
HAUT="" BAS="" R="" SOCLE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --haut) HAUT="$2" ;; --bas) BAS="$2" ;; --racine) R="$2" ;;
    --socle) R="${2:-}"; HAUT="$R"; SOCLE=1 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
  [ $# -ge 2 ] || { echo "$1 : valeur manquante" >&2; exit 2; }
  shift 2
done
V=""; trap '[ -z "$V" ] || rmdir "$V"; rm -f "${L:-}"' EXIT
if [ "$SOCLE" = 1 ]; then
  [ -z "$BAS" ] || { echo "--socle : sans --haut, --bas ni --racine" >&2; exit 2; }
  V="$(mktemp -d)"; BAS="$V"
fi
[ -d "$HAUT" ] && [ -d "$BAS" ] && [ -d "$R" ] || { echo "--haut, --bas et --racine : dossiers existants requis" >&2; exit 2; }
L="$(mktemp)"
(cd "$HAUT" && if [ "$SOCLE" = 1 ]; then find usr/lib/socle-immuable -name '*.py' -type f ! -path '*[[:cntrl:]]*'
               else find usr opt -name '*.py' -type f ! -path '*[[:cntrl:]]*' 2>/dev/null; fi || true) | LC_ALL=C sort \
  | while IFS= read -r f; do [ -e "$BAS/$f" ] || printf '/%s\n' "$f"; done > "$L"
[ -s "$L" ] || [ "$SOCLE" = 0 ] || { echo "code du socle absent : $R/usr/lib/socle-immuable" >&2; exit 1; }
[ -s "$L" ] || { echo "code Python compilé : aucun fichier"; exit 0; }
C=0
chroot "$R" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 PYTHONHASHSEED=0 \
  python3 -P -s -m compileall -q -f --invalidation-mode checked-hash -i - < "$L" || C=$?
[ "$C" -le 1 ] || { echo "compilation Python interrompue (code $C)" >&2; exit 1; }     # 1 : un fichier au moins refusé par Python
N=0; M=0
S="$(chroot "$R" python3 -I -c 'import sys; print(sys.implementation.cache_tag)')"
while IFS= read -r f; do
  P="$R${f%/*}/__pycache__/$(basename "$f" .py).$S.pyc"
  # octets 4 à 7 : 3 = validé par empreinte ; un .pyc resté du paquet (validé par date) ne compte pas
  if [ -s "$P" ] && [ "$(od -An -tu4 -j4 -N4 "$P" | tr -d ' ')" = 3 ]; then N=$((N + 1))
  else M=$((M + 1)); rm -f "$P"; echo "  non compilé : $f" >&2; fi
done < "$L"
echo "code Python compilé : $N fichier(s), $M laissé(s) tel(s) quel(s)"
[ "$SOCLE" = 0 ] || [ "$M" = 0 ] || { echo "code du socle non compilé" >&2; exit 1; }
[ "$N" -gt 0 ] || { echo "aucun fichier Python compilé" >&2; exit 1; }
