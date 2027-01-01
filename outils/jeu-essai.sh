#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Jeu d'essai du banc (outils/banc-deux-images.py) : trois paires qui se suivent, fabriquées à partir des images qui
# seront publiées, sans reconstruction. Mêmes contenus, autre numéro, autres clés publiques : tout est signé par des clés
# jetables (« banc-deux-images.py cles »), donc refusé par toute appliance publiée.
#
#   sudo outils/jeu-essai.sh --racine DIR --socle DIR --appli DIR --cles DIR --ovf ovf.py --sortie DIR
#     --racine  racine gardée par build-socle.sh (SOCLE_GARDER_RACINE=1) ; MODIFIÉE : ne sert plus qu'aux essais
#     --socle   dossier publié du socle S ; --appli : dossier publié de l'appli A, construite sur S
# Sortie : socle-S, S+1, S+2 ; <app>-A, A+1, A+2 ; <app>.paires ; livrables-avant/ (paire S:A) ; jeu.json
#   A accepte S et S+1 ; A+1 accepte S à S+2 ; A+2 n'accepte que S+2 : une machine sur S:A passe par A+1.
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")/.." && pwd)"
R="" DS="" DA="" CLES="" OVF="" J=""
while [ $# -gt 0 ]; do
  case "$1" in
    --racine) R="$2" ;; --socle) DS="$2" ;; --appli) DA="$2" ;; --cles) CLES="$2" ;; --ovf) OVF="$2" ;; --sortie) J="$2" ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
  shift 2
done
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] || { echo "à lancer par sudo" >&2; exit 1; }
[ -d "$R/usr/lib/socle-immuable" ] && [ -f "$DS/socle.env" ] && [ -f "$DA/couche.env" ] && [ -d "$CLES/publiques" ] && [ -f "$OVF" ] && [ -n "$J" ] \
  || { sed -n '7,9p' "$0" >&2; exit 2; }
val() { sed -n "s/^$1=//p" "$2" | tr -d '"' | head -1; }
plus() { local n="${1%%-*}" s=""; [ "$n" = "$1" ] || s="-${1#*-}"; echo "${n%.*}.$(( ${n##*.} + $2 ))$s"; }
signer() { runuser -u "$SUDO_USER" -- gpg --homedir "$CLES/$1" --batch --yes --detach-sign --output "$3" "$2"; }
u() { echo "$1" | sed -e 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-\3-\4-\5/'; }
S0="$(val VERSION "$DS/socle.env")"; A0="$(val VERSION "$DA/couche.env")"; APP="$(val APP "$DA/couche.env")"
install -d "$J"; J="$(cd "$J" && pwd)"
chown "$SUDO_UID:$SUDO_GID" "$J"
T="$(mktemp -d "$J/travail.XXXXXX")"
L="$R/usr/lib/socle-immuable"
fin() {
  set +e
  mountpoint -q "$R/run/jeu" && umount "$R/run/jeu"
  for m in run dev sys proc; do mountpoint -q "$R/$m" && umount -R "$R/$m"; done
  rm -rf --one-file-system "$T"
}
trap fin EXIT
SOURCE_DATE_EPOCH="$(stat -c %Y "$DS/SHA256SUMS")"; export SOURCE_DATE_EPOCH

echo "== socles d'essai"
for m in proc sys dev; do mountpoint -q "$R/$m" || mount --bind "/$m" "$R/$m"; done
mountpoint -q "$R/run" || mount -t tmpfs tmpfs "$R/run"
rm -f "$L/cles/"*.gpg
for k in "$CLES/publiques/"*.gpg; do install -m 0644 "$k" "$L/cles/"; done
install -m 0644 "$CLES/publiques/socle.gpg" "$R/usr/lib/systemd/import-pubring.gpg"
for i in 0 1 2; do
  V="$(plus "$S0" $i)"; D="$J/socle-$V"
  install -d "$D"
  sed -i "s/^SOCLE_SOCLE_VERSION=.*/SOCLE_SOCLE_VERSION=$V/" "$L/socle.conf"
  sed -i "s/^IMAGE_VERSION=.*/IMAGE_VERSION=$V/" "$R/usr/lib/os-release"
  "$ICI/construction/construire.sh" artefacts-socle --racine "$R" --sortie "$D" > "$T/sortie"
  grep '^artefacts' "$T/sortie"
  chown -R "$SUDO_UID:$SUDO_GID" "$D"
  signer socle "$D/SHA256SUMS" "$D/SHA256SUMS.gpg"
done

echo "== applis d'essai"
unsquashfs -q -n -d "$T/couche" "$DA/${APP}_${A0}_"*.appli.raw > /dev/null
PREC="$A0"
for i in 0 1 2; do
  V="$(plus "$A0" $i)"; D="$J/$APP-$V"
  install -d "$D"
  # numéro de version : app.conf, extension-release et fichiers du produit qui le portent
  { grep -rlF --include='*.conf' --include='extension-release.*' --include=main.py --include=VERSION --include=issue "$PREC" \
      "$T/couche/usr/lib/$APP" "$T/couche/usr/lib/socle-immuable" "$T/couche/usr/lib/extension-release.d" "$T/couche/etc" || true
    grep -lF "$PREC" "$T/couche/usr/lib/python3/dist-packages/$APP/__init__.py" 2>/dev/null || true; } > "$T/fichiers"   # paquet Debian (kstore)
  # .pyc figé (figer_pyc.py) : Python ne regarderait pas la source modifiée
  while read -r f; do sed -i "s/${PREC//./\\.}/$V/g" "$f"; rm -f "${f%/*}/__pycache__/$(basename "$f" .py)".*.pyc; done < "$T/fichiers"
  PREC="$V"
  rm -f "$D"/*
  mksquashfs "$T/couche" "$D/c.sqfs" -noappend -comp zstd -Xcompression-level 15 -b 128K -no-progress -quiet
  SEL="$(sha256sum "$D/c.sqfs" | cut -c1-64)"
  install -d "$R/run/jeu"; mount --bind "$D" "$R/run/jeu"
  RH="$(chroot "$R" veritysetup format --data-block-size=4096 --hash-block-size=4096 --salt="$SEL" --uuid="$(u "${SEL:0:32}")" \
        /run/jeu/c.sqfs /run/jeu/c.verity | sed -n 's/^Root hash:[[:space:]]*//p')"
  umount "$R/run/jeu"
  [[ "$RH" =~ ^[0-9a-f]{64}$ ]] || { echo "empreinte racine illisible" >&2; exit 1; }
  mv "$D/c.sqfs" "$D/${APP}_${V}_$(u "${RH:0:32}").appli.raw"
  mv "$D/c.verity" "$D/${APP}_${V}_$(u "${RH:32:32}").appli-verity.raw"
  O="$(stat -c %s "$D/${APP}_${V}_"*.appli.raw)"
  case $i in
    0) MIN="$S0"; MAX="$(plus "$S0" 1)" ;;
    1) MIN="$S0"; MAX="$(plus "$S0" 2)" ;;
    2) MIN="$(plus "$S0" 2)"; MAX="$MIN" ;;
  esac
  sed -e "s/^VERSION=.*/VERSION=$V/; s/^ROOTHASH=.*/ROOTHASH=$RH/; s/^OCTETS=.*/OCTETS=$O/; s/^SOCLE_MIN=.*/SOCLE_MIN=$MIN/; s/^SOCLE_MAX=.*/SOCLE_MAX=$MAX/" \
    "$DA/${APP}_${A0}.manifeste" > "$D/${APP}_${V}.manifeste"
  sed -e "s/^VERSION=.*/VERSION=$V/; s/^ROOTHASH=.*/ROOTHASH=$RH/; s/^IMAGE_OCTETS=.*/IMAGE_OCTETS=$O/" "$DA/couche.env" > "$D/couche.env"
  chmod 0644 "$D"/*
  chown -R "$SUDO_UID:$SUDO_GID" "$D"
  signer "$APP" "$D/${APP}_${V}.manifeste" "$D/${APP}_${V}.manifeste.sig"
  echo "$APP $V : $RH"
done

echo "== paires, livrables"
paire() {   # $1 = rang du socle, $2 = rang de l'appli
  python3 -B "$ICI/outils/paires.py" ajouter --liste "$J/$APP.paires" --socle "$J/socle-$(plus "$S0" "$1")" --appli "$J/$APP-$(plus "$A0" "$2")"
  chown "$SUDO_UID:$SUDO_GID" "$J/$APP.paires"
}
rm -f "$J/$APP.paires"*
paire 0 0
cp -p "$J/$APP.paires" "$J/$APP-$A0/"
signer "$APP" "$J/$APP-$A0/$APP.paires" "$J/$APP-$A0/$APP.paires.sig"
"$ICI/construction/construire.sh" assembler --socle "$J/socle-$S0" --cle-socle "$CLES/publiques/socle.gpg" --appli "$J/$APP-$A0" \
  --sortie "$J/livrables-avant" --formats iso,usb,ova,bruts --ovf "$OVF" --disque-go 8 --donnees-go 64 --usb-go 16 > "$T/sortie"
tail -12 "$T/sortie"
rm -f "$J/$APP-$A0/$APP.paires"*
paire 1 1
signer "$APP" "$J/$APP.paires" "$J/$APP.paires.sig"
printf '{"app": "%s", "avant": ["%s", "%s"], "apres": ["%s", "%s"], "suivant": ["%s", "%s"]}\n' "$APP" "$S0" "$A0" \
  "$(plus "$S0" 1)" "$(plus "$A0" 1)" "$(plus "$S0" 2)" "$(plus "$A0" 2)" > "$J/jeu.json"
chown -R "$SUDO_UID:$SUDO_GID" "$J/jeu.json" "$J/livrables-avant"
cat "$J/jeu.json"
