#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Socle « OS immuable » — construction de l'image de l'appli : la différence obtenue en installant le produit
# PAR-DESSUS l'image publiée du socle. Appelé par la chaîne du produit (exemple : kyslog appliance/build-appli.sh), en
# trois temps :
#
#   construire-couche.sh monter --socle DIR --travail W [--cle-socle socle.gpg]
#       image du socle de DIR (fichiers publiés + socle.env) contrôlée (empreintes, signature si --cle-socle) puis
#       montée en lecture seule ; overlay vide par-dessus : W/racine. Les index apt du socle y sont remis : les
#       paquets s'installent aux versions que ce socle connaît. Les services ne démarrent pas (policy-rc.d).
#       La chaîne du produit installe ensuite dans W/racine (chroot W/racine apt-get install …, copie du code, ksocle).
#   construire-couche.sh modules --travail W --depuis DIR [--socle-precedent DIR]
#       appli à modules noyau : copie dans l'image les .ko de DIR/<noyau>/ (un dossier par noyau exact, compilés par le
#       produit dans un montage jetable, « monter » puis « demonter » : le compilateur n'entre jamais dans l'image).
#       Le noyau du socle de construction est obligatoire ; celui de --socle-precedent (fichiers publiés du socle
#       précédent) est ajouté pour que l'appliance passe d'un socle à l'autre une image à la fois. L'index des modules
#       (depmod) est refait pour chaque noyau contre SON socle.
#   construire-couche.sh finir --travail W --app kyslog --label KYSLOG --version 1.7.0 --ksocle 0.5.3 --sortie OUT
#                              [--socle-min 0.0.1] [--socle-max 0.0.9] [--socle-precedent DIR] [--repris FICHIER]
#       règle de compatibilité déclarée dans le manifeste : niveau du socle (SYSEXT_LEVEL), plage de versions de socle
#       acceptée, bornes comprises (par défaut : le socle de construction seul, ou du socle précédent à celui de
#       construction avec --socle-precedent), noyaux exacts si l'image a des modules, empreintes des fichiers du socle
#       repris. --socle-precedent ajoute le niveau et les empreintes de repris du socle précédent.
#       garde-fou (garde_fou_couche.py : l'image n'enlève ni ne modifie rien du socle, sauf la liste « repris »),
#       code Python de l'appli compilé (compiler_python.sh), .pyc validés par empreinte ;
#       fichier extension-release (format des extensions système de systemd), image squashfs + arbre dm-verity,
#       manifeste à signer.
#       OUT/<app>_<v>_<uuid>.appli.raw          image de l'appli (UUID = 128 premiers bits de l'empreinte racine)
#       OUT/<app>_<v>_<uuid>.appli-verity.raw   arbre dm-verity (UUID = 128 derniers bits)
#       OUT/<app>_<v>.manifeste                 produit, version, empreinte racine, compatibilité, version de ksocle —
#                                               À SIGNER par la clé du produit (<app>_<v>.manifeste.sig) : c'est lui
#                                               que le démarrage vérifie
#       OUT/couche.env, OUT/paquets-<app>-<v>.txt, OUT/garde-fou-<app>-<v>.json
#   construire-couche.sh demonter --travail W
# --arch amd64|arm64 (facultatif, monter et finir) : refus si le socle donné est d'une autre architecture ; construction native seulement.
# Root requis (mount, chroot). Paquets hôtes : squashfs-tools zstd python3.
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"
ETAPE="${1:-}"; shift || true
DSOCLE="" W="" ARCH="" APP="" LABEL="" VER="" OUT="" REPRIS="" CLE="" SMIN="" SMAX="" KSV="" PREC="" DEPUIS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --socle) DSOCLE="$2"; shift 2 ;;
    --travail) W="$2"; shift 2 ;;
    --app) APP="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --version) VER="$2"; shift 2 ;;
    --sortie) OUT="$2"; shift 2 ;;
    --repris) REPRIS="$2"; shift 2 ;;
    --cle-socle) CLE="$2"; shift 2 ;;
    --socle-min) SMIN="$2"; shift 2 ;;
    --socle-max) SMAX="$2"; shift 2 ;;
    --ksocle) KSV="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --depuis) DEPUIS="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "à lancer en root" >&2; exit 1; }
[ -n "$W" ] && [ -d "$W" ] || { echo "--travail <dossier existant> requis" >&2; exit 2; }
val() { sed -n "s/^$1=//p" "$2" | tr -d '"'; }
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(date +%s)}"

demonter() {
  local m
  for p in /proc/[0-9]*; do
    [ "$(readlink "$p/root" 2>/dev/null)" = "$W/racine" ] && kill -9 "${p#/proc/}" 2>/dev/null
  done
  for m in racine/dev/pts racine/dev racine/proc racine/sys racine/run racine; do
    mountpoint -q "$W/$m" && umount -R "$W/$m"
  done
  [ "${1:-}" = tout ] || return 0
  for m in precedent/usr/lib/modules precedent socle/mnt socle/dev socle; do
    mountpoint -q "$W/$m" && umount "$W/$m"
  done
  return 0
}

# architecture : celle du socle (ARCH de socle.env, absente : amd64), construction native ; --arch, facultatif, doit dire la même
arch_socle() {
  local a; a="$(val ARCH "$1/socle.env")"; a="${a:-amd64}"
  [ -z "$ARCH" ] || [ "$ARCH" = "$a" ] || { echo "--arch $ARCH : le socle $1 est en $a" >&2; exit 2; }
  case "$a:$(uname -m)" in
    amd64:x86_64) ARCH_SYSTEMD=x86-64 ;;
    arm64:aarch64) ARCH_SYSTEMD=arm64 ;;
    *) echo "socle $a : à construire sur une machine de cette architecture (celle-ci : $(uname -m))" >&2; exit 2 ;;
  esac
}

image_socle() {   # $1 = dossier des fichiers publiés d'un socle → I_SV, I_IMG (empreinte contrôlée, signature si --cle-socle)
  local img
  [ -f "$1/socle.env" ] || { echo "$1 : socle.env absent" >&2; exit 2; }
  I_SV="$(val VERSION "$1/socle.env")"
  shopt -s nullglob
  img=("$1/socle_${I_SV}_"*.root.raw)
  [ ${#img[@]} = 1 ] || { echo "image du socle $I_SV introuvable dans $1" >&2; exit 1; }
  I_IMG="${img[0]}"
  # l'image montée est bien celle des empreintes publiées (signées par la clé du socle)
  (cd "$1" && grep " $(basename "$I_IMG")\$" SHA256SUMS | sha256sum -c - >/dev/null) \
    || { echo "image du socle $I_SV différente de SHA256SUMS" >&2; exit 1; }
  if [ -n "$CLE" ]; then
    gpgv --keyring "$CLE" "$1/SHA256SUMS.gpg" "$1/SHA256SUMS" || { echo "signature du socle $I_SV refusée" >&2; exit 1; }
  fi
  # version, niveau et noyau repris dans le manifeste de l'appli
  (cd "$1" && grep ' socle\.env$' SHA256SUMS | sha256sum -c - >/dev/null) \
    || { echo "socle.env du socle $I_SV : absent de SHA256SUMS ou différent" >&2; exit 1; }
  arch_socle "$1"
}

if [ "$ETAPE" = monter ]; then
  image_socle "$DSOCLE"
  SV="$I_SV"
  LISTES="$DSOCLE/apt-listes-socle-$SV.tar.zst"
  [ -f "$LISTES" ] || { echo "index apt du socle absents ($LISTES)" >&2; exit 1; }
  for f in "apt-listes-socle-$SV.tar.zst" "paquets-socle-$SV.txt"; do
    (cd "$DSOCLE" && grep " $f\$" SHA256SUMS | sha256sum -c - >/dev/null) || { echo "$f : absent de SHA256SUMS ou différent" >&2; exit 1; }
  done
  install -d "$W/socle" "$W/precedent" "$W/haut" "$W/travail" "$W/racine"
  mount -t squashfs -o loop,ro "$I_IMG" "$W/socle"
  # redirect_dir=off, metacopy=off : le dossier du haut porte des fichiers complets, pas des renvois vers le socle
  mount -t overlay overlay -o "lowerdir=$W/socle,upperdir=$W/haut,workdir=$W/travail,redirect_dir=off,metacopy=off,index=off" "$W/racine"
  for m in dev dev/pts proc sys; do mount --bind "/$m" "$W/racine/$m"; done
  mount -t tmpfs tmpfs "$W/racine/run"
  install -d "$W/racine/run/systemd/resolve"
  # /var/lock → /run/lock : cible absente, dpkg refuse tout paquet qui livre le dossier /var/lock (drbd-utils)
  install -d -m 1777 "$W/racine/run/lock"
  cp /etc/resolv.conf "$W/racine/run/systemd/resolve/stub-resolv.conf"
  zstd -q -dc "$LISTES" | tar -C "$W/racine/var/lib/apt" -xf -
  printf '#!/bin/sh\nexit 101\n' > "$W/racine/usr/sbin/policy-rc.d"
  chmod 0755 "$W/racine/usr/sbin/policy-rc.d"
  cp "$DSOCLE/socle.env" "$W/socle.env"
  cp "$DSOCLE/paquets-socle-$SV.txt" "$W/paquets-socle.txt"
  : > "$W/noyaux.txt"
  date +%s > "$W/debut"
  echo "socle $SV monté : installer le produit dans $W/racine"
  exit 0
fi

if [ "$ETAPE" = demonter ]; then
  demonter tout
  exit 0
fi

if [ "$ETAPE" = modules ]; then
  mountpoint -q "$W/racine" || { echo "$W : image non montée (étape monter)" >&2; exit 1; }
  [ -d "$DEPUIS" ] || { echo "--depuis DIR (un dossier par noyau) requis" >&2; exit 2; }
  K1="$(val NOYAU "$W/socle.env")"; K0=""
  if [ -n "$PREC" ]; then image_socle "$PREC"; K0="$(val NOYAU "$PREC/socle.env")"; fi
  : > "$W/noyaux.txt"
  for K in "$K1" $K0; do
    ! grep -Fqx "$K" "$W/noyaux.txt" || continue          # même noyau dans les deux socles : une seule fois
    [ -n "$(find "$DEPUIS/$K" -name '*.ko*' 2>/dev/null | head -1)" ] || { echo "aucun module compilé pour le noyau $K dans $DEPUIS" >&2; exit 1; }
    D="$W/racine/usr/lib/modules/$K"
    install -d "$D/updates"
    find "$DEPUIS/$K" -name '*.ko*' -exec install -m 0644 -t "$D/updates" {} +
    for f in "$D/updates"/*.ko*; do
      V="$(chroot "$W/racine" modinfo -F vermagic "/usr/lib/modules/$K/updates/$(basename "$f")" | cut -d' ' -f1)"
      [ "$V" = "$K" ] || { echo "$(basename "$f") : compilé pour le noyau « $V », $K attendu" >&2; exit 1; }
    done
    if [ "$K" = "$K1" ]; then
      chroot "$W/racine" depmod -a "$K"
    else
      # index du noyau précédent : modules de SON socle et modules de l'appli, réunis le temps de depmod
      T="$W/index-$K"
      install -d "$W/precedent" "$T/tout/$K/updates" "$T/travail"
      cp "$D/updates"/*.ko* "$T/tout/$K/updates/"
      mount -t squashfs -o loop,ro "$I_IMG" "$W/precedent"
      mount -t overlay overlay -o "lowerdir=$W/precedent/usr/lib/modules,upperdir=$T/tout,workdir=$T/travail" "$W/precedent/usr/lib/modules"
      chroot "$W/precedent" depmod -a "$K"
      cp "$T/tout/$K"/modules.* "$D/"
      umount "$W/precedent/usr/lib/modules" "$W/precedent"
    fi
    echo "$K" >> "$W/noyaux.txt"
  done
  echo "modules noyau dans l'image : $(tr '\n' ' ' < "$W/noyaux.txt")"
  exit 0
fi

if [ "$ETAPE" = finir ]; then
  arch_socle "$W"
  X='^[0-9]+\.[0-9]+\.[0-9]+$' XA='^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$'
  [[ "$APP" =~ ^[a-z][a-z0-9-]{0,15}$ ]] && [ "$APP" != socle ] || { echo "--app invalide" >&2; exit 2; }
  [[ "$LABEL" =~ ^[A-Z][A-Z0-9]{0,9}$ ]] || { echo "--label invalide" >&2; exit 2; }
  [[ "$VER" =~ $XA ]] || { echo "--version invalide" >&2; exit 2; }
  [[ "$KSV" =~ $X ]] || { echo "--ksocle x.y.z requis (version de ksocle figée dans l'image)" >&2; exit 2; }
  [ -n "$OUT" ] || { echo "--sortie requis" >&2; exit 2; }
  mountpoint -q "$W/racine" && mountpoint -q "$W/socle" || { echo "$W : image non montée (étape monter)" >&2; exit 1; }
  install -d "$OUT"
  SV="$(val VERSION "$W/socle.env")"; NIV="$(val NIVEAU "$W/socle.env")"
  PV=""
  if [ -n "$PREC" ]; then image_socle "$PREC"; PV="$I_SV"; fi
  SMIN="${SMIN:-${PV:-$SV}}"; SMAX="${SMAX:-$SV}"
  [[ "$SMIN" =~ $X ]] && [[ "$SMAX" =~ $X ]] || { echo "--socle-min / --socle-max : x.y.z attendu" >&2; exit 2; }
  [ "$(printf '%s\n' "$SMIN" "$SV" "$SMAX" | sort -V | tr '\n' ' ')" = "$SMIN $SV $SMAX " ] \
    || { echo "plage de socle $SMIN à $SMAX : le socle de construction $SV n'y est pas" >&2; exit 2; }
  R="$W/racine"
  for c in "SOCLE_APP=$APP" "SOCLE_LABEL=$LABEL" "SOCLE_VERSION=$VER"; do
    [ "$(sed -n "s/^${c%%=*}=//p" "$R/usr/lib/socle-immuable/app.conf" 2>/dev/null | tr -d '"')" = "${c#*=}" ] \
      || { echo "/usr/lib/socle-immuable/app.conf : $c attendu" >&2; exit 1; }
  done
  if grep -rs omusrmsg "$R/etc/rsyslog.conf" "$R/etc/rsyslog.d"; then echo "rsyslog : omusrmsg configuré par l'appli (CVE-2026-151656)" >&2; exit 1; fi
  # modules du noyau livrés par l'image : seulement par l'étape « modules » (noyaux exacts inscrits au manifeste)
  if [ -n "$(find "$W/haut/usr/lib/modules" -name '*.ko*' 2>/dev/null | head -1)" ] && [ ! -s "$W/noyaux.txt" ]; then
    echo "l'image livre des modules du noyau sans passer par l'étape « modules »" >&2; exit 1
  fi
  if [ -s "$W/noyaux.txt" ] && [ "$SMAX" != "$SV" ]; then
    echo "image à modules noyau : --socle-max doit être le socle de construction ($SV)" >&2; exit 1
  fi
  chroot "$R" dpkg-query -W -f '${Package} ${source:Package} ${Version} ${source:Version}\n' > "$W/paquets-fusion.txt"
  "$ICI/compiler_python.sh" --haut "$W/haut" --bas "$W/socle" --racine "$R"
  chroot "$R" apt-get clean
  rm -f "$R/usr/sbin/policy-rc.d"
  demonter
  # format des extensions système de systemd (os-release(5), systemd-sysext(8)) : même ID et même SYSEXT_LEVEL que le socle
  install -d "$W/haut/usr/lib/extension-release.d" "$W/haut/usr/lib/socle-immuable/couches"
  printf 'ID=%s\nSYSEXT_ID=%s\nSYSEXT_VERSION_ID=%s\nSYSEXT_LEVEL=%s\nARCHITECTURE=%s\nSYSEXT_SCOPE=system\n' \
    "$(val ID "$W/socle/usr/lib/os-release")" "$APP" "$VER" "$NIV" "$ARCH_SYSTEMD" > "$W/haut/usr/lib/extension-release.d/extension-release.$APP"
  NIVEAUX_REPRIS=()
  if [ -n "$PREC" ]; then
    mount -t squashfs -o loop,ro "$I_IMG" "$W/precedent"
    NIVEAUX_REPRIS=(--bas-precedent "$W/precedent")
  fi
  python3 -I "$ICI/garde_fou_couche.py" --haut "$W/haut" --bas "$W/socle" --app "$APP" ${REPRIS:+--repris "$REPRIS"} \
    --paquets-bas "$W/paquets-socle.txt" --paquets-fusion "$W/paquets-fusion.txt" \
    ${NIVEAUX_REPRIS[@]+"${NIVEAUX_REPRIS[@]}"} --noyaux "$W/noyaux.txt" \
    --exclusions "$W/exclusions.txt" --manifeste-repris "$W/repris.txt" --rapport "$OUT/garde-fou-$APP-$VER.json"
  [ -z "$PREC" ] || umount "$W/precedent"
  # paquets propres à l'appli (SBOM ; dpkg ne sert pas en service : chaque image publie sa liste)
  python3 -I -c 'import json,sys; [print(n, p["source"], p["version"], p["version_source"]) for n, p in sorted(json.load(open(sys.argv[1]))["paquets"].items())]' \
    "$OUT/garde-fou-$APP-$VER.json" > "$OUT/paquets-$APP-$VER.txt"
  install -m 0644 "$OUT/paquets-$APP-$VER.txt" "$W/haut/usr/lib/socle-immuable/couches/$APP.paquets"
  rm -f "$OUT/${APP}_${VER}_"*.appli.raw "$OUT/${APP}_${VER}_"*.appli-verity.raw "$OUT/${APP}_${VER}.manifeste"*
  python3 -I "$ICI/figer_pyc.py" "$W/haut"
  mksquashfs "$W/haut" "$OUT/couche.sqfs" -noappend -comp zstd -Xcompression-level 15 -b 128K -no-progress -quiet \
    -xattrs-exclude '^trusted\.overlay\.' -ef "$W/exclusions.txt"
  SEL="$(sha256sum "$OUT/couche.sqfs" | cut -c1-64)"
  VUUID="$(echo "$SEL" | sed -e 's/^\(........\)\(....\)\(....\)\(....\)\(............\).*/\1-\2-\3-\4-\5/')"
  # veritysetup du socle lui-même (aucun outil de plus sur la machine de construction)
  mount --bind "$OUT" "$W/socle/mnt"
  mount --bind /dev "$W/socle/dev"
  chroot "$W/socle" veritysetup format --data-block-size=4096 --hash-block-size=4096 --salt="$SEL" --uuid="$VUUID" \
    /mnt/couche.sqfs /mnt/couche.verity > "$W/verity-format.txt"
  umount "$W/socle/dev" "$W/socle/mnt"
  RH="$(sed -n 's/^Root hash:[[:space:]]*//p' "$W/verity-format.txt")"
  [[ "$RH" =~ ^[0-9a-f]{64}$ ]] || { echo "empreinte racine illisible" >&2; cat "$W/verity-format.txt" >&2; exit 1; }
  u() { echo "$1" | sed -e 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-\3-\4-\5/'; }
  U1="$(u "${RH:0:32}")"; U2="$(u "${RH:32:32}")"
  mv "$OUT/couche.sqfs" "$OUT/${APP}_${VER}_${U1}.appli.raw"
  mv "$OUT/couche.verity" "$OUT/${APP}_${VER}_${U2}.appli-verity.raw"
  OCTETS="$(stat -c %s "$OUT/${APP}_${VER}_${U1}.appli.raw")"
  {
    echo "MANIFESTE=1"
    echo "COUCHE=appli"
    echo "APP=$APP"
    echo "LABEL=$LABEL"
    echo "VERSION=$VER"
    echo "KSOCLE=$KSV"
    echo "ROOTHASH=$RH"
    echo "ARCHITECTURE=$ARCH_SYSTEMD"
    echo "SOCLE_MIN=$SMIN"
    echo "SOCLE_MAX=$SMAX"
    { echo "$NIV"; [ -z "$PREC" ] || val NIVEAU "$PREC/socle.env"; } | sort -un | sed 's/^/SYSEXT_LEVEL=/'
    sed 's/^/NOYAU=/' "$W/noyaux.txt"
    echo "OCTETS=$OCTETS"
    echo "SOCLE=$SV"
    cat "$W/repris.txt"
  } > "$OUT/${APP}_${VER}.manifeste"
  if grep -qv '^[A-Z_]\{1,32\}=[A-Za-z0-9._+:/-]*$' "$OUT/${APP}_${VER}.manifeste"; then
    echo "manifeste mal formé" >&2; cat "$OUT/${APP}_${VER}.manifeste" >&2; exit 1
  fi
  printf 'APP=%s\nLABEL=%s\nARCH=%s\nVERSION=%s\nKSOCLE=%s\nROOTHASH=%s\nNIVEAU=%s\nSOCLE=%s\nIMAGE_OCTETS=%s\nDUREE_S=%s\n' "$APP" "$LABEL" \
    "$([ "$ARCH_SYSTEMD" = arm64 ] && echo arm64 || echo amd64)" "$VER" "$KSV" "$RH" "$NIV" "$SV" "$OCTETS" "$(( $(date +%s) - $(cat "$W/debut") ))" > "$OUT/couche.env"
  chmod 0644 "$OUT"/*.appli.raw "$OUT"/*.appli-verity.raw "$OUT"/*.manifeste
  umount "$W/socle"
  echo "image $APP $VER (ksocle $KSV, socle $SV, niveau $NIV) : empreinte racine $RH, $OCTETS octets"
  cat "$OUT/${APP}_${VER}.manifeste"
  exit 0
fi
echo "étape attendue : monter | modules | finir | demonter" >&2
exit 2
