#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# libexpat1 refait à partir des sources Debian avec les correctifs amont que Debian n'a pas encore publiés
# (construction/correctifs/expat/ : origine de chaque partie dans ORIGINE.md).
#
#   refaire-expat.sh <dossier de sortie>      → chemin du paquet refait sur la sortie ; rien si Debian a publié une autre version
#
# Sources prises par « apt-get source », donc vérifiées par la signature de l'archive Debian (index, puis empreintes), dans un
# environnement Debian 13 jetable (mmdebstrap) qui ne reste pas. Le correctif s'ajoute à la fin de debian/patches/series ; la suite
# d'essais d'expat (« make check »), que debian/rules ne lance pas, est lancée : un essai en échec arrête la construction.
# Version « 2.9.0-1~deb13u1+socle1 » : apt lui préfère toute version Debian suivante (deb13u2), la veille Debian la signale, et ce
# script ne refait alors plus rien : le paquet Debian est pris tel quel.
# Reproductible : même chemin de construction, dates figées, compilation dans un environnement neuf.
set -euo pipefail
umask 022
[ $# = 1 ] && [ -d "$1" ] || { echo "usage : refaire-expat.sh <dossier>" >&2; exit 2; }
OUT="$(cd "$1" && pwd)"
ICI="$(cd "$(dirname "$0")" && pwd)"
ATTENDUE='2.9.0-1~deb13u1'
CORRECTIF="$ICI/correctifs/expat/cve-2026.patch"
SOMME=1b4e99f504d9ac250f0927fd928a1a751562af650a89b212cd05ae1b6b1882ed
echo "$SOMME  $CORRECTIF" | sha256sum -c --quiet - >&2 || { echo "correctif expat différent de celui qui a été relu" >&2; exit 1; }
MODE=unshare; [ "$(id -u)" != 0 ] || MODE=root
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
cat > "$T/construire" <<'DEDANS'
#!/bin/sh
# dans l'environnement jetable, en root ; la compilation se fait sous un compte sans droits
set -eu
export LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive
cd /tmp/refaire
V="$(apt-cache showsrc --only-source expat | sed -n 's/^Version: //p' | sort -V | tail -1)"
DISPO="$(apt-cache policy libexpat1 | sed -n 's/^ *Candidate: //p')"
if [ "$V" != "$1" ] || [ "$DISPO" != "$1" ]; then
  echo "expat : Debian publie $DISPO (source $V), le correctif est fait pour $1 : paquet Debian gardé" >&2
  : > autre-version
  exit 0
fi
apt-get build-dep -y --no-install-recommends expat >&2
apt-get install -y --no-install-recommends fakeroot passwd >&2
useradd -r -m -d /construction -s /bin/sh constructeur
cd /construction
cat > travail <<'TRAVAIL'
set -eu
cd /construction
apt-get source --only-source "expat=$1" >&2
cd expat-2.9.0
cp /tmp/refaire/correctif debian/patches/socle-cve-2026.patch
[ -z "$(tail -c1 debian/patches/series)" ] || echo >> debian/patches/series
echo socle-cve-2026.patch >> debian/patches/series
{ printf 'expat (%s+socle1) trixie; urgency=high\n\n  * CVE-2026-117610, CVE-2026-118370, CVE-2026-137992, CVE-2026-141595 :\n    correctifs amont (debian/patches/socle-cve-2026.patch).\n\n -- socle-immuable <socle-immuable@users.noreply.github.com>  Tue, 29 Dec 2026 00:00:00 +0000\n\n' "$1"
  cat debian/changelog; } > ../journal && cp ../journal debian/changelog
QUILT_PATCHES=debian/patches dpkg-source --before-build . >&2
grep -q valueDefaultIndex expat/lib/xmlparse.c
DEB_BUILD_OPTIONS="parallel=$(nproc)" dpkg-buildpackage -us -uc -b >&2
make -C build check >&2
grep -hE '^# (TOTAL|PASS|FAIL|ERROR):' build/tests/*.log build/tests/test-suite.log 2>/dev/null | sort -u >&2 || true
TRAVAIL
chown -R constructeur /construction
runuser -u constructeur -- env HOME=/construction sh travail "$1"
cp "/construction/libexpat1_$1+socle1_"*.deb /tmp/refaire/paquet.deb
DEDANS
chmod 0755 "$T/construire"
D=http://deb.debian.org/debian S=http://security.debian.org/debian-security
mmdebstrap --mode="$MODE" --variant=buildd --format=null \
  --customize-hook='mkdir -p "$1/tmp/refaire"' \
  --customize-hook="upload '$T/construire' /tmp/refaire/construire" \
  --customize-hook="upload '$CORRECTIF' /tmp/refaire/correctif" \
  --customize-hook="chroot \"\$1\" sh /tmp/refaire/construire '$ATTENDUE'" \
  --customize-hook='touch "$1/tmp/refaire/paquet.deb"' \
  --customize-hook="download /tmp/refaire/paquet.deb '$T/paquet.deb'" \
  trixie /dev/null \
  "deb $D trixie main" "deb $D trixie-updates main" "deb $S trixie-security main" \
  "deb-src $D trixie main" "deb-src $D trixie-updates main" "deb-src $S trixie-security main" >&2
[ -s "$T/paquet.deb" ] || exit 0
[ "$(dpkg-deb -W --showformat='${Package} ${Version}' "$T/paquet.deb")" = "libexpat1 $ATTENDUE+socle1" ] || { echo "libexpat1 : paquet refait inattendu" >&2; exit 1; }
F="$OUT/libexpat1_${ATTENDUE}+socle1_$(dpkg-deb -f "$T/paquet.deb" Architecture).deb"
install -m 0644 "$T/paquet.deb" "$F"
echo "$F"
