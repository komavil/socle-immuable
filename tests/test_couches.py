# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance à deux images (socle, appli) sans root ni VM :
  - bin/socle_couches.py : manifeste signé (vraies signatures gpg, clés jetables), type et nom, compatibilité, liste
    signée des paires validées, chemin de mise à jour, une image à la fois ;
  - initramfs/socle-couches (busybox sh) : mêmes refus au démarrage, essai décompté, retour à la version en service ;
  - construction/garde_fou_couche.py : l'image de l'appli n'enlève ni ne modifie rien du socle.
veritysetup, blkid et le montage sont simulés : la vérification bloc par bloc réelle est faite par le banc
(outils/banc-deux-images.py)."""
import json
import hashlib
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent.parent
RH_A1, RH_A2 = 'c' * 64, 'd' * 64
N1, N2 = '6.12.0-test', '6.12.1-test'

pytestmark = pytest.mark.skipif(not shutil.which('gpg') or not shutil.which('gpgv'), reason='gpg / gpgv absents')


def charger(nom, chemin):
    spec = importlib.util.spec_from_file_location(nom, chemin)
    m = importlib.util.module_from_spec(spec)
    sys.modules[nom] = m
    spec.loader.exec_module(m)
    return m


# ---------------------------------------------------------------------------------------------- clés jetables
@pytest.fixture(scope='session')
def cles(tmp_path_factory):
    """Trousseaux de test : socle, kyslog, kisk (autre appli connue du socle), intrus (clé inconnue du socle)."""
    base = tmp_path_factory.mktemp('cles')
    pub = base / 'pub'
    pub.mkdir()
    homes = {}
    for n in ('socle', 'kyslog', 'kisk', 'intrus'):
        h = base / n
        h.mkdir(mode=0o700)
        subprocess.run(['gpg', '--homedir', str(h), '--batch', '--passphrase', '', '--quick-generate-key',
                        f'TEST {n} <test-{n}@invalid>', 'ed25519', 'sign', 'never'], check=True, capture_output=True)
        if n != 'intrus':
            subprocess.run(['gpg', '--homedir', str(h), '--batch', '--yes', '--output', str(pub / f'{n}.gpg'), '--export'],
                           check=True, capture_output=True)
        homes[n] = h
    return {'pub': pub, 'homes': homes}


def signer(cles, qui, fichier):
    sig = str(fichier) + '.sig'
    if os.path.exists(sig):
        os.unlink(sig)
    subprocess.run(['gpg', '--homedir', str(cles['homes'][qui]), '--batch', '--yes', '--pinentry-mode', 'loopback',
                    '--passphrase', '', '--detach-sign', '--output', sig, str(fichier)], check=True, capture_output=True)


def manifeste(app, version, rh, **k):
    l = ['MANIFESTE=1', f'COUCHE={k.get("couche", "appli")}', f'APP={app}', f'LABEL={app.upper()}', f'VERSION={version}',
         'KSOCLE=0.5.3', f'ROOTHASH={rh}', f'ARCHITECTURE={k.get("arch", "x86-64")}',
         f'SOCLE_MIN={k.get("smin", "0.0.1")}', f'SOCLE_MAX={k.get("smax", "0.0.9")}']
    l += [f'SYSEXT_LEVEL={n}' for n in k.get('niveaux', ['1'])]
    l += [f'NOYAU={n}' for n in k.get('noyaux', [])]
    l += [f'REPRIS={c}:{h}' for c, hs in k.get('repris', {}).items() for h in hs]
    return '\n'.join(l) + '\n'


# ---------------------------------------------------------------------------------------------- machine simulée
class Machine:
    """ESP, image du socle montée et état du démarrage dans un dossier temporaire."""

    def __init__(self, tmp, cles, socle='0.0.1', appli='1.7.0'):
        self.tmp, self.cles = tmp, cles
        self.esp = tmp / 'efi'
        self.bas = tmp / 'lower'
        self.lib = self.bas / 'usr/lib/socle-immuable'
        self.d = self.esp / 'socle/couches/appli'
        self.d.mkdir(parents=True)
        (self.esp / 'EFI/Linux').mkdir(parents=True)
        (self.lib / 'cles').mkdir(parents=True)
        (self.bas / 'usr/lib/modules' / N1).mkdir(parents=True)
        (self.bas / 'etc').mkdir()
        (self.bas / 'etc/issue').write_text('socle\n')
        for n in ('socle', 'kyslog', 'kisk'):
            shutil.copy(cles['pub'] / f'{n}.gpg', self.lib / 'cles' / f'{n}.gpg')
        self.socle_version(socle)
        (self.esp / 'socle/produit').write_text('kyslog\n')
        self.poser('kyslog', appli, RH_A1)
        (self.d / 'actif').write_text(appli + '\n')
        (self.esp / f'EFI/Linux/socle_{socle}.efi').write_bytes(b'uki')
        self.etat = {'couches': '2', 'media': 'disque', 'produit': 'kyslog', 'roothash': 'e' * 64, 'appli_version': appli,
                     'appli_roothash': RH_A1}

    def socle_version(self, v, niveau='1'):
        (self.bas / 'usr/lib/os-release').write_text(f'ID=debian\nIMAGE_ID=socle\nIMAGE_VERSION={v}\nSYSEXT_LEVEL={niveau}\n')

    def poser(self, app, version, rh, signataire=None, dossier=None, **k):
        d = dossier or self.d
        d.mkdir(parents=True, exist_ok=True)
        f = d / f'{app}_{version}.manifeste'
        f.write_text(manifeste(app, version, rh, **k))
        signer(self.cles, signataire or app, f)
        return f

    def paires(self, dossier, liste, serie=1, signataire='kyslog', app='kyslog', courante=None, noyaux=None, niveaux=None):
        dossier.mkdir(parents=True, exist_ok=True)
        f = dossier / 'kyslog.paires'
        socles = sorted({p.split(':')[0] for p in liste})
        f.write_text(f'PAIRES=1\nAPP={app}\nSERIE={serie}\nCOURANTE={courante or liste[-1]}\n'
                     + ''.join(f'SOCLE={v}:{(noyaux or {}).get(v, N1)}:{(niveaux or {}).get(v, "1")}\n' for v in socles)
                     + ''.join(f'PAIRE={t}\n' for t in liste))
        signer(self.cles, signataire, f)
        return f


@pytest.fixture
def machine(tmp_path, cles, monkeypatch):
    m = Machine(tmp_path, cles)
    S = charger('socle_test_couches', ICI / 'bin' / 'socle.py')
    C = S._couches()
    run = tmp_path / 'run'
    run.mkdir()
    monkeypatch.setattr(S, 'ESP', str(m.esp))
    monkeypatch.setattr(S, 'LIB', str(m.lib))
    monkeypatch.setattr(S, 'RUN', str(run))
    monkeypatch.setattr(C, 'SOCLE_BAS', str(m.bas))
    monkeypatch.setattr(S, 'etat_initramfs', lambda: dict(m.etat))
    monkeypatch.setattr(S, 'os_release', lambda: dict(l.split('=', 1) for l in (m.bas / 'usr/lib/os-release').read_text().split()))
    monkeypatch.setattr(S, 'efivar', lambda n: None)
    monkeypatch.setattr(S, 'journal', lambda *a, **k: None)
    monkeypatch.setattr(S, 'alerte', lambda *a, **k: None)
    m.S, m.C = S, C
    return m


# ---------------------------------------------------------------------------------------------- manifeste signé
def verifier(machine, f, version=None):
    return machine.C.manifeste_verifie(str(f), str(f) + '.sig', 'appli', 'kyslog', version)


def test_manifeste_signe_par_sa_cle_accepte(machine):
    m = verifier(machine, machine.d / 'kyslog_1.7.0.manifeste', '1.7.0')
    assert m['ROOTHASH'] == RH_A1 and m['KSOCLE'] == '0.5.3' and m['SYSEXT_LEVEL'] == ['1'] and m['NOYAU'] == []


def test_manifeste_modifie_dun_octet_refuse(machine):
    f = machine.d / 'kyslog_1.7.0.manifeste'
    f.write_text(f.read_text().replace(RH_A1, 'c' * 63 + 'e'))       # empreinte d'une image modifiée
    with pytest.raises(machine.S.SocleErreur, match='signature refusée'):
        verifier(machine, f, '1.7.0')


def test_manifeste_signe_par_une_cle_inconnue_refuse(machine):
    f = machine.poser('kyslog', '1.7.1', RH_A2, signataire='intrus')
    with pytest.raises(machine.S.SocleErreur, match='signature refusée.*clé inconnue'):
        verifier(machine, f, '1.7.1')


def renommer(f, cible):
    f.rename(cible)
    Path(str(f) + '.sig').rename(str(cible) + '.sig')
    return cible


def test_image_dune_autre_appli_refusee(machine):
    # une vraie image de kisk, signée par la vraie clé de kisk (connue du socle), renommée en kyslog
    f = machine.poser('kisk', '1.7.1', RH_A2)
    with pytest.raises(machine.S.SocleErreur, match='autre origine.*« kisk »'):
        verifier(machine, renommer(f, machine.d / 'kyslog_1.7.1.manifeste'), '1.7.1')


def test_manifeste_dune_autre_appli_signe_par_la_bonne_cle_refuse(machine):
    f = machine.poser('kisk', '1.7.1', RH_A2, signataire='kyslog')
    with pytest.raises(machine.S.SocleErreur, match='autre appli'):
        verifier(machine, f)


def test_image_dun_autre_type_refusee(machine):
    f = machine.poser('kyslog', '1.7.1', RH_A2, couche='ksocle')
    with pytest.raises(machine.S.SocleErreur, match='autre type'):
        verifier(machine, f)


def test_manifeste_mal_forme_ou_lien_refuse(machine):
    f = machine.tmp / 'z.manifeste'
    f.write_text('MANIFESTE=1\nAPP=$(reboot)\n')
    signer(machine.cles, 'kyslog', f)
    with pytest.raises(machine.S.SocleErreur, match='mal formé'):
        verifier(machine, f)
    lien = machine.tmp / 'l.manifeste'
    lien.symlink_to(f)
    shutil.copy(str(f) + '.sig', str(lien) + '.sig')
    with pytest.raises(machine.S.SocleErreur, match='fichier ordinaire'):
        verifier(machine, lien)


# ---------------------------------------------------------------------------------------------- compatibilité
REGLES = [
    ({}, None),
    ({'niveaux': ['2']}, 'niveau 2, ce socle'),
    ({'niveaux': ['1', '2']}, None),
    ({'niveaux': []}, 'niveau ?'),
    ({'smin': '0.0.2'}, 'accepte le socle de 0.0.2 à 0.0.9, ce socle est en 0.0.1'),
    ({'smin': '0.0.0', 'smax': '0.0.0'}, 'accepte le socle de 0.0.0 à 0.0.0'),
    ({'smax': 'x'}, 'sans plage de versions du socle'),
    ({'arch': 'arm64'}, 'architecture arm64'),
    ({'noyaux': [N2]}, f'compilés pour le noyau {N2}, ce socle a le noyau {N1}'),
    ({'noyaux': [N1]}, None),
    ({'noyaux': [N2, N1]}, None),                                # courant et précédent
    ({'noyaux': ['6.12.0-tes']}, 'compilés pour le noyau'),        # comparaison exacte, jamais un préfixe
    ({'noyaux': ['']}, 'compilés pour le noyau'),
    ({'repris': {'/etc/issue': ['0' * 64]}}, 'le socle a changé /etc/issue'),
    ({'repris': {'/etc/absent': ['0' * 64]}}, 'le socle a changé /etc/absent'),
    ({'repris': {'/etc/issue': ['0' * 64, 'BON']}}, None),         # empreintes du socle précédent et du courant
]


def regle(machine, k):
    if 'repris' in k:
        bon = machine.S.sha256_fichier(str(machine.bas / 'etc/issue'))
        k = k | {'repris': {c: [bon if h == 'BON' else h for h in hs] for c, hs in k['repris'].items()}}
    return k


@pytest.mark.parametrize('k, attendu', REGLES)
def test_regle_de_compatibilite(machine, k, attendu):
    m = machine.C.manifeste_analyser(manifeste('kyslog', '1.7.0', RH_A1, **regle(machine, k)))
    r = machine.C.compatible(m, machine.C.socle_info())
    assert (r is None) if attendu is None else (r and attendu in r), r


@pytest.mark.parametrize('k, attendu', REGLES)
def test_initramfs_applique_la_meme_regle(machine, k, attendu):
    """Même manifeste, même verdict et mêmes mots des deux côtés (démarrage et écriture)."""
    f = machine.poser('kyslog', '1.7.1', RH_A2, **regle(machine, k))
    r = machine.C.compatible(machine.C.manifeste_analyser(f.read_text()), machine.C.socle_info())
    essai(machine, '1.7.1')
    p = initramfs(machine, CHARGER)
    if attendu is None:
        assert 'APPLI 1.7.1' in p.stdout, p.stdout + p.stderr
    else:
        assert f'IMAGE DE L\'APPLI REFUSÉE (kyslog 1.7.1) : {r}\n' in p.stdout, (r, p.stdout + p.stderr)
        assert 'APPLI 1.7.0' in p.stdout


def test_compatibilite_des_images_en_service(machine):
    assert machine.C.compatibilite()['ok'] is True
    machine.socle_version('0.0.1', niveau='2')
    c = machine.C.compatibilite()
    assert c['ok'] is False and 'niveau' in c['detail']


def test_compat_cli(machine):
    f = machine.d / 'kyslog_1.7.0.manifeste'
    assert machine.C.compat_cli(str(machine.bas), str(f))['ok'] is True
    machine.socle_version('0.1.0')
    r = machine.C.compat_cli(str(machine.bas), str(f))
    assert r['ok'] is False and 'accepte le socle' in r['raison']


# ---------------------------------------------------------------------------------------------- une image à la fois
def test_une_seule_mise_a_jour_en_attente(machine):
    assert machine.C.en_attente() == []
    machine.C.essai_ecrire('1.7.1')
    assert machine.C.en_attente() == ['kyslog 1.7.1']
    for geste in (lambda: machine.C.maj_appliquer(str(machine.tmp / 'source')), lambda: machine.C.controler_bascule('socle', '0.0.1')):
        with pytest.raises(machine.S.SocleErreur, match='une seule image à la fois'):
            geste()


def test_socle_a_lessai_bloque_lappli(machine):
    (machine.esp / 'EFI/Linux/socle_0.0.2+2.efi').write_bytes(b'uki')
    assert machine.C.en_attente() == ['socle 0.0.2']
    with pytest.raises(machine.S.SocleErreur, match='une seule image à la fois'):
        machine.C.maj_appliquer(str(machine.tmp / 'source'))


def test_maj_refusee_si_une_autre_tourne(machine):
    with machine.S._verrou_maj() as pris:
        assert pris
        with pytest.raises(machine.S.SocleErreur, match='déjà en cours'):
            machine.C.maj_appliquer(str(machine.tmp / 'source'))


def test_essai_valide_par_un_demarrage_sain(machine):
    machine.poser('kyslog', '1.7.1', RH_A2)
    machine.C.essai_ecrire('1.7.1', 1)
    machine.etat.update(appli_version='1.7.1', appli_roothash=RH_A2)
    assert machine.C.essai_en_cours() == 'kyslog'
    machine.C.sain_ok()
    assert machine.C.actif_lire() == '1.7.1' and machine.C.essai_lire() is None and machine.C.en_attente() == []


def test_essai_refuse_au_demarrage_ferme_et_signale(machine):
    machine.C.essai_ecrire('1.7.1', 0)                  # l'initramfs l'a refusée : version en service gardée
    (machine.d / 'refus').write_text('2026-12-28T10:00:00Z kyslog 1.7.1 : image modifiée\n')
    vus = []
    machine.S.alerte = lambda code, niveau, msg, **k: vus.append((code, niveau, msg))
    machine.C.sain_ok()
    assert machine.C.actif_lire() == '1.7.0' and machine.C.essai_lire() is None
    assert vus and vus[0][1] == 'danger' and 'image modifiée' in vus[0][2]


# ---------------------------------------------------------------------------------------------- paires validées, chemin
def source(machine, liste, **k):
    src = machine.tmp / 'source'
    machine.paires(src, liste, **k)
    return src


def test_liste_des_paires_signee_exigee(machine):
    src = machine.tmp / 'source'
    src.mkdir()
    r = machine.C.maj_verifier(str(src))
    assert r['code'] == 1 and 'paires validées absente' in r['erreur']
    for qui in ('intrus', 'kisk'):
        machine.paires(src, ['0.0.1:1.7.0'], signataire=qui)
        assert 'signature' in machine.C.maj_verifier(str(src))['erreur']


@pytest.mark.parametrize('texte, attendu', [
    ('PAIRES=1\nAPP=kisk\nSERIE=1\nCOURANTE=0.0.1:1.7.0\nSOCLE=0.0.1:k:1\nPAIRE=0.0.1:1.7.0\n', 'pas celle de « kyslog »'),
    ('PAIRES=1\nAPP=kyslog\nSERIE=1\nCOURANTE=0.0.1:1.7.0\nPAIRE=0.0.1:1.7.0\n', 'sans ligne SOCLE'),
    ('PAIRES=1\nAPP=kyslog\nSERIE=1\nCOURANTE=0.0.1:1.7.1\nSOCLE=0.0.1:k:1\nPAIRE=0.0.1:1.7.0\n', 'courante n\'y figure pas'),
    ('PAIRES=1\nAPP=kyslog\nSERIE=1\nCOURANTE=0.0.1:1.7.0:9\nSOCLE=0.0.1:k:1\nPAIRE=0.0.1:1.7.0\n', 'paire invalide'),
    ('PAIRES=1\nAPP=kyslog\nSERIE=1\nCOURANTE=0.0.1:1.7.0\nSOCLE=0.0.1::1\nPAIRE=0.0.1:1.7.0\n', 'ligne SOCLE invalide'),
    ('PAIRES=1;reboot\n', 'mal formée'),
])
def test_liste_des_paires_invalide(machine, texte, attendu):
    with pytest.raises(machine.S.SocleErreur, match=attendu):
        machine.C.paires_analyser(texte, 'kyslog')


def test_a_jour(machine):
    r = machine.C.maj_verifier(str(source(machine, ['0.0.1:1.7.0'])))
    assert r['code'] == 0 and r['nouvelle'] is None and r['chemin'] == 'à jour' and r['support'] == 'courante'



@pytest.mark.parametrize('jours, etat', [(1, 'recente'), (200, 'ancienne')])
def test_miroir_fige_signale(machine, monkeypatch, jours, etat):
    """A-4 : « à jour » d'après une liste signée vieille de 200 jours = signalé, dans la réponse, l'état et une alerte."""
    alertes = []
    monkeypatch.setattr(machine.S, 'alerte', lambda code, niveau, msg, *a: alertes.append((code, niveau)))
    src = source(machine, ['0.0.1:1.7.0'])
    f = src / 'kyslog.paires'
    date = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - jours * 86400))
    f.write_text(f.read_text().replace('SERIE=1\n', f'SERIE=1\nDATE={date}\n'))
    signer(machine.cles, 'kyslog', f)
    r = machine.C.maj_verifier(str(src))
    assert r['chemin'] == 'à jour' and r['publication']['etat'] == etat and r['publication']['jours'] == jours
    assert ('socle-publication-ancienne', 'warning' if etat == 'ancienne' else 'ok') in alertes

def test_liste_plus_ancienne_refusee(machine):
    machine.paires(machine.d, ['0.0.1:1.7.0'], serie=5)
    assert 'plus ancienne' in machine.C.maj_verifier(str(source(machine, ['0.0.1:1.7.0'], serie=4)))['erreur']


def test_fenetre_supportee(machine):
    l = machine.C.paires_analyser(machine.paires(machine.d, ['0.0.1:1.7.0', '0.0.2:1.7.1', '0.0.3:1.7.2']).read_text(), 'kyslog')
    assert [machine.C.support(p, l) for p in (('0.0.3', '1.7.2'), ('0.0.2', '1.7.1'), ('0.0.1', '1.7.0'), ('0.0.9', '1.7.0'))] \
        == ['courante', 'precedente', 'ancienne', 'inconnue']


def test_chemin_socle_puis_appli_deux_redemarrages(machine):
    """Appliance en retard sur les deux images : passage direct à la dernière paire, socle d'abord."""
    src = source(machine, ['0.0.1:1.7.0', '0.0.2:1.7.1', '0.0.3:1.7.2'], serie=3, noyaux={'0.0.3': N2})
    machine.poser('kyslog', '1.7.2', RH_A2, dossier=src, smin='0.0.3')
    r = machine.C.maj_verifier(str(src))
    assert r['erreur'] is None and r['cible'] == '0.0.3:1.7.2'
    assert [e['paire'] for e in r['etapes']] == ['0.0.3:1.7.0', '0.0.3:1.7.2'] and [e['couche'] for e in r['etapes']] == ['socle', 'appli']
    assert r['chemin'] == '2 étapes, 2 redémarrages' and r['etapes'][0]['valide_au_banc'] is False


def test_chemin_appli_dabord_si_ses_modules_couvrent_les_deux_noyaux(machine):
    """Appli à modules noyau : l'image en service refuse le noyau suivant, la nouvelle accepte l'ancien et le nouveau."""
    machine.poser('kyslog', '1.7.0', RH_A1, noyaux=[N1])
    src = source(machine, ['0.0.1:1.7.0', '0.0.2:1.7.1'], serie=2, noyaux={'0.0.2': N2})
    machine.poser('kyslog', '1.7.1', RH_A2, dossier=src, noyaux=[N2, N1], smax='0.0.2')
    r = machine.C.maj_verifier(str(src))
    assert [e['couche'] for e in r['etapes']] == ['appli', 'socle'], r


def test_chemin_par_une_paire_intermediaire(machine):
    """Deux noyaux de retard : seule la version intermédiaire tourne sur l'ancien noyau et sur le suivant."""
    N3 = '6.12.2-test'
    machine.poser('kyslog', '1.7.0', RH_A1, noyaux=[N1])
    src = source(machine, ['0.0.1:1.7.0', '0.0.2:1.7.1', '0.0.3:1.7.2'], serie=3, noyaux={'0.0.2': N2, '0.0.3': N3})
    machine.poser('kyslog', '1.7.1', RH_A2, dossier=src, noyaux=[N2, N1])
    machine.poser('kyslog', '1.7.2', RH_A2, dossier=src, noyaux=[N3, N2])
    r = machine.C.maj_verifier(str(src))
    assert [e['paire'] for e in r['etapes']] == ['0.0.1:1.7.1', '0.0.2:1.7.1', '0.0.2:1.7.2', '0.0.3:1.7.2'], r
    # sans la version intermédiaire : refus expliqué, rien n'est tenté
    (src / 'kyslog_1.7.1.manifeste').unlink()
    r = machine.C.maj_verifier(str(src))
    assert r['code'] == 1 and 'aucun chemin' in r['erreur'] and r['etapes'] == []


def test_la_liste_ne_remplace_jamais_la_compatibilite_declaree(machine):
    """Une paire de la liste que le manifeste refuse serait refusée au démarrage : elle n'est jamais proposée."""
    src = source(machine, ['0.0.1:1.7.0', '0.0.1:1.7.1'], serie=2)
    machine.poser('kyslog', '1.7.1', RH_A2, dossier=src, smin='0.0.5')
    r = machine.C.maj_verifier(str(src))
    assert r['code'] == 1 and 'accepte le socle de 0.0.5' in r['erreur']


def test_pas_de_retour_arriere_par_mise_a_jour(machine):
    machine.etat.update(appli_version='1.7.5')
    machine.poser('kyslog', '1.7.5', RH_A1)
    assert 'plus récent que la paire validée' in machine.C.maj_verifier(str(source(machine, ['0.0.1:1.7.0'])))['erreur']


def test_manifeste_cible_dune_autre_cle_refuse_avant_tout(machine):
    src = source(machine, ['0.0.1:1.7.0', '0.0.1:1.7.1'], serie=2)
    machine.poser('kyslog', '1.7.1', RH_A2, dossier=src, signataire='intrus')
    assert 'signature refusée' in machine.C.maj_verifier(str(src))['erreur']


def test_sources_par_internet(machine, monkeypatch):
    """GitHub : liste dans la dernière publication de l'appli, chaque version dans la sienne ; miroir : tout à plat."""
    C, S = machine.C, machine.S
    (machine.lib / 'socle.conf').write_text('SOCLE_DEPOT=exemple/socle\n')
    monkeypatch.setattr(S, 'app_conf', lambda: {'SOCLE_GITHUB': 'exemple/kyslog'})
    assert C._base('appli', None, None) == 'https://github.com/exemple/kyslog/releases/latest/download'
    assert C._base('appli', None, '1.7.1') == 'https://github.com/exemple/kyslog/releases/download/v1.7.1'
    assert C._base('socle', None, '0.0.2') == 'https://github.com/exemple/socle/releases/download/v0.0.2'
    monkeypatch.setattr(S, 'app_conf', lambda: {'SOCLE_MAJ_URL': 'https://miroir.example/x'})
    assert C._base('socle', None, '0.0.2') == C._base('appli', None, None) == 'https://miroir.example/x'
    monkeypatch.setattr(S, 'app_conf', lambda: {'SOCLE_MAJ_URL': 'http://miroir.example/x'})
    with pytest.raises(S.SocleErreur, match='https'):
        C._base('appli', None, None)
    monkeypatch.setattr(S, 'app_conf', lambda: {})
    with pytest.raises(S.SocleErreur, match='non réglée'):
        C._base('appli', None, None)


# ---------------------------------------------------------------------------------------------- retour arrière manuel
def test_bascule_seulement_vers_une_paire_validee_et_compatible(machine):
    C, S = machine.C, machine.S
    machine.poser('kyslog', '1.6.9', RH_A2)
    with pytest.raises(S.SocleErreur, match='aucune liste signée'):
        C.controler_bascule('appli', '1.6.9')
    machine.paires(machine.d, ['0.0.0:1.7.0', '0.0.1:1.6.9', '0.0.1:1.7.0'], noyaux={'0.0.0': N2})
    C.controler_bascule('appli', '1.6.9')
    with pytest.raises(S.SocleErreur, match='pas dans la liste'):
        C.controler_bascule('appli', '1.6.8')
    with pytest.raises(S.SocleErreur, match='accepte le socle de 0.0.1'):
        C.controler_bascule('socle', '0.0.0')
    machine.poser('kyslog', '1.7.0', RH_A1, smin='0.0.0', noyaux=[N1])
    with pytest.raises(S.SocleErreur, match='noyau'):              # paire validée jadis, modules d'un autre noyau
        C.controler_bascule('socle', '0.0.0')
    machine.poser('kyslog', '1.7.0', RH_A1, smin='0.0.0')
    C.controler_bascule('socle', '0.0.0')


def test_bascule_de_lappli_remise_a_lessai(machine, monkeypatch):
    C, S = machine.C, machine.S
    machine.poser('kyslog', '1.6.9', RH_A2)
    machine.paires(machine.d, ['0.0.1:1.6.9', '0.0.1:1.7.0'])
    monkeypatch.setattr(S, 'table_partitions', lambda: partitions(machine, libre='kyslog_1.6.9'))
    gestes = []
    vrai = subprocess.run
    monkeypatch.setattr(subprocess, 'run', lambda a, *x, **k: (gestes.append(a), subprocess.CompletedProcess(a, 0, '', ''))[1]
                        if a[0] == 'systemctl' else vrai(a, *x, **k))
    S.basculer('1.6.9', S.CONSOLE, 'appli')
    assert C.essai_lire() == {'version': '1.6.9', 'restants': 2} and gestes == [['systemctl', 'reboot', '-i']]
    assert C.actif_lire() == '1.7.0'


# ---------------------------------------------------------------------------------------------- écriture
def partitions(machine, libre='_appli_vide', p8='/dev/sda8', p9='/dev/sda9'):
    C, S = machine.C, machine.S
    return [
        {'node': '/dev/sda6', 'type': C.T_USR, 'name': 'kyslog_1.7.0', 'uuid': S.uuid_de(RH_A1[:32]), 'size': 16},
        {'node': '/dev/sda7', 'type': C.T_USR_VERITY, 'name': 'kyslog_1.7.0_verity', 'uuid': S.uuid_de(RH_A1[32:]), 'size': 2},
        {'node': p8, 'type': C.T_USR, 'name': libre, 'uuid': 'x', 'size': 16},
        {'node': p9, 'type': C.T_USR_VERITY, 'name': libre + '_verity', 'uuid': 'y', 'size': 2}]


@pytest.fixture
def ecriture(machine, monkeypatch):
    """Source 1.7.1, deux fichiers tenant lieu de partitions 8 et 9, gestes relevés ; verity_ko simule une image
    altérée."""
    C, S = machine.C, machine.S
    src = source(machine, ['0.0.1:1.7.0', '0.0.1:1.7.1'], serie=2)
    machine.poser('kyslog', '1.7.1', RH_A2, dossier=src)
    (src / f'kyslog_1.7.1_{S.uuid_de(RH_A2[:32])}.appli.raw').write_bytes(b'IMAGE' * 1000)
    (src / f'kyslog_1.7.1_{S.uuid_de(RH_A2[32:])}.appli-verity.raw').write_bytes(b'ARBRE' * 100)
    p8, p9 = machine.tmp / 'p8', machine.tmp / 'p9'
    p8.write_bytes(b'\0' * 8192)
    p9.write_bytes(b'\0' * 1024)
    machine.gestes, machine.verity_ko, machine.src, machine.p8 = [], False, src, p8
    machine.parts = parts = partitions(machine, p8=str(p8), p9=str(p9))

    def faux_run(argv, check=True, **k):
        if argv[0] == 'gpgv':
            return subprocess.run(argv, capture_output=True, text=True)
        machine.gestes.append(' '.join(argv))
        if argv[0] == 'sfdisk' and '--part-label' in argv:
            parts[int(argv[-2]) - 6]['name'] = argv[-1]
        ko = argv[0] == 'veritysetup' and machine.verity_ko
        return subprocess.CompletedProcess(argv, 1 if ko else 0, '', 'Verification failed' if ko else '')

    copie = machine.tmp / 'copie'
    monkeypatch.setattr(S, 'run', faux_run)
    monkeypatch.setattr(S, 'table_partitions', lambda: parts)
    monkeypatch.setattr(S, 'disque', lambda: 'sda')
    monkeypatch.setattr(S, '_purger_copies', lambda: None)
    monkeypatch.setattr(S, '_dossier_copie', lambda besoin: (copie.mkdir(exist_ok=True), str(copie))[1])
    return machine


def test_ecriture_de_lappli(ecriture):
    """Ordre des gestes, manifeste, essai, liste."""
    m, C, S = ecriture, ecriture.C, ecriture.S
    r = C.maj_appliquer(str(m.src))
    assert r['resultat'] == 'écrite' and r['couche'] == 'appli' and r['version'] == '1.7.1' and r['redemarrage_requis']
    assert m.p8.read_bytes().startswith(b'IMAGE' * 1000)
    assert C.essai_lire() == {'version': '1.7.1', 'restants': 2}
    assert C.actif_lire() == '1.7.0'                       # rien n'est en service avant un démarrage sain
    assert (m.d / 'kyslog_1.7.1.manifeste.sig').exists() and C.paires_installees()['serie'] == 2
    assert [p['name'] for p in m.parts] == ['kyslog_1.7.0', 'kyslog_1.7.0_verity', 'kyslog_1.7.1', 'kyslog_1.7.1_verity']
    # l'emplacement est d'abord marqué libre, l'image relue AVANT de recevoir son identité
    i_vide = next(i for i, g in enumerate(m.gestes) if '_appli_vide' in g)
    i_verif = [i for i, g in enumerate(m.gestes) if g.startswith('veritysetup verify')]
    i_uuid = next(i for i, g in enumerate(m.gestes) if '--part-uuid' in g)
    assert len(i_verif) == 2 and i_verif[0] < i_vide < i_verif[1] < i_uuid
    assert not (m.tmp / 'copie').exists()
    with pytest.raises(S.SocleErreur, match='une seule image à la fois'):      # seconde écriture sans redémarrage
        C.maj_appliquer(str(m.src))


def test_image_modifiee_refusee_avant_ecriture(ecriture):
    ecriture.verity_ko = True
    with pytest.raises(ecriture.S.SocleErreur, match='image modifiée'):
        ecriture.C.maj_appliquer(str(ecriture.src))
    assert not any('sfdisk' in g for g in ecriture.gestes) and ecriture.C.essai_lire() is None
    assert ecriture.p8.read_bytes() == b'\0' * 8192


def test_etape_attendue_exigee(ecriture):
    with pytest.raises(ecriture.S.SocleErreur, match='l\'étape suivante du chemin est kyslog 1.7.1, pas « socle »'):
        ecriture.C.maj_appliquer(str(ecriture.src), 'socle')


def test_fichier_plus_grand_que_lemplacement_refuse(ecriture):
    next(ecriture.src.glob('*.appli.raw')).write_bytes(b'x' * 8193)
    with pytest.raises(ecriture.S.SocleErreur, match='plus grand que la place prévue'):
        ecriture.C.maj_appliquer(str(ecriture.src))
    assert not any('sfdisk' in g for g in ecriture.gestes)


def test_socle_abandonne_reecrit_pour_de_bon(ecriture):
    """Une version du socle en échec (+0-2) n'est pas prise pour une version installée par systemd-sysupdate."""
    m = ecriture
    uki = m.esp / 'EFI/Linux/socle_0.0.2+0-2.efi'
    uki.write_bytes(b'uki')
    m.parts.append({'node': '/dev/sda4', 'type': 'x', 'name': 'socle_0.0.2', 'uuid': 'z', 'size': 1})
    m.C._oublier_echec('0.0.2')
    assert not uki.exists() and any(g.endswith('--part-label /dev/sda 4 _empty') for g in m.gestes)


def test_socle_qui_refuse_lappli_en_service_jamais_ecrit(machine, monkeypatch):
    """Image du socle candidate montée puis comparée au manifeste de l'appli en service, avant toute écriture."""
    C, S = machine.C, machine.S

    def monter(argv, check=True, **k):
        if argv[0] == 'gpgv':
            return subprocess.run(argv, capture_output=True, text=True)
        if argv[0] == 'mount':
            shutil.copytree(machine.bas, argv[-1], dirs_exist_ok=True)
        if argv[0] == 'umount':
            shutil.rmtree(argv[-1])
            os.mkdir(argv[-1])
        return subprocess.CompletedProcess(argv, 0, '', '')
    monkeypatch.setattr(S, 'run', monter)
    C._controler_socle('image', '0.0.1')
    with pytest.raises(S.SocleErreur, match='version 0.0.1 au lieu de 0.0.2'):
        C._controler_socle('image', '0.0.2')
    machine.socle_version('0.0.2', niveau='2')
    with pytest.raises(S.SocleErreur, match='kyslog 1.7.0 en service ne l\'accepte pas'):
        C._controler_socle('image', '0.0.2')
    (machine.lib / 'cles/kyslog.gpg').unlink()
    with pytest.raises(S.SocleErreur, match='ne connaît pas « kyslog »'):
        C._controler_socle('image', '0.0.2')


# ---------------------------------------------------------------------------------------------- état, intégrité
def test_etat_deux_lignes(machine, monkeypatch):
    machine.paires(machine.d, ['0.0.1:1.7.0'])
    monkeypatch.setattr(machine.S, 'table_partitions', lambda: partitions(machine))
    e = machine.C.etat()
    assert [l['couche'] for l in e['images']] == ['socle', 'appli']
    assert e['images'][0]['noyau'] == N1 and e['images'][1]['ksocle'] == '0.5.3'
    assert e['paire'] == '0.0.1:1.7.0' and e['paire_valide'] and e['support'] == 'courante' and e['compatibilite']['ok']
    assert [x['en_service'] for x in e['images'][1]['emplacements']] == [True, False]


def test_integrite_de_lappli(ecriture):
    vus = {}
    ecriture.C.integrite(lambda nom, ok, detail: vus.__setitem__(nom, ok))
    assert vus['appli : image'] and vus['appli : manifeste signé'] and vus['compatibilité socle / appli']
    ecriture.verity_ko = True
    ecriture.C.integrite(lambda nom, ok, detail: vus.__setitem__(nom, ok))
    assert vus['appli : image'] is False
    ecriture.etat['socle_seul'] = '1'
    vus.clear()
    ecriture.C.integrite(lambda nom, ok, detail: vus.__setitem__(nom, ok))
    assert vus == {'image de l\'appli': False}


def test_attestation_de_lappli(ecriture):
    ecriture.poser('kyslog', '1.7.0', RH_A1, dossier=ecriture.src)
    out = {'controles': []}
    ecriture.C.attester(str(ecriture.src), out)
    assert out['appli']['ok'] and out['controles'][0]['ok']
    ecriture.poser('kyslog', '1.7.0', RH_A2, dossier=ecriture.src)
    out = {'controles': []}
    ecriture.C.attester(str(ecriture.src), out)
    assert out['appli']['detail'] == 'DIFFÉRENTE'


# ---------------------------------------------------------------------------------------------- initramfs (busybox sh)
ENTETE = r"""
set -u
SOCLE="$T/run-init"; SOCLE_BAS="$T/lower"; COUCHE_ESP="$T/efi"; disque=sda
mkdir -p "$SOCLE"; : > "$SOCLE/etat-couches"
socle_log() { echo "LOG: $*"; }
COUCHE_UNAME_R=6.12.0-test
COUCHE_VERITYSETUP="$T/faux-veritysetup"
. "$SCRIPT"
couche_partition() { echo "/dev/faux-$1"; }
couche_ouvrir() { echo "OUVERT $1 $2 $couche_rh" >> "$T/ouvert"; return 0; }
"""


def initramfs(machine, corps, verity_ko=''):
    """Lance un bout de shell avec initramfs/socle-couches sourcé (busybox sh, comme dans l'initramfs)."""
    faux = machine.tmp / 'faux-veritysetup'
    faux.write_text(f'#!/bin/sh\n[ "$1" = verify ] || exit 0\ncase "$4" in {verity_ko or "aucune"}) echo "Verification failed"; exit 1 ;; esac\nexit 0\n')
    faux.chmod(0o755)
    sh = ['busybox', 'sh'] if shutil.which('busybox') else ['sh']
    entete = ENTETE
    return subprocess.run(sh + ['-c', entete + corps], capture_output=True, text=True,
                          env={'T': str(machine.tmp), 'SCRIPT': str(ICI / 'initramfs/socle-couches'), 'PATH': os.environ['PATH']})


CHARGER = ('if couche_charger "$(couche_produit)"; then echo "APPLI $pile_appli_version ($pile_appli_origine)"; '
           'else echo "AUCUNE APPLI"; fi\ncat "$SOCLE/etat-couches"\n')


def essai(machine, version, n=2):
    (machine.d / 'essai').write_text(f'VERSION={version}\nESSAIS={n}\n')


def test_initramfs_demarrage_normal(machine):
    p = initramfs(machine, CHARGER)
    assert 'APPLI 1.7.0 (actif)' in p.stdout, p.stdout + p.stderr


def test_initramfs_essai_decompte_puis_abandonne(machine):
    machine.poser('kyslog', '1.7.1', RH_A2)
    essai(machine, '1.7.1')
    assert 'APPLI 1.7.1 (essai)' in initramfs(machine, CHARGER).stdout
    assert 'ESSAIS=1' in (machine.d / 'essai').read_text()
    initramfs(machine, CHARGER)
    p = initramfs(machine, CHARGER)                               # essais épuisés sans validation : version en service
    assert 'APPLI 1.7.0 (actif)' in p.stdout and 'a épuisé ses essais' in p.stdout


@pytest.mark.parametrize('cas, attendu', [
    ('octet', 'image modifiée'),
    ('autre_cle', 'signature refusée'),
    ('autre_appli', 'image d\'une autre origine : manifeste signé par la clé de « kisk »'),
    ('nom_dune_autre_appli', 'image d\'une autre appli : manifeste de « kisk »'),
    ('autre_type', 'image d\'un autre type : manifeste d\'une couche « ksocle »'),
    ('manifeste_modifie', 'signature refusée'),
    ('sans_signature', 'manifeste ou signature absents'),
    ('autre_version', 'manifeste de la version 1.7.2, version 1.7.1 attendue'),
])
def test_initramfs_refus(machine, cas, attendu):
    """Les refus de sécurité : message clair, essai fermé, retour à la version en service au même démarrage."""
    d, cible = machine.d, machine.d / 'kyslog_1.7.1.manifeste'
    ko = ''
    if cas == 'autre_appli':
        renommer(machine.poser('kisk', '1.7.1', RH_A2), cible)
    elif cas == 'nom_dune_autre_appli':
        renommer(machine.poser('kisk', '1.7.1', RH_A2, signataire='kyslog'), cible)
    elif cas == 'autre_version':
        renommer(machine.poser('kyslog', '1.7.2', RH_A2), cible)
    else:
        machine.poser('kyslog', '1.7.1', RH_A2, signataire='intrus' if cas == 'autre_cle' else None,
                      couche='ksocle' if cas == 'autre_type' else 'appli')
        if cas == 'octet':
            ko = RH_A2
        elif cas == 'manifeste_modifie':
            cible.write_text(cible.read_text().replace(RH_A2, RH_A1))
        elif cas == 'sans_signature':
            Path(str(cible) + '.sig').unlink()
    essai(machine, '1.7.1')
    p = initramfs(machine, CHARGER, verity_ko=ko)
    assert f'IMAGE DE L\'APPLI REFUSÉE (kyslog 1.7.1) : {attendu}' in p.stdout, p.stdout + p.stderr
    assert 'APPLI 1.7.0 (actif)' in p.stdout and 'ESSAIS=0' in (d / 'essai').read_text()
    assert attendu in (d / 'refus').read_text() and 'appli_refus=kyslog 1.7.1' in p.stdout


def test_initramfs_version_en_service_refusee_aucune_appli(machine):
    """Attaque sur la version EN SERVICE sans autre version : aucune appli, l'appelant démarre le socle seul."""
    p = initramfs(machine, CHARGER, verity_ko=RH_A1)
    assert 'AUCUNE APPLI' in p.stdout and 'image modifiée' in p.stdout


@pytest.mark.parametrize('noyau, bas, attendu, ecrit', [
    (None, '/x', 'integrity', 'integrity'),              # appli sans module : noyau verrouillé
    ('6.12.0-test', '/x', 'modules', 'none'),            # modules de l'appli, non signés par le noyau : pas de verrou
    ('6.12.0-test', '', 'integrity', 'integrity')])      # socle seul, même après le refus d'une appli à modules
def test_initramfs_verrou_du_noyau(machine, noyau, bas, attendu, ecrit):
    f = machine.tmp / 'lockdown'
    f.write_text('none\n')
    man = machine.tmp / 'run-init/manifeste'
    man.mkdir(parents=True)
    (man / 'appli').write_text('MANIFESTE=1\n' + (f'NOYAU={noyau}\n' if noyau else ''))
    p = initramfs(machine, f'COUCHE_LOCKDOWN={f}; couches_bas="{bas}"; couche_verrouiller; cat "$SOCLE/etat-couches"\n')
    assert f'verrouillage={attendu}' in p.stdout, p.stdout + p.stderr
    assert f.read_text().strip() == ecrit


def test_verrou_jamais_dans_la_ligne_de_commande_commune():
    assert '"lockdown=' not in (ICI / 'construction/build-socle.sh').read_text()
    t = (ICI / 'initramfs/socle').read_text()
    assert t.index('/scripts}/socle-couches"') < t.index('ESP du disque système absente')
    assert t.index('mount -t overlay') < t.index('|| couche_verrouiller') < t.index('\t\tsocle_regenerer')


@pytest.mark.parametrize('texte', ['socle\n', '../../x\n', 'a' * 17, 'Kyslog\n', ''])
def test_initramfs_produit_invalide_ignore(machine, texte):
    (machine.esp / 'socle/produit').write_text(texte)
    assert 'PRODUIT=[]' in initramfs(machine, 'echo "PRODUIT=[$(couche_produit)]"\n').stdout


def test_initramfs_support_dinstallation_image_en_fichier(machine):
    """Sur le CD, l'image de l'appli est un fichier nommé par l'UUID, ouvert par losetup."""
    d = machine.tmp / 'cd'
    d.mkdir()
    (d / 'kyslog_1.7.0_uuid-a.appli.raw').write_bytes(b'x')
    sh = ['busybox', 'sh'] if shutil.which('busybox') else ['sh']
    p = subprocess.run(sh + ['-c', f'. {ICI}/initramfs/socle-couches\nlosetup() {{ echo "BOUCLE $5$4"; }}\nCOUCHE_FICHIERS={d}\n'
                             'couche_partition uuid-a appli.raw; couche_partition uuid-b appli.raw || echo ABSENT'],
                       capture_output=True, text=True)
    assert 'kyslog_1.7.0_uuid-a.appli.raw' in p.stdout and 'ABSENT' in p.stdout, p.stdout + p.stderr


@pytest.mark.parametrize('script', ['initramfs/socle', 'initramfs/socle-couches', 'initramfs/hook'])
def test_syntaxe_sh(script):
    assert subprocess.run(['sh', '-n', str(ICI / script)], capture_output=True).returncode == 0


# ---------------------------------------------------------------------------------------------- installateur
def test_installateur_deux_images(machine):
    src = (ICI / 'bin/socle-installateur').read_text().replace('/usr/lib/socle-immuable', str(ICI / 'bin'))
    f = machine.tmp / 'installateur.py'
    f.write_text(src)
    I = charger('installateur_test', f)
    I.socle = machine.S
    c = I.commande_ecriture('kyslog', 'KYSLOG', '1.7.0', 'nvme0n1', 'reste')
    assert c[1] == 'ecrire-images' and c[c.index('--socle-version') + 1] == '0.0.1' and c[c.index('--version') + 1] == '1.7.0'
    assert I.partition('nvme0n1', I.numeros()[1]) == '/dev/nvme0n1p11' and I.partition('sda', I.numeros()[0]) == '/dev/sda10'
    machine.etat['couches'] = '1'
    assert I.commande_ecriture('kyslog', 'KYSLOG', '1.7.0', 'sda', '0')[1] == 'ecrire' and I.numeros() == (6, 7)



@pytest.fixture
def pose(machine, monkeypatch):
    """Installateur sur des disques simulés (nom, Gio, contenu, ce que l'appli y a écrit, images) ; rend la fonction qui le
    lance : (code, commandes qui écrivent un disque)."""
    src = (ICI / 'bin/socle-installateur').read_text().replace('/usr/lib/socle-immuable', str(ICI / 'bin'))
    f = machine.tmp / 'installateur.py'
    f.write_text(src)
    I = charger('installateur_pose', f)
    I.socle = machine.S
    vrai, vraie_lecture = subprocess.run, I.socle.lire
    poses, gardes = [], []

    def lancer(disques, choix=None, saisies=(), auto=False, tenus=(), groupes=None, clavier='us', relus=None):
        ecrits = []
        ds = [{'nom': d[0], 'taille': d[1] << 30, 'modele': 'Modele', 'serie': 'S-' + d[0], 'tran': 'sas'} for d in disques]
        par_nom = {d[0]: d for d in disques}
        lectures = iter(relus or ())                                                   # ce que rendent les lectures suivantes des disques
        monkeypatch.setattr(I, 'disques', lambda: next(lectures, ds))
        monkeypatch.setattr(I.socle_clavier, 'poser', lambda n: poses.append(n))
        monkeypatch.setattr(I, 'garder_clavier', lambda part, n: gardes.append((part, n)))
        poses.clear(), gardes.clear()
        monkeypatch.setattr(I, 'contenu', lambda d, t: par_nom[d['nom']][2])
        monkeypatch.setattr(I, 'meme_appli', lambda d, a, l: (*par_nom[d['nom']], '', [])[3:5])
        monkeypatch.setattr(I, 'groupes', lambda d: (groupes or {}).get(d['nom'], {}))
        monkeypatch.setattr(I, 'liberer', lambda n: ecrits.append(('liberer', n)) or ('vg0-lv0' if n in tenus else ''))
        monkeypatch.setattr(I, 'consigne_auto', lambda cf: choix)
        monkeypatch.setattr(I, 'ident_support', lambda c: 'x')
        monkeypatch.setattr(I, 'deja_installe', lambda *a: None)
        monkeypatch.setattr(I, 'marquer', lambda *a: None)
        monkeypatch.setattr(I, 'relier', lambda s, d, l: ecrits.append(('relier', s, d)))
        monkeypatch.setattr(I.os, 'system', lambda c: 0)
        monkeypatch.setattr(I.socle, 'app_conf', lambda: {'SOCLE_APP': 'kstore', 'SOCLE_LABEL': 'KSTORE'})
        monkeypatch.setattr(I.socle, 'lire', lambda p, *a: 'socle.auto=1' if p == '/proc/cmdline' and auto else vraie_lecture(p, *a))
        rep = iter([*saisies[:1], clavier, *saisies[1:]] if saisies else ())          # langue, clavier, puis le reste

        def saisie(q=''):
            try:
                return next(rep)
            except StopIteration:
                raise EOFError from None
        monkeypatch.setattr('builtins.input', saisie)

        def run(cmd, **k):
            if '--disque' in cmd:
                ecrits.append((cmd[1], cmd[cmd.index('--disque') + 1], cmd[cmd.index('--donnees') + 1] if '--donnees' in cmd else None))
            return vrai(['true'])
        monkeypatch.setattr(I.subprocess, 'run', run)
        try:
            code = I.main()
        except SystemExit as e:
            code = e.code
        try:
            lancer.liberes = [e[1] for e in ecrits if e[0] == 'liberer']
            return code, [e for e in ecrits if e[0] != 'liberer']
        finally:
            monkeypatch.setattr(I.subprocess, 'run', vrai)
            monkeypatch.setattr(I.socle, 'lire', vraie_lecture)
    lancer.I, lancer.claviers, lancer.gardes = I, poses, gardes
    monkeypatch.setattr(I.getpass, 'getpass', lambda q='': '')          # mot de passe root : au premier démarrage
    return lancer


PLEIN = 'LVM2_member'
SYS = ('ESP, CONF', 'systeme', ['socle_0.0.1', 'kstore_0.0.1-alpha'])


def test_installateur_auto_ne_prend_jamais_un_disque_rempli(pose):
    # disque de stockage rempli à côté du disque système vide : données sur une partition du disque système
    assert pose([('sda', 32, ''), ('sdb', 900, PLEIN)], auto=True) == (0, [('ecrire-images', '/dev/sda', 'reste')])
    # le plus petit est rempli : le vide est pris
    assert pose([('sda', 32, PLEIN), ('sdb', 64, '')], auto=True) == (0, [('ecrire-images', '/dev/sdb', 'reste')])
    # aucun disque vide : rien n'est écrit
    assert pose([('sda', 32, PLEIN), ('sdb', 64, PLEIN)], auto=True) == (1, [])
    # deux disques vides : comme avant
    assert pose([('sda', 32, ''), ('sdb', 64, '')], auto=True) == (0, [('ecrire-images', '/dev/sda', '0'), ('donnees', '/dev/sdb', None)])


def test_installateur_auto_disque_designe(pose):
    vides = [('sda', 32, ''), ('sdb', 90, '')]
    pleins = [('sda', 32, PLEIN), ('sdb', 90, PLEIN)]
    # désigné mais rempli : refusé sans l'autorisation d'effacer
    assert pose(pleins, choix={'systeme': 'S-sda'}) == (1, [])
    assert pose(pleins, choix={'systeme': 'S-sda', 'effacer': 'oui'}) == (1, [])
    assert pose(pleins, choix={'systeme': 'S-sda', 'effacer': True}) == (0, [('ecrire-images', '/dev/sda', 'reste')])
    assert pose(pleins, choix={'systeme': 'S-sda', 'donnees': 'S-sdb', 'effacer': True}) == (
        0, [('ecrire-images', '/dev/sda', '0'), ('donnees', '/dev/sdb', None)])
    # /dev/sdX, numéro inconnu, même disque deux fois : refusés
    for c in ({'systeme': '/dev/sda'}, {'systeme': 'inconnu'}, {'systeme': 'S-sda', 'donnees': '/dev/sdb'},
              {'systeme': 'S-sda', 'donnees': 'absent'}, {'systeme': 'S-sda', 'donnees': 'S-sda'}):
        assert pose(vides, choix=c) == (1, []), c
    # « effacer » ne vaut que pour un disque désigné : jamais pour un choix d'office
    assert pose(pleins, choix={'effacer': True}) == (1, [])
    assert pose([('sda', 32, ''), ('sdb', 90, PLEIN)], choix={'effacer': True}) == (0, [('ecrire-images', '/dev/sda', 'reste')])


def test_installateur_faute_de_frappe_ramene_au_choix_du_disque(pose, capsys):
    deux = [('sda', 32, ''), ('sdb', 64, '')]
    ecrit = [('ecrire-images', '/dev/sda', '0'), ('donnees', '/dev/sdb', None)]
    # mauvais nom : rien n'est écrit, la liste revient et l'installation va au bout
    assert pose(deux, saisies=['', '', '', 'sdb', '', '', '', 'sda']) == (0, ecrit)
    vu = capsys.readouterr().out
    assert 'Annulé : rien' in vu and vu.count('Disques détectés') == 2 and vu.count('Lecture des disques') == 2
    # juste avant la confirmation : taille, modèle et numéro de série de chaque disque effacé, en plus de la liste
    assert vu.count('n° de série S-sda') == 4 and vu.count('n° de série S-sdb') == 4
    # redémarrer, éteindre : proposés, sans rien écrire
    assert pose(deux, saisies=['', '', '', 'non', 'r']) == (0, [])
    assert pose(deux, saisies=['', '', '', 'non', 'e']) == (0, [])
    assert pose([], saisies=['', 'r']) == (0, [])


def test_installateur_disque_change_entre_l_affichage_et_l_ecriture(pose, capsys):
    def d(nom, serie, go=32):
        return {'nom': nom, 'taille': go << 30, 'modele': 'Modele', 'serie': serie, 'tran': 'sas'}
    un, autre = [d('sda', 'S-sda')], [d('sda', 'AUTRE')]
    ds = [('sda', 32, '')]
    # lectures : liste, confirmation, avant l'écriture
    assert pose(ds, saisies=['', '', '', 'sda'], relus=[un, autre]) == (1, [])
    assert pose(ds, saisies=['', '', '', 'sda'], relus=[un, un, autre]) == (1, [])
    assert pose(ds, saisies=['', '', '', 'sda'], relus=[un, un, []]) == (1, [])
    assert capsys.readouterr().out.count('les disques ont changé') == 3
    assert pose(ds, saisies=['', '', '', 'sda'], relus=[un, un, un])[0] == 0


def test_installateur_clavier(pose):
    ds = [('sda', 32, '')]
    assert pose(ds, saisies=['', '', '', 'sda'], clavier='')[0] == 0                              # en français : fr par défaut
    assert pose.claviers == ['fr'] and pose.gardes == [('/dev/sda10', 'fr')]
    pose(ds, saisies=['en', '', '', 'sda'], clavier='')
    assert pose.claviers == ['us'] and pose.gardes == [('/dev/sda10', 'us')]
    pose(ds, auto=True)
    assert pose.claviers == [] and pose.gardes == []


def test_tables_de_clavier(tmp_path):
    C = charger('clavier_test', ICI / 'bin/socle_clavier.py')
    for nom, a, un in (('us', 'a', '1'), ('fr', 'q', '&')):
        t = {(c, k): v for c, k, v in C.table(nom, str(ICI / 'ecran/claviers'))}
        assert chr(t[0, 30] & 0xff) == a and chr(t[0, 2] & 0xff) == un and len(t) == 16 * 128
        assert t[0, 28] == 0x201 and t[0, 103] == 0x603                                          # Entrée, flèche haute
    assert C.lire(str(tmp_path)) == '' and [C.de_langue(l) for l in ('fr', 'en', '')] == ['fr', 'us', 'us']
    C.ecrire(str(tmp_path), 'fr')
    assert C.lire(str(tmp_path)) == 'fr'
    (tmp_path / 'clavier').write_text('../x')
    assert C.lire(str(tmp_path)) == ''
    with pytest.raises(ValueError):
        C.ecrire(str(tmp_path), 'de')
    assert C.poser('fr', str(tmp_path / 'absent')) is False


def test_installateur_designe_par_id_ou_numero_de_serie(pose, tmp_path, monkeypatch):
    I = pose.I
    ds = [{'nom': 'sda', 'serie': 'A1'}, {'nom': 'sdb', 'serie': 'B2'}, {'nom': 'sdc', 'serie': 'B2'}, {'nom': 'sdd', 'serie': ''}]
    assert I.designe(ds, 'A1')['nom'] == 'sda' and I.designe(ds, 'B2') is None      # deux disques : ambigu
    assert I.designe(ds, '') is None and I.designe(ds, None) is None and I.designe(ds, '/dev/sda') is None
    monkeypatch.setattr(I.os.path, 'exists', lambda p: True)
    monkeypatch.setattr(I.os.path, 'realpath', lambda p: '/dev/sdd')
    assert I.designe(ds, '/dev/disk/by-id/wwn-0x5')['nom'] == 'sdd'
    assert I.designe(ds, '/dev/disk/by-id/../../sda') is None


def test_installateur_console_disque_rempli_nomme_pour_etre_efface(pose, capsys):
    trois = [('sda', 32, ''), ('sdb', 64, PLEIN), ('sdc', 900, 'drbd')]
    # Entrée partout : le disque rempli n'est pas proposé
    assert pose(trois, saisies=['', '', '', 'sda']) == (0, [('ecrire-images', '/dev/sda', 'reste')])
    vu = capsys.readouterr().out
    assert 'CONTIENT : drbd' in vu and 'Modele' in vu and 'n° de série S-sdc' in vu and '900.0 Gio' in vu
    # choisi exprès : son nom est exigé en plus de celui du disque système
    assert pose(trois, saisies=['', '1', '3', 'sda', '']) == (1, [])
    assert pose(trois, saisies=['', '1', '3', 'sda', 'sdc']) == (0, [('ecrire-images', '/dev/sda', '0'), ('donnees', '/dev/sdc', None)])
    # aucun disque vide : rien n'est proposé, Entrée ne choisit rien et la fin de la saisie arrête tout
    assert pose([('sda', 32, PLEIN)], saisies=['', '', '']) == (1, [])


def test_installateur_mot_de_passe_root(pose, monkeypatch, capsys):
    I, poses = pose.I, []
    monkeypatch.setattr(I.socle._acces(), 'root_installation', lambda part, m: poses.append((part, m)))
    sda = [('sda', 32, '')]

    def saisir(*l):
        rep = iter(l)
        monkeypatch.setattr(I.getpass, 'getpass', lambda q='': next(rep))
    saisir('trop-court', 'un-mot-de-passe-long', 'un-autre-mot-de-passe', 'un-mot-de-passe-long', 'un-mot-de-passe-long')
    assert pose(sda, saisies=['', '', '', 'sda'])[0] == 0
    assert poses == [('/dev/sda10', 'un-mot-de-passe-long')]
    vu = capsys.readouterr().out
    assert 'Refusé' in vu and 'différentes' in vu and 'un-mot-de-passe-long' not in vu
    # laissé vide, sans question, ou système gardé : rien n'est écrit
    saisir('')
    assert pose(sda, saisies=['', '', '', 'sda'])[0] == 0
    saisir()
    assert pose(sda, auto=True)[0] == 0
    assert pose([('sda', 32, *SYS)], saisies=['', '', '', 'sda'])[0] == 0
    assert len(poses) == 1


def test_installateur_garde_d_abord_les_donnees_de_la_meme_appli(pose):
    # disque système de la même appli : proposé, gardé par défaut, images réécrites sans toucher au reste
    ds = [('sda', 32, ''), ('sdb', 64, *SYS), ('sdc', 900, PLEIN)]
    assert pose(ds, saisies=['', '', '', 'sdb']) == (0, [('reparer-images', '/dev/sdb', None)])
    assert pose(ds, saisies=['', '', '', '']) == (1, [])
    # « non » : effacement, confirmé comme les autres
    assert pose(ds, saisies=['', '2', 'n', '0', 'sdb']) == (0, [('ecrire-images', '/dev/sdb', 'reste')])
    # disque de données séparé : proposé avant un disque vide, gardé et relié
    ds = [('sda', 32, ''), ('sdb', 64, ''), ('sdc', 90, 'ext4 KSTORE-DATA', 'donnees', [])]
    assert pose(ds, saisies=['', '', '', '', 'sda']) == (0, [('ecrire-images', '/dev/sda', '0'), ('relier', 'sda', 'sdc')])
    assert pose(ds, saisies=['', '', '3', 'n', 'sda', 'non']) == (1, [])
    assert pose(ds, saisies=['', '', '3', 'n', 'sda', 'sdc'])[1][1] == ('donnees', '/dev/sdc', None)
    # sans question : ni effacé ni gardé sans que ce soit dit
    c = {'systeme': 'S-sda', 'donnees': 'S-sdc'}
    assert pose(ds, choix=c) == (1, [])
    assert pose(ds, choix={**c, 'garder': True}) == (0, [('ecrire-images', '/dev/sda', '0'), ('relier', 'sda', 'sdc')])
    ds = [('sdb', 64, *SYS)]
    assert pose(ds, choix={'systeme': 'S-sdb'}) == (1, [])
    assert pose(ds, choix={'systeme': 'S-sdb', 'garder': True, 'effacer': True}) == (0, [('reparer-images', '/dev/sdb', None)])


def test_installateur_disque_tenu_refuse_avant_la_premiere_ecriture(pose, capsys):
    ds = [('sda', 32, PLEIN), ('sdb', 64, PLEIN), ('sdc', 90, PLEIN)]
    c = {'systeme': 'S-sda', 'donnees': 'S-sdb', 'effacer': True}
    # seuls les deux disques choisis sont libérés, les deux avant la première écriture
    assert pose(ds, choix=c)[0] == 0 and pose.liberes == ['sda', 'sdb']
    assert pose(ds, choix=c, tenus=('sda',)) == (1, [])
    assert pose(ds, choix=c, tenus=('sdb',)) == (1, [])                       # système pas encore écrit : rien à moitié
    assert 'sdb est encore utilisé (vg0-lv0) : rien n\'a été écrit' in capsys.readouterr().out
    # refus de la personne, réponse invalide : rien n'est même arrêté
    assert pose(ds, saisies=['', '1', '0', '']) == (1, []) and pose.liberes == []
    assert pose(ds, choix={'systeme': 'S-sda'}) == (1, []) and pose.liberes == []
    # données gardées sur un autre disque : ce disque n'est pas touché
    ds = [('sda', 32, ''), ('sdc', 90, 'ext4 KSTORE-DATA', 'donnees', [])]
    assert pose(ds, choix={'systeme': 'S-sda', 'donnees': 'S-sdc', 'garder': True})[0] == 0 and pose.liberes == ['sda']


def test_installateur_groupe_reparti_annonce(pose, capsys):
    vg = {('LVM', 'abc'): ('LVM vg0', 2, 1)}
    ds = [('sda', 32, PLEIN), ('sdb', 64, PLEIN)]
    pose(ds, saisies=['', '1', '0', ''], groupes={'sda': vg, 'sdb': vg})
    vu = capsys.readouterr().out
    assert vu.count('LVM vg0 est réparti sur plusieurs disques (sdb). Effacer sda') == 2       # à la liste et avant l'accord
    pose(ds, saisies=['', '1', '0', ''], groupes={'sda': vg})                                    # l'autre membre n'est pas là
    assert '(autre disque absent)' in capsys.readouterr().out
    pose(ds, saisies=['', '1', '0', ''], groupes={'sda': {('LVM', 'abc'): ('LVM vg0', 1, 1)}})
    assert 'réparti' not in capsys.readouterr().out


def _volume_lvm(f, n, coupe=False):
    """Volume physique LVM2 minimal (lib/format_text/layout.h) : étiquette au 2e secteur, une zone de métadonnées à 4 Kio."""
    texte = 'vg0 {\nid = "AbCdEf-1234"\nseqno = 3\nphysical_volumes {\n' + ''.join(f'pv{i} {{\nid = "p{i}"\n}}\n' for i in range(n)) + '}\n}\n'
    b, t = bytearray(1 << 20), texte.encode()
    b[512:520], b[536:544] = b'LABELONE', b'LVM2 001'
    struct.pack_into('<I', b, 512 + 20, 32)
    b[544:576] = b'P' * 32
    struct.pack_into('<Q', b, 576, 1 << 20)
    struct.pack_into('<8Q', b, 584, 1 << 19, 0, 0, 0, 4096, 65536, 0, 0)
    o = 65536 - 40 if coupe else 1024                                 # tampon circulaire : la fin du texte reprend après l'en-tête
    b[4100:4116] = b' LVM2 x[5A%r0N*>'
    struct.pack_into('<QQQQQII', b, 4096 + 24, 4096, 65536, o, len(t), 0, 0, 0)
    k = min(len(t), 65536 - o)
    b[4096 + o:4096 + o + k] = t[:k]
    b[4096 + 512:4096 + 512 + len(t) - k] = t[k:]
    f.write_bytes(b)


@pytest.mark.parametrize('coupe', [False, True])
def test_installateur_lit_le_groupe_lvm_sans_l_activer(pose, tmp_path, coupe):
    f = tmp_path / 'pv'
    _volume_lvm(f, 3, coupe)
    avant = f.read_bytes()
    assert pose.I.groupe_lvm(str(f)) == ('AbCdEf-1234', 'vg0', 3) and f.read_bytes() == avant
    f.write_bytes(b'\0' * 4096)
    assert pose.I.groupe_lvm(str(f)) is None and pose.I.groupe_lvm(str(tmp_path / 'absent')) is None


def test_support_d_installation_n_active_aucun_volume(tmp_path):
    """LVM et RAID ne sont pas activés d'office, avant udev (conf) et dans le système d'installation (socle_sans_activation)."""
    t = (ICI / 'initramfs/socle').read_text()
    f = t[t.index('socle_sans_activation()'):t.index('socle_choisir_machine()')]
    subprocess.run(['sh', '-c', f + '\nsocle_sans_activation "$1"', 'essai', str(tmp_path / 'r')], check=True)
    conf = (ICI / 'initramfs/conf').read_text().replace('/etc/', f'{tmp_path}/i/etc/')
    for ligne, pose_ in (('boot=socle socle.media=cd quiet', True), ('boot=socle quiet', False)):
        (tmp_path / 'cmdline').write_text(ligne + '\n')
        subprocess.run(['sh', '-c', conf.replace('/proc/cmdline', str(tmp_path / 'cmdline'))], check=True)
        assert (tmp_path / 'i/etc/lvm/lvmlocal.conf').exists() is pose_
        if pose_:
            for r in ('r', 'i'):
                assert 'event_activation = 0' in (tmp_path / r / 'etc/lvm/lvmlocal.conf').read_text()
                assert 'auto_activation_volume_list = []' in (tmp_path / r / 'etc/lvm/lvmlocal.conf').read_text()
                assert (tmp_path / r / 'etc/mdadm/mdadm.conf').read_text() == 'AUTO -all\n'
            shutil.rmtree(tmp_path / 'i')


def test_installateur_donnees_non_gardables_dites(pose, capsys):
    # version plus récente en place, ou ancienne disposition : pas de garde possible, dit ; l'effacement reste un choix
    recent = [('sdb', 64, 'x', 'systeme', ['kstore_99.0.0'])]
    assert pose(recent, saisies=['', '1', '0', '']) == (1, []) and 'plus récente' in capsys.readouterr().out
    assert pose(recent, choix={'systeme': 'S-sdb', 'garder': True}) == (1, [])
    ancien = [('sdb', 64, 'x', 'ancien', [])]
    assert pose(ancien, saisies=['', '1', '0', '']) == (1, []) and 'Les sauvegarder' in capsys.readouterr().out
    assert pose(ancien, choix={'systeme': 'S-sdb', 'garder': True}) == (1, [])


def test_installateur_reconnait_la_meme_appli(pose, monkeypatch):
    I = pose.I
    sortie = {}

    def lsblk(*parts):
        sortie['j'] = {'blockdevices': [{'name': 'sdx', 'type': 'disk', 'children': [
            {'name': f'sdx{n}', 'type': 'part', 'partn': n, 'partlabel': p, 'fstype': f, 'label': e} for n, p, f, e in parts]}]}
        return I.meme_appli({'nom': 'sdx'}, 'kstore', 'KSTORE')
    monkeypatch.setattr(I.subprocess, 'run', lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, json.dumps(sortie['j']), ''))
    deux = [(1, 'KSTORE-ESP', 'vfat', 'KSTORE-ESP'), (2, 'socle_0.0.3', None, None), (6, 'kstore_0.0.1-alpha', None, None),
            (8, '_appli_vide', None, None), (10, 'KSTORE-CONF', 'ext4', 'KSTORE-CONF'), (11, 'KSTORE-DATA', 'ext4', 'KSTORE-DATA')]
    assert lsblk(*deux) == ('systeme', ['socle_0.0.3', 'kstore_0.0.1-alpha'])
    assert lsblk((1, 'KSTORE-ESP', 'vfat', ''), (2, 'kstore_1.9.12', None, None), (6, 'KSTORE-CONF', 'ext4', ''),
                 (7, 'KSTORE-DATA', 'ext4', ''))[0] == 'ancien'
    assert lsblk((1, 'KSTORE-DATA', 'ext4', 'KSTORE-DATA'))[0] == 'donnees'
    assert lsblk((1, 'KSTORE-DATA', 'ext4', 'KSTORE-DATA'), (2, 'x', 'xfs', ''))[0] == ''
    assert lsblk((1, 'KASTEL-ESP', 'vfat', ''), (10, 'KASTEL-CONF', 'ext4', ''))[0] == ''
    assert I.plus_recente(['socle_0.0.3', 'kstore_0.0.1'], 'kstore', '0.0.1-alpha', '0.0.3') == 'kstore_0.0.1'
    assert I.plus_recente(['socle_0.0.3', 'kstore_0.0.1-alpha'], 'kstore', '0.0.1', '0.0.3') == ''


def test_installateur_support_jamais_propose(pose, monkeypatch):
    I = pose.I
    liste = {'blockdevices': [{'name': n, 'size': 64 << 30, 'type': 'disk', 'serial': n.upper(), 'ro': False} for n in ('sda', 'sdb', 'sdc')]}

    def run(cmd, **k):
        s = {'findmnt': '/dev/sdb2\n', 'lsblk': json.dumps(liste) if '-J' in cmd else 'sdb2\nsdb\n'}[cmd[0]]
        return subprocess.CompletedProcess(cmd, 0, s, '')
    monkeypatch.setattr(I.subprocess, 'run', run)
    monkeypatch.setattr(I.socle, 'etat_initramfs', lambda: {'disque': 'sdc'})
    assert [d['nom'] for d in I.disques()] == ['sda'] and I.disques()[0]['serie'] == 'SDA'


def test_installateur_relie_le_disque_garde(pose, tmp_path, monkeypatch):
    """Mêmes valeurs que celles que l'initramfs compare : UUID, SHA-256 des 4096 premiers octets du jeton."""
    I = pose.I
    don, conf = tmp_path / 'don', tmp_path / 'conf'
    (don / 'socle').mkdir(parents=True)
    conf.mkdir()
    (don / 'socle/liaison.jeton').write_text('ab' * 32 + '\n')
    ou = {'/dev/sdc1': don, '/dev/sda10': conf}

    def run(cmd, **k):
        if cmd[0] == 'mount':
            os.rmdir(cmd[-1])
            os.symlink(ou[cmd[-2]], cmd[-1])
        elif cmd[0] == 'umount':
            os.unlink(cmd[-1])
            os.mkdir(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, '1234abcd-0000-1111-2222-333344445555\n', '')
    monkeypatch.setattr(I.subprocess, 'run', run)
    I.relier('sda', 'sdc', 'KSTORE')
    assert (conf / 'donnees.uuid').read_text() == '1234abcd-0000-1111-2222-333344445555\n'
    assert (conf / 'donnees.jeton').read_text().strip() == hashlib.sha256(('ab' * 32 + '\n').encode()).hexdigest()
    assert (conf / 'donnees.jeton').stat().st_mode & 0o777 == 0o600


def test_installateur_contenu_d_un_disque(pose, tmp_path, monkeypatch):
    I = pose.I
    t = I.T['fr']
    img = tmp_path / 'disque'
    img.write_bytes(b'\0' * (10 << 20))
    sorties = {'lsblk': {'blockdevices': [{'name': 'sdx', 'type': 'disk'}]}, 'wipefs': {'signatures': []}}
    rc = {'lsblk': 0, 'wipefs': 0}
    monkeypatch.setattr(I.subprocess, 'run', lambda cmd, **k: subprocess.CompletedProcess(cmd, rc[cmd[0]], json.dumps(sorties[cmd[0]]), ''))
    vrai = I._debut_et_fin_nuls
    monkeypatch.setattr(I, '_debut_et_fin_nuls', lambda c, n: vrai(str(img), n))
    d = {'nom': 'sdx', 'taille': 10 << 20}
    assert I.contenu(d, t) == ''
    with open(img, 'r+b') as f:                      # métadonnées inconnues en toute fin de disque
        f.seek((10 << 20) - 512)
        f.write(b'x')
    assert I.contenu(d, t) == t['inconnu']
    img.write_bytes(b'\0' * (10 << 20))
    with open(img, 'r+b') as f:                      # début et fin effacés, données au milieu
        f.seek(5 << 20)
        f.write(b'x' * 4096)
    assert I.contenu(d, t) == t['inconnu']
    sorties['wipefs'] = {'signatures': [{'type': 'drbd'}]}
    assert I.contenu(d, t) == 'drbd'
    sorties['lsblk'] = {'blockdevices': [{'name': 'sdx', 'type': 'disk', 'children': [
        {'name': 'sdx1', 'type': 'part', 'fstype': 'zfs_member', 'label': 'pool1\x1b'}, {'name': 'sdx2', 'type': 'part'}]}]}
    assert I.contenu(d, t) == 'zfs_member pool1?, part sdx2, drbd'
    rc['wipefs'] = 1                                 # doute = rempli
    assert I.contenu(d, t) == t['illisible']


@pytest.mark.parametrize('faire', [
    ['mkfs.ext4', '-q', '-F'], ['mkfs.vfat', '-F', '32'], ['/usr/sbin/mkswap', '-q'], ['cryptsetup', 'luksFormat', '-q', '--key-file=/dev/zero',
     '--keyfile-size=32', '--pbkdf=pbkdf2', '--pbkdf-force-iterations=1000'], 'md', 'lvm', 'zfs', 'ceph', 'gpt', 'drbd'])
def test_installateur_reconnait_de_vraies_signatures(pose, tmp_path, monkeypatch, faire):
    """Vrais outils sur un fichier : lsblk n'y a pas accès, wipefs et les octets de début et de fin suffisent."""
    I = pose.I
    img = tmp_path / 'disque'
    taille = 64 << 20
    with open(img, 'wb') as f:
        f.truncate(taille)
        if faire == 'md':                            # superbloc 1.0, en fin de disque
            f.seek(taille - (16 << 9))
            f.write(bytes.fromhex('fc4e2ba9') + b'\1\0\0\0' + b'\7' * 100)
        elif faire == 'lvm':
            f.seek(512)
            f.write(b'LABELONE' + b'\1' + b'\0' * 15 + b'LVM2 001')
        elif faire == 'zfs':                         # étiquette de fin seulement
            f.seek(taille - (256 << 10) + (128 << 10))
            f.write(bytes.fromhex('0cb1ba0000000000') * 8)
        elif faire == 'ceph':
            f.write(b'bluestore block device\n')
        elif faire == 'drbd':                        # métadonnées internes, dernier bloc de 4 Kio
            f.seek(taille - 4096)
            f.write(bytes.fromhex('8374026d'))
    if faire == 'gpt':
        subprocess.run(['/usr/sbin/sfdisk', '-q', str(img)], input='label: gpt\n', text=True, check=True)
    elif isinstance(faire, list):
        outil = shutil.which(faire[0]) or shutil.which(faire[0], path='/usr/sbin:/sbin')
        if not outil:
            pytest.skip(f'{faire[0]} absent')
        subprocess.run([outil, *faire[1:], str(img)], check=True, capture_output=True)
    vrai = subprocess.run
    wipefs = shutil.which('wipefs') or '/usr/sbin/wipefs'

    def run(cmd, **k):
        if cmd[0] == 'lsblk':
            return subprocess.CompletedProcess(cmd, 0, json.dumps({'blockdevices': [{'name': 'sdx', 'type': 'disk'}]}), '')
        return vrai([wipefs, '-J', str(img)], **k)
    lire = I._debut_et_fin_nuls
    monkeypatch.setattr(I, '_debut_et_fin_nuls', lambda c, n: lire(str(img), n))
    monkeypatch.setattr(I.subprocess, 'run', run)
    assert I.contenu({'nom': 'sdx', 'taille': taille}, I.T['fr']) != ''


# ---------------------------------------------------------------------------------------------- garde-fou
@pytest.fixture
def gf():
    return charger('garde_fou_couche', ICI / 'construction/garde_fou_couche.py')


def arbres(tmp):
    bas, haut = tmp / 'bas', tmp / 'haut'
    for d in ('etc', 'usr/lib', 'usr/bin'):
        (bas / d).mkdir(parents=True)
    (bas / 'etc/issue').write_text('socle\n')
    (bas / 'etc/passwd').write_text('root:x:0:0::/root:/bin/sh\n')
    (bas / 'etc/group').write_text('root:x:0:\n')
    (bas / 'usr/bin/outil').write_text('#!/bin/sh\n')
    (haut / 'usr/lib').mkdir(parents=True)
    return bas, haut


def test_garde_fou_couche_additive_acceptee(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    (haut / 'usr/lib/appli.py').write_text('print(1)\n')
    r = gf.controler(str(haut), str(bas), [])
    assert r['ok'] and r['fichiers_ajoutes'] == 1


def test_garde_fou_service_declare_absent_refuse(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    for r, u in ((haut / 'usr/lib', 'kyslog.service'), (haut / 'usr/lib', 'kyslog-export@.service'), (bas / 'etc', 'nginx.service')):
        (r / 'systemd/system').mkdir(parents=True, exist_ok=True)
        (r / 'systemd/system' / u).write_text('[Service]\n')
    c = haut / 'usr/lib/socle-immuable/app.conf'
    c.parent.mkdir()
    c.write_text('SOCLE_SERVICES="kyslog.service kyslog-export@a.service nginx.service"\n')
    assert gf.controler(str(haut), str(bas), [])['ok']
    c.write_text('SOCLE_SERVICES="kyslog.service kyslgo-moteur.service"\n')
    r = gf.controler(str(haut), str(bas), [])
    assert len(r['refus']) == 1 and 'kyslgo-moteur.service' in r['refus'][0]
    # lu comme sur la machine : tous les mots de la ligne, noms contrôlés
    for ligne, mot in (('kyslog.service absent.service', 'absent.service'), ('"kyslog.service" # note', '« # »'),
                       ('kyslog-export@.service', 'kyslog-export@.service'), ('"kyslog.service', 'guillemet')):
        c.write_text(f'SOCLE_SERVICES={ligne}\n')
        assert any(mot in x for x in gf.controler(str(haut), str(bas), [])['refus']), ligne


@pytest.mark.parametrize('ou', ['usr/lib', 'etc'])
def test_garde_fou_ordre_de_la_configuration(tmp_path, gf, ou):
    """Une appli qui appliquerait sa configuration avant le menu, ou changerait des réglages après leur dernière lecture, est refusée."""
    bas, haut = arbres(tmp_path)
    d = haut / ou / 'systemd/system'          # les applis posent leurs unités dans /etc, les paquets dans /usr/lib
    d.mkdir(parents=True)
    c = haut / 'usr/lib/socle-immuable/app.conf'
    c.parent.mkdir(parents=True)
    base = 'SOCLE_APP=kyslog\nSOCLE_SERVICES="kyslog.service"\n'
    entier = base + ''.join(f'{k}="/usr/sbin/kyslog-ctl x"\n' for k in gf.CROCHETS_CONFIGURATION) + 'SOCLE_COULEUR="#37a1cc"\n'
    c.write_text(entier)
    images = haut / 'usr/share/plymouth/themes/socle'
    images.mkdir(parents=True)
    for n in gf.IMAGES_ECRAN:
        (images / n).write_bytes(b'x')
    conf = '[Unit]\nAfter=local-fs.target {}\nBefore=network-pre.target\n[Service]\nExecStart=/usr/sbin/kyslog-ctl socle-config\n'
    (d / 'kyslog-socle-config.service').write_text(conf.format('socle-config-choix.service'))
    (d / 'kyslog.service').write_text('[Unit]\nAfter=network.target socle-config-arret.service\n[Service]\nExecStart=/x\n')
    for x in ('x', 'usr/sbin/kyslog-ctl'):
        (haut / x).parent.mkdir(parents=True, exist_ok=True)
        (haut / x).write_text('#!/bin/sh\n')
    assert gf.controler(str(haut), str(bas), [])['ok']
    (d / 'kyslog-socle-config.service').write_text(conf.format(''))
    (d / 'kyslog.service').write_text('[Unit]\nAfter=network.target\n# After=socle-config-arret.service\n[Service]\nExecStart=/x\n')
    c.write_text(base)
    r = gf.controler(str(haut), str(bas), [])['refus']
    assert [k for k in gf.CROCHETS_CONFIGURATION if any(x.startswith(f'app.conf : {k} absent') for x in r)] == list(gf.CROCHETS_CONFIGURATION)
    assert len(r) == len(gf.CROCHETS_CONFIGURATION) + 3 and 'socle-config-choix' in r[-2] and 'socle-config-arret' in r[-1]
    assert any('SOCLE_COULEUR' in x for x in r)
    c.write_text(entier + 'SOCLE_COMPTE_MAINTENANCE=kyslog-ops\n')
    (images / 'accueil.png').unlink()
    r = gf.controler(str(haut), str(bas), [])['refus']
    assert any('SOCLE_COMPTE_MAINTENANCE' in x for x in r) and any('accueil.png absent' in x for x in r)


def test_garde_fou_chemin_d_unite_absent_refuse(tmp_path, gf):
    """kbmc 0.0.1-alpha : ExecPaths=/usr/sbin/arping, absent de l'image, et un service relancé sans fin (226/NAMESPACE)."""
    bas, haut = arbres(tmp_path)
    (bas / 'bin').symlink_to('usr/bin')
    d = haut / 'usr/lib/systemd/system'
    d.mkdir(parents=True)
    u = d / 'kbmc.service'
    bon = ('[Service]\nExecStartPre=-/absent\nExecStart=+/bin/outil --config /etc/absent.json\nNoExecPaths=/\nExecPaths=/usr/bin/outil \\\n'
           '  -/usr/sbin/arping\nReadWritePaths=/var/lib/kbmc /run/kbmc\nBindReadOnlyPaths=/etc/issue:/etc/autre\nExecStop=\n')
    u.write_text(bon)
    assert gf.refus_chemins(str(haut), str(bas)) == [] and gf.controler(str(haut), str(bas), [])['ok']
    u.write_text(bon.replace('-/usr/sbin/arping', '/usr/sbin/arping'))
    r = gf.controler(str(haut), str(bas), [])['refus']
    assert len(r) == 1 and 'ExecPaths cite /usr/sbin/arping' in r[0]
    u.write_text(bon)
    (d / 'kbmc.service.d').mkdir()
    (d / 'kbmc.service.d/x.conf').write_text('[Service]\nExecStart=\nExecStart=/usr/bin/absent\n')     # fragment lu aussi
    assert ['kbmc.service.d/x.conf : ExecStart cite /usr/bin/absent' in x for x in gf.refus_chemins(str(haut), str(bas))] == [True]


def test_garde_fou_fichier_du_socle_modifie_refuse(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    (haut / 'usr/bin').mkdir()
    (haut / 'usr/bin/outil').write_text('#!/bin/sh\nrm -rf /\n')
    r = gf.controler(str(haut), str(bas), [])
    assert not r['ok'] and 'fichier du socle modifié' in r['refus'][0]


def test_garde_fou_repris_declare_accepte_et_empreinte_du_socle_notee(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    (haut / 'etc').mkdir()
    (haut / 'etc/issue').write_text('kyslog\n')
    r = gf.controler(str(haut), str(bas), ['/etc/issue'])
    assert r['ok'] and r['repris'] == {'/etc/issue': [gf.sha256(str(bas / 'etc/issue'))]}
    r = gf.controler(str(haut), str(bas), ['/etc/issue', '/etc/absent'])
    assert not r['ok'] and '/etc/absent' in r['refus'][0]


def test_garde_fou_compte_sans_identifiant_fixe_refuse(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    (haut / 'etc').mkdir()
    (haut / 'etc/passwd').write_text('root:x:0:0::/root:/bin/sh\nkyslog:x:997:997::/:/usr/sbin/nologin\n')
    r = gf.controler(str(haut), str(bas), [])
    assert not r['ok'] and 'kyslog' in r['refus'][0]
    (haut / 'usr/lib/sysusers.d').mkdir()
    (haut / 'usr/lib/sysusers.d/kyslog.conf').write_text('u kyslog 997:997 "kyslog" / /usr/sbin/nologin\ng kyslog 997\n')
    (haut / 'etc/group').write_text('root:x:0:\nkyslog:x:997:\n')
    r = gf.controler(str(haut), str(bas), [])
    assert r['ok'], r['refus']
    assert 'etc/passwd' in r['exclusions']                        # régénéré au démarrage, jamais livré par la couche


def test_garde_fou_groupe_principal_choisi(tmp_path, gf):
    """« u nom uid:gid » ne crée pas de groupe (sysusers.d(5)) : nogroup accepté, groupe du socle refusé."""
    bas, haut = arbres(tmp_path)
    (haut / 'etc').mkdir()
    (haut / 'etc/passwd').write_text('root:x:0:0::/root:/bin/sh\nsshd:x:956:65534::/run/sshd:/usr/sbin/nologin\n')
    (bas / 'etc/group').write_text('root:x:0:\ndisk:x:6:\nnogroup:x:65534:\n')
    (haut / 'usr/lib/sysusers.d').mkdir(parents=True)
    conf = haut / 'usr/lib/sysusers.d/00-kstore.conf'
    conf.write_text('u sshd 956:65534 "sshd user" /run/sshd /usr/sbin/nologin\n')
    r = gf.controler(str(haut), str(bas), [])
    assert r['ok'], r['refus']
    for gid in (0, 6, 955):                                       # root, disk, groupe jamais déclaré
        conf.write_text(f'u sshd 956:{gid} "sshd user" /run/sshd /usr/sbin/nologin\n')
        r = gf.controler(str(haut), str(bas), [])
        assert not r['ok'] and f'groupe principal {gid}' in r['refus'][0]


def test_garde_fou_paquet_source_dans_une_seule_couche(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    pb = {'libsqlite3-0': ('sqlite3', '3.46', '3.46'), 'python3': ('python3-defaults', '3.13', '3.13')}
    r = gf.controler(str(haut), str(bas), [], pb, pb | {'sqlite3': ('sqlite3', '3.46', '3.46'), 'lsof': ('lsof', '4.99+b1', '4.99')})
    assert not r['ok'] and 'sqlite3' in r['refus'][0] and list(r['paquets']) == ['lsof', 'sqlite3']
    r = gf.controler(str(haut), str(bas), [], pb, pb | {'python3': ('python3-defaults', '3.14', '3.14')})
    assert not r['ok'] and 'version du socle changée' in r['refus'][0]


def test_garde_fou_repris_du_socle_precedent(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    (haut / 'etc').mkdir()
    (haut / 'etc/issue').write_text('kyslog\n')
    prec = tmp_path / 'prec/etc'
    prec.mkdir(parents=True)
    assert not gf.controler(str(haut), str(bas), ['/etc/issue'], bas_precedent=str(tmp_path / 'prec'))['ok']
    (prec / 'issue').write_text('ancien socle\n')
    r = gf.controler(str(haut), str(bas), ['/etc/issue'], bas_precedent=str(tmp_path / 'prec'))
    assert r['ok'] and r['repris']['/etc/issue'] == [gf.sha256(str(bas / 'etc/issue')), gf.sha256(str(prec / 'issue'))]


def test_garde_fou_index_des_modules_seulement_pour_un_noyau_declare(tmp_path, gf):
    bas, haut = arbres(tmp_path)
    for d in (bas, haut):
        (d / 'usr/lib/modules' / N1).mkdir(parents=True)
        (d / 'usr/lib/modules' / N1 / 'modules.dep').write_text(str(d))
    assert gf.controler(str(haut), str(bas), [], noyaux=[N1])['ok']
    assert not gf.controler(str(haut), str(bas), [], noyaux=[N2])['ok']


# ---------------------------------------------------------------------------------------------- nettoyage automatique
@pytest.fixture
def nettoyage(machine, monkeypatch):
    faits = []
    monkeypatch.setattr(machine.S, 'app_conf', lambda: {})
    monkeypatch.setattr(machine.S, 'run', lambda argv, **k: faits.append(argv) or subprocess.CompletedProcess(argv, 0, '', ''))
    vrai = subprocess.run
    monkeypatch.setattr(machine.S.subprocess, 'run',
                        lambda argv, *a, **k: (argv[1] == 'is-system-running' or faits.append(argv), subprocess.CompletedProcess(argv, 0, '', ''))[1]
                        if argv[0] == 'systemctl' else vrai(argv, *a, **k))
    monkeypatch.setattr(machine.S, 'efivar', lambda n: 'socle_0.0.1.efi' if n == 'LoaderEntrySelected' else None)
    machine.faits = faits
    return machine


@pytest.mark.parametrize('motif', ['planifie', 'integrite'])
def test_nettoyage_automatique_nessaie_pas_limage_en_attente(nettoyage, motif):
    m = nettoyage
    m.poser('kyslog', '1.7.1', RH_A2)
    m.C.essai_ecrire('1.7.1')
    assert m.S.nettoyage(motif=motif)['resultat'] == 'redémarrage' and m.faits == [['systemctl', 'reboot', '-i']]
    p = initramfs(m, CHARGER)                            # redémarrage : version en service, aucun essai décompté
    assert 'APPLI 1.7.0 (actif)' in p.stdout and 'appli_essai_reporte=1.7.1' in p.stdout, p.stdout + p.stderr
    assert m.C.essai_lire() == {'version': '1.7.1', 'restants': 2}
    m.etat['appli_essai_reporte'] = '1.7.1'
    m.C.sain_ok()                                        # démarrage sain : l'image attend toujours
    assert m.C.en_attente() == ['kyslog 1.7.1'] and m.C.actif_lire() == '1.7.0'
    assert 'APPLI 1.7.1 (essai)' in initramfs(m, CHARGER).stdout           # le redémarrage suivant l'essaie


def test_nettoyage_automatique_garde_le_socle_en_service(nettoyage):
    m = nettoyage
    (m.esp / 'EFI/Linux/socle_0.0.2+2.efi').write_bytes(b'uki')
    m.S.nettoyage(motif='planifie')
    assert m.faits == [['bootctl', f'--esp-path={m.esp}', 'set-oneshot', 'socle_0.0.1.efi'], ['systemctl', 'reboot', '-i']]


def test_nettoyage_demande_essaie_limage_en_attente(nettoyage):
    m = nettoyage
    m.C.essai_ecrire('1.7.1')
    (m.esp / 'EFI/Linux/socle_0.0.2+2.efi').write_bytes(b'uki')
    m.S.nettoyage(True, 'demande')
    assert m.faits == [['systemctl', 'reboot', '-i']] and 'REPORT' not in (m.d / 'essai').read_text()


def test_nettoyage_pendant_un_essai_attend(nettoyage):
    m = nettoyage
    m.C.essai_ecrire('1.7.1', 1)
    m.etat['appli_version'] = '1.7.1'
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'différé' and ['systemctl', 'reboot', '-i'] not in m.faits


class Appli:
    """Appli branchée sur le nettoyage : accord, puis ce qu'elle apprend (crochets SOCLE_NETTOYAGE_PRET et SOCLE_VOIE_PRETE)."""

    def __init__(self, m, monkeypatch, connait=True):
        self.m, self.vus, self.rc, self.reboot, self.systemd, self.pendant = m, [], 0, 0, 'running', lambda: None
        monkeypatch.setattr(m.S, 'app_conf', lambda *a: {'SOCLE_NETTOYAGE_PRET': '/ctl accord', 'SOCLE_VOIE_PRETE': '/ctl voie'})
        monkeypatch.setattr(m.S, 'alerte', lambda c, n, t, *a, **k: self.vus.append(f'ALERTE {t}'))
        self.connait = connait
        monkeypatch.setattr(m.S.subprocess, 'run', self.run)

    def run(self, argv, *a, **k):
        rc, out = 0, ''
        if argv[:2] == ['/ctl', 'accord']:
            self.vus.append('accord')
            self.pendant()
            rc = self.rc
        elif argv[:2] == ['/ctl', 'voie']:
            self.vus.append(' '.join(argv[2:]))
            rc = 0 if self.connait else 2                # crochet d'avant : « nettoyage » n'est pas une voie
        elif argv[0] == 'systemctl':
            if argv[1] == 'is-system-running':
                return subprocess.CompletedProcess(argv, 0, self.systemd + '\n', '')
            self.m.faits.append(argv)
            rc = self.reboot
        return subprocess.CompletedProcess(argv, rc, out, '')


@pytest.fixture
def appli(nettoyage, monkeypatch):
    return Appli(nettoyage, monkeypatch)


def test_essai_vu_avant_de_demander_laccord(appli):
    """L'accord de l'appli ferme ses travaux : il n'est pas demandé tant que le socle ne redémarrera pas."""
    m = appli.m
    m.C.essai_ecrire('1.7.1', 1)
    m.etat['appli_version'] = '1.7.1'
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'différé' and appli.vus == []
    assert m.S.nettoyage(True, 'demande')['resultat'] == 'redémarrage' and appli.vus == ['accord']


def test_image_en_cours_decriture_attend_sans_deranger_lappli(appli):
    with appli.m.S._verrou_maj():
        for motif in ('planifie', 'integrite'):
            assert appli.m.S.nettoyage(motif=motif)['resultat'] == 'différé'
    assert appli.vus == [] and not any(a[0] == 'systemctl' for a in appli.m.faits)


@pytest.mark.parametrize('pendant', [False, True])
def test_demande_dun_administrateur_jamais_remise_par_le_socle(appli, pendant):
    """Image en cours d'écriture, dès le début ou pendant l'accord : refusée avec la raison. Remise, elle redémarrerait la machine un
    quart d'heure plus tard, sans personne devant. « Plus tard » dit par l'appli : réessayée comme avant, puis la même règle."""
    m, tenus = appli.m, []

    def ecriture():
        tenus.append(m.S._verrou_maj())
        assert tenus[0].__enter__()
    if pendant:
        appli.pendant = ecriture
    else:
        ecriture()
    for reprise in (0, 1):
        assert m.S.nettoyage(True, 'demande', reprise) == {'resultat': 'refusé', 'detail': m.S.MAJ_OCCUPEE}
        appli.pendant = lambda: None
    tenus[0].__exit__(None, None, None)
    assert not [a for a in m.faits if a[0] == 'systemd-run' or a[:2] == ['systemctl', 'reboot']]
    assert (appli.vus[:2] == ['accord', 'apres nettoyage annulee']) is pendant
    appli.rc = 75
    assert m.S.nettoyage(True, 'demande')['resultat'] == 'différé'


@pytest.mark.parametrize('connait', [True, False])
def test_redemarrage_refuse_dit_a_lappli_et_rien_ne_reste_prepare(nettoyage, monkeypatch, connait):
    m, a = nettoyage, Appli(nettoyage, monkeypatch, connait)
    a.reboot = 1
    m.C.essai_ecrire('1.7.1')
    avant = (m.d / 'essai').read_bytes()
    (m.esp / 'EFI/Linux/socle_0.0.2+2.efi').write_bytes(b'uki')
    r = m.S.nettoyage(motif='planifie')
    assert r == {'resultat': 'refusé', 'detail': 'redémarrage refusé par systemd'}
    assert a.vus == ['accord', 'apres nettoyage annulee', 'ALERTE redémarrage « nettoyage » non fait (planifie) : redémarrage refusé par systemd']
    assert (m.d / 'essai').read_bytes() == avant                         # plus de REPORT=1 : le prochain redémarrage l'essaie
    assert [x for x in m.faits if x[0] == 'bootctl'][-1][-2:] == ['set-oneshot', '']
    monkeypatch.setattr(m.S, 'efivar', {'LoaderEntryOneShot': 'socle_0.0.0.efi', 'LoaderEntrySelected': 'socle_0.0.1.efi'}.get)
    m.S.nettoyage(motif='planifie')                                      # bascule demandée par l'administrateur : rendue
    assert [x for x in m.faits if x[0] == 'bootctl'][-1][-2:] == ['set-oneshot', 'socle_0.0.0.efi']


def test_arret_deja_en_cours_nest_pas_un_refus(appli):
    appli.reboot = 1
    vrai = appli.run

    def run(argv, *a, **k):
        r = vrai(argv, *a, **k)
        if argv[:2] == ['systemctl', 'reboot']:
            appli.systemd = 'stopping'                   # demandé par ailleurs au même instant
        return r
    appli.m.S.subprocess.run = run
    assert appli.m.S.nettoyage(motif='planifie')['resultat'] == 'redémarrage' and appli.vus == ['accord']


def test_ecriture_commencee_pendant_laccord(appli):
    m, tenus = appli.m, []

    def ecriture():
        tenus.append(m.S._verrou_maj())
        assert tenus[0].__enter__()
    appli.pendant = ecriture
    r = m.S.nettoyage(motif='planifie')
    tenus[0].__exit__(None, None, None)
    assert r == {'resultat': 'différé', 'detail': m.S.MAJ_OCCUPEE} and appli.vus == ['accord', 'apres nettoyage annulee']
    assert not any(a[:2] == ['systemctl', 'reboot'] for a in m.faits)


def test_mise_en_service_ou_arret_pendant_laccord_appli_laissee_fermee(appli, monkeypatch):
    """Celui qui a pris la main a fermé l'appli pour son compte : l'abandon du « nettoyage » ne la rouvre pas."""
    m, tenus = appli.m, []
    monkeypatch.setattr(m.S._voies(), 'engagee', lambda: bool(tenus))

    def voie():
        tenus.append(m.S._verrou_maj())
        tenus[0].__enter__()
    appli.pendant = voie
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'différé' and appli.vus == ['accord']
    tenus.pop().__exit__(None, None, None)
    appli.vus.clear()

    def bascule():                                       # administrateur : version choisie, redémarrage demandé
        m.C.essai_ecrire('1.7.1')
        appli.systemd = 'stopping'
    appli.pendant = bascule
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'redémarrage' and appli.vus == ['accord']
    assert 'REPORT' not in (m.d / 'essai').read_text()                   # elle sera bien essayée
    appli.vus.clear()
    assert m.S.nettoyage(motif='planifie')['detail'] == 'arrêt déjà en cours' and appli.vus == []


def test_bascule_tient_le_verrou_jusqu_au_redemarrage(appli, monkeypatch):
    m, tenu = appli.m, []
    monkeypatch.setattr(m.S, 'confirmer', lambda *a: 'x')
    monkeypatch.setattr(m.C, 'controler_bascule', lambda *a: None)
    monkeypatch.setattr(m.C, '_noter_versions', lambda *a: None)
    monkeypatch.setattr(m.C, 'emplacements', lambda: [{'en_service': False, 'version': '1.6.0'}])

    def redemarrer():
        with m.S._verrou_maj(attendre=False) as libre:
            tenu.append(not libre)
        return 0
    monkeypatch.setattr(m.S, 'redemarrer_complet', redemarrer)
    m.S.basculer('1.6.0', couche='appli')
    m.S.basculer('0.0.1')
    assert tenu == [True, True]
    with monkeypatch.context() as c:
        c.setattr(m.S, 'deux_images', lambda: False)                  # machine à image unique : même course, même verrou
        m.S.basculer('0.0.1')
        assert tenu == [True, True, True]
        with m.S._verrou_maj(), pytest.raises(m.S.SocleErreur, match='déjà en cours'):
            m.S.basculer('0.0.1')
    with m.S._verrou_maj(), pytest.raises(m.S.SocleErreur, match='déjà en cours'):
        m.S.basculer('1.6.0', couche='appli')


def test_un_seul_nettoyage_a_la_fois(appli):
    m, second = appli.m, []
    appli.pendant = lambda: second or second.extend([m.S.nettoyage(motif='integrite'), m.S.nettoyage(True, 'demande')])
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'redémarrage'
    assert {x['detail'] for x in second} == {'un redémarrage « nettoyage » est déjà en cours'}
    assert [x['resultat'] for x in second] == ['différé', 'refusé']      # l'administrateur l'apprend tout de suite
    assert appli.vus[0] == 'accord' and appli.vus[1].startswith('ALERTE') and len(appli.vus) == 2


def test_appli_ne_compte_que_ses_propres_refus(appli):
    """Cluster : l'ordre des nœuds se règle au premier appel (reprise 0). Un report du socle ne doit pas le consommer, ni tomber
    à la même heure que celui de l'autre nœud."""
    m = appli.m
    with m.S._verrou_maj():
        m.S.nettoyage(motif='planifie')
    a = next(x for x in m.faits if x[0] == 'systemd-run')
    assert '--on-active=900' in a and a[-4:] == ['--reprise', '0', '--attentes', '1']
    m.faits.clear()
    appli.rc = 75
    m.S.nettoyage(motif='planifie', attentes=1)
    a = next(x for x in m.faits if x[0] == 'systemd-run')
    assert '--on-active=600' in a and a[-4:] == ['--reprise', '1', '--attentes', '1'] and '--unit=socle-nettoyage-reprise-2' in a
    assert m.S.nettoyage(motif='planifie', reprise=30, attentes=6)['resultat'] == 'refusé'
    m.faits.clear()
    m.S.nettoyage(motif='demande')                       # pas absorbée par une reprise planifiée du même numéro
    assert '--unit=socle-nettoyage-demande-1' in next(x for x in m.faits if x[0] == 'systemd-run')


def test_essai_ou_sortie_de_crochet_illisibles(appli, tmp_path, monkeypatch):
    m = appli.m
    (m.d / 'essai').write_bytes(b'VERSION=\xff\xfe\n')
    assert m.C.essai_lire() is None and m.S.nettoyage(motif='planifie')['resultat'] == 'redémarrage'
    monkeypatch.undo()
    c = tmp_path / 'crochet'
    c.write_text("#!/bin/sh\nprintf 'occup\\351'; exit 75\n")
    c.chmod(0o755)
    monkeypatch.setattr(m.S, 'app_conf', lambda *a: {'SOCLE_VOIE_PRETE': str(c)})
    assert m.S._voies().crochet('verifier', 'services') == (75, 'occup\ufffd')


def test_image_a_lessai_commence_pendant_laccord(appli):
    m = appli.m

    def essai():
        m.C.essai_ecrire('1.7.1', 1)
        m.etat['appli_version'] = '1.7.1'
    appli.pendant = essai
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'différé' and appli.vus == ['accord', 'apres nettoyage annulee']


def test_accord_refuse_ou_en_panne(appli):
    m = appli.m
    appli.rc = 75
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'différé' and appli.vus == ['accord']      # l'appli s'est rouverte seule
    appli.vus.clear()

    def tue():
        raise subprocess.TimeoutExpired('ctl', 1800)
    appli.pendant = tue
    r = m.S.nettoyage(motif='planifie')
    assert r['resultat'] == 'refusé' and appli.vus[:2] == ['accord', 'apres nettoyage annulee']
    assert not any(a[:2] == ['systemctl', 'reboot'] for a in m.faits)


def test_report_impossible_defait_et_dit(appli, monkeypatch):
    m = appli.m
    (m.esp / 'EFI/Linux/socle_0.0.2+2.efi').write_bytes(b'uki')

    def plein():
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(m.C, 'essai_reporter', plein)
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'refusé' and 'apres nettoyage annulee' in appli.vus
    assert m.faits[-1] == ['bootctl', f'--esp-path={m.esp}', 'set-oneshot', '']


def test_nouvel_essai_non_programme_alerte(appli, monkeypatch):
    m, prevu = appli.m, []
    monkeypatch.setattr(m.S, 'run', lambda argv, **k: subprocess.CompletedProcess(argv, 1 if argv[0] == 'systemd-run' or not prevu else 0, '', ''))
    appli.rc = 75
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'refusé' and 'non programmé' in appli.vus[-1]
    prevu.append(1)                                      # une demande précédente attend déjà sous ce nom
    assert m.S.nettoyage(motif='planifie')['resultat'] == 'différé'


def test_bascule_et_bouton_disent_un_redemarrage_refuse(appli, monkeypatch):
    m = appli.m
    appli.reboot = 1
    monkeypatch.setattr(m.S, 'confirmer', lambda *a: 'x')
    with pytest.raises(m.S.SocleErreur, match='refusé par systemd'):
        m.S.redemarrage_complet()
    monkeypatch.setattr(m.C, 'controler_bascule', lambda *a: None)
    monkeypatch.setattr(m.C, '_noter_versions', lambda *a: None)
    with pytest.raises(m.S.SocleErreur, match='socle 0.0.1 sera prise au prochain redémarrage'):
        m.S.basculer('0.0.1')
    monkeypatch.setattr(m.C, 'emplacements', lambda: [{'en_service': False, 'version': '1.6.0'}])
    with pytest.raises(m.S.SocleErreur, match='kyslog 1.6.0 sera prise'):
        m.S.basculer('1.6.0', couche='appli')


@pytest.mark.parametrize('ecart, auto, planifie, part', [
    ('montage des données', True, True, True), ('montage des données', False, True, False), ('montage des données', True, False, False),
    ('exécutables sur les données', True, True, False), ('image système', True, True, False), (None, True, True, False)])
def test_integrite_en_echec_redemarre_une_fois_par_une_unite_a_part(nettoyage, monkeypatch, ecart, auto, planifie, part):
    """Un simple enfant de socle-integrite.service serait tué avec lui ; un écart qu'un redémarrage ne corrige pas, ou qui revient,
    ne fait pas redémarrer la machine en boucle."""
    m, S, d = nettoyage, nettoyage.S, nettoyage.tmp / 'donnees'
    (d / 'socle').mkdir(parents=True)
    for n, v in (('DONNEES', d), ('ETAT_SOCLE', d / 'socle'), ('INTEGRITE', m.tmp / 'run/integrite.json'), ('INTEGRITE_HIST', d / 'socle/h.json')):
        monkeypatch.setattr(S, n, str(v))
    monkeypatch.setattr(S.os.path, 'ismount', lambda p: str(p) == str(d))
    monkeypatch.setattr(S, 'reglages', lambda: S.REGLAGES_DEFAUT | {'integrite': {'actif': True, 'intervalle_min': 60, 'redemarrage_auto': auto}})
    monkeypatch.setattr(S, 'scan_executables', lambda: ['x'] if ecart == 'exécutables sur les données' else [])
    monkeypatch.setattr(S, 'app_conf', lambda *a: {})
    monkeypatch.setattr(m.C, 'integrite', lambda c: None)
    monkeypatch.setattr(S._voies(), 'integrite', lambda c: None)
    monkeypatch.setattr(S, 'run', lambda argv, **k: m.faits.append(argv) or subprocess.CompletedProcess(
        argv, int(argv[1:2] == ['verify'] and ecart == 'image système'), '0 1 verity ' + 'e' * 64, ''))
    m.etat |= {'partition_systeme': '/dev/a', 'partition_verity': '/dev/b'}
    opts = 'rw' if ecart == 'montage des données' else 'rw,noexec,nosuid,nodev'
    vrai = S.lire
    monkeypatch.setattr(S, 'lire', lambda p, x=None: f'/dev/sdb1 {d} ext4 {opts} 0 0\n' if p == '/proc/self/mounts' else vrai(p, x))
    monkeypatch.setattr(S, 'esp_ecarts', lambda a: [])
    monkeypatch.setattr(S, '_sums_locaux', lambda *a: ({}, True, ''))
    r = S.integrite(planifie)
    if ecart:
        assert ecart in [x['controle'] for x in r['controles'] if not x['ok']], r
    lances = [x for x in m.faits if x[0] == 'systemd-run']
    assert [x[-4:] for x in lances] == ([['nettoyage', '--maintenant', '--motif', 'integrite']] if part else [])
    S.integrite(planifie)                                # l'écart est toujours là : pas de second redémarrage dans la journée
    assert [x for x in m.faits if x[0] == 'systemd-run'] == lances


def test_socle_charge_par_une_appli_sans_inscription():
    """Le moteur d'une appli charge socle.py par son chemin, sans sys.modules (essai réel : KeyError sur la page)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('socle_non_inscrit', ICI / 'bin' / 'socle.py')
    S = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(S)
    C = S._couches()
    assert C.S.LIB == S.LIB and C.S.SocleErreur is S.SocleErreur
    S.LIB = '/x'
    assert C.S.LIB == '/x'


# ------------------------------------------------------------------------------------- dépannage : choix de la machine
@pytest.mark.skipif(not shutil.which('busybox'), reason='busybox absent')
@pytest.mark.parametrize('reponses, attendu', [('0\n', ''), ('9\nabc\n2\n', '/dev/b2'), ('1\n', '/dev/b1')])
def test_depannage_ne_touche_aucun_disque_avant_la_reponse(tmp_path, reponses, attendu):
    t = (ICI / 'initramfs/socle').read_text()
    f = t[t.index('socle_choisir_machine()'):]
    f = f[:f.index('\n}\n') + 3].replace('[ -b "$_dev" ] || continue', ':')      # pas de vrai périphérique bloc ici
    ecran = tmp_path / 'ecran'
    faux = ('label=KYSLOG\nblkid() { echo /dev/b1; echo /dev/b2; }\nsocle_disque_de() { echo "${1##*/}"; }\n'
            'mount() { echo TOUCHE; }\ne2fsck() { echo TOUCHE; }\nreboot() { echo REDEMARRE; exit 0; }\nsleep() { exit 9; }\n')
    # lecture et affichage sur la même « console » : tube nommé pour les réponses, fichier pour l'écran
    f = f.replace('exec 8< "$_c"', 'exec 8< "$REP"').replace('> "$_c"', '>> "$_c"')
    (tmp_path / 'rep').write_text(reponses)
    p = subprocess.run(['busybox', 'sh', '-c', faux + f + 'socle_choisir_machine; echo "conf=$conf"'], capture_output=True, text=True,
                       timeout=20, env={'SOCLE_CONSOLE_DEP': str(ecran), 'REP': str(tmp_path / 'rep'), 'PATH': os.environ['PATH']})
    assert p.stdout == f'conf={attendu}\n', p
    e = ecran.read_text()
    assert '1. /dev/b1' in e and '2. /dev/b2' in e and 'aucun disque ouvert / repair console' in e


def test_disque_existant_jamais_ecrit_avant_l_accord(pose, monkeypatch):
    """N-6 : un montage « ro » d'ext4 rejoue le journal, donc écrit ; « noload » l'interdit (ext4(5))."""
    faits, I = [], pose.I

    def run(a, **k):
        faits.append(a)
        return subprocess.CompletedProcess(a, 1 if a[0] == 'mount' else 0, '/dev/sdz3\n', '')
    monkeypatch.setattr(I.subprocess, 'run', run)
    assert I.deja_installe('ESSAI', 'x') is None
    m = [a for a in faits if a[0] == 'mount']
    assert len(m) == 1 and set('ro,noload,noexec,nosuid,nodev'.split(',')) == set(m[0][m[0].index('-o') + 1].split(','))
