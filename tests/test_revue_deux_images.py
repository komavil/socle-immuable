# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité des appliances à deux images (docs/securite/socle-0.0.1.md) : un test par constat corrigé."""
import json
import os
import struct
import subprocess
import time

import pytest
from test_couches import (CHARGER, ICI, RH_A2, arbres, charger, cles, essai, gf, initramfs, machine,  # noqa: F401
                          manifeste, source)


# ------------------------------------------------------------------------------ T-1 : démarrage détourné, UKI intacte
def uki(ligne: str) -> bytes:
    """Fichier PE minimal : une section .cmdline."""
    tete = bytearray(512)
    tete[:2] = b'MZ'
    struct.pack_into('<I', tete, 0x3c, 64)
    tete[64:68] = b'PE\0\0'
    struct.pack_into('<HH', tete, 68, 0x8664, 1)
    struct.pack_into('<8sIIII', tete, 88, b'.cmdline', len(ligne), 0, 512, 512)
    return bytes(tete) + ligne.encode().ljust(512, b'\0')


@pytest.fixture
def esp(machine, monkeypatch):                                                                       # noqa: F811
    m, S = machine, machine.S
    f = m.esp / 'EFI/Linux/socle_0.0.1.efi'
    f.write_bytes(uki('boot=socle socle.roothash=abc quiet'))
    (m.esp / 'EFI/BOOT').mkdir(parents=True)
    (m.esp / 'EFI/BOOT/BOOTX64.EFI').write_bytes(b'chargeur')
    (m.esp / 'loader').mkdir()
    (m.esp / 'loader/loader.conf').write_text('timeout 3\nconsole-mode keep\neditor no\nauto-entries no\nauto-firmware no\ndefault socle_*\n')
    (m.esp / 'loader/random-seed').write_bytes(b'x' * 32)
    monkeypatch.setattr(S, '_sums_locaux', lambda v, app: ({f'socle_{v}.efi': S.sha256_fichier(str(f))}, v == '0.0.1', ''))
    monkeypatch.setattr(S, 'table_partitions', lambda: [{'node': '/dev/sda1', 'type': 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'}])
    return m


def test_esp_normale_sans_ecart(esp):
    assert esp.S.esp_ecarts('socle') == []


@pytest.mark.parametrize('chemin', ['EFI/Linux/socle_0.0.1.efi.extra.d/x.addon.efi', 'loader/addons/x.addon.efi', 'loader/entries/a.conf',
                                    'loader/credentials/x.cred', 'loader/keys/auto/db.auth', 'EFI/Linux/autre.efi', 'EFI/Linux/AUTRE.EFI',
                                    'EFI/systemd/drivers/x.efi', 'EFI/debian/grubx64.efi', 'EFI/Linux/socle_0.0.2.efi'])
def test_esp_fichier_en_plus_vu(esp, chemin):
    p = esp.esp / chemin
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b'x')
    assert esp.S.esp_ecarts('socle')


def test_esp_loader_conf_et_partition_en_plus(esp, monkeypatch):
    (esp.esp / 'loader/loader.conf').write_text('editor no\ndefault a.conf\n')
    assert 'loader.conf' in esp.S.esp_ecarts('socle')[0]
    (esp.esp / 'loader/loader.conf').write_text('editor no\n')
    monkeypatch.setattr(esp.S, 'table_partitions', lambda: [{'node': '/dev/sda9', 'type': 'bc13c2ff-59e6-4262-a352-b275fd6f7172'}])
    assert '/dev/sda9' in esp.S.esp_ecarts('socle')[0]


@pytest.mark.parametrize('reelle, smbios, ok', [
    ('boot=socle socle.roothash=abc quiet', [], True),
    ('boot=socle socle.roothash=abc quiet systemd.run=/x', [], False),
    ('boot=socle socle.roothash=def quiet', [], False),
    ('boot=socle socle.roothash=abc quiet console=ttyS0', ['console=ttyS0'], True),
    ('boot=socle socle.roothash=abc quiet console=ttyS0 rdinit=/x', ['console=ttyS0'], False)])
def test_ligne_de_commande(esp, monkeypatch, reelle, smbios, ok):
    vrai = esp.S.lire
    monkeypatch.setattr(esp.S, 'lire', lambda p, d=None: reelle + '\n' if p == '/proc/cmdline' else vrai(p, d))
    monkeypatch.setattr(esp.S, 'smbios_ajouts', lambda: smbios)
    assert esp.S.controle_ligne(str(esp.esp / 'EFI/Linux/socle_0.0.1.efi'))[0] is ok


# --------------------------------------------------------------------------- T-3 : retour à une version plus ancienne
@pytest.fixture
def versions(machine, monkeypatch, tmp_path):                                                        # noqa: F811
    S = machine.S
    (tmp_path / 'conf').mkdir()
    (tmp_path / 'donnees/socle').mkdir(parents=True)
    monkeypatch.setattr(S, 'CONF', str(tmp_path / 'conf'))
    monkeypatch.setattr(S, 'DONNEES', str(tmp_path / 'donnees'))
    monkeypatch.setattr(S, 'ETAT_SOCLE', str(tmp_path / 'donnees/socle'))
    monkeypatch.setattr(S, '_remonter', lambda mode: None)
    monkeypatch.setattr(machine.C.os.path, 'ismount', lambda p: True)
    return machine


def test_version_plus_ancienne_sans_demande_signalee(versions):
    m = versions
    m.etat['appli_version'] = '1.7.1'
    m.C._noter_versions()
    assert m.C.versions_ecart() is None
    m.etat['appli_version'] = '1.7.0'
    m.C._noter_versions()                                  # un démarrage sain ne rabaisse pas la marque
    assert 'plus ancien que la version 1.7.1' in m.C.versions_ecart()
    os.unlink(m.S.CONF + '/versions.json')                 # marque effacée du disque système : copie du disque de données
    assert 'plus ancien' in m.C.versions_ecart()
    m.C._noter_versions(('appli', '1.7.0'))                # retour demandé
    assert m.C.versions_ecart() is None
    m.etat['produit'] = 'kisk'
    assert 'produit' in m.C.versions_ecart()


# ------------------------------------------------------------------------------------- T-4 : paire retirée de la liste
def test_liste_plus_recente_gardee_meme_a_jour(machine):                                             # noqa: F811
    m = machine
    m.paires(m.d, ['0.0.1:1.6.9', '0.0.1:1.7.0'], serie=2)
    src = m.tmp / 'src'
    m.paires(src, ['0.0.1:1.7.0'], serie=3)
    assert m.C.maj_verifier(str(src))['chemin'] == 'à jour'
    assert m.C.paires_installees()['serie'] == 3
    m.poser('kyslog', '1.6.9', RH_A2)
    with pytest.raises(m.S.SocleErreur, match='pas dans la liste'):
        m.C.controler_bascule('appli', '1.6.9')
    m.paires(src, ['0.0.1:1.6.9', '0.0.1:1.7.0'], serie=3)
    assert 'même numéro de série' in m.C.maj_verifier(str(src))['erreur']


def test_coupure_entre_la_liste_et_sa_signature(machine):                                            # noqa: F811
    m = machine
    f = m.paires(m.d, ['0.0.1:1.7.0'], serie=2)
    for s in ('', '.sig'):
        (m.d / f'kyslog.paires.avant{s}').write_bytes((m.d / f'kyslog.paires{s}').read_bytes())
    f.write_text(f.read_text().replace('SERIE=2', 'SERIE=3'))        # signature de l'ancienne liste encore en place
    assert m.C.paires_installees()['serie'] == 2


# ---------------------------------------------------------------------------- T-5 : essai impossible à décompter
def test_essai_non_decompte_non_essaye(machine):                                                     # noqa: F811
    machine.poser('kyslog', '1.7.1', RH_A2)
    essai(machine, '1.7.1')
    (machine.d / 'essai.tmp').mkdir()                       # l'écriture à côté échoue
    p = initramfs(machine, CHARGER)
    assert 'APPLI 1.7.0 (actif)' in p.stdout and 'essai impossible à décompter' in p.stdout, p.stdout + p.stderr


# ------------------------------------------------------------------------ T-6 : lien posé sur le disque de données
def test_lien_du_disque_de_donnees_retire(tmp_path):
    t = (ICI / 'initramfs/socle').read_text()
    fonction = t[t.index('socle_sans_lien()'):t.index('socle_regenerer()')]
    D, cible = tmp_path / 'D', tmp_path / 'unite.timer'
    (D / 'persiste/var/lib/kyslog').mkdir(parents=True)
    (D / 'persiste/var/lib/kyslog/.socle-init').symlink_to(cible)
    (tmp_path / 'ailleurs').mkdir()
    (D / 'persiste/etc').symlink_to(tmp_path / 'ailleurs')
    r = subprocess.run(['sh', '-c', 'socle_log() { echo "$1"; }\n' + fonction + '\nsocle_sans_lien "$1/persiste" /var/lib/kyslog/.socle-init'
                        '\nsocle_sans_lien "$1/persiste" /etc/kyslog/.socle-init', 'x', str(D)], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.count('retiré') == 2, r.stdout + r.stderr
    assert not (D / 'persiste/etc').is_symlink() and (D / 'persiste/var/lib/kyslog').is_dir()
    assert t.index('socle_sans_lien "$D/persiste"') < t.index(': > "$src/.socle-init"')


# ------------------------------------------------------------------ T-12 : réglages posés sur le disque de données
def test_reglages_invalides_remplaces_par_ceux_dusine(machine, monkeypatch, tmp_path):               # noqa: F811
    S = machine.S
    f = tmp_path / 'reglages.json'
    monkeypatch.setattr(S, 'REGLAGES', str(f))
    f.write_text(json.dumps({'integrite': {'actif': True, 'intervalle_min': 999999}, 'nettoyage': {'actif': True, 'heure': '04:15'}}))
    r = S.reglages()
    assert r['integrite'] == S.REGLAGES_DEFAUT['integrite'] and r['nettoyage']['heure'] == '04:15'
    f.write_text('[1]')
    assert S.reglages() == S.REGLAGES_DEFAUT


def test_un_controle_par_demarrage_meme_coupe(machine, monkeypatch, tmp_path):                       # noqa: F811
    S, faits = machine.S, []
    monkeypatch.setattr(S, 'reglages', lambda: S.REGLAGES_DEFAUT | {'integrite': {'actif': False, 'intervalle_min': 60}})
    monkeypatch.setattr(S, 'run', lambda argv, **k: faits.append(argv) or subprocess.CompletedProcess(argv, 0, '', ''))
    for n in ('ecrire_atomique', 'lier_donnees', '_purger_copies_hors_maj', 'config_expurger', 'secours_console'):
        monkeypatch.setattr(S, n, lambda *a, **k: None)
    monkeypatch.setattr(S.os, 'makedirs', lambda *a, **k: None)
    monkeypatch.setattr(S, 'CONF', str(tmp_path))
    S.reglages_appliquer()
    assert any(a[0] == 'systemd-run' and 'socle-integrite.service' in a for a in faits)


def test_le_controle_periodique_garde_une_premiere_echeance(machine, monkeypatch, tmp_path):         # noqa: F811
    """Essai réel du 2026-12-29 : « OnUnitActiveSec= » vide effaçait aussi OnBootSec, le contrôle ne partait jamais."""
    S, ecrits = machine.S, {}
    monkeypatch.setattr(S, 'reglages', lambda: S.REGLAGES_DEFAUT)
    monkeypatch.setattr(S, 'run', lambda argv, **k: subprocess.CompletedProcess(argv, 0, '', ''))
    for n in ('lier_donnees', '_purger_copies_hors_maj', 'config_expurger', 'secours_console'):
        monkeypatch.setattr(S, n, lambda *a, **k: None)
    monkeypatch.setattr(S, 'ecrire_atomique', lambda chemin, texte, *a, **k: ecrits.__setitem__(chemin, texte))
    monkeypatch.setattr(S.os, 'makedirs', lambda *a, **k: None)
    monkeypatch.setattr(S, 'CONF', str(tmp_path))
    S.reglages_appliquer()
    l = next(v for k, v in ecrits.items() if 'socle-integrite.timer.d' in k).splitlines()
    vide = l.index('OnUnitActiveSec=')
    assert l.index('OnBootSec=15min') > vide and l.index('OnUnitActiveSec=60min') > vide


# --------------------------------------------------------------------------------- S-7 : socle seul, jamais sain
@pytest.mark.parametrize('etat, code', [({'socle_seul': '1', 'media': 'disque'}, 1), ({'socle_seul': '1', 'media': 'disque', 'secours': '1'}, 0),
                                        ({'media': 'disque'}, 0)])
def test_socle_seul_non_sain(machine, monkeypatch, etat, code):                                      # noqa: F811
    S = machine.S
    machine.etat.clear()
    machine.etat.update({'couches': '2'} | etat)
    monkeypatch.setattr(S, 'app_conf', lambda: {})
    monkeypatch.setattr(S, 'efivar', lambda n: None)
    monkeypatch.setattr(S, 'fichiers_sauver', lambda: [])
    monkeypatch.setattr(machine.C, 'sain_ok', lambda: None)
    assert S.sain() == code


# -------------------------------------------------------------------------------------- A-1 : traduction linéaire
def test_traduction_bornee_dans_le_temps():
    M = charger('socle_messages_revue', ICI / 'bin/socle_messages.py')
    t = time.monotonic()
    for x in ('conforme (socle ' + ', niveau  ; ' * 180, 'réglage inconnu : ' + 'a : b ; ' * 200, ' : ' * 660, '« » ' * 480, 'x' * 7000):
        M.en(x)
    for fr, _ in M.CATALOGUE:
        M.en((fr.replace('{}', fr[:40]) * 3)[:1990])
    assert time.monotonic() - t < 5


# --------------------------------------------------------------------------- A-2, A-5 : source lente ou redirigée
def test_telechargement_borne_en_duree_et_redirection_https(machine, monkeypatch):                   # noqa: F811
    S = machine.S
    horloge = iter(range(0, 100000, 40))
    monkeypatch.setattr(S.time, 'monotonic', lambda: next(horloge))

    class Goutte:
        def read(self, n):
            return b'x'

        def read1(self, n):
            return b'x'
    import io
    with pytest.raises(S.SocleErreur, match='trop lent'):
        S._recopier(Goutte(), io.BytesIO(), 1 << 20, 'f', 60)
    with pytest.raises(OSError, match='hors https'):
        S._HttpsSeul().redirect_request(None, None, 302, '', {}, 'http://192.0.2.1/x')


# ------------------------------------------------------------------------- S-9 : remplacements par priorité refusés
@pytest.mark.parametrize('rel, declarable', [
    ('etc/ld.so.preload', False), ('usr/local/bin/gpgv', False), ('usr/lib/socle-immuable/cles/autre.gpg', False),
    ('usr/lib/socle-immuable/socle.py', False), ('usr/lib/systemd/system/service.d/x.conf', False),
    ('etc/systemd/system/socle-sain.service', True), ('etc/systemd/system/socle-integrite.timer.d/x.conf', True), ('etc/sudoers.d/x', True),
    ('usr/lib/systemd/system-generators/nfs-server-generator', True), ('etc/systemd/system-generators/systemd-fstab-generator', False),
    ('usr/lib/systemd/system-environment-generators/x', False)])
def test_garde_fou_remplacement_par_priorite(tmp_path, gf, rel, declarable):                         # noqa: F811
    bas, haut = arbres(tmp_path)
    for u in ('socle-sain.service', 'socle-integrite.timer'):
        (bas / 'usr/lib/systemd/system').mkdir(parents=True, exist_ok=True)
        (bas / 'usr/lib/systemd/system' / u).write_text('x')
    (bas / 'usr/lib/systemd/system-generators').mkdir(parents=True)
    (bas / 'usr/lib/systemd/system-generators/systemd-fstab-generator').write_text('x')
    f = haut / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text('y')
    assert not gf.controler(str(haut), str(bas), [])['ok']
    r = gf.controler(str(haut), str(bas), ['+/' + rel])
    assert r['ok'] is declarable, r['refus']


def test_garde_fou_setuid_et_declaration_inutile(tmp_path, gf):                                      # noqa: F811
    bas, haut = arbres(tmp_path)
    f = haut / 'usr/bin/outil2'
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text('y')
    assert not gf.controler(str(haut), str(bas), ['+/usr/bin/outil2'])['ok']           # déclaré sans raison
    f.chmod(0o4755)
    assert not gf.controler(str(haut), str(bas), [])['ok']
    assert gf.controler(str(haut), str(bas), ['+/usr/bin/outil2'])['sensibles'] == ['usr/bin/outil2']


# ------------------------------------------------------------------------------- T-2, S-2 : origine du socle
def test_assembler_controle_lorigine_avant_de_monter():
    t = (ICI / 'construction/construire.sh').read_text()
    c = t[t.index('controle_paire() {'):t.index('if [ "$ETAPE" = assembler ]')]
    assert c.index('gpgv --keyring "$CLE_SOCLE"') < c.index('sha256sum --quiet -c SHA256SUMS') < c.index('mount -t squashfs')
    assert '--cle-socle <clé publique du socle> requis' in t
    assert 'socle.env "apt-listes' in t                     # socle.env signé (T-9, S-10)
    b = (ICI / 'construction/build-socle.sh').read_text()
    assert '>> "$OUT/socle.env"' not in b


def test_modules_entetes_en_trop_refuses():
    t = (ICI / 'construction/compiler-modules.sh').read_text()
    assert '--cle-socle <clé publique du socle> requis' in t and "fichier absent de $l ou en trop" in t


def test_flux_reutilisable_sans_droit_decriture():
    import yaml
    w = {n: yaml.safe_load((ICI / f'.github/workflows/{n}.yml').read_text()) for n in ('construire-socle', 'veille-debian', 'socle')}
    assert w['construire-socle']['permissions'] == {'contents': 'read'} and 'secrets' not in str(w['construire-socle'])
    assert w['veille-debian']['jobs']['candidat']['uses'].endswith('construire-socle.yml')
    assert list(w['socle']['jobs']) == ['construire', 'signer']


def test_deux_cles_dans_un_fichier_refusees(tmp_path):
    """N-3 : gpgv accepte toutes les clés d'un trousseau ; une seconde clé, derrière la bonne, n'était pas vue."""
    t = (ICI / 'construction/build-socle.sh').read_text()
    f = 'empreinte_cle() {' + t.split('empreinte_cle() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
    assert 'e="$(empreinte_cle "$GH" "$k")"' in t and '[ -n "$e" ] && grep -qx' in t
    une, deux = ICI / 'cles/socle.gpg', tmp_path / 'deux.gpg'
    deux.write_bytes(une.read_bytes() + (ICI / 'cles/kyslog.gpg').read_bytes())
    (tmp_path / 'gh').mkdir(mode=0o700)

    def lire(k):
        return subprocess.run(['bash', '-c', 'set -euo pipefail\n' + f + 'empreinte_cle "$1" "$2"', 'x', str(tmp_path / 'gh'), str(k)],
                              capture_output=True, text=True, check=True).stdout.strip()
    assert f'{lire(une)} socle.gpg' in (ICI / 'cles/EMPREINTES').read_text().splitlines() and lire(deux) == ''


def test_empreintes_des_cles_publiques(tmp_path):
    """cles/EMPREINTES (texte, lisible dans une relecture) correspond à chaque clé rangée ; aucune clé privée."""
    lignes = dict(reversed(l.split()) for l in (ICI / 'cles/EMPREINTES').read_text().splitlines())
    fichiers = sorted((ICI / 'cles').glob('*.gpg'))
    assert {f.name for f in fichiers} == set(lignes) and {'socle.gpg', 'kyslog.gpg'} <= set(lignes)
    for f in fichiers:
        p = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--no-options', '--show-keys', '--with-colons', str(f)], capture_output=True, text=True).stdout
        assert sum(l.startswith('pub:') for l in p.splitlines()) == 1, f.name
        assert next(l.split(':')[9] for l in p.splitlines() if l.startswith('fpr')) == lignes[f.name]
        assert b'PRIVATE' not in f.read_bytes() and 'sec:' not in p
