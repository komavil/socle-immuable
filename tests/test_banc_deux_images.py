# SPDX-License-Identifier: AGPL-3.0-or-later
"""outils/banc-deux-images.py sans aucune VM : la matrice entière est jouée contre une appliance simulée ; juste, elle
passe ; défectueuse, le cas concerné échoue. Le dialogue avec le shell, les partitions et l'ESP sont essayés pour de
vrai (bash sur une prise Unix, disque GPT en fichier)."""
import importlib.util
import json
import re
import shutil
import socket
import subprocess
import tarfile
import threading
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('banc', ICI / 'outils/banc-deux-images.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
AVANT, APRES, SUIVANT = ('0.0.1', '1.7.0'), ('0.0.2', '1.7.1'), ('0.0.3', '1.7.2')
VRAIE = B.Machine


@pytest.fixture
def jeu(tmp_path):
    d = tmp_path / 'jeu'
    for s, a in (AVANT, APRES, SUIVANT):
        (d / f'socle-{s}').mkdir(parents=True)
        (d / f'socle-{s}/socle.env').write_text(f'VERSION={s}\nNOYAU=6.12\nNIVEAU=1\n')
        (d / f'socle-{s}/socle_{s}_u.root.raw').write_bytes(b'x' * 9000)
        (d / f'kyslog-{a}').mkdir()
        (d / f'kyslog-{a}/couche.env').write_text(f'VERSION={a}\n')
        (d / f'kyslog-{a}/kyslog_{a}.manifeste').write_text(f'APP=kyslog\nVERSION={a}\nSOCLE_MIN=0.0.1\nSOCLE_MAX=0.0.2\n')
        (d / f'kyslog-{a}/kyslog_{a}.manifeste.sig').write_text('s')
        (d / f'kyslog-{a}/kyslog_{a}_u.appli.raw').write_bytes(b'x' * 9000)
    for n in ('kyslog.paires', 'kyslog.paires.sig'):
        (d / n).write_text('p')
    (d / 'jeu.json').write_text(json.dumps({'app': 'kyslog', 'avant': AVANT, 'apres': APRES, 'suivant': SUIVANT}))
    lv = d / 'livrables-avant'
    lv.mkdir()
    for f in ('-systeme.img.xz', '-donnees.img.xz', '-usb-amd64.img.xz'):
        subprocess.run(['xz', '-c'], input=b'disque', stdout=open(lv / f'kyslog-1.7.0{f}', 'wb'), check=True)
    with open(lv / 'kyslog-1.7.0-amd64.iso', 'wb') as f:
        f.truncate(8 << 20)
    subprocess.run([B.SFDISK, '-q', lv / 'kyslog-1.7.0-amd64.iso'], input='label: gpt\nsize=4M, type=U\n', text=True, check=True)
    return B.Jeu(d)


class Simulee(VRAIE):
    """Appliance simulée : versions en service et à l'essai, deux essais, retour automatique. `defauts` : ce que
    l'appliance ne fait PAS."""
    defauts = frozenset()

    def __init__(self, dossier, disques, ram=0, delai=0):
        self.d, self.disques, self.delai, self.p, self.demarrages = dossier, disques, 5, None, 0
        dossier.mkdir(parents=True, exist_ok=True)
        self.s, self.a = AVANT
        self.report, self.detourne = False, False
        self.essai, self.ko, self.donnees, self.log, self.attaque = None, set(), '', '', None
        self.installee = not any(f.name == 'systeme.img' and f.stat().st_size > 1 << 30 for f in disques)

    def a_le_defaut(self, nom):
        return nom in self.defauts

    def demarrer(self, unites=None, source=None, cdrom=None, usb=None, extra=''):
        assert self.p is None
        self.p, self.log, self.seul, self.vit = 'vm', '', False, True
        self.choix = None
        self.panne, self.source, self.secours = bool(unites), source, bool(usb) and usb.name == 'cle.iso'
        if cdrom:
            assert 'socle.auto=1' in extra
            self.installee, self.vit = True, False
            return
        if self.secours:
            if self.a_le_defaut('ouvre_sans_accord'):
                self.disques[0].write_bytes(b'ouvert')
            return
        s, a = self.s, self.a
        report, self.report = self.report, False
        if self.essai and not report:
            couche, v, n = self.essai
            if couche == 'socle' and v in self.ko:
                self.essai, self.vit = None, False          # marqué en échec, redémarrage sur le précédent
                return
            if n == 0 or (couche == 'appli' and v in self.ko):
                if couche == 'appli' and v in self.ko:
                    self.log += "IMAGE DE L'APPLI REFUSÉE (kyslog) : image modifiée"
                self.essai = None
            else:
                self.essai = (couche, v, n - 1)
                s, a = (v, a) if couche == 'socle' else (s, v)
        if self.attaque:
            self.log += f"IMAGE DE L'APPLI REFUSÉE (kyslog 1.7.1) : {self.attaque}"
            if self.a_le_defaut('refuse_attaque'):
                a = APRES[1]
        if self.a in self.ko and not self.essai:
            self.log += "IMAGE DE L'APPLI REFUSÉE (kyslog 1.7.0) : image modifiée"
            self.seul = not self.a_le_defaut('refuse_alteree')
        self.vu = (s, a)

    def attendre_shell(self, delai=None):
        if not self.vit:
            self.p = None
        return self.vit

    def attendre_arret(self, delai=None):
        if self.panne and self.essai and self.a_le_defaut('retour'):
            raise B.Echec('la machine n\'a pas redémarré')
        self.p = None

    def couper(self):
        self.p = None

    def attendre_sain(self):
        if self.essai and self.vu != (self.s, self.a):
            self.s, self.a = self.vu
            self.essai = None

    def repondre(self, attendu, texte):
        self.choix = texte

    def texte_console(self):
        return self.log

    def etat(self):
        r = {'couches': '2', 'socle_version': self.vu[0]} if not self.secours else {'secours': '1', 'conf': '/dev/sda10' if self.choix == '1' else ''}
        return r | ({'socle_seul': '1'} if self.seul else {} if self.secours else {'appli_version': self.vu[1]})

    def plan(self):
        """Socle puis appli ; 1.7.0 ne passe pas directement à la paire « suivant »."""
        t = (Path(self.source).with_suffix('') if self.source.suffix == '.img' else self.source) / 'kyslog.paires'
        c = re.search(r'COURANTE=(\S+):(\S+)', t.read_text())
        s, a = (c[1], c[2]) if c else APRES
        e = [{'couche': 'appli', 'vers': APRES[1]}] if a == SUIVANT[1] and self.a == AVANT[1] else []
        if self.s != s:
            e.append({'couche': 'socle', 'vers': s})
        if self.a != a:
            e.append({'couche': 'appli', 'vers': a})
        return e

    def commande(self, c, delai=0, attendre=True, code=None):
        if m := re.match(r'socle basculer (\S+) --couche (\S+)', c):
            self.essai = (m[2], m[1], 2)
        elif 'NextElapseUSecMonotonic' in c:
            return 'infinity' if self.a_le_defaut('sans_echeance') else '15min'
        elif 'socle nettoyage' in c:
            self.report = not self.a_le_defaut('nettoyage_attend')
        elif 'maj-appliquer' in c:
            self.ecrits = 0
        elif c.startswith('awk'):
            self.ecrits = getattr(self, 'ecrits', 0) + 90000
            return str(self.ecrits)
        elif c.startswith('cat /proc/meminfo'):
            return 'MemTotal: 4096000 kB\nMemAvailable: 3072000 kB\n'
        elif 'findmnt' in c:
            return 'overlay\n'
        elif c == 'python3 /run/essai-reseau.py 2>&1':
            self.reseau = '10.0.2.40/24'
            return '{"essai": true}'
        elif c == 'sleep 1':
            self.reseau = '10.0.2.15/24'
        elif c.startswith('ip -4 -o addr'):
            return getattr(self, 'reseau', '10.0.2.15/24')
        elif 'getty@tty1' in c:
            return '1002' if self.a_le_defaut('console_relancee') and hasattr(self, 'reseau') else '1001'
        elif c == 'socle etat':
            return '"essai_reseau": null'
        elif 'echo temoin' in c:
            self.donnees = 'temoin'
        elif c.startswith('cat /var/lib'):
            return self.donnees
        return ''

    def json(self, c, delai=0):
        if 'integrite' in c:
            vu = self.detourne and not self.a_le_defaut('voit_esp')
            return {'ok': not self.seul and not vu, 'controles': [{'ok': False, 'detail': 'socle.efi.extra.d/'}] if vu else []}
        if 'attester' in c:
            return {'ok': True, 'appli': {'ok': True}}
        if 'etat' in c:
            return {'deux_images': {'images': [{'couche': 'socle'}, {'couche': 'appli'}], 'support': 'courante'}}
        if 'reinstaller' in c:
            self.ko, self.essai = set(), None
            if self.a_le_defaut('garde_donnees'):
                self.donnees = ''
            return {}
        if 'maj-verifier' in c:
            return {'erreur': None, 'cible': ':'.join(APRES), 'etapes': self.plan(), 'support': 'ancienne' if self.plan() else 'courante'}
        couche = c.split('--couche ')[1]
        if self.essai and not self.a_le_defaut('une_a_la_fois'):
            return {'erreur': 'une seule image à la fois'}
        if any(f.read_bytes()[8192] != ord('x') for f in (self.d / f'source-{APRES[0]}-{APRES[1]}').glob('*.raw')) \
                and not self.a_le_defaut('controle_fichier'):
            return {'erreur': 'empreinte différente'}
        self.essai = (couche, next(e['vers'] for e in self.plan() if e['couche'] == couche), 2)
        return {'resultat': 'écrite'}

    def alterer(self, nom, position=0):
        self.ko.add(nom.split('_')[1])

    def esp(self):
        return 'esp'

    def esp_ecrire(self, chemin, contenu):
        self.detourne |= 'addon' in chemin
        t = contenu.decode()
        if chemin.endswith('.manifeste'):
            self.attaque = 'signature refusée' if self.d.name == 'autre_cle' else 'image d\'une autre origine' if 'APP=autre' in t \
                else 'compilés pour le noyau' if 'NOYAU=0.0.0-banc' in t else 'version incompatible'


@pytest.fixture
def banc(jeu, tmp_path, monkeypatch):
    monkeypatch.setattr(B, 'Machine', Simulee)
    vrai = B.outil

    def outil(argv, **k):
        if 'mkfs.ext4' in str(argv[0]):
            return ''
        if argv[0] in ('mmd', 'mcopy'):
            return ''
        if argv[0] == 'gpg':
            Path(argv[argv.index('--output') + 1]).write_text('s')
            return ''
        return vrai(argv, **k)
    monkeypatch.setattr(B, 'outil', outil)
    cles = tmp_path / 'cles'
    for n in ('socle', 'kyslog', 'autre', 'intrus'):
        (cles / n).mkdir(parents=True)

    def lancer(cas=(), defauts=(), cles=cles):
        monkeypatch.setattr(Simulee, 'defauts', frozenset(defauts))
        return B.derouler(B.Banc(jeu, tmp_path / 'sortie', 0, 5, cles), list(cas))
    return lancer


def test_matrice_entiere_sur_une_appliance_juste(banc):
    r = banc([n for n, _, _ in B.CAS if n != 'ova'])
    assert [(c['cas'], c['detail']) for c in r['cas'] if c['etat'] != 'OK'] == []
    assert len(r['cas']) == len(B.CAS) - 1 and r['code'] == 3        # un cas laissé de côté n'est jamais un succès complet


@pytest.mark.parametrize('defaut, cas', [
    ('refuse_alteree', 'appli_alteree_en_service'), ('refuse_attaque', 'incompatible'), ('refuse_attaque', 'autre_cle'),
    ('retour', 'retour_auto_appli'), ('retour', 'retour_auto_socle'), ('une_a_la_fois', 'maj_fichier'),
    ('controle_fichier', 'fichier_altere'), ('garde_donnees', 'secours'), ('ouvre_sans_accord', 'secours'), ('nettoyage_attend', 'nettoyage_en_attente'), ('voit_esp', 'demarrage_detourne'), ('sans_echeance', 'neuve'),
    ('console_relancee', 'essai_reseau')])
def test_appliance_defectueuse_vue_par_le_banc(banc, defaut, cas):
    r = banc([cas], [defaut])
    assert r['cas'][0]['etat'] == 'ÉCHEC' and r['code'] == 1, r


def test_cas_impossible_dit_non_essaye(banc, jeu):
    r = banc(['incompatible'], cles=None)
    assert r['cas'][0]['etat'] == 'NON ESSAYÉ' and r['code'] == 3
    jeu.livrable('-amd64.iso').unlink()
    assert banc(['iso'])['cas'][0]['etat'] == 'NON ESSAYÉ'


def test_ova_mal_formee(banc, jeu, tmp_path):
    f = tmp_path / 'x.vmdk'
    f.write_bytes(b'x')
    with tarfile.open(jeu.livrables / 'kyslog-1.7.0.ova', 'w') as t:
        t.add(f, 'x.vmdk')
        t.add(f, 'x.ovf')
    r = banc(['ova'])
    assert r['cas'][0]['etat'] == 'ÉCHEC' and 'ordre des fichiers' in r['cas'][0]['detail']


def test_shell_du_banc(tmp_path):
    """Dialogue réel : bash relié à la prise, comme l'unité injectée dans la machine."""
    prise = socket.socket(socket.AF_UNIX)
    prise.bind(str(tmp_path / 's'))
    prise.listen(1)

    shells = []

    def servir():
        c, _ = prise.accept()
        with c:
            shells.append(subprocess.Popen(['bash', '--noprofile', '--norc'], stdin=c, stdout=c, stderr=c, start_new_session=True))
    fil = threading.Thread(target=servir, daemon=True)
    fil.start()
    m = object.__new__(VRAIE)
    m.n = 0
    m.sock = socket.socket(socket.AF_UNIX)
    m.sock.connect(str(tmp_path / 's'))
    fil.join(10)
    session = shells[0].pid
    try:
        code = []
        assert m.commande('echo "é à @@ x"; false', 10, code=code) == 'é à @@ x' and code == [1]
        assert m.json('echo \'{"ok": true}\'', 10) == {'ok': True}
        assert len(m.commande('head -c 200000 /dev/zero | tr "\\0" a', 20)) == 200000
        with pytest.raises(B.Echec, match='sans réponse'):
            m.commande('read x < /dev/zero', 1)
        m.sock.close()
        shells[0].wait(10)                               # la commande dépassée est tuée par le banc, le shell se ferme
        assert subprocess.run(['pgrep', '-s', str(session)], capture_output=True).returncode == 1, 'processus encore en cours'
    finally:
        subprocess.run(['pkill', '-KILL', '-s', str(session)], capture_output=True)


@pytest.mark.skipif(not Path(B.SFDISK).exists() or not shutil.which('mcopy') or not Path('/usr/sbin/mkfs.vfat').exists(), reason='outils absents')
def test_disque_altere_et_esp_ecrite(tmp_path):
    f = tmp_path / 'd.img'
    with open(f, 'wb') as h:
        h.truncate(80 << 20)
    subprocess.run([B.SFDISK, '-q', f], input='label: gpt\nsize=40M, name=K-ESP\nsize=20M, name=kyslog_1.7.0\n', text=True, check=True)
    m = object.__new__(VRAIE)
    m.disques, m.p, m.d = [f], None, tmp_path
    p = m.partition('kyslog_1.7.0')
    m.alterer('kyslog_1.7.0')
    with open(f, 'rb') as h:
        h.seek(p['debut'] + 8191)
        assert h.read(3) == b'\0\xff\0'
    with pytest.raises(B.Echec, match='absente du disque'):
        m.partition('kyslog_9.9.9')
    subprocess.run(['/usr/sbin/mkfs.vfat', '--offset', str(m.partitions()[0]['debut'] // 512), f, str(40 << 10)], check=True, capture_output=True)
    m.esp_ecrire('/essai', b'VERSION=1\n')
    assert 'essai' in m.esp_lister('/')


def test_ligne_qemu(tmp_path):
    """Image essayée telle quelle, réseau fermé, redémarrages vus par le banc."""
    m = object.__new__(VRAIE)
    m.d, m.ram, m.disques, m.vars, m.console, m.prise = tmp_path, 2048, [tmp_path / 'a'], tmp_path / 'v', tmp_path / 'c', tmp_path / 's'
    m.clavier = tmp_path / 'k'
    a = m.argv(extra='socle.auto=1', cdrom=tmp_path / 'i.iso')
    t = ' '.join(a)
    assert '-no-reboot' in a and 'restrict=on' in t and 'socle.auto=1' in t and 'systemd.extra-unit.banc.service' in \
        (tmp_path / 'smbios-systemd.extra_unit.banc.service').read_text()
    assert not any(x.startswith('-kernel') or x.startswith('-append') for x in a)
