# SPDX-License-Identifier: AGPL-3.0-or-later
"""Constats de la revue de sécurité des correctifs (2026-12-28, trois experts), sans root ni VM :
- Y2-1 : clé de secours — le disque de données de la machine n'est monté que s'il porte l'UUID, l'étiquette et le
  jeton gardés par la partition de configuration, comme au démarrage normal ;
- Y2-2 : config-expurger — une coupure entre l'écriture du texte et celle de sa signature ne perd plus la version
  (journal d'un seul fichier, repris), marque posée seulement si tout est vérifiable, verrou commun ;
- Y2-3 : enregistrer les réglages pendant une mise à jour ne détruit plus sa copie de vérification ;
- Y2-4 / T3-3 : plusieurs disques candidats sans jeton pour les départager — rien n'est monté ni scellé ;
- Y2-6 : disque de données absent = « indisponible », pas « signature fausse »."""
import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_restes_revues import ICI, enregistrer, socle  # noqa: E402,F401  (banc commun)

FILTRE = ("import sys\n"
          "t = sys.stdin.read()\n"
          "sys.stdout.write(t.replace('empreinte: abc', 'empreinte: retiree'))\n")


def _crochet(s):
    f = s.t / 'filtre.py'
    f.write_text(FILTRE)
    (Path(s.LIB) / 'app.conf').write_text(
        f'SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\nSOCLE_CONFIG_EXPURGER="{sys.executable} {f}"\n')


# ------------------------------------------------------------------------------------------- Y2-2
def test_expurger_coupure_entre_texte_et_signature_ne_perd_pas_la_version(socle, monkeypatch):
    enregistrer(socle, 'a: 1\nempreinte: abc\n')
    enregistrer(socle, 'a: 2\nempreinte: abc\n')
    _crochet(socle)
    vraie = socle.ecrire_atomique

    def coupe(p, texte, mode=0o644):
        if p.endswith('/gen/2.sig'):
            raise OSError(28, 'plus de place')              # coupure juste après le texte de la version 2
        return vraie(p, texte, mode)
    monkeypatch.setattr(socle, 'ecrire_atomique', coupe)
    with pytest.raises(OSError):
        socle.config_expurger()
    monkeypatch.setattr(socle, 'ecrire_atomique', vraie)
    # la version 2 reste valide (le journal signé fait foi) et c'est toujours elle la courante
    assert (socle.conf / 'gen' / '2.expurge').exists()
    c = socle.config_courante()
    assert c['n'] == 2 and c['refusees'] == []
    assert b'empreinte: retiree' in socle._gen(2)['texte']
    assert not (socle.donnees / 'socle' / 'config-expurgee').exists()        # marque non posée
    # passe suivante : reprise, paire complète, journal retiré, marque posée
    r = socle.config_expurger()
    assert r.get('reprises') == [2] and not r['erreurs']
    assert not (socle.conf / 'gen' / '2.expurge').exists()
    assert b'retiree' in (socle.conf / 'gen' / '2.yaml').read_bytes()
    assert all(g['valide'] for g in socle.config_liste())
    assert (socle.donnees / 'socle' / 'config-expurgee').read_text().strip() == '1'


def test_journal_d_expurgation_forge_ou_etranger_ignore(socle):
    enregistrer(socle, 'a: 1\n')
    sig = json.loads((socle.conf / 'gen' / '1.sig').read_text())
    faux = {'texte': base64.b64encode(b'malveillant: oui\n').decode(), 'sig': sig}      # signature d'un autre texte
    (socle.conf / 'gen' / '1.expurge').write_text(json.dumps(faux))
    g = socle._gen(1)
    assert g['valide'] and g['texte'] == b'a: 1\n'                  # la paire en place fait foi, pas le journal
    assert socle._expurge_journal(1)[0] == 'invalide'
    (socle.conf / 'gen' / '1.expurge').unlink()
    os.symlink('/etc/passwd', socle.conf / 'gen' / '1.expurge')    # lien : jamais suivi
    assert socle._expurge_journal(1)[0] == 'absent'
    os.unlink(socle.conf / 'gen' / '1.expurge')
    # journal d'un autre numéro recopié : refusé (numéro signé)
    enregistrer(socle, 'a: 2\n')
    s2 = json.loads((socle.conf / 'gen' / '2.sig').read_text())
    (socle.conf / 'gen' / '1.expurge').write_text(json.dumps(
        {'texte': base64.b64encode(b'a: 2\n').decode(), 'sig': s2}))
    assert socle._expurge_journal(1)[0] == 'invalide' and socle._gen(1)['texte'] == b'a: 1\n'
    assert socle._expurge_reprendre() == []                        # journal invalide : retiré, rien de réécrit
    assert not (socle.conf / 'gen' / '1.expurge').exists()
    assert (socle.conf / 'gen' / '1.yaml').read_bytes() == b'a: 1\n'


def test_journal_garde_tant_que_la_cle_est_illisible(socle):
    enregistrer(socle, 'a: 1\n')
    sig = json.loads((socle.conf / 'gen' / '1.sig').read_text())
    (socle.conf / 'gen' / '1.expurge').write_text(json.dumps(
        {'texte': base64.b64encode(b'a: 1\n').decode(), 'sig': sig}))
    socle.montes.discard(str(socle.donnees))                       # disque de données absent
    assert socle._expurge_journal(1)[0] == 'inverifiable'
    assert socle._expurge_reprendre() == [] and (socle.conf / 'gen' / '1.expurge').exists()


def test_enregistrement_et_expurgation_sous_le_meme_verrou(socle):
    import fcntl
    enregistrer(socle, 'a: 1\n')
    with socle._verrou_config():
        fd = os.open(f'{socle.runp}/config.verrou', os.O_RDWR)
        try:
            with pytest.raises(OSError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)     # tenu : un second écrivain attend
        finally:
            os.close(fd)
    src = (ICI / 'bin' / 'socle.py').read_text()
    assert src.count('with _verrou_config():') == 7   # et le clavier de la console, la liaison du disque de données (démarrage, commande), l'état scellé (écrit, retiré)


# ------------------------------------------------------------------------------------------- Y2-3
def test_reglages_pendant_une_mise_a_jour_ne_purgent_pas_sa_copie(socle):
    d = socle.donnees / 'socle' / 'maj' / 'maj-encours'
    d.mkdir(parents=True)
    (d / 'image').write_bytes(b'x')
    with socle._verrou_maj(attendre=False) as libre:
        assert libre
        socle._purger_copies_hors_maj()                            # mise à jour en cours : rien n'est touché
        assert (d / 'image').exists()
        with socle._verrou_maj(attendre=False) as second:
            assert second is False                                 # deuxième mise à jour refusée
    socle._purger_copies_hors_maj()                                # plus de mise à jour : restes purgés
    assert not d.exists()
    # verrou que seul root ouvre : sur le dossier, lisible par tous, un service aurait pu le tenir et bloquer les mises à jour
    assert sorted(os.listdir(socle.runp)) == ['conf', 'maj.verrou'] and (socle.runp / 'maj.verrou').stat().st_mode & 0o777 == 0o600


def test_deuxieme_mise_a_jour_refusee(socle):
    with socle._verrou_maj(attendre=False):
        with pytest.raises(socle.SocleErreur, match='déjà en cours'):
            socle.maj_appliquer('/nonexistent')


# ------------------------------------------------------------------------------------------- Y2-4 / T3-3
def test_liaison_refusee_quand_plusieurs_disques_candidats(socle, monkeypatch):
    monkeypatch.setattr(socle, 'etat_initramfs', lambda: {'donnees': '/dev/essai', 'donnees_candidats': '2'})
    with pytest.raises(socle.SocleErreur, match='candidats'):
        socle.lier_donnees()
    assert not (socle.conf / 'donnees.uuid').exists() and not (socle.conf / 'donnees.jeton').exists()
    assert any(a[0] == 'socle-donnees-ambigu' and a[1] == 'danger' for a in socle.alertes)
    # l'administrateur tranche, accès système ouvert
    assert socle.lier_donnees(forcer=True)['jeton'] is True


def test_un_seul_candidat_liaison_normale(socle, monkeypatch):
    monkeypatch.setattr(socle, 'etat_initramfs', lambda: {'donnees': '/dev/essai', 'donnees_candidats': '1'})
    assert socle.lier_donnees()['jeton'] is True
    assert socle.alertes == []


def test_jeton_deja_sur_le_disque_inconnu_de_la_configuration_signale(socle):
    (socle.donnees / 'socle' / 'liaison.jeton').write_text('ab' * 32 + '\n')
    os.chmod(socle.donnees / 'socle' / 'liaison.jeton', 0o600)
    r = socle.lier_donnees()
    assert r['jeton'] is True
    assert any(a[0] == 'socle-donnees-jeton-present' and a[1] == 'warning' for a in socle.alertes)


# ------------------------------------------------------------------------------------------- Y2-6
def test_disque_de_donnees_absent_indisponible_pas_signature_fausse(socle):
    enregistrer(socle, 'a: 1\n')
    socle.montes.discard(str(socle.donnees))
    c = socle.config_courante()
    assert c['n'] is None and c['indisponible'] is True
    assert c['cle_absente'] is False and c['retour_arriere'] is False
    socle.montes.add(str(socle.donnees))
    c = socle.config_courante()
    assert c['n'] == 1 and c['indisponible'] is False


# ------------------------------------------------------------------------------------------- Y2-1, Y2-4 (initramfs)
def _bloc_donnees():
    t = (ICI / 'initramfs' / 'socle').read_text()
    return t[t.index('donnees="$(socle_par_etiquette "$label-DATA"'):t.index('}\n\nsocle_sans_activation()')]


def test_initramfs_cle_de_secours_meme_liaison_que_le_demarrage_normal():
    b = _bloc_donnees()
    # la liaison est lue aussi en secours (plus de « [ "$secours" = 1 ] || » devant la lecture de donnees.uuid)
    assert '[ ! -r "$SOCLE/conf/donnees.uuid" ] || lie=' in b
    assert '[ "$secours" = 1 ] || [ ! -r "$SOCLE/conf/donnees.uuid" ]' not in b
    # sans liaison lisible, la clé de secours ne monte aucun disque de données
    assert 'if [ "$secours" = 1 ] && [ -n "$donnees" ]; then' in b
    assert subprocess.run(['sh', '-n', str(ICI / 'initramfs' / 'socle')]).returncode == 0


SCENARIO = r'''
SOCLE="$1"; label=ESSAI; secours="$2"; disque=sda
socle_log() { echo "LOG $*" >> "$SOCLE/log"; }
socle_par_etiquette() { for d in $DISQUES; do echo "/dev/$d"; return; done; }
socle_disque_de() { echo "${1#/dev/}"; }
socle_jeton_ok() { case " $BONS " in *" ${1#/dev/} "*) return 0 ;; esac; return 1; }
blkid() {
	case "$*" in
	*"-s LABEL"*) echo "ESSAI-DATA" ;;
	*) for d in $DISQUES; do echo "/dev/$d"; done ;;
	esac
}
[() { if builtin [ "$1" = "-b" ]; then return 0; fi; builtin [ "$@"; }
pref=""
'''


@pytest.mark.parametrize('cas, secours, uuid, jeton, disques, bons, attendu, candidats', [
    ('normal, jeton, un seul bon', 0, True, True, 'sdb sdc', 'sdc', '/dev/sdc', 1),
    ('normal, sans jeton, deux candidats : aucun', 0, True, False, 'sdb sdc', '', '', 2),
    ('normal, sans jeton, un candidat', 0, True, False, 'sdb', '', '/dev/sdb', 1),
    ('secours, liaison + jeton : le bon seulement', 1, True, True, 'sdb sdc', 'sdc', '/dev/sdc', 1),
    ('secours, jeton, aucun bon : rien', 1, True, True, 'sdb', '', '', 0),
    ('secours, pas de liaison : rien', 1, False, False, 'sdb', '', '', 1),
    ('premier démarrage, pas de liaison', 0, False, False, 'sdb', '', '/dev/sdb', 1),
])
def test_initramfs_choix_du_disque_de_donnees(tmp_path, cas, secours, uuid, jeton, disques, bons, attendu, candidats):
    """Bloc réel du script (choix du disque de données), blkid et le contrôle du jeton simulés."""
    (tmp_path / 'conf').mkdir()
    if uuid:
        (tmp_path / 'conf' / 'donnees.uuid').write_text('11111111-2222-3333-4444-555555555555\n')
    if jeton:
        (tmp_path / 'conf' / 'donnees.jeton').write_text('ab' * 32 + '\n')
    bloc = _bloc_donnees()
    script = SCENARIO + '\t' + bloc + '\necho "CHOIX=$donnees"\n'
    r = subprocess.run(['bash', '-c', script, 'essai', str(tmp_path), str(secours)],
                       env=dict(os.environ, DISQUES=disques, BONS=bons), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    choix = [l for l in r.stdout.splitlines() if l.startswith('CHOIX=')][-1][6:]
    # (la règle « clé de secours : jamais ses propres données » vient après ce bloc)
    assert choix == attendu, (cas, r.stdout, r.stderr)
    etat = (tmp_path / 'etat').read_text()
    assert f'donnees_candidats={candidats}' in etat, (cas, etat)
