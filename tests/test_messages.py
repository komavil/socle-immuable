# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages en anglais (bin/socle_messages.py) : chaque message levé par le socle et chaque raison de refus de
l'initramfs a sa traduction, parties variables gardées, raisons imbriquées traduites."""
import ast
import importlib.util
import re
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('socle_messages', ICI / 'bin/socle_messages.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
# sans phrase à traduire : texte d'un outil du système précédé de son nom
SANS = {'{} : {}', 'systemctl {} : {}', 'systemd-sysupdate : {}', 'code {}', 'destination : {}',
        # partie variable collée au texte : les deux formes complètes sont dans le catalogue
        'socle seul : aucune image d\'appli chargée{}', 'manifeste de la version {}{}'}


def gabarit(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.JoinedStr):
        return ''.join(v.value if isinstance(v, ast.Constant) else '{}' for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return (gabarit(n.left) or '{}') + (gabarit(n.right) or '{}')
    return None


def leves(fichier, noms=('SocleErreur', 'CleAbsente', 'Raison', '_refus', 'Echec')):
    out = set()
    for n in ast.walk(ast.parse(fichier.read_text(encoding='utf-8'))):
        if isinstance(n, ast.Call) and getattr(n.func, 'id', getattr(n.func, 'attr', '')) in noms:
            for a in n.args:
                for s in ([a.body, a.orelse] if isinstance(a, ast.IfExp) else [a]):
                    g = gabarit(s)
                    if g and ' ' in g:
                        out.add(g)
        if isinstance(n, ast.Return) and n.value is not None:
            g = gabarit(n.value)
            if g and 'incompatible' in g:
                out.add(g)
    return out - SANS


def controle(g):
    n = g.count('{}')
    texte = g
    for i in range(n):
        texte = texte.replace('{}', f'X{i}', 1)
    en = M.en(texte)
    assert en != texte, f'sans traduction : {g}'
    assert not re.search(r'[éèêàçù«»]| : | est | pas | une? ', en), f'reste de français : {en}'
    assert all(f'X{i}' in en for i in range(n)), f'partie variable perdue : {en}'


@pytest.mark.parametrize('f', ['socle.py', 'socle_couches.py', 'socle_voies.py'])
def test_chaque_message_a_sa_traduction(f):
    g = leves(ICI / 'bin' / f)
    assert len(g) > 40
    for x in sorted(g):
        controle(x)


@pytest.mark.parametrize('f', ['socle.py', 'socle_couches.py'])
def test_controles_d_integrite(f):
    g = {x for x in leves(ICI / 'bin' / f, ('c',)) if x not in ('options {}',)}
    assert len(g) > 12
    for x in sorted(g):
        controle(x)
    assert M.en('contrôle d\'intégrité en échec : UKI en service : a.efi DIFFÉRENTE des empreintes signées; blocs lus : bloc altéré détecté') \
        == 'integrity check failed: running UKI: a.efi DIFFERENT from the signed hashes; blocks read: altered block detected'


def test_raisons_de_l_initramfs():
    t = (ICI / 'initramfs/socle-couches').read_text(encoding='utf-8')
    raisons = [r for r in re.findall(r'couche_raison="((?:[^"\\]|"\$[^"]*")*)"', t) if r]
    assert len(raisons) >= 20
    for r in raisons:
        r = re.sub(r'\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|\$\{[^}]*\}|\$\w+', '{}', r)
        controle(r.replace('Mio', '{}'))


def test_imbrique_et_date():
    r = ('mise à jour refusée — kyslog 1.7.2 : version incompatible : image faite pour un socle de niveau 1 ou 2, ce socle '
         '(0.0.1) est de niveau 3')
    assert M.en(r) == ('update rejected — kyslog 1.7.2: incompatible version: image built for a base of level 1 or 2, this '
                       'base (0.0.1) is level 3')
    assert M.en('2026-12-29T01:02:03Z kyslog 1.7.2 : manifeste trop grand') == '2026-12-29T01:02:03Z kyslog 1.7.2: manifest too large'
    assert M.en('texte inconnu') == 'texte inconnu' and M.en('') == ''


def test_reponse():
    o = {'refus': 'manifeste trop grand', 'nom': 'manifeste trop grand', 'n': 3, 'l': [{'erreur': 'version invalide'}],
         'journal': 'x\n{"erreur": "version invalide"}\n'}
    assert M.traduire(o) == {'refus': 'manifest too large', 'nom': 'manifeste trop grand', 'n': 3, 'l': [{'erreur': 'invalid version'}],
                             'journal': 'x\n{"erreur": "invalid version"}\n'}


def test_attestation_traduite():
    """Chaque texte de socle.attester a sa version anglaise."""
    for t in ('signature des empreintes publiées', 'empreinte racine (dm-verity)', 'image noyau unifiée (UKI)',
              'absente de la publication', 'empreintes publiées injoignables : <urlopen error x>'):
        assert M.en(t) != t
    assert M.traduire({'versions': [{'motif': 'premier démarrage'}, {'motif': 'version invalide'}]}) == \
        {'versions': [{'motif': 'first boot'}, {'motif': 'version invalide'}]}


def test_age_de_la_liste_et_etat_scelle_en_anglais():
    controle('liste des paires validées datée d\'il y a {} jours : la source (miroir ?) est peut-être figée, des mises à jour de '
             'sécurité peuvent manquer')
    r = M.traduire({'publication': {'avertissement': 'liste des paires validées sans date : impossible de savoir si la source est à jour'}})
    assert r['publication']['avertissement'].startswith('list of validated pairs without a date')
    assert M.en('mot de passe de l\'appliance : modifié sur le disque de données hors de l\'appli (ou disque de données remplacé, ou '
                'remis à un ancien état) ; la valeur gardée par la machine a été remise').startswith('appliance password: changed on')
