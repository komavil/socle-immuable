# SPDX-License-Identifier: AGPL-3.0-or-later
"""cles/PRODUITS : une appli convertie à deux images dont la clé publique manque dans cles/ serait refusée par le socle au
démarrage. Clé pas encore créée (a-creer) : échec attendu, visible ; il devient une vraie erreur dès que la clé est posée
sans que la liste soit mise à jour."""
import re
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
LIGNES = [l.split() for l in (ICI / 'cles/PRODUITS').read_text(encoding='utf-8').splitlines() if l.strip() and l[0] != '#']
PRODUITS = {l[0]: l[1:] for l in LIGNES}


def test_liste_bien_formee():
    assert len(LIGNES) == len(PRODUITS)
    for p, reste in PRODUITS.items():
        assert re.fullmatch(r'[a-z][a-z0-9-]{0,15}', p) and len(reste) == 2, p
        assert reste[0] in ('convertie', 'prevue') and reste[1] in ('presente', 'a-creer'), p
    assert {f.stem for f in (ICI / 'cles').glob('*.gpg')} - {'socle'} <= set(PRODUITS)


@pytest.mark.parametrize('produit', [
    pytest.param(p, marks=pytest.mark.xfail(strict=True, reason='clé de publication à créer')) if e[1] == 'a-creer' else p
    for p, e in PRODUITS.items()])
def test_cle_publique_dans_le_socle(produit):
    assert (ICI / f'cles/{produit}.gpg').is_file(), f'{produit} : clé publique absente de cles/, image refusée par ce socle'


def test_applis_converties_du_poste_toutes_listees():
    """Poste de construction : chaque copie de travail convertie (packaging ou appliance, app.conf + repris) est dans la liste,
    « convertie », avec la même clé que son dépôt. Rien à contrôler ailleurs."""
    confs = [c for d in ('appliance', 'packaging') for c in ICI.parent.glob(f'.wt-*-socle-separe/{d}/socle/app.conf')
             if (c.parent / 'repris').exists()]
    if not confs:
        pytest.skip('aucune copie de travail d\'appli à côté du socle')
    for c in confs:
        nom = re.search(r'^SOCLE_APP="?([a-z0-9-]+)', c.read_text(encoding='utf-8'), re.M).group(1)
        assert PRODUITS.get(nom, [''])[0] == 'convertie', f'{nom} : absente de cles/PRODUITS'
        cle = c.parent / f'{nom}-publication.gpg'
        if cle.exists():
            assert cle.read_bytes() == (ICI / f'cles/{nom}.gpg').read_bytes(), f'{nom} : clé différente de celle de son dépôt'
