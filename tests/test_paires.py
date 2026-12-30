# SPDX-License-Identifier: AGPL-3.0-or-later
"""outils/paires.py : la liste n'accueille que des paires compatibles, dans l'ordre, et se relit comme sur l'appliance."""
import importlib.util
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('paires', ICI / 'outils/paires.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


def socle(d, v, noyau='6.12.0-x', niveau='1'):
    (d / v).mkdir(parents=True, exist_ok=True)
    (d / v / 'socle.env').write_text(f'VERSION={v}\nNOYAU={noyau}\nNIVEAU={niveau}\nROOTHASH={"a" * 64}\n')
    return d / v


def appli(d, v, smin='0.0.1', smax='0.0.1', noyaux=(), app='kyslog'):
    d = d / f'{app}-{v}'
    d.mkdir()
    (d / 'couche.env').write_text(f'APP={app}\nLABEL=KYSLOG\nVERSION={v}\n')
    (d / f'{app}_{v}.manifeste').write_text(
        f'MANIFESTE=1\nCOUCHE=appli\nAPP={app}\nVERSION={v}\nARCHITECTURE=x86-64\nSYSEXT_LEVEL=1\nSOCLE_MIN={smin}\nSOCLE_MAX={smax}\n'
        + ''.join(f'NOYAU={n}\n' for n in noyaux))
    return d


def lancer(*a):
    return P.main([str(x) for x in a])


def test_ajouter_puis_retirer(tmp_path, capsys):
    l = tmp_path / 'kyslog.paires'
    s1, s2 = socle(tmp_path, '0.0.1'), socle(tmp_path, '0.0.2', '6.12.1-x')
    assert lancer('ajouter', '--liste', l, '--socle', s1, '--appli', appli(tmp_path, '1.7.0')) == 0
    (tmp_path / 'kyslog.paires.sig').write_text('ancienne')
    assert lancer('ajouter', '--liste', l, '--socle', s2, '--appli', appli(tmp_path, '1.7.1', smax='0.0.2')) == 0
    assert not (tmp_path / 'kyslog.paires.sig').exists()                    # signature devenue fausse : effacée
    app, r = P.lire(l)
    assert app == 'kyslog' and r['serie'] == 2 and r['courante'] == ('0.0.2', '1.7.1') and r['socles']['0.0.2']['noyau'] == '6.12.1-x'
    assert lancer('lire', '--liste', l) == 0 and 'precedente' in capsys.readouterr().out
    assert lancer('retirer', '--liste', l, '--paire', '0.0.2:1.7.1') == 0
    _, r = P.lire(l)
    assert r['serie'] == 3 and r['courante'] == ('0.0.1', '1.7.0') and '0.0.2' not in r['socles']
    assert lancer('retirer', '--liste', l, '--paire', '0.0.1:1.7.0') == 1   # jamais de liste vide


@pytest.mark.parametrize('cas, attendu', [('plage', 'accepte le socle'), ('noyau', 'compilés pour le noyau'), ('doublon', 'déjà dans la liste'),
                                          ('ancienne', 'plus ancienne'), ('autre_appli', 'est la liste de'), ('noyau_change', 'autre noyau')])
def test_refus(tmp_path, capsys, cas, attendu):
    l = tmp_path / 'kyslog.paires'
    s1, a1 = socle(tmp_path, '0.0.1'), appli(tmp_path, '1.7.0')
    assert lancer('ajouter', '--liste', l, '--socle', s1, '--appli', a1) == 0
    avant = l.read_text()
    s, a = s1, a1
    if cas == 'plage':
        a = appli(tmp_path, '1.7.1', smin='0.0.5', smax='0.0.6')
    elif cas == 'noyau':
        a = appli(tmp_path, '1.7.1', noyaux=['6.11.0-x'])
    elif cas == 'ancienne':
        a = appli(tmp_path, '1.6.9')
    elif cas == 'autre_appli':
        a = appli(tmp_path, '1.7.1', app='kisk')
    elif cas == 'noyau_change':
        s, a = socle(tmp_path, '0.0.1', '6.12.9-x'), appli(tmp_path, '1.7.1')
    capsys.readouterr()
    assert lancer('ajouter', '--liste', l, '--socle', s, '--appli', a) == 1
    assert attendu in capsys.readouterr().err and l.read_text() == avant


# ------------------------------------------------------------------------------------------------ A-4 : miroir figé
def test_date_signee_ecrite_puis_redatee(tmp_path, monkeypatch):
    l = tmp_path / 'kyslog.paires'
    monkeypatch.setattr(P.time, 'gmtime', lambda *a: P.time.struct_time((2026, 1, 2, 3, 4, 5, 4, 2, 0)))
    assert lancer('ajouter', '--liste', l, '--socle', socle(tmp_path, '0.0.1'), '--appli', appli(tmp_path, '1.7.0')) == 0
    assert 'DATE=2026-01-02T03:04:05Z\n' in l.read_text()
    avant = P.lire(l)[1]
    monkeypatch.setattr(P.time, 'gmtime', lambda *a: P.time.struct_time((2026, 2, 2, 3, 4, 5, 0, 33, 0)))
    (tmp_path / 'kyslog.paires.sig').write_text('ancienne')
    assert lancer('redater', '--liste', l) == 0
    apres = P.lire(l)[1]
    assert apres['date'] - avant['date'] == 31 * 86400 and apres['serie'] == 2 and apres['paires'] == avant['paires']
    assert not (tmp_path / 'kyslog.paires.sig').exists()


@pytest.mark.parametrize('jours, etat', [(0, 'recente'), (90, 'recente'), (91, 'ancienne'), (400, 'ancienne'), (-0.5, 'recente'),
                                         (-3, 'future'), (None, 'sans_date')])
def test_age_de_la_liste(jours, etat):
    p = P.C.publication({'date': None if jours is None else P.time.time() - jours * 86400})
    assert p['etat'] == etat and bool(p['avertissement']) == (etat != 'recente')
    assert P.C.publication(None) is None


@pytest.mark.parametrize('date', ['2026-13-01T00:00:00Z', '2026-01-01', '1798400000', '2026-01-01T00:00:00+02:00'])
def test_date_invalide_refusee(date):
    with pytest.raises(P.SocleErreur, match='date invalide'):
        P.C.paires_analyser(f'PAIRES=1\nAPP=kyslog\nSERIE=1\nDATE={date}\nCOURANTE=0.0.1:1.7.0\nSOCLE=0.0.1:6.12:1\nPAIRE=0.0.1:1.7.0\n', 'kyslog')
