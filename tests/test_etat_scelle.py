# SPDX-License-Identifier: AGPL-3.0-or-later
"""T-13 : le mot de passe de l'appliance (son empreinte) fait foi sur la partition de configuration (disque système) ; une
écriture du disque de données machine éteinte est annulée et signalée, sans jamais enfermer dehors l'administrateur."""
import os

import pytest
from test_restes_revues import socle  # noqa: F401

NOM, LIB = 'mot-de-passe-appliance', 'mot de passe de l\'appliance'


@pytest.fixture
def e(socle):                                                                           # noqa: F811
    f = socle.donnees / 'confirmation.json'
    f.write_bytes(b'{"hash": "bonne"}\n')
    return socle, f, lambda: socle.sceau_controler(NOM, str(f), LIB)


def test_premiere_fois_adoptee_puis_conforme(e):
    s, f, controler = e
    assert controler() == 'scelle' and s.sceau_lire(NOM) == f.read_bytes()
    assert oct(os.stat(f'{s.CONF}/sceaux/{NOM}').st_mode & 0o777) == '0o600'
    assert oct(os.stat(f'{s.CONF}/sceaux').st_mode & 0o777) == '0o700'
    assert controler() == 'conforme' and not [a for a in s.alertes if a[1] == 'danger']


@pytest.mark.parametrize('attaque', ['autre', 'vide', 'absent', 'lien', 'dossier', 'fifo', 'enorme'])
def test_ecriture_machine_eteinte_annulee_et_signalee(e, attaque):
    s, f, controler = e
    controler()
    f.unlink()
    if attaque in ('autre', 'vide', 'enorme'):
        f.write_bytes({'autre': b'{"hash": "intrus"}\n', 'vide': b'', 'enorme': b'x' * (2 << 20)}[attaque])
    elif attaque == 'lien':
        cible = s.t / 'cible'
        cible.write_bytes(b'{"hash": "intrus"}\n')
        f.symlink_to(cible)
    elif attaque == 'dossier':
        (f / 'x').mkdir(parents=True)
    elif attaque == 'fifo':
        os.mkfifo(f)
    assert controler() == 'retabli'
    assert f.read_bytes() == b'{"hash": "bonne"}\n' and not f.is_symlink()
    assert s.alertes[-1][:2] == (f'socle-sceau-{NOM}', 'danger')
    if attaque == 'lien':
        assert (s.t / 'cible').read_bytes() == b'{"hash": "intrus"}\n'                  # jamais au travers d'un lien
    n = len(s.alertes)
    assert controler() == 'conforme' and len(s.alertes) == n       # l'alerte reste jusqu'à son acquittement


def test_changement_coupe_entre_les_deux_copies(e):
    s, f, controler = e
    controler()
    assert s.sceller(NOM, b'nouvelle') is True                                          # puis coupure avant l'autre copie
    assert controler() == 'retabli' and f.read_bytes() == b'nouvelle'


def test_partition_non_inscriptible_refuse_le_changement(e, monkeypatch):
    s, f, controler = e
    controler()

    def refus(mode):
        raise s.SocleErreur('mount : lecture seule')
    monkeypatch.setattr(s, '_remonter', refus)
    with pytest.raises(s.SocleErreur):
        s.sceller(NOM, b'nouvelle')
    assert s.sceau_lire(NOM) == f.read_bytes()


def test_sans_partition_de_configuration_comme_avant(e):
    s, f, controler = e
    s.montes.discard(s.CONF)
    assert s.sceller(NOM, b'x') is False and s.sceau_lire(NOM) is None and controler() == 'absent'
    assert f.exists()


def test_disque_systeme_neuf_adopte_le_mot_de_passe_du_disque_de_donnees(e):
    """Réinstallation sur un nouveau disque système : le mot de passe connu de l'administrateur reste le bon."""
    s, f, controler = e
    controler()
    os.unlink(f'{s.CONF}/sceaux/{NOM}')
    assert controler() == 'scelle' and f.read_bytes() == b'{"hash": "bonne"}\n'


@pytest.mark.parametrize('nom', ['../courant', 'a/b', '', 'A', '.x'])
def test_nom_controle(e, nom):
    with pytest.raises(e[0].SocleErreur):
        e[0].sceau_lire(nom)


# ------------------------------------------------------------------------------------------- sceau « acces »
def _app(s, texte):
    (s.t / 'lib' / 'app.conf').write_text(f'SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\n{texte}\n')


def test_retour_a_une_image_qui_ne_scelle_pas_les_acces(socle):                         # noqa: F811
    socle.sceller('acces', b'{}')
    socle.sceller(NOM, b'x')
    _app(socle, 'SOCLE_SCEAUX="acces"')
    assert socle.sceaux_suspendre() is False and socle.sceau_lire('acces') == b'{}'
    _app(socle, '')
    assert socle.sceaux_suspendre() is True and socle.sceau_lire('acces') is None
    assert socle.sceau_lire(NOM) == b'x'                                                # les autres sceaux restent
    assert socle.sceaux_suspendre() is False


def test_socle_seul_ne_retire_rien(socle):                                              # noqa: F811
    socle.sceller('acces', b'{}')
    (socle.t / 'lib' / 'app.conf').unlink()
    assert socle.sceaux_suspendre() is False and socle.sceau_lire('acces') == b'{}'


@pytest.mark.parametrize('monte', [True, False])
def test_disque_de_donnees_remplace_sur_ordre(socle, monte):                            # noqa: F811
    socle.lier_donnees()
    socle.sceller('acces', b'{}')
    socle.lier_donnees()
    assert socle.sceau_lire('acces') == b'{}'                                           # sans ordre : rien ne change
    if not monte:
        socle.montes.discard(str(socle.donnees))
    socle.lier_donnees(forcer=True)
    assert socle.sceau_lire('acces') is None


def test_ecrit_puis_lecture_seule_impossible(socle, monkeypatch):                       # noqa: F811
    def remonter(mode):
        if mode == 'ro':
            raise socle.SocleErreur('mount : occupé')
    monkeypatch.setattr(socle, '_remonter', remonter)
    assert socle.sceller('acces', b'nouveau') is True                                   # le changement a bien eu lieu
    assert socle.sceau_lire('acces') == b'nouveau' and 'lecture seule' in socle.journaux[-1]


def test_taille_bornee(socle):                                                          # noqa: F811
    assert socle.sceller('acces', b'x' * (1 << 20)) is True and len(socle.sceau_lire('acces')) == 1 << 20
    with pytest.raises(socle.SocleErreur):
        socle.sceller('acces', b'x' * ((1 << 20) + 1))


def test_secours_en_ram_quand_la_partition_ne_s_ecrit_plus(socle, monkeypatch):         # noqa: F811
    """reset-admin à la console ouvre l'accès même si le disque système refuse l'écriture."""
    socle.sceller('acces', b'ancien')
    with monkeypatch.context() as m:
        def refus(mode):
            raise socle.SocleErreur('mount : lecture seule')
        m.setattr(socle, '_remonter', refus)
        with pytest.raises(socle.SocleErreur):
            socle.sceller('acces', b'nouveau')
        assert socle.sceau_lire('acces') == b'ancien'
        assert socle.sceller('acces', b'nouveau', secours=True) is True
        assert socle.sceau_lire('acces') == b'nouveau'
        assert oct(os.stat(f'{socle.RUN}/sceaux/acces').st_mode & 0o777) == '0o600'
    assert socle.sceller('acces', b'ensuite') is True                                   # la copie en RAM ne masque pas la suite
    assert socle.sceau_lire('acces') == b'ensuite'


def test_reset_admin_puis_nouveau_compte_partition_en_panne(socle, monkeypatch):         # noqa: F811
    """SYS-1 : après reset-admin, le service (sans `secours`) doit pouvoir enregistrer le compte recréé, sinon personne
    n'entre. Une alerte dit que cela ne vaut que jusqu'au redémarrage."""
    socle.sceller('acces', b'ancien')
    alertes = []
    monkeypatch.setattr(socle, 'alerte', lambda *a, **k: alertes.append(a))

    def refus(mode):
        raise socle.SocleErreur('mount : lecture seule')
    monkeypatch.setattr(socle, '_remonter', refus)
    socle.sceller('acces', b'vide', secours=True)
    assert socle.sceller('acces', b'compte recree') is True and socle.sceau_lire('acces') == b'compte recree'
    assert [a[0] for a in alertes] == ['socle-sceau-acces-ram']


def test_ecriture_atomique_en_echec_ne_laisse_rien(socle, tmp_path, monkeypatch):         # noqa: F811
    def plein(fd):
        raise OSError(28, 'plus de place')
    monkeypatch.setattr(socle.os, 'fsync', plein)
    with pytest.raises(OSError):
        socle.ecrire_atomique(str(tmp_path / 'x' / 'f'), 'a')
    assert list((tmp_path / 'x').iterdir()) == []


def test_sceau_du_cluster_suspendu_par_une_image_qui_ne_le_connait_pas(socle, monkeypatch):         # noqa: F811
    socle.sceller('acces', b'a')
    socle.sceller('cluster', b'c')
    monkeypatch.setattr(socle, 'app_conf', lambda: {'SOCLE_APP': 'exemple', 'SOCLE_SCEAUX': 'acces'})
    assert socle.sceaux_suspendre() is True
    assert socle.sceau_lire('acces') == b'a' and socle.sceau_lire('cluster') is None
