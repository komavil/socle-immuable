# SPDX-License-Identifier: AGPL-3.0-or-later
"""Étapes réelles du démarrage et de l'arrêt : envoyées à plymouth (barre et nom de l'étape), reprises par la page d'erreur de la console.

« socle etapes » (socle-etapes.service, socle-etapes-arret.service) lit l'état de systemd et des montages ; rien n'est estimé d'après le
temps. 100 % seulement quand le contrôle de santé de l'appli a réussi (socle-sain.service). Une étape en échec, ou qui ne bouge plus pendant
BLOQUE_S secondes, ferme plymouth en gardant l'image : la console prend l'écran et dit ce qui se passe. Un arrêt de ce service, quelle qu'en
soit la cause, ferme aussi plymouth (ExecStopPost) : le démarrage n'attend jamais l'écran.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time

# code : (français, anglais). Images ecran/theme/etape-<langue><code>.png faites par outils/polices-ecran.py.
ETAPES = {
    '01': ('Vérification du système', 'Checking the system'),
    '02': ('Disque de données', 'Data disk'),
    '03': ('Configuration', 'Configuration'),
    '04': ('Réseau', 'Network'),
    '05': ('Services', 'Services'),
    '06': ('Prêt', 'Ready'),
    '07': ('Réinitialisation', 'Resetting'),
    '11': ('Arrêt des services', 'Stopping services'),
    '12': ('Sauvegarde de la configuration', 'Saving the configuration'),
    '13': ('Fermeture du disque de données', 'Closing the data disk'),
    '14': ('Arrêt de la machine', 'Shutting down'),
    '15': ('Redémarrage', 'Restarting'),
    '16': ('Mise à jour : redémarrage', 'Update: restarting'),
}
PART = {'01': .10, '02': .20, '07': .25, '03': .30, '04': .45, '05': .55, '06': 1.0, '11': .15, '12': .45, '13': .75, '14': 1.0, '15': 1.0, '16': 1.0}
BLOQUE_S = 90                     # étape sans aucun changement : la console prend l'écran et dit ce qui est attendu
ETAT = 'etape.json'               # /run/socle : dernier état, lu par la console
PROPRIETES = 'Id,ActiveState,SubState,Result,ExecMainStatus,ExecMainCode,NRestarts,Job,LoadState'

# cause lisible, cherchée dans les dernières lignes du journal du service
CAUSES = [
    (r'Address already in use|EADDRINUSE', ('le port est déjà utilisé', 'the port is already in use')),
    (r'No space left on device|ENOSPC', ('il n\'y a plus de place sur le disque', 'there is no space left on the disk')),
    (r'Read-only file system', ('le disque est en lecture seule', 'the disk is read-only')),
    (r'Permission denied|EACCES', ('un accès lui est refusé', 'an access is denied')),
    (r'ModuleNotFoundError|ImportError|No such file or directory', ('un fichier manque', 'a file is missing')),
    (r'Cannot assign requested address', ('l\'adresse réglée n\'est pas sur cette machine', 'the configured address is not on this machine')),
    (r'database disk image is malformed|file is not a database', ('sa base de données est abîmée', 'its database is damaged')),
]


def _systemctl(*a) -> str:
    try:
        return subprocess.run(['systemctl', *a], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def unites(noms) -> dict:
    """{unité: propriétés} ; une seule commande."""
    noms = [n for n in dict.fromkeys(noms) if re.fullmatch(r'[\w@.:\\-]{1,200}', n)]
    out = {}
    for bloc in _systemctl('show', '--property=' + PROPRIETES, *noms).split('\n\n') if noms else []:
        d = dict(l.split('=', 1) for l in bloc.splitlines() if '=' in l)
        if d.get('Id'):
            out[d['Id']] = d
    return out


def _services(s) -> list[str]:
    return [u for u in s.app_conf().get('SOCLE_SERVICES', '').split() if u.endswith('.service')]


def en_echec(d: dict) -> bool:
    """Échec déclaré, ou service qui retombe à chaque relance (Restart=)."""
    if d.get('ActiveState') == 'failed':
        return True
    n = d.get('NRestarts', '0')
    return d.get('SubState') == 'auto-restart' and n.isdigit() and int(n) >= 3 and d.get('Result') != 'success'


def demarrage(s) -> dict:
    """{'code', 'part', 'echec': unité ou None, 'attend': [unités]}"""
    fixes = ['local-fs.target', 'socle-reinit.service', 'socle-config-choix.service', 'network-pre.target', 'network-online.target', 'network.target',
             'socle-sain.service']
    app = _services(s)
    u = unites(fixes + app)

    def actif(n):
        return u.get(n, {}).get('ActiveState') == 'active'

    def etat(code, part=None, echec=None, attend=()):
        return {'code': code, 'part': PART[code] if part is None else part, 'echec': echec, 'attend': list(attend)[:6]}
    if actif('socle-sain.service') and u['socle-sain.service'].get('Result') == 'success':
        return etat('06', echec=next((n for n in app if en_echec(u.get(n, {}))), None))      # en service, un service peut tomber ensuite
    casse = next((n for n in app if en_echec(u.get(n, {}))), None) or ('socle-sain.service' if en_echec(u.get('socle-sain.service', {})) else None)
    vus = [n for n in app if u.get(n, {}).get('LoadState') == 'loaded' and (u[n].get('ActiveState') != 'inactive' or u[n].get('Job', '0') not in ('', '0'))]
    prets = [n for n in vus if u[n].get('ActiveState') == 'active']
    part = PART['05'] + .4 * len(prets) / len(vus) if vus else PART['05']
    if casse:
        return etat('05', part, casse)
    e = s.etat_initramfs()
    if not actif('local-fs.target'):
        return etat('01')
    if e.get('donnees') and not os.path.ismount(s.DONNEES):
        return etat('02')
    if u.get('socle-reinit.service', {}).get('ActiveState') == 'activating':
        return etat('07')
    if not actif('network-pre.target') and not actif('network.target'):
        return etat('03')
    if not actif('network-online.target') and not prets:
        return etat('04')
    # travail long annoncé par l'appli (SOCLE_PROGRES, migration de sa base) : il compte comme un changement
    return etat('05', part, None, [n for n in vus if n not in prets] or ['socle-sain.service']) | {'vivant': s._progres()}


def arret(s, fin: str) -> dict:
    app = _services(s)
    u = unites(app + ['socle-config-arret.service'])
    vivants = [n for n in app if u.get(n, {}).get('ActiveState') in ('active', 'deactivating', 'reloading')]
    if vivants:
        return {'code': '11', 'part': PART['12'] - .4 * len(vivants) / max(1, len(app)), 'echec': None, 'attend': vivants[:6]}
    if u.get('socle-config-arret.service', {}).get('ActiveState') in ('active', 'deactivating'):
        return {'code': '12', 'part': PART['12'], 'echec': None, 'attend': []}
    if os.path.ismount(s.DONNEES):
        return {'code': '13', 'part': PART['13'], 'echec': None, 'attend': []}
    return {'code': fin, 'part': 1.0, 'echec': None, 'attend': []}


def expliquer(unite: str, d: dict, lignes: list[str]) -> tuple[str, str]:
    """La panne en une phrase (français, anglais) : d'abord ce que dit le journal, sinon ce que dit systemd."""
    n = unite.removesuffix('.service')
    brut, r = '\n'.join(lignes), d.get('Result', '')
    cause = next((c for m, c in CAUSES if re.search(m, brut, re.I)), None)
    if not cause:
        code = d.get('ExecMainStatus', '')
        cause = {'timeout': ('il n\'a pas répondu à temps', 'it did not answer in time'),
                 'oom-kill': ('la mémoire est insuffisante', 'there is not enough memory'),
                 'signal': (f'il a été arrêté par le système (signal {code})', f'it was stopped by the system (signal {code})'),
                 'core-dump': ('il s\'est interrompu brutalement', 'it crashed'),
                 }.get(r, (f'il s\'est arrêté avec le code {code}', f'it stopped with code {code}') if code.isdigit() and code != '0' else
                       ('cause inconnue, voir le détail', 'unknown cause, see the details'))
    if unite == 'socle-sain.service':
        return ('L\'application ne répond pas après le démarrage', 'The application does not answer after startup')
    return (f'Le service {n} n\'a pas démarré : {cause[0]}', f'Service {n} did not start: {cause[1]}')


def panne(s, unite: str) -> dict:
    """Phrase claire et dernières lignes du journal de l'unité en échec."""
    d = unites([unite]).get(unite, {})
    try:
        t = subprocess.run(['journalctl', '-b', '-u', unite, '-n', '12', '-o', 'cat', '--no-pager'], capture_output=True, text=True, timeout=10,
                           errors='replace').stdout
    except (OSError, subprocess.TimeoutExpired):
        t = ''
    lignes = [''.join(c for c in l if c.isprintable())[:200] for l in t.splitlines() if l.strip()][-10:]
    fr, en = expliquer(unite, d, lignes)
    return {'fr': fr, 'en': en, 'unite': unite, 'lignes': lignes}


def lire(s) -> dict | None:
    try:
        with open(f'{s.RUN}/{ETAT}') as f:
            d = json.load(f)
        return d if isinstance(d, dict) and d.get('code') in ETAPES else None
    except (OSError, ValueError):
        return None


def _plymouth(*a) -> bool:
    try:
        return subprocess.run(['plymouth', *a], capture_output=True, timeout=5, stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def message(langue: str, e: dict) -> str:
    return f'#{"en" if langue == "en" else "fr"}{e["code"]}{max(0, min(100, round(e["part"] * 100))):03d}'


def suivre(s, mode: str = 'demarrage') -> int:
    """Boucle de « socle etapes ». demarrage : finit quand l'appli est prête, en échec ou bloquée. arret : finit avec la machine."""
    langue, dernier, depuis = s.app_conf().get('SOCLE_LANGUE') or 'fr', None, time.monotonic()
    fin = '14'
    if mode == 'arret':
        langue = (lire(s) or {}).get('langue') or langue
        jobs = _systemctl('list-jobs', '--no-legend', '--plain')
        if re.search(r'\b(reboot|kexec|soft-reboot)\.target\b', jobs):
            v = s._voies().suivi() or {}
            fin = '16' if v.get('resultat') == 'en_cours' else '15'
    else:
        try:
            langue = s.console_langue()
        except Exception:
            pass
    while True:
        e = demarrage(s) if mode == 'demarrage' else arret(s, fin)
        if dernier and dernier['code'] == e['code'] and e['part'] < dernier['part']:
            e['part'] = dernier['part']                     # un service relancé ne fait pas reculer la barre
        if e != dernier:
            depuis, dernier = time.monotonic(), e
            _plymouth('update', f'--status={message(langue, e)}')
        e = dict(e, langue=langue, bloque=False)
        if mode == 'demarrage':
            fini = e['code'] == '06' or e['echec']
            e['bloque'] = not fini and time.monotonic() - depuis > BLOQUE_S
            try:
                s.ecrire_atomique(f'{s.RUN}/{ETAT}', json.dumps(e, ensure_ascii=False))
            except OSError:
                pass
            if fini or e['bloque']:
                _plymouth('quit', '--retain-splash')
                return 0
        time.sleep(0.4)
