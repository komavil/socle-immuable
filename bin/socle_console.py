# SPDX-License-Identifier: AGPL-3.0-or-later
"""Console d'administration des appliances du socle immuable : menu texte sur tty1 après connexion.

Lancé par getty@tty1 (dépôt systemd/getty@tty1.service.d/socle-console.conf : « socle console » à la place
d'agetty). Bibliothèque standard seulement (curses : libpython3-stdlib + libncursesw6, déjà dans toute image qui a
python3 ; whiptail / dialog absents des images, non ajoutés). Toute la logique (validation, netplan, configuration
signée, essai réseau et retour arrière, audit) est dans socle.py ; ce module n'est que l'écran.

Sans crochet SOCLE_CONSOLE dans app.conf, réglage console.actif faux, dépannage ou installateur : agetty
habituel (rien ne change pour une appli pas encore intégrée ; bannière du dépannage conservée).

Deux comptes ouvrent le menu : root (mot de passe root de la machine, vérifié par le socle, donc utilisable quand l'appli est en panne) et
l'administrateur de l'appli. Shell : jamais ouvert par le menu lui-même ; accès système ouvert, l'entrée « Shell » passe la main à login(1),
qui demande le mot de passe root.
"""
from __future__ import annotations

import os
import signal
import socket
import sys
import textwrap
import time
import unicodedata

AGETTY = ['/sbin/agetty', '-o', '-- \\u', '--noreset', '--noclear', '-']
DNS_TEST = ''          # aucun nom imposé pour le test DNS : l'opérateur tape le sien

# Textes : (français, anglais). Aucun texte en dur hors de ce tableau (test : test_textes_complets).
T = {
    'titre': ('{app} {version}', '{app} {version}'),
    'machine': ('Machine : {v}', 'Machine: {v}'),
    'web': ('Interface web : {v}', 'Web interface: {v}'),
    'web_aucune': ('Interface web : aucune adresse IPv4 (réseau à régler)',
                   'Web interface: no IPv4 address (network to set up)'),
    'essai_bandeau': ('RÉSEAU À L\'ESSAI : retour automatique dans {s} s sans confirmation',
                      'NETWORK ON TRIAL: automatic rollback in {s} s without confirmation'),
    'essai_redemarrage': ('RÉSEAU À L\'ESSAI : appliqué au prochain démarrage', 'NETWORK ON TRIAL: applied at next boot'),
    'essai_autre': ('ESSAI RÉSEAU : état « {v} » (menu : confirmer ou annuler)',
                    'NETWORK TRIAL: state "{v}" (menu: confirm or cancel)'),
    'arret_essai_redemarrage': ('Un réseau à l\'essai sera appliqué à ce redémarrage, puis à confirmer.',
                                'A network on trial will be applied at this restart, then must be confirmed.'),
    'arret_echec': ('Redémarrage ou arrêt refusé : {v}', 'Restart or shutdown refused: {v}'),
    'essai_annuler': ('[A] annuler l\'essai (retour à la version d\'avant)    Échap : retour',
                      '[A] cancel the trial (back to the previous version)    Esc: back'),
    'acces_ouvert': ('Accès système ouvert ({o}) jusqu\'à {h}', 'System access open ({o}) until {h}'),
    'acces_permanent': ('Accès système ouvert ({o}) jusqu\'à désactivation', 'System access open ({o}) until disabled'),
    'o_console': ('console', 'console'),
    'o_ssh': ('console et SSH', 'console and SSH'),
    'invite': ('Ouvrir dans un navigateur', 'Open in a browser'),
    'sans_adresse': ('Aucune adresse : régler le réseau', 'No address: set up the network'),
    'nom_machine': ('Machine', 'Machine'),
    'bouton': ('Entrée : administrer', 'Enter: administer'),
    'autre': ('K : clavier (actuel : {k})    L : langue (actuelle : français)', 'K: keyboard (now: {k})    L: language (now: English)'),
    'en_service': ('En service', 'In service'),
    'fermee': ('Application fermée', 'Application closed'),
    'demarre': ('Démarrage en cours : {v}', 'Starting: {v}'),
    'bloque': ('Étape en cours depuis plus de {s} s : {v}', 'This step has been running for more than {s} s: {v}'),
    'attend': ('En attente : {v}', 'Waiting for: {v}'),
    'aide_panne': ('Entrée : administrer    Échap : messages du système', 'Enter: administer    Esc: system messages'),
    'maj_cours': ('Mise à jour de {n} : {d} → {v}', 'Updating {n}: {d} → {v}'),
    'connexion': ('CONNEXION', 'LOG IN'),
    'compte': ('Compte (root ou administrateur) : ', 'Account (root or administrator): '),
    'secret': ('Mot de passe : ', 'Password: '),
    'refus': ('Connexion refusée : {v}', 'Login refused: {v}'),
    'menu': ('MENU — {qui}', 'MENU — {qui}'),
    'm_reseau': ('Réseau', 'Network'),
    'm_nom': ('Nom de la machine et domaine', 'Machine name and domain'),
    'm_heure': ('Heure et fuseau horaire', 'Time and time zone'),
    'm_test': ('Test du réseau', 'Network test'),
    'm_web': ('Adresse de l\'interface web', 'Web interface address'),
    'm_acces': ('Accès système : shell et SSH', 'System access: shell and SSH'),
    'm_root': ('Mot de passe root', 'Root password'),
    'm_reinit': ('Réinitialiser l\'appliance', 'Reset the appliance'),
    'm_reset': ('Réinitialiser l\'accès administrateur', 'Reset administrator access'),
    'm_config': ('Configuration et sauvegardes', 'Configuration and backups'),
    'config': ('CONFIGURATION SIGNÉE', 'SIGNED CONFIGURATION'),
    'cfg_ecart': ('{n} réglage(s) en service différent(s) de la version {v} :', '{n} running setting(s) different from version {v}:'),
    'cfg_egal': ('Réglages en service identiques à la version {v}.', 'Running settings identical to version {v}.'),
    'cfg_absent': ('absent', 'absent'),
    'cfg_garder': ('Garder les réglages en service (nouvelle version signée)', 'Keep the running settings (new signed version)'),
    'cfg_remettre': ('Remettre la version signée {v}', 'Put signed version {v} back'),
    'cfg_dest': ('Reprendre une sauvegarde de la destination (NAS)', 'Use a backup from the destination (NAS)'),
    'cfg_retour': ('Retour', 'Back'),
    'cfg_lecture': ('Lecture de la destination…', 'Reading the destination…'),
    'cfg_vide': ('Aucune configuration sauvegardée à reprendre ({v}).', 'No backed up configuration to use ({v}).'),
    'cfg_version': ('{d}  version {n}  {m}', '{d}  version {n}  {m}'),
    'cfg_reprendre_q': ('Reprendre cette configuration ? (o/n) : ', 'Use this configuration? (y/n): '),
    'cfg_fait': ('Version {n} : {r}.', 'Version {n}: {r}.'),
    'm_arret': ('Redémarrer ou éteindre', 'Restart or shut down'),
    'm_essai': ('Confirmer ou annuler le réseau à l\'essai', 'Confirm or cancel the network on trial'),
    'm_shell': ('Shell', 'Shell'),
    'm_clavier': ('Clavier (actuel : {k})', 'Keyboard (now: {k})'),
    'm_langue': ('Langue (actuelle : français)', 'Language (now: English)'),
    'm_quitter': ('Se déconnecter', 'Log out'),
    'pied_menu': ('Chiffre ou flèches + Entrée    Échap : retour', 'Digit or arrows + Enter    Esc: back'),
    'touche': ('Une touche pour continuer', 'Press a key to continue'),
    'reseau': ('RÉSEAU', 'NETWORK'),
    'carte_ligne': ('{nom:<16} {mac:<17} {etat:<6} {conf}', '{nom:<16} {mac:<17} {etat:<6} {conf}'),
    'vlan_ligne': ('  {nom:<14} VLAN {vlan:<4}               {conf}', '  {nom:<14} VLAN {vlan:<4}               {conf}'),
    'absente': ('(carte absente)', '(card missing)'),
    'aucune': ('aucune', 'none'),
    'r_passerelle': ('Passerelle : {v}', 'Gateway: {v}'),
    'r_dns': ('DNS : {v}', 'DNS: {v}'),
    'r_vlan': ('Ajouter un VLAN', 'Add a VLAN'),
    'r_appliquer': ('Appliquer', 'Apply'),
    'r_pied': ('Numéro : modifier    Échap : retour sans rien changer', 'Number: edit    Esc: back without changes'),
    'mode_q': ('{c} : [d] DHCP  [f] adresse fixe  [a] aucune  [s] supprimer : ',
               '{c}: [d] DHCP  [f] fixed address  [a] none  [s] remove: '),
    'adresse_q': ('Adresse IPv4/préfixe (ex. 192.0.2.20/24) : ', 'IPv4 address/prefix (e.g. 192.0.2.20/24): '),
    'en_cours': ('Application en cours, quelques secondes…', 'Applying, a few seconds…'),
    'passerelle_q': ('Passerelle (vide = aucune) : ', 'Gateway (empty = none): '),
    'dns_q': ('Serveurs DNS, séparés par des virgules (3 au plus) : ', 'DNS servers, comma-separated (at most 3): '),
    'vlan_carte_q': ('Carte du VLAN (numéro) : ', 'VLAN card (number): '),
    'vlan_q': ('Numéro de VLAN (1 à 4094) : ', 'VLAN ID (1 to 4094): '),
    'nom': ('NOM DE LA MACHINE', 'HOST NAME'),
    'nom_q': ('Nom de la machine : ', 'Host name: '),
    'domaine_q': ('Domaine (vide = aucun) : ', 'Domain (empty = none): '),
    'heure': ('HEURE', 'TIME'),
    'ntp_q': ('Serveurs NTP, séparés par des virgules (vide = DHCP / défaut) : ',
              'NTP servers, comma-separated (empty = DHCP / default): '),
    'ntp_info': ('Serveurs NTP : {v}', 'NTP servers: {v}'),
    'fuseau_info': ('Fuseau horaire : {v}', 'Time zone: {v}'),
    'fuseau_q': ('Fuseau horaire (ex. Europe/Paris, UTC) : ', 'Time zone (e.g. Europe/Paris, UTC): '),
    'resume': ('CHANGEMENTS À APPLIQUER', 'CHANGES TO APPLY'),
    'a_chaud': ('Application immédiate par l\'appli.', 'Applied immediately by the app.'),
    'par_redemarrage': ('L\'appli ne l\'applique pas à chaud : LA MACHINE REDÉMARRERA.',
                        'The app does not apply it live: THE MACHINE WILL RESTART.'),
    'essai_annonce': ('Réseau modifié : ESSAI de {s} s. Sans confirmation, retour automatique à la configuration '
                      'actuelle.', 'Network changed: {s} s TRIAL. Without confirmation, automatic rollback to the '
                      'current configuration.'),
    'apercu': ('Aperçu netplan :', 'netplan preview:'),
    'confirmer_q': ('Appliquer ? (o = oui) : ', 'Apply? (y = yes): '),
    'inchange': ('Rien n\'a changé.', 'Nothing changed.'),
    'applique': ('Configuration enregistrée (version {n}, signée) : {r}.', 'Configuration saved (version {n}, signed): {r}.'),
    'erreur': ('Refusé : {v}', 'Rejected: {v}'),
    'essai': ('RÉSEAU À L\'ESSAI', 'NETWORK ON TRIAL'),
    'essai_texte': ('Vérifiez depuis votre poste que l\'interface web répond : {u}',
                    'Check from your workstation that the web interface answers: {u}'),
    'essai_reste': ('Retour automatique dans {s} s.', 'Automatic rollback in {s} s.'),
    'essai_passerelle': ('Passerelle {g} : {r}', 'Gateway {g}: {r}'),
    'repond': ('répond', 'answers'),
    'repond_pas': ('NE RÉPOND PAS', 'DOES NOT ANSWER'),
    'essai_touches': ('[C] confirmer    [A] annuler tout de suite (retour)    Échap : menu (le délai court)',
                      '[C] confirm    [A] cancel now (rollback)    Esc: menu (the countdown goes on)'),
    'essai_confirme': ('Réseau confirmé.', 'Network confirmed.'),
    'essai_retour': ('Retour arrière fait : version {n} reprise.', 'Rolled back: version {n} restored.'),
    'essai_fini': ('L\'essai est terminé (confirmé ou retour arrière fait).', 'The trial is over (confirmed or rolled back).'),
    'test': ('TEST RÉSEAU', 'NETWORK TEST'),
    'ping_q': ('Ping vers (nom ou adresse) : ', 'Ping (name or address): '),
    'dns_test_q': ('Nom à résoudre (vide = passer) : ', 'Name to look up (empty = skip): '),
    'ok': ('réussi', 'succeeded'),
    'echec': ('ÉCHEC', 'FAILED'),
    'resolution': ('Résolution de {n} : {r} {a}', 'Lookup of {n}: {r} {a}'),
    'web_titre': ('INTERFACE WEB', 'WEB INTERFACE'),
    'acces': ('ACCÈS SYSTÈME', 'SYSTEM ACCESS'),
    'acces_sans_mdp': ('Définir d\'abord le mot de passe root (menu : Mot de passe root).', 'Set the root password first (menu: Root password).'),
    'acces_ferme': ('Fermé : ni shell à la console, ni SSH.', 'Closed: no console shell, no SSH.'),
    'acces_note': ('Ce qui est changé à la main sur le système disparaît au redémarrage.', 'Manual changes to the system are lost at the next restart.'),
    'acces_reseaux': ('SSH autorisé depuis : {v}', 'SSH allowed from: {v}'),
    'acces_quoi_q': ('[c] shell à la console, [s] console et SSH : ', '[c] console shell, [s] console and SSH: '),
    'acces_duree_q': ('Durée : [1] 1 heure, [8] 8 heures, [p] jusqu\'à désactivation (vide = 1 heure) : ',
                      'Duration: [1] 1 hour, [8] 8 hours, [p] until disabled (empty = 1 hour): '),
    'acces_reseaux_q': ('Réseaux autorisés pour SSH, séparés par des virgules (vide = tous) : ',
                        'Networks allowed for SSH, comma-separated (empty = all): '),
    'acces_ouvrir_q': ('Ouvrir l\'accès système sur {h} ? (o = oui) : ', 'Open system access on {h}? (y = yes): '),
    'acces_fermer_q': ('Fermer l\'accès système et ses sessions ? (o = oui) : ', 'Close system access and its sessions? (y = yes): '),
    'acces_shell': ('Shell : menu « Shell », ou Alt+F2 (compte root).', 'Shell: "Shell" menu entry, or Alt+F2 (root account).'),
    'acces_ssh': ('SSH : ssh root@{v}', 'SSH: ssh root@{v}'),
    'root': ('MOT DE PASSE ROOT', 'ROOT PASSWORD'),
    'root_texte': ('Propre à cette machine : il ouvre ce menu, et le shell quand l\'accès système est ouvert. 12 caractères au moins.',
                   'Specific to this machine: it opens this menu, and the shell when system access is open. At least 12 characters.'),
    'root_q': ('Nouveau mot de passe root : ', 'New root password: '),
    'root_encore_q': ('Encore une fois : ', 'Again: '),
    'root_differents': ('Les deux saisies sont différentes.', 'The two entries are different.'),
    'root_fait': ('Mot de passe root enregistré.', 'Root password saved.'),
    'reinit': ('RÉINITIALISER L\'APPLIANCE', 'RESET THE APPLIANCE'),
    'reinit_reglages': ('Réglages d\'usine, données de l\'application gardées', 'Factory settings, application data kept'),
    'reinit_donnees': ('Réglages d\'usine, données de l\'application effacées', 'Factory settings, application data erased'),
    'reinit_perdu': ('Effacés : réseau, comptes, certificats, mot de passe root, clés SSH.', 'Erased: network, accounts, certificates, root password, SSH keys.'),
    'reinit_perdu_donnees': ('Effacées aussi : TOUTES les données de l\'application sur cette machine.', 'Also erased: ALL application data on this machine.'),
    'reinit_suite': ('La configuration est sauvegardée, puis la machine redémarre sur la première mise en service. Les disques de stockage ne sont pas touchés.',
                     'The configuration is backed up, then the machine restarts on the initial setup. Storage disks are not touched.'),
    'reinit_illisible': ('Configuration illisible : elle ne sera pas sauvegardée.', 'Configuration unreadable: it will not be backed up.'),
    'reinit_illisible_root': ('Configuration illisible : seul root peut tout effacer sans la sauvegarder.',
                              'Configuration unreadable: only root can erase everything without a backup.'),
    'reinit_inachevee': ('Réinitialisation inachevée', 'Reset not finished'),
    'reinit_mdp_q': ('Votre mot de passe : ', 'Your password: '),
    'reinit_lance': ('Réinitialisation : la machine redémarre…', 'Reset: the machine is restarting…'),
    'reset': ('RÉINITIALISER L\'ACCÈS ADMINISTRATEUR', 'RESET ADMINISTRATOR ACCESS'),
    'reset_texte': ('Supprime le mot de passe et la double authentification du compte administrateur, ferme ses '
                    'sessions et crée un nouveau « Code de premier accès ».',
                    'Removes the administrator password and two-factor authentication, closes its sessions and '
                    'creates a new “First access code”.'),
    'nom_confirme_q': ('Tapez le nom de la machine ({h}) pour confirmer : ', 'Type the machine name ({h}) to confirm: '),
    'annule': ('Annulé.', 'Cancelled.'),
    'arret': ('REDÉMARRER OU ÉTEINDRE', 'RESTART OR SHUT DOWN'),
    'arret_q': ('[r] redémarrer, [e] éteindre, Échap : retour : ', '[r] restart, [s] shut down, Esc: back: '),
    'passerelle_info': ('Passerelle : {v}', 'Gateway: {v}'),
    'arret_essai': ('Un essai réseau est en cours : il sera annulé (retour arrière) au démarrage suivant.',
                    'A network trial is in progress: it will be rolled back at next boot.'),
    'arret_confirme_q': ('{a} {h} ? (o = oui) : ', '{a} {h}? (y = yes): '),
    'redemarrer': ('Redémarrer', 'Restart'),
    'service_attente': ('Mise à jour en attente : {n} {d} → {v}. [m] la met en service, par la voie la plus courte qui est sûre.',
                        'Pending update: {n} {d} → {v}. [u] activates it, by the shortest safe path.'),
    'service_attente_q': ('[m] mettre en service, [r] redémarrer, [e] éteindre, Échap : retour : ',
                          '[u] activate, [r] restart, [s] shut down, Esc: back: '),
    'service': ('METTRE EN SERVICE', 'ACTIVATE'),
    'service_lecture': ('Vérification de l\'image…', 'Checking the image…'),
    'service_voie': ('Voie : {v} ({r}).', 'Path: {v} ({r}).'),
    'service_ecartee': ('Écartée : {v} — {r}', 'Rejected: {v} - {r}'),
    'service_q': ('Mettre en service sur {h} ? (o = oui) : ', 'Activate on {h}? (y = yes): '),
    'service_lance': ('Mise en service lancée ({v}).', 'Activation started ({v}).'),
    'voie_services': ('services de l\'appli relancés, sans redémarrage', 'application services restarted, no reboot'),
    'voie_soft-reboot': ('système relancé, noyau gardé', 'system restarted, kernel kept'),
    'voie_kexec': ('nouveau noyau lancé directement', 'new kernel started directly'),
    'voie_complet': ('redémarrage complet', 'full restart'),
    'eteindre': ('Éteindre', 'Shut down'),
    'arret_lance': ('{a} en cours (configuration sauvegardée avant l\'arrêt)…',
                    '{a} in progress (configuration saved before shutdown)…'),
    'shell_texte': ('Compte root. Retour au menu à la déconnexion. Ce qui est changé à la main disparaît au redémarrage.',
                    'Root account. Back to the menu on logout. Manual changes are lost at the next restart.'),
    'identite_erreur': ('Configuration en service à corriger : {v}', 'Running configuration to fix: {v}'),
    # coupure automatique de l'interface d'administration (ksocle, crochet SOCLE_COUPURE)
    'coupure_bandeau': ('INTERFACE D\'ADMINISTRATION COUPÉE (CVE sur un module de connexion) : remise en service '
                        'ici seulement', 'ADMINISTRATION INTERFACE SHUT OFF (CVE in a login module): can only be '
                        'turned back on here'),
    'coupure_inconnue': ('État de la coupure de l\'interface illisible : {v}',
                         'Administration interface shut-off state unreadable: {v}'),
    'coupure': ('INTERFACE D\'ADMINISTRATION COUPÉE', 'ADMINISTRATION INTERFACE SHUT OFF'),
    'coupure_texte': ('Coupée le {d} par mesure de sécurité : une CVE couvre la version embarquée d\'un module de '
                      'connexion.', 'Shut off on {d} as a security measure: a CVE covers the embedded version of a '
                      'login module.'),
    'coupure_service': ('Le service rendu par l\'appareil continue ; seules l\'interface web d\'administration et son '
                        'API sont coupées.', 'The service provided by the appliance keeps running; only the '
                        'administration web interface and its API are shut off.'),
    'coupure_failles': ('Faille(s) en cause :', 'Vulnerabilities involved:'),
    'coupure_ligne': ('  {id}  {mv}  gravité {sev}{corr}', '  {id}  {mv}  {sev} severity{corr}'),
    'coupure_corr': (', corrigée en {v}', ', fixed in {v}'),
    'coupure_conseil': ('Avant de remettre en service : mettre l\'appli à jour vers une version qui corrige la faille,'
                        ' ou accepter le risque. Ces CVE ne recouperont plus ; une nouvelle CVE recoupera.',
                        'Before turning it back on: update the app to a version that fixes the vulnerability, or '
                        'accept the risk. These CVEs will not shut it off again; a new CVE will.'),
    'coupure_defaut': ('Réponse par défaut : Non (l\'interface reste coupée).',
                       'Default answer: No (the interface stays shut off).'),
    'coupure_q': ('Remettre l\'interface d\'administration en service ? (o/N) : ',
                  'Turn the administration interface back on? (y/N): '),
    'coupure_ok': ('Interface d\'administration remise en service.', 'Administration interface back on.'),
    'coupure_maintenue': ('Interface laissée coupée. La question sera reposée à la prochaine connexion (menu : C).',
                          'Interface left shut off. The question will be asked again at the next login (menu: C).'),
    'm_coupure': ('Interface d\'administration coupée : remettre en service', 'Administration interface shut off: turn back on'),
    's_critique': ('critique', 'critical'),
    's_haute': ('haute', 'high'),
}
OUI = {'fr': ('o', 'oui', 'y', 'yes'), 'en': ('y', 'yes', 'o', 'oui')}


class Deconnexion(Exception):
    """Inactivité ou « Se déconnecter » : retour à l'écran d'accueil (nouveau processus)."""


class Ecran:
    """Écran abstrait (curses en vrai, script dans les tests). touche() : 'ENTREE', 'ECHAP', 'HAUT', 'BAS', un
    caractère, ou None (délai écoulé). saisir() : texte, ou None (Échap / délai)."""

    def page(self, titre: str, lignes: list[str], pied: str = '', choix: int | None = None):
        raise NotImplementedError

    def touche(self, attente: float) -> str | None:
        raise NotImplementedError

    def saisir(self, invite: str, defaut: str = '', masque: bool = False, attente: float = 600) -> str | None:
        raise NotImplementedError

    def fin(self, texte: bool = False):
        pass

    def messages(self):
        pass

    # mêmes contenus que l'écran graphique (socle_ecran.Dessin), en lignes de texte
    def accueil(self, a: dict):
        lignes = [f'{a["machine"][0]} : {a["machine"][1]}', a['invite']] + ['  ' + u for u in a['urls']] + ['']
        lignes += [('' if n == 'ok' else '!') + t for n, t in a['etat']] + ([''] + [f'{l} : {v}' for l, v in a['lignes']] if a['lignes'] else [])
        self.page(f'{a["app"]} {a["version"]}', lignes, f'{a["bouton"]}    {a["autre"]}')

    def progression(self, p: dict):
        n = round(40 * p.get('part', 0))
        self.page(f'{p["app"]} {p["version"]}', [('!' if p.get('erreur') else '') + p['titre'], '', '[' + '#' * n + '.' * (40 - n) + ']', ''] +
                  list(p.get('lignes') or []), p.get('aide', ''))


def _ascii(s: str) -> str:
    return ''.join(c for c in unicodedata.normalize('NFKD', s) if not unicodedata.combining(c)).encode(
        'ascii', 'replace').decode()


class EcranCurses(Ecran):
    def __init__(self, texte=lambda t: t):
        self.texte = texte                            # socle.texte_ecran : rien que la police de la console n'ait pas
        os.environ.setdefault('ESCDELAY', '25')      # Échap sans attendre une séquence de touche de fonction
        import curses
        import locale
        self.c = curses
        try:
            locale.setlocale(locale.LC_ALL, 'C.UTF-8')
        except locale.Error:
            locale.setlocale(locale.LC_ALL, '')
        self.utf8 = locale.getpreferredencoding(False).lower().replace('-', '') == 'utf8'
        self.w = curses.initscr()
        curses.noecho()
        curses.raw()                 # Ctrl-C / Ctrl-Z / Ctrl-\ = simples touches : jamais de sortie vers un shell
        curses.curs_set(0)
        self.w.keypad(True)
        try:
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)     # bandeau
            curses.init_pair(2, curses.COLOR_YELLOW, -1)                    # avertissement
            self.couleurs = True
        except curses.error:
            self.couleurs = False

    def _t(self, s: str) -> str:
        return self.texte(s) if self.utf8 else _ascii(s)

    def _ligne(self, y: int, x: int, s: str, attr=0):
        h, larg = self.w.getmaxyx()
        if 0 <= y < h:
            try:
                self.w.addnstr(y, x, self._t(s), max(0, larg - x - 1), attr)
            except self.c.error:
                pass

    def page(self, titre, lignes, pied='', choix=None):
        c = self.c
        self.w.erase()
        h, larg = self.w.getmaxyx()
        bandeau = c.color_pair(1) | c.A_BOLD if self.couleurs else c.A_REVERSE
        self._ligne(0, 0, (' ' + titre).ljust(larg - 1), bandeau)
        y = 2
        for i, l in enumerate(lignes):
            attr = c.A_REVERSE if choix is not None and i == choix else 0
            if l.startswith('!'):
                l, attr = l[1:], (c.color_pair(2) | c.A_BOLD if self.couleurs else c.A_BOLD)
            retrait = len(l) - len(l.lstrip(' '))
            # lignes longues repliées (console 80 colonnes) ; bas de l'écran gardé pour la saisie et le pied
            for morceau in textwrap.wrap(l, max(20, larg - 4), initial_indent='', subsequent_indent=' ' * (retrait + 2),
                                         drop_whitespace=False) or ['']:
                if y >= h - 4:
                    break
                self._ligne(y, 2, morceau, attr)
                y += 1
        if pied:
            bas = textwrap.wrap(pied, max(20, larg - 3))[:2]            # trop long pour 80 colonnes : deux lignes
            for i, l in enumerate(bas):
                self._ligne(h - len(bas) + i, 0, (' ' + l).ljust(larg - 1), bandeau)
        self.w.refresh()

    def _cle(self, k) -> str | None:
        c = self.c
        if isinstance(k, str):
            if k in '\n\r':
                return 'ENTREE'
            if k == '\x1b':
                return 'ECHAP'
            if k in '\x7f\b':
                return 'RETOUR'
            return k if k.isprintable() else ''
        if k == c.KEY_ENTER:
            return 'ENTREE'
        if k == c.KEY_UP:
            return 'HAUT'
        if k == c.KEY_DOWN:
            return 'BAS'
        if k == c.KEY_BACKSPACE:
            return 'RETOUR'
        return ''

    def touche(self, attente):
        self.w.timeout(int(attente * 1000))
        try:
            k = self.w.get_wch()
        except self.c.error:            # délai écoulé
            return None
        return self._cle(k)

    def saisir(self, invite, defaut='', masque=False, attente=600):
        h, _ = self.w.getmaxyx()
        y = h - 3
        texte = '' if masque else defaut
        self.c.curs_set(1)
        fin = time.monotonic() + attente
        try:
            while True:
                vu = ('•' if self.utf8 else '*') * len(texte) if masque else texte
                self.w.move(y, 0)
                self.w.clrtoeol()
                self._ligne(y, 2, invite + vu)
                self.w.refresh()
                reste = fin - time.monotonic()
                if reste <= 0:
                    return None
                k = self.touche(min(reste, 1.0))
                if k is None:
                    continue
                fin = time.monotonic() + attente
                if k == 'ENTREE':
                    return texte
                if k == 'ECHAP':
                    return None
                if k == 'RETOUR':
                    texte = texte[:-1]
                elif len(k) == 1 and k.isprintable() and len(texte) < 256:
                    texte += k
        finally:
            self.c.curs_set(0)

    def fin(self, texte: bool = False):
        try:
            self.c.endwin()
        except self.c.error:
            pass


class Console:
    def __init__(self, s, ecran: Ecran, langue: str = 'fr'):
        self.s, self.e, self.langue = s, ecran, langue
        self.qui = None
        r = s.reglages()['console']
        self.inactivite = r['inactivite_min'] * 60
        self.dernier = time.monotonic()
        self.clavier = s.console_clavier(langue=langue)
        self.a_relire = not self._configuree()       # premier démarrage : la langue du déploiement n'est peut-être pas encore écrite
        self.panne, self.etape = None, (None, time.monotonic())

    # ------------------------------------------------------------------ outils
    def t(self, cle: str, **p) -> str:
        fr, en = T[cle]
        return (en if self.langue == 'en' else fr).format(**p)

    def oui(self, rep: str | None) -> bool:
        return bool(rep) and rep.strip().lower() in OUI[self.langue]

    def touche(self, attente: float = 1.0) -> str | None:
        k = self.e.touche(attente)
        if k is None:
            if self.qui and time.monotonic() - self.dernier > self.inactivite:
                raise Deconnexion()
            return None
        self.dernier = time.monotonic()
        return k

    def saisir(self, invite: str, defaut: str = '', masque: bool = False) -> str | None:
        r = self.e.saisir(invite, defaut, masque, attente=self.inactivite)
        if r is None and self.qui and time.monotonic() - self.dernier > self.inactivite:
            raise Deconnexion()
        self.dernier = time.monotonic()
        return r

    def message(self, titre: str, lignes: list[str]):
        self.e.page(titre, lignes, self.t('touche'))
        while self.touche(5) is None:
            pass

    def erreur(self, x: Exception) -> str:
        return self.t('erreur', v=(getattr(x, 'en', None) if self.langue == 'en' else None) or str(x))

    def hote(self) -> str:
        return socket.gethostname()

    def _bandeaux(self) -> list[str]:
        out = []
        if self.s.essai_echu():          # filet : minuterie du retour perdue → retour fait ici
            self.s.essai_retour('échéance dépassée (minuterie perdue)')
        e = self.s.essai_etat()
        if e and e.get('etat') == 'essai':
            out.append('!' + self.t('essai_bandeau', s=e.get('reste_s', 0)))
        elif e and e.get('etat') == 'au_redemarrage':
            out.append('!' + self.t('essai_redemarrage'))
        elif e:
            out.append('!' + self.t('essai_autre', v=e.get('etat', '?')))
        cp = self._coupure()
        if cp and cp.get('coupee'):
            out.append('!' + self.t('coupure_bandeau'))
        elif cp and cp.get('erreur'):
            out.append('!' + self.t('coupure_inconnue', v=cp['erreur']))
        a = self.acces()
        if a.get('ouvert'):
            out.append('!' + self._acces_texte(a))
        return out

    def acces(self) -> dict:
        try:
            return self.s._acces().etat()
        except Exception:                # jamais d'écran perdu pour un état illisible
            return {}

    def _acces_texte(self, a: dict) -> str:
        o = self.t('o_ssh' if a.get('ssh') else 'o_console')
        return self.t('acces_ouvert', o=o, h=time.strftime('%H:%M', time.localtime(a['fin']))) if a.get('fin') else self.t('acces_permanent', o=o)

    def _coupure(self) -> dict | None:
        try:
            return self.s.coupure_etat()
        except Exception as x:          # jamais d'écran perdu pour une appli qui répond mal
            return {'erreur': type(x).__name__}

    def question_coupure(self) -> None:
        """À chaque connexion, tant que l'interface d'administration est coupée : état, puis question (o/N)."""
        e = self._coupure()
        if not e or not e.get('coupee'):
            return
        d = time.strftime('%Y-%m-%d %H:%M', time.localtime(e['depuis'])) if e.get('depuis') else '?'
        lignes = ['!' + self.t('coupure_texte', d=d), self.t('coupure_service')]
        decl = e.get('declencheurs') or []
        if decl:
            lignes += ['', self.t('coupure_failles')]
        for x in decl:                   # colonnes alignées (console 80 colonnes) : identifiant, module et version
            sev = {'critique': self.t('s_critique'), 'haute': self.t('s_haute')}.get(x.get('severite'),
                                                                                    x.get('severite', ''))
            corr = self.t('coupure_corr', v=x['corrigee']) if x.get('corrigee') else ''
            mv = f"{x.get('module', '')} {x.get('version', '')}".strip()
            lignes.append(self.t('coupure_ligne', id=str(x.get('id', '')).ljust(16), mv=mv.ljust(18), sev=sev,
                                 corr=corr))
        lignes += ['', self.t('coupure_conseil'), '', self.t('coupure_defaut')]
        self.e.page(self.t('coupure'), lignes)
        rep = self.saisir(self.t('coupure_q'))
        if self.oui(rep):
            r = self.s.coupure_retablir(self.qui)
            self.message(self.t('coupure'), [self.t('coupure_ok')] + r['sortie'].splitlines()[-6:])
        else:
            self.s.coupure_maintenue(self.qui)
            self.message(self.t('coupure'), [self.t('coupure_maintenue')])

    def choisir(self, titre: str, entrees: list[tuple[str, str]], pied: str | None = None,
                rafraichir: float = 5.0) -> str | None:
        """Liste d'entrées (clé, texte) : chiffre / lettre, ou flèches + Entrée ; None = Échap."""
        i = 0
        while True:
            lignes = self._bandeaux()
            dec = len(lignes) + (1 if lignes else 0)
            lignes = lignes + ([''] if lignes else []) + [f'[{k}] {txt}' for k, txt in entrees]
            self.e.page(titre, lignes, pied or self.t('pied_menu'), choix=dec + i)
            k = self.touche(rafraichir)
            if k is None:
                continue
            if k == 'ECHAP':
                return None
            if k == 'HAUT':
                i = (i - 1) % len(entrees)
            elif k == 'BAS':
                i = (i + 1) % len(entrees)
            elif k == 'ENTREE':
                return entrees[i][0]
            else:
                if self.clavier == 'fr':
                    k = dict(zip('&é"\'(-è_çà', '1234567890')).get(k, k)      # rangée des chiffres sans Maj
                for cle, _ in entrees:
                    if k.lower() == cle.lower():
                        return cle

    # ------------------------------------------------------------------ accueil et connexion
    def _configuree(self) -> bool:
        try:
            return self.s.config_courante()['n'] is not None
        except Exception:
            return False

    def _relire(self):
        """Première configuration écrite après le lancement de la console : sa langue, et le clavier de cette langue si personne n'en a choisi."""
        if self.a_relire and self._configuree():
            self.a_relire = False
            self.langue = self.s.console_langue()
            voulu = self.s.console_clavier(langue=self.langue)
            if voulu != self.clavier:
                self.clavier = self.s.console_clavier(voulu, garder=False)

    def accueil(self) -> bool:
        """Écran d'accueil (rafraîchi) ; True quand l'opérateur demande à se connecter. Tant que l'appli n'est pas prête : l'étape en cours
        ou la panne, en clair ; pendant une mise en service : sa progression."""
        while True:
            self._relire()
            p = self._avancement()
            if p:
                self.e.progression(p)
            else:
                fermee = self.s._acces().reinit_en_attente()          # réinitialisation pas finie : l'interface n'existe pas
                urls = [] if fermee else self.s.adresses_web()
                self.e.accueil({'app': self.s.app_conf().get('SOCLE_APP', '?'), 'version': self.s.version_app(),
                                'invite': self.t('fermee' if fermee else 'invite' if urls else 'sans_adresse'), 'urls': urls, 'machine': (self.t('nom_machine'), self.hote()),
                                'etat': ([('erreur', self.panne['en' if self.langue == 'en' else 'fr'])] if self.panne else []) +
                                ([('erreur', self.t('reinit_inachevee'))] if fermee else []) +
                                [('attention', b.lstrip('!')) for b in self._bandeaux()] or [('ok', self.t('en_service'))],
                                'lignes': self.s.accueil_appli(self.langue),   # seul endroit où lire le code de premier accès
                                'bouton': self.t('bouton'), 'autre': self.t('autre', k=self.clavier.upper())})
            k = self.touche(1 if p else 5)
            if k == 'ENTREE':
                return True
            if k == 'ECHAP' and p:
                self.e.messages()
            if k in ('l', 'L'):
                self.langue = 'en' if self.langue == 'fr' else 'fr'
            if k in ('k', 'K') and not p:                          # avant la connexion : le mot de passe se tape avec la bonne disposition
                self.changer_clavier()

    def changer_clavier(self):
        self.clavier = 'us' if self.clavier == 'fr' else 'fr'
        self.s.console_clavier(self.clavier)

    def _avancement(self) -> dict | None:
        """Ce qui empêche encore l'accueil : mise en service en cours, étape du démarrage, service en panne. None : appli en service."""
        s, en = self.s, self.langue == 'en'
        base = {'app': s.app_conf().get('SOCLE_APP', '?'), 'version': s.version_app(), 'aide': self.t('aide_panne')}
        try:
            v = s._voies().suivi() if s.deux_images() else None
            if v and v.get('resultat') == 'en_cours' and v.get('boot_id') == s._voies()._boot_id():
                c, rang = v['cible'], ('demandée', 'vérification', 'préparation', 'arrêt des services', 'démarrage des services')
                return base | {'titre': self._dit(v.get('etape') or ''), 'part': (rang.index(v['etape']) + 1) / 6 if v.get('etape') in rang else .9,
                               'lignes': [self.t('maj_cours', n=c['nom'], d=c['de'], v=c['version'])]}
            x = s._etapes()
            e = x.demarrage(s)
        except Exception as ex:
            s.journal(f'console : avancement illisible ({type(ex).__name__})', 'warning')
            return None
        if not e['echec']:
            self.panne = None
        elif not self.panne or self.panne['unite'] != e['echec']:
            self.panne = x.panne(s, e['echec'])
        if e['code'] == '06':
            return None
        nom = x.ETAPES[e['code']][en]
        if e['echec']:
            return base | {'titre': self.panne['en' if en else 'fr'], 'erreur': True, 'part': e['part'], 'lignes': self.panne['lignes']}
        vu = (e['code'], e['part'], e.get('vivant'))
        if self.etape[0] != vu:
            self.etape = (vu, time.monotonic())
        long = time.monotonic() - self.etape[1] > x.BLOQUE_S
        return base | {'titre': self.t('bloque', s=x.BLOQUE_S, v=nom) if long else self.t('demarre', v=nom), 'part': e['part'],
                       'lignes': [self.t('attend', v=', '.join(e['attend']))] if e['attend'] else []}

    def connexion(self) -> bool:
        self.e.page(self.t('connexion'), [self.t('machine', v=self.hote())])
        u = self.saisir(self.t('compte'))
        if not u:
            return False
        p = self.saisir(self.t('secret'), masque=True)
        if p is None:
            return False
        try:
            self.qui = self.s.console_connexion(u.strip(), p)
            self.compte = u.strip()
        except self.s.SocleErreur as x:
            time.sleep(2)
            self.message(self.t('connexion'), [self.t('refus', v=str(x))])
            return False
        finally:
            p = None
        self.dernier = time.monotonic()
        return True

    # ------------------------------------------------------------------ menu principal
    def menu(self):
        while True:
            ent = []
            e = self.s.essai_etat()
            if e:
                ent.append(('0', self.t('m_essai')))
            ent += [('1', self.t('m_reseau')), ('2', self.t('m_nom')), ('3', self.t('m_heure')),
                    ('4', self.t('m_test')), ('5', self.t('m_web')), ('6', self.t('m_config')),
                    ('7', self.t('m_acces')), ('8', self.t('m_root')), ('9', self.t('m_reset')),
                    ('R', self.t('m_reinit')), ('E', self.t('m_arret'))]
            if self.acces().get('ouvert'):
                ent.append(('S', self.t('m_shell')))
            cp = self._coupure()
            if cp and cp.get('coupee'):
                ent.insert(0, ('C', self.t('m_coupure')))
            ent += [('K', self.t('m_clavier', k=self.clavier.upper())), ('L', self.t('m_langue')), ('Q', self.t('m_quitter'))]
            k = self.choisir(self.t('menu', qui=self.qui), ent)
            if k in (None, 'Q'):
                raise Deconnexion()
            action = {'0': self.ecran_essai, '1': self.ecran_reseau, '2': self.ecran_nom, '3': self.ecran_heure,
                      '4': self.ecran_test, '5': self.ecran_web, '6': self.ecran_config, '7': self.ecran_acces,
                      '8': self.ecran_root, '9': self.ecran_reset, 'R': self.ecran_reinit, 'E': self.ecran_arret, 'S': self.ecran_shell,
                      'C': self.question_coupure}.get(k)
            if k == 'L':
                self.langue = 'en' if self.langue == 'fr' else 'fr'
            elif k == 'K':
                self.changer_clavier()
            elif action:
                try:
                    action()
                except Deconnexion:
                    raise
                except self.s.SocleErreur as x:
                    self.message(self.t('menu', qui=self.qui), [self.erreur(x)])
                except Exception as x:       # jamais de session coupée par une donnée inattendue
                    self.s.journal(f'console : erreur {type(x).__name__} dans le menu', 'err')
                    self.message(self.t('menu', qui=self.qui), ['!' + self.t('erreur', v=type(x).__name__)])

    def _identite(self) -> dict | None:
        lu = self.s.identite_lire()
        if lu.get('erreur'):
            self.message(self.t('reseau'), ['!' + self.t('identite_erreur', v=lu['erreur'])])
        return lu['identite']

    # ------------------------------------------------------------------ application commune
    def appliquer(self, titre: str, d: dict, cartes: list[str] | None = None) -> bool:
        """Contrôle, écran de confirmation (changements, aperçu netplan, essai), application. True = appliqué."""
        s = self.s
        try:
            v = s.identite_valider(d, cartes)
        except s.IdentiteErreur as x:
            self.message(titre, ['!' + self.erreur(x)])
            return False
        avant = s.identite_lire()['identite']
        resume = s.identite_resume(avant, v)
        if not resume:
            self.message(titre, [self.t('inchange')])
            return False
        reseau = s.reseau_differe(avant, v)
        lignes = [self.t('resume')] + ['  ' + r for r in resume] + ['']
        lignes.append(self.t('a_chaud') if s.console_applique_a_chaud() else '!' + self.t('par_redemarrage'))
        if reseau:
            lignes.append('!' + self.t('essai_annonce', s=s.reglages()['console']['delai_confirmation_s']))
            lignes += ['', self.t('apercu')] + ['  ' + l for l in s.reseau_netplan(v).splitlines()[1:]][:14]
        self.e.page(titre, lignes)
        if not self.oui(self.saisir(self.t('confirmer_q'))):
            self.message(titre, [self.t('annule')])
            return False
        self.e.page(titre, [self.t('en_cours')])
        try:
            r = s.console_appliquer(v, self.qui, cartes)
        except s.SocleErreur as x:
            self.message(titre, ['!' + self.erreur(x)])
            return False
        if r['resultat'] == 'inchangée':
            self.message(titre, [self.t('inchange')])
            return False
        if r.get('essai') and r.get('echeance'):
            self.ecran_essai()
        else:
            self.message(titre, [self.t('applique', n=r.get('n'), r=r['resultat'])])
        return True

    # ------------------------------------------------------------------ écrans
    def ecran_reseau(self):
        s = self.s
        d = self._identite()
        cartes = s.cartes_reseau({x.get('carte') for x in d['interfaces']})    # agrégat déclaré par l'appli : réglable aussi
        presentes = [c['carte'] for c in cartes]
        info = {c['carte']: c for c in cartes}
        recues = {c['carte']: c['adresses'] for c in s.cartes_reseau(
            {f'{x.get("carte")}.{x["vlan"]}' if x.get('vlan') else x.get('carte') for x in d['interfaces']})}
        passerelle, dns = s.passerelle_active(), ', '.join(s.dns_actifs())
        while True:
            noms = list(presentes) + sorted({str(x.get('carte')) for x in d['interfaces']} - set(presentes))

            dhcp = any(x.get('mode') == 'dhcp' for x in d['interfaces'])

            def conf(x):
                if not x or x.get('mode') == 'aucune':
                    return self.t('aucune')
                if x.get('mode') == 'statique':
                    return x.get('adresse')
                n = f'{x["carte"]}.{x["vlan"]}' if x.get('vlan') else x['carte']
                return ' '.join(['DHCP'] + recues.get(n, []))

            def recu(regle, vu):                                    # rien de réglé : ce que le DHCP a donné, dit comme tel
                return regle or (f'{vu} (DHCP)' if dhcp and vu else '—')
            entrees, cibles, i = [], {}, 0
            for n in noms:
                i += 1
                x = next((y for y in d['interfaces'] if y.get('carte') == n and not y.get('vlan')), None)
                c = info.get(n)
                entrees.append((str(i), self.t('carte_ligne', nom=n, mac=c['mac'] if c else '',
                                              etat=c['etat'][:6] if c else '',
                                              conf=conf(x) if c else f'{conf(x)} {self.t("absente")}')))
                cibles[str(i)] = (n, 0)
                for y in sorted((y for y in d['interfaces'] if y.get('carte') == n and y.get('vlan')),
                                key=lambda y: int(y['vlan'])):
                    i += 1
                    entrees.append((str(i), self.t('vlan_ligne', nom=f'{n}.{y["vlan"]}', vlan=y['vlan'], conf=conf(y))))
                    cibles[str(i)] = (n, int(y['vlan']))
            entrees += [('P', self.t('r_passerelle', v=recu(d.get('passerelle'), passerelle))),
                        ('D', self.t('r_dns', v=recu(', '.join(d.get('dns') or []), dns))),
                        ('V', self.t('r_vlan')), ('A', self.t('r_appliquer'))]
            k = self.choisir(self.t('reseau'), entrees, self.t('r_pied'))
            if k is None:
                return
            if k == 'A':
                if self.appliquer(self.t('reseau'), d, presentes):
                    return
            elif k == 'P':
                v = self.saisir(self.t('passerelle_q'), d.get('passerelle') or '')
                if v is not None:
                    d['passerelle'] = v.strip()
            elif k == 'D':
                v = self.saisir(self.t('dns_q'), ', '.join(d.get('dns') or []))
                if v is not None:
                    d['dns'] = [x.strip() for x in v.replace(';', ',').split(',') if x.strip()]
            elif k == 'V':
                nc = (self.saisir(self.t('vlan_carte_q')) or '').strip()
                cible = cibles.get(nc)
                vid = (self.saisir(self.t('vlan_q')) or '').strip() if cible else ''
                if cible and vid.isdigit():
                    self._editer(d, cible[0], int(vid))
            elif k in cibles:
                self._editer(d, *cibles[k])

    def _editer(self, d: dict, carte: str, vlan: int):
        nom = f'{carte}.{vlan}' if vlan else carte
        x = next((y for y in d['interfaces'] if y.get('carte') == carte and int(y.get('vlan') or 0) == vlan), None)
        m = self.saisir(self.t('mode_q', c=nom))
        if m is None:
            return
        m = m.strip().lower()[:1]
        if m == 's':
            if x:
                d['interfaces'].remove(x)
            return
        mode = {'d': 'dhcp', 'f': 'statique', 'a': 'aucune'}.get(m)
        if not mode:
            return
        adr = ''
        if mode == 'statique':
            adr = self.saisir(self.t('adresse_q'), (x or {}).get('adresse') or '')
            if adr is None:
                return
        if x is None:
            x = {'carte': carte, 'vlan': vlan}
            d['interfaces'].append(x)
        x.update(mode=mode, adresse=adr.strip())

    def ecran_nom(self):
        d = self._identite()
        self.e.page(self.t('nom'), [self.t('machine', v=d.get('hostname') or '—')])
        h = self.saisir(self.t('nom_q'), d.get('hostname') or '')
        if h is None:
            return
        dom = self.saisir(self.t('domaine_q'), d.get('domaine') or '')
        if dom is None:
            return
        d.update(hostname=h.strip(), domaine=dom.strip())
        self.appliquer(self.t('nom'), d)

    def ecran_heure(self):
        d = self._identite()
        self.e.page(self.t('heure'), [self.t('ntp_info', v=', '.join(d.get('ntp') or []) or '—'),
                                      self.t('fuseau_info', v=d.get('fuseau') or '—')])
        n = self.saisir(self.t('ntp_q'), ', '.join(d.get('ntp') or []))
        if n is None:
            return
        f = self.saisir(self.t('fuseau_q'), d.get('fuseau') or 'UTC')
        if f is None:
            return
        d.update(ntp=[x.strip() for x in n.replace(';', ',').split(',') if x.strip()], fuseau=f.strip())
        self.appliquer(self.t('heure'), d)

    def ecran_essai(self):
        s = self.s
        e = s.essai_etat()
        if not e:
            self.message(self.t('essai'), [self.t('essai_fini')])
            return
        if e.get('etat') != 'essai':        # au_redemarrage, illisible… : annulation seulement
            self.e.page(self.t('essai'), self._bandeaux() + [''] + ['  ' + r for r in e.get('resume') or []],
                        self.t('essai_annuler'))
            while True:
                k = self.touche(5)
                if k in ('a', 'A'):
                    r = s.essai_retour('annulé à la console', self.qui)
                    self.message(self.t('essai'), [self.t('essai_retour', n=r.get('reprise', '?'))])
                    return
                if k == 'ECHAP':
                    return
        gw = s.passerelle_active()
        ping = s.test_ping(gw, 1) if gw else None
        while True:
            e = s.essai_etat()
            if not e or e.get('etat') != 'essai':
                self.message(self.t('essai'), [self.t('essai_fini')])
                return
            urls = s.adresses_web()
            lignes = [self.t('essai_texte', u=', '.join(urls) or '—'), '',
                      '!' + self.t('essai_reste', s=e.get('reste_s', 0))]
            if ping is not None:
                lignes.append(self.t('essai_passerelle', g=gw, r=self.t('repond') if ping['ok'] else self.t('repond_pas')))
            lignes += [''] + ['  ' + r for r in e.get('resume') or []]
            self.e.page(self.t('essai'), lignes, self.t('essai_touches'))
            k = self.touche(1)
            if k in ('c', 'C'):
                s.essai_confirmer(s.CONSOLE, self.qui)
                self.message(self.t('essai'), [self.t('essai_confirme')])
                return
            if k in ('a', 'A'):
                r = s.essai_retour('annulé à la console', self.qui)
                self.message(self.t('essai'), [self.t('essai_retour', n=r.get('reprise', '?'))])
                return
            if k == 'ECHAP':
                return

    def ecran_test(self):
        s = self.s
        gw = s.passerelle_active()
        self.e.page(self.t('test'), [self.t('passerelle_info', v=gw or '—'),
                                     self.t('r_dns', v=', '.join(s.dns_actifs()) or '—')])
        c = self.saisir(self.t('ping_q'), gw)
        lignes = []
        if c:
            try:
                r = s.test_ping(c)
                lignes += [f'ping {c} : {self.t("ok") if r["ok"] else self.t("echec")}'] + \
                    ['  ' + l for l in r['sortie'].splitlines()]
            except s.SocleErreur as x:
                lignes.append(self.erreur(x))
        n = self.saisir(self.t('dns_test_q'), DNS_TEST)
        if n:
            try:
                r = s.test_dns(n)
                lignes.append(self.t('resolution', n=n, r=self.t('ok') if r['ok'] else self.t('echec'),
                                     a=', '.join(r['adresses'])))
            except s.SocleErreur as x:
                lignes.append(self.erreur(x))
        if lignes:
            self.message(self.t('test'), lignes)

    def ecran_web(self):
        urls = self.s.adresses_web()
        self.message(self.t('web_titre'), [self.t('machine', v=self.hote())] +
                     ([self.t('web', v=u) for u in urls] or [self.t('web_aucune')]))

    def ecran_acces(self):
        """Shell de root à la console et SSH, pour une durée."""
        s, h = self.s, self.hote()
        a = self.acces()
        if not a.get('mot_de_passe'):
            self.message(self.t('acces'), ['!' + self.t('acces_sans_mdp')])
            return
        if a.get('ouvert'):
            lignes = ['!' + self._acces_texte(a)] + ([self.t('acces_reseaux', v=', '.join(a['reseaux']))] if a.get('reseaux') else [])
            self.e.page(self.t('acces'), lignes + ['', self.t('acces_note')])
            if self.oui(self.saisir(self.t('acces_fermer_q'))):
                s._acces().fermer(self.qui, confirmation=s.CONSOLE)
                self.message(self.t('acces'), [self.t('acces_ferme')])
            return
        self.e.page(self.t('acces'), [self.t('acces_ferme'), '', self.t('acces_note')])
        quoi = (self.saisir(self.t('acces_quoi_q')) or '').strip().lower()[:1]
        if quoi not in ('c', 's'):
            return
        d = self.saisir(self.t('acces_duree_q'))
        duree = None if d is None else {'': '1h', '1': '1h', '8': '8h', 'p': 'permanent'}.get(d.strip().lower()[:1])
        if not duree:
            return
        res = self.saisir(self.t('acces_reseaux_q')) if quoi == 's' else ''
        if res is None or not self.oui(self.saisir(self.t('acces_ouvrir_q', h=h))):
            self.message(self.t('acces'), [self.t('annule')])
            return
        self.e.page(self.t('acces'), [self.t('en_cours')])
        a = s._acces().ouvrir(duree, quoi == 's', [x.strip() for x in res.split(',') if x.strip()], self.qui, s.CONSOLE)
        ips = [a['ssh_adresse']] if a.get('ssh_adresse') else [u.split('//')[-1].strip('/').split(':')[0] for u in s.adresses_web()]
        self.message(self.t('acces'), ['!' + self._acces_texte(a), self.t('acces_shell')] + ([self.t('acces_ssh', v=i) for i in ips] if a['ssh'] else []) +
                     ['', self.t('acces_note')])

    def ecran_root(self):
        self.e.page(self.t('root'), [self.t('root_texte')])
        m = self.saisir(self.t('root_q'), masque=True)
        if not m:
            return
        if m != self.saisir(self.t('root_encore_q'), masque=True):
            self.message(self.t('root'), ['!' + self.t('root_differents')])
            return
        self.s._acces().root_mot_de_passe(m, self.qui, self.s.CONSOLE)
        self.message(self.t('root'), [self.t('root_fait')])

    def ecran_reinit(self):
        """Mot de passe et nom de la machine redemandés ; sauvegarde, puis effacement au redémarrage."""
        s, h = self.s, self.hote()
        k = self.choisir(self.t('reinit'), [('1', self.t('reinit_reglages')), ('2', self.t('reinit_donnees')), ('Q', self.t('cfg_retour'))])
        choix = {'1': 'reglages', '2': 'donnees'}.get(k)
        if not choix:
            return
        lignes = [self.t('reinit_reglages' if choix == 'reglages' else 'reinit_donnees'), '', '!' + self.t('reinit_perdu')]
        lignes += (['!' + self.t('reinit_perdu_donnees')] if choix == 'donnees' else []) + ['', self.t('reinit_suite')]
        self.e.page(self.t('reinit'), lignes)
        m = self.saisir(self.t('reinit_mdp_q'), masque=True)
        if not m:
            return
        s.console_connexion(self.compte, m)
        if (self.saisir(self.t('nom_confirme_q', h=h)) or '').strip() != h:
            self.message(self.t('reinit'), [self.t('annule')])
            return
        a = s._acces()
        try:
            a.reinitialiser(choix, self.qui, s.CONSOLE)
        except a.ConfigIllisible as x:
            if self.compte != 'root':
                self.message(self.t('reinit'), ['!' + self.t('reinit_illisible_root')])
                return
            self.e.page(self.t('reinit'), ['!' + self.t('reinit_illisible'), '!' + self.t('reinit_perdu_donnees'), '', self._dit(str(x))])
            nom = (self.saisir(self.t('nom_confirme_q', h=h)) or '').strip()
            if nom != h:
                self.message(self.t('reinit'), [self.t('annule')])
                return
            a.reinitialiser(choix, self.qui, s.CONSOLE, sans_sauvegarde=nom)
        self.e.page(self.t('reinit'), [self.t('reinit_lance')])
        for _ in range(10):
            time.sleep(60)

    def ecran_config(self):
        """Réglages en service comparés à la version signée, puis reprise d'une configuration gardée sur la destination."""
        s = self.s
        e, n = s.config_ecart(), s.config_courante()['n']
        lignes = [self.t('cfg_egal', v=n)]
        if e:
            absent = self.t('cfg_absent')
            lignes = ['!' + self.t('cfg_ecart', n=e.get('nombre', len(e['ecarts'])), v=e['n'])]
            lignes += [f'  {x["reglage"]} : {absent if x["avant"] is None else x["avant"]} -> {absent if x["apres"] is None else x["apres"]}'
                       for x in e['ecarts'][:12]]
        self.message(self.t('config'), lignes)
        ent = ([('1', self.t('cfg_garder')), ('2', self.t('cfg_remettre', v=e['n']))] if e else []) + \
              [('3', self.t('cfg_dest')), ('R', self.t('cfg_retour'))]
        k = self.choisir(self.t('config'), ent)
        if k in ('1', '2'):
            r = s.config_garder(s.CONSOLE) if k == '1' else s.config_remettre(s.CONSOLE)
            s.console_audit(self.qui, 'réglages en service gardés' if k == '1' else 'version signée remise', {'version': r['n']})
            self.message(self.t('config'), [self.t('cfg_fait', n=r['n'], r=self._dit(r.get('resultat') or 'enregistrée'))])
        elif k == '3':
            self._config_distante()

    def _dit(self, x: str) -> str:
        if self.langue != 'en':
            return x
        import socle_messages
        return socle_messages.en(x)

    def _config_distante(self):
        s = self.s
        self.e.page(self.t('config'), [self.t('cfg_lecture')])
        l = s.distantes_lister()
        if not l['versions']:
            d = l['destination']
            self.message(self.t('config'), [self.t('cfg_vide', v=self._dit(d['detail'] or d['etat']))])
            return
        cles = '123456789ABCDEFGHIJK'
        k = self.choisir(self.t('config'), [(cles[i], self.t('cfg_version', d=c['date'], n=c['n'], m=c['motif'] or ''))
                                            for i, c in enumerate(l['versions'][:len(cles)])])
        if k is None:
            return
        c = l['versions'][cles.index(k)]
        self.e.page(self.t('config'), s.distantes_differences(c['id']).splitlines()[:16])
        if not self.oui(self.saisir(self.t('cfg_reprendre_q'))):
            self.message(self.t('config'), [self.t('annule')])
            return
        r = s.distantes_reprendre(c['id'], s.CONSOLE)
        s.console_audit(self.qui, 'configuration reprise de la destination', {'fichier': c['fichier'], 'version': r['n']})
        self.message(self.t('config'), [self.t('cfg_fait', n=r['n'], r=self._dit(r['resultat'])),
                                        self._dit(s.SANS_COMPARAISON if r.get('entiere') else s.RETIRES)])

    def ecran_reset(self):
        s = self.s
        h = self.hote()
        self.e.page(self.t('reset'), ['!' + self.t('reset_texte')])
        if (self.saisir(self.t('nom_confirme_q', h=h)) or '').strip() != h:
            self.message(self.t('reset'), [self.t('annule')])
            return
        self.e.page(self.t('reset'), [self.t('en_cours')])
        r = s.console_reset_admin(self.qui)
        self.message(self.t('reset'), r['sortie'].splitlines()[-12:] or [self.t('ok')])
        self.e.page(self.t('reset'), [])

    def ecran_service(self):
        """Mise à jour en attente : voie choisie et raisons montrées, puis confirmation."""
        s = self.s
        self.e.page(self.t('service'), [self.t('service_lecture')])

        def dit(x):
            if self.langue != 'en':
                return x
            import socle_messages
            return socle_messages.en(x)
        try:
            d = s.voie_decision()
            lignes = [self.t('service_ecartee', v=self.t('voie_' + x['voie']), r=dit(x['raison'])) for x in d['ecartees']]
            if not d['voie']:
                self.message(self.t('service'), ['!' + dit(d['raison'])] + lignes)
                return
            self.e.page(self.t('service'), [self.t('service_voie', v=self.t('voie_' + d['voie']), r=dit(d['raison']))] + lignes)
            if not self.oui(self.saisir(self.t('service_q', h=self.hote()))):
                self.message(self.t('service'), [self.t('annule')])
                return
            s.console_audit(self.qui, 'mise en service', {'voie': d['voie'], 'version': d['cible']['version']})
            r = s.maj_activer(None, s.CONSOLE)
        except s.SocleErreur as x:
            self.message(self.t('service'), ['!' + dit(str(x))])
            return
        self.message(self.t('service'), [self.t('service_lance', v=self.t('voie_' + r['voie']))])

    def ecran_arret(self):
        s = self.s
        e = s.essai_etat()
        lignes = ['!' + self.t('arret_essai_redemarrage' if e.get('etat') == 'au_redemarrage' else 'arret_essai')] \
            if e else []
        att = s.voie_etat()['attente'] if s.deux_images() else None
        if att:
            lignes.append(self.t('service_attente', n=att['nom'], d=att['de'], v=att['version']))
        self.e.page(self.t('arret'), lignes)
        k = (self.saisir(self.t('service_attente_q' if att else 'arret_q')) or '').strip().lower()[:1]
        if att and k == ('u' if self.langue == 'en' else 'm'):
            self.ecran_service()
            return
        action = ({'r': 'reboot', 's': 'poweroff'} if self.langue == 'en' else {'r': 'reboot', 'e': 'poweroff'}).get(k)
        if not action:
            return
        nom = self.t('redemarrer' if action == 'reboot' else 'eteindre')
        if not self.oui(self.saisir(self.t('arret_confirme_q', a=nom, h=self.hote()))):
            self.message(self.t('arret'), [self.t('annule')])
            return
        try:
            s.console_arret(action, self.qui)
        except s.SocleErreur as x:
            self.message(self.t('arret'), ['!' + self.t('arret_echec', v=str(x))])
            return
        self.e.page(self.t('arret'), [self.t('arret_lance', a=nom)])
        for _ in range(10):                  # au plus 10 min, puis retour au menu (arrêt qui n'a pas eu lieu)
            time.sleep(60)

    def ecran_shell(self):
        s = self.s
        if not self.acces().get('ouvert'):
            return
        s.console_audit(self.qui, 'shell demandé (compte root)')
        self.e.fin(texte=True)
        print(self.t('shell_texte'))
        os.execv('/bin/login', ['login', '-p', '--', 'root'])


def _agetty():
    try:                                 # l'écran graphique d'avant a pu laisser la console en mode image
        import fcntl
        fcntl.ioctl(0, 0x4B3A, 0)
    except OSError:
        pass
    os.execv(AGETTY[0], AGETTY + [os.environ.get('TERM') or 'linux'])


def _attendre_plymouth():
    """plymouth tient l'écran jusqu'à la fin du démarrage (« socle etapes » le ferme) ; s'il est mort ou absent, rien à attendre."""
    import subprocess
    try:
        if subprocess.run(['plymouth', '--ping'], capture_output=True, timeout=5).returncode == 0:
            subprocess.run(['plymouth', '--wait'], capture_output=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _ecran(s) -> Ecran:
    """Écran graphique ; sinon, ou s'il a planté au passage d'avant, écran texte."""
    marque = f'{s.RUN}/ecran-en-panne'
    if not os.path.exists(marque):
        try:
            import socle_ecran
            e = socle_ecran.ouvrir(s.app_conf())
            if e:
                return e
        except Exception as x:
            s.journal(f'console : écran graphique impossible ({type(x).__name__}) : écran texte', 'warning')
    return EcranCurses(s.texte_ecran)


def main(s) -> int:
    """« socle console » (getty@tty1). Sans intégration ou hors fonctionnement normal : agetty habituel."""
    e = s.etat_initramfs()
    if not s.actif() or e.get('secours') == '1' or e.get('installateur') == '1' or not s.console_integree():
        _agetty()
        return 0
    for sg in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP):
        signal.signal(sg, signal.SIG_IGN)
    os.environ.setdefault('TERM', 'linux')
    langue, ecran = s.console_langue(), None
    s.console_clavier(s.console_clavier(langue=langue), garder=False)
    try:
        import socle_ecran
        if not os.path.exists(f'{s.RUN}/ecran-en-panne'):
            socle_ecran.preparer(s.app_conf(), s.version_app(), len(s.accueil_appli(langue)))
    except Exception:
        pass                             # dit par _ecran, qui recommence
    _attendre_plymouth()
    try:
        socle_ecran.reprendre()
    except Exception:
        pass
    try:
        ecran = _ecran(s)
        if hasattr(ecran, 'attente'):
            ecran.attente(s.version_app(), len(s.accueil_appli(langue)))              # plymouth vient de rendre une console vide : pas d'écran noir
    except Exception as x:
        s.journal(f'console : écran impossible ({type(x).__name__}) : agetty', 'err')
    try:                                 # messages d'erreur jamais par-dessus l'écran (journal seulement)
        fd = os.open(os.devnull, os.O_WRONLY)
        os.dup2(fd, 2)
        os.close(fd)
    except OSError:
        pass
    if ecran is None:                    # terminal inutilisable par curses : invite habituelle plutôt que rien
        _agetty()
        return 0
    try:
        c = Console(s, ecran, langue)
        while True:
            c.qui = None
            c.accueil()
            if c.connexion():
                break
        try:
            try:
                c.question_coupure()
            except s.SocleErreur as x:
                c.message(c.t('coupure'), [c.erreur(x)])
            c.menu()
        except Deconnexion:
            s.console_audit(c.qui, 'déconnexion')
    except Exception as x:              # jamais de trace ni de shell : getty relance l'écran d'accueil, en texte si l'image est en cause
        s.journal(f'console : erreur {type(x).__name__} : {s._court(str(x))}', 'err')
        if not isinstance(ecran, EcranCurses):
            s.ecrire_atomique(f'{s.RUN}/ecran-en-panne', type(x).__name__)
            ecran.fin(texte=True)
        time.sleep(2)
    finally:
        ecran.fin()
    return 0


if __name__ == '__main__':
    sys.exit(2)
