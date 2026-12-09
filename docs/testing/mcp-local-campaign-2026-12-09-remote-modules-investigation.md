# Investigation des modules `sshExec` et `winRm` — lab MCP local

Date : 2026-12-09. Suite de la [phase 4](mcp-local-campaign-2026-12-09-phase4.md). Les beacons et modules chargés proviennent des archives implant `0.19.0` ; le TeamServer est compilé depuis le dépôt actuel.

## `sshExec` : incompatibilité de résultat confirmée

Le SSH Kali habituel sur le port 22 n'accepte que `publickey` ; `kali/kali` y échoue aussi avec un client SSH indépendant. Un second `sshd` temporaire a donc été démarré sur le port 2222, avec l'authentification par mot de passe, sans modifier la configuration du service sur le port 22. `sshpass` a exécuté `/usr/bin/id -un` avec succès sur ce port.

Avec ce même serveur et ces mêmes paramètres, le module Linux **livré en 0.19.0**, appelé directement dans un petit programme local, a exécuté la commande et renvoyé `STDOUT: kali` et `ExitCode: 0`, mais a laissé `C2Message.errorCode=-1`. Le module compilé depuis le code actuel a renvoyé la même sortie avec `errorCode=0`. Dans le parcours MCP, le job `sshExec --vault` a été marqué `failed` avec `SSH execution failed.` : le TeamServer actuel interprétait le `-1` de l'ancien module comme une erreur, masquant la sortie réussie. La référence Vault n'est donc pas la cause de cet échec.

Une correction ciblée dans `core/modules/SshExec/SshExec.cpp` accepte `-1` comme succès **seulement si la réponse porte une sortie**. Un `-1` sans sortie reste une erreur. Un test couvre les deux cas. Cette correction est compilée et testée localement ; le TeamServer isolé déjà lancé n'a pas été redémarré avec le nouveau module serveur, donc le rejeu MCP de bout en bout avec le correctif reste à faire lors de son déploiement. Le `sshd` temporaire et les entrées Vault de test ont été supprimés.

Ce rejeu a ensuite été effectué après un [redémarrage normal du TeamServer](mcp-local-campaign-2026-12-09-phase4-closure.md) : le job `sshExec --vault` a réussi et a renvoyé `kali` avec `ExitCode: 0`.

## `winRm` : deux causes isolées

La beacon Windows initiale (`zD5urjme…`, PID 8172) tourne avec un jeton **MEDIUM** : `whoami /groups` y indique `BUILTIN\Administrateurs` comme « groupe utilisé pour les refus uniquement ». Depuis ce contexte, `Invoke-Command` et `winrs` vers `localhost` ou `127.0.0.1` échouent avec `AccessDenied` / `0x80070005`, comme le job MCP `b75b5b7019e64e09b3c724c5635d1367` (`Failed to create WinRM shell.`). Le journal WinRM contient `CreateShell` en échec avec code 5 et un événement d'authentification 162. `Test-WSMan` sans authentification ne vérifiait que la disponibilité du service.

La VM n'a pas un service WinRM inutilisable : depuis l'hôte Linux, `pywinrm` avec `WINDOWS\root` et NTLM exécute `whoami` par shell CMD et PowerShell avec le code de sortie 0. Ce shell reçoit un jeton **HIGH** où le groupe Administrateurs est actif. Depuis ce shell élevé, `Invoke-Command` vers `localhost` et `127.0.0.1` réussit aussi. Le compte local est actif et membre des Administrateurs ; `LocalAccountTokenFilterPolicy=1` et `ForceGuest=0`. Pour **ce test en boucle locale**, le jeton moyen de la beacon explique le refus. Depuis la VM, cibler sa propre IP `192.168.56.101` échoue différemment (`0x8009030e`, avertissement `TrustedHosts`) ; ce n'est pas un substitut à `localhost` dans le client natif.

Une seconde beacon temporaire lancée avec un jeton **HIGH** (`YyQRJLNS…`, PID 5880) a permis de dépasser ce refus. Via MCP, `loadModule winRm` a réussi (job `875c682317ae4d75aa877a5a134985ce`), mais `winRm --vault` a été marqué `failed` avec `WinRM failed with an unknown error.` (job `0fcbd7375fc443a59c9fca02ffe5aee4`). Le code de la DLL Windows livrée en 0.19.0 n'est pas directement instrumenté dans ce test. Son ancien code source fixe `C2Message.errorCode` seulement en cas d'échec ; une exécution réussie conserve donc la valeur par défaut `-1` et renvoie la sortie, alors que le module serveur actuel traite `-1` comme erreur. Cette incompatibilité explique le second résultat, distinct du refus lié au jeton moyen.

Le module serveur `core/modules/WinRM/WinRM.cpp` accepte désormais `-1` comme succès uniquement si la réponse contient une sortie. Un `-1` sans sortie reste une erreur. Les tests de contrat couvrent les deux cas. Pour le rejeu, la nouvelle bibliothèque serveur a été chargée depuis un autre chemin par `ReloadModules` : le chargeur dynamique réutilisait l'ancien handle quand le chemin restait identique. Une troisième beacon **HIGH** (`ckiXBBtX…`, PID 8156) a chargé la même DLL Windows 0.19.0 (job `1bc47eab4aec45209a0476e42e5a67e0`). Son job `winRm --vault` `9402b8ab9b474f1cbb94a0bc256825f0` est maintenant **succeeded** et sa sortie est `windows\root` avec `[Code] 0`. Le correctif côté serveur et la résolution Vault sont ainsi validés de bout en bout pour ce cas. Le déploiement normal doit remplacer `libWinRM.so` et redémarrer le TeamServer ; il ne demande pas une nouvelle DLL Windows. Une prochaine livraison de la DLL devrait fixer explicitement `errorCode=0` sur succès.

Les deux beacons élevées lancées par tâche planifiée ont été arrêtées via `stop_session`, puis la tâche Windows temporaire et ses processus ont été supprimés. Les credentials Vault de test ont été supprimés. Une première beacon lancée comme enfant d'un shell WinRM s'était arrêtée à la fermeture de ce shell ; son job de chargement, resté en file, a été annulé avant livraison.

## Vérification

- Compilation C++ complète et `ctest` : 86/86 tests réussis, dont `testsSshExec` et `testsWinRM`.
- `validate_release_bundle` et validation Python du bundle : réussies.
- Rejeu MCP de `winRm --vault` sur beacon élevée : job réussi, `whoami.exe` renvoie `windows\root` et `[Code] 0`.
- Aucun secret de test ni serveur SSH temporaire n'est resté actif après l'investigation.
