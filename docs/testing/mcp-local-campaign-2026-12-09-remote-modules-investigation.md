# Investigation des modules `sshExec` et `winRm` — lab MCP local

Date : 2026-12-09. Suite de la [phase 4](mcp-local-campaign-2026-12-09-phase4.md). Les beacons et modules chargés proviennent des archives implant `0.19.0` ; le TeamServer est compilé depuis le dépôt actuel.

## `sshExec` : incompatibilité de résultat confirmée

Le SSH Kali habituel sur le port 22 n'accepte que `publickey` ; `kali/kali` y échoue aussi avec un client SSH indépendant. Un second `sshd` temporaire a donc été démarré sur le port 2222, avec l'authentification par mot de passe, sans modifier la configuration du service sur le port 22. `sshpass` a exécuté `/usr/bin/id -un` avec succès sur ce port.

Avec ce même serveur et ces mêmes paramètres, le module Linux **livré en 0.19.0**, appelé directement dans un petit programme local, a exécuté la commande et renvoyé `STDOUT: kali` et `ExitCode: 0`, mais a laissé `C2Message.errorCode=-1`. Le module compilé depuis le code actuel a renvoyé la même sortie avec `errorCode=0`. Dans le parcours MCP, le job `sshExec --vault` a été marqué `failed` avec `SSH execution failed.` : le TeamServer actuel interprétait le `-1` de l'ancien module comme une erreur, masquant la sortie réussie. La référence Vault n'est donc pas la cause de cet échec.

Une correction ciblée dans `core/modules/SshExec/SshExec.cpp` accepte `-1` comme succès **seulement si la réponse porte une sortie**. Un `-1` sans sortie reste une erreur. Un test couvre les deux cas. Cette correction est compilée et testée localement ; le TeamServer isolé déjà lancé n'a pas été redémarré avec le nouveau module serveur, donc le rejeu MCP de bout en bout avec le correctif reste à faire lors de son déploiement. Le `sshd` temporaire et les entrées Vault de test ont été supprimés.

## `winRm` : refus d'accès indépendant du MCP

Sur la VM Windows, `Test-WSMan localhost` répond, mais `Invoke-Command` avec `WINDOWS\root` et `-Authentication Negotiate` renvoie « Accès refusé », aussi bien avec `-ComputerName localhost` qu'avec le même endpoint que le module, `-ConnectionUri http://127.0.0.1:5985/wsman`. Les commandes `winrm get winrm/config/service/auth` et `winrm enumerate winrm/config/listener`, lancées sous cette session `root` à intégrité moyenne, renvoient également `0x80070005`. Le module `winRm --vault` avait chargé puis renvoyé `Failed to create WinRM shell.` lors de la même tentative locale.

Le registre indique `LocalAccountTokenFilterPolicy=1` : son absence ne peut donc pas expliquer le refus. Les observations situent le blocage dans l'autorisation ou la configuration WinRM de cette VM, sans identifier encore la permission précise. Avant de modifier le module ou le Vault, il faut obtenir un `Invoke-Command` indépendant réussi avec le compte et l'endpoint de test, puis rejouer `winRm --vault`. Le module actuel ne transporte qu'un code d'erreur générique pour l'échec de création du shell ; exposer une catégorie dédiée à l'accès refusé améliorerait le diagnostic, mais demanderait aussi un nouveau module Windows livré aux opérateurs.

## Vérification

- Compilation C++ complète et `ctest` : 86/86 tests réussis, dont le nouveau test `testsSshExec`.
- `validate_release_bundle` et validation Python du bundle : réussies.
- Aucun secret de test ni serveur SSH temporaire n'est resté actif après l'investigation.
