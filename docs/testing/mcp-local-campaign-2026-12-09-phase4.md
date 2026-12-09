# Campagne MCP locale — phase 4 : SOCKS, Vault et modules

Date : 2026-12-09. Tests sur le TeamServer isolé de `build-codex-scratch/mcp-campaign-2026-12-09/runtime` et les beacons Windows 11 / Kali du lot `0.19.0`. Les corrections de phase 3 étaient déjà poussées avant ces essais. Les commandes ont été soumises via le MCP local et leurs jobs et sorties durables ont été relus. Les fichiers de preuve se trouvent dans le dossier de campagne ignoré par Git.

## Résultats

| Parcours | Observation |
| --- | --- |
| Découverte | Le MCP local expose 28 outils. Les aides `sleep`, `sshExec`, `netstat`, `run` et `winRm` sont non vides et donnent syntaxe et exemples. |
| SOCKS sur Kali | `sleep 0`, `control_socks start`, `bind`, requête HTTP à travers `socks5h://127.0.0.1:1080`, `unbind`, `stop`, puis `sleep 1` : tous les jobs de contrôle ont réussi. La requête a reçu HTTP 200 et le marqueur attendu en 0,236 s. Le serveur HTTP de test a été arrêté. |
| Vault | Un fichier JSON privé en mode `0600` a été importé ; `list_credentials` et `get_credential_metadata` ont retrouvé l'ID et les champs secrets, sans valeurs ; `rotate_credential_from_file` a réussi. Le même import avec un fichier en mode `0644` a été refusé. Les entrées de test ont été supprimées à la fin via l'API gRPC existante. |
| Modules | `netstat` s'est chargé et a répondu sur Kali (412 caractères) et Windows (982 caractères). `run /usr/bin/id -un` s'est chargé sur Kali et a renvoyé `kali`. Les deux sessions étaient encore `responsive` à la fin, avec une preuve de vie de moins d'une seconde. |

## Frictions et limites

1. **`sshExec --vault` n'a pas produit de succès de bout en bout.** Le premier essai vers le SSH de Kali a renvoyé `SSH authentication failed.` Une connexion SSH indépendante avec `kali/kali` a également été refusée : ce serveur n'autorise que `publickey`. Un second essai vers un serveur SSH temporaire du lab acceptant le mot de passe a renvoyé `SSH execution failed.` sans diagnostic plus précis. Le module avait été chargé et la commande référencée par ID avait été acceptée ; la cause du second échec reste à établir. Il faut reproduire avec un serveur SSH standard à mot de passe et comparer les traces du protocole et le code d'erreur du module avant d'attribuer le problème au Vault.
2. **`winRm --vault` n'a pas créé de shell distant.** Le module Windows s'est chargé, puis le job a renvoyé `Failed to create WinRM shell.` sur `http://127.0.0.1:5985/wsman`. L'authentification WinRM indépendante n'a pas été validée dans ce lab ; ce résultat ne démontre pas une erreur de résolution Vault. Tester d'abord l'endpoint et le compte avec un client WinRM indépendant, puis comparer la commande explicite à `--vault`.
3. **La suppression de credential n'est pas exposée au MCP.** Le catalogue permet l'ajout, la liste, la lecture de métadonnées et la rotation, mais pas `delete_credential`, bien que l'API TeamServer et le client gRPC le prennent en charge. La suppression des entrées temporaires a donc exigé un client gRPC direct. Ajouter un outil MCP typé de suppression avec ID complet et tests de validation faciliterait le cycle de vie du Vault.

Le parcours SOCKS et les modules simples sont validés sur les deux plateformes concernées. L'usage opérationnel d'une référence Vault dans un module distant reste **non validé** ; les échecs ci-dessus doivent être reproduits et isolés avant de conclure à un défaut du MCP ou du TeamServer. Aucun réglage de la VM Kali n'a été changé pour ces tests.

L'[investigation ultérieure](mcp-local-campaign-2026-12-09-remote-modules-investigation.md) a isolé l'incompatibilité du résultat `sshExec` livré en 0.19.0 et deux causes pour `winRm` : le jeton moyen de la beacon initiale, puis l'interprétation de la réponse de la DLL 0.19.0. Après correction côté serveur, `winRm --vault` a réussi sur une beacon élevée et renvoyé `whoami.exe` avec `[Code] 0`.

Le [rejeu final après redémarrage normal](mcp-local-campaign-2026-12-09-phase4-closure.md) a validé `sshExec --vault` et `winRm --vault`, ainsi que la suppression des credentials temporaires par le nouveau `delete_credential` MCP.
