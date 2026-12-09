# Campagne MCP locale — phase 1 : préflight

Date : 2026-12-09. Cette phase vérifie la provenance des composants, la topologie du lab et la découverte MCP. Aucun beacon ni listener de test n'a encore été lancé.

## Versions et provenance

| Composant | Référence vérifiée |
| --- | --- |
| Dépôt TeamServer et MCP | Branche `codex/mcp-readonly-lot1`, commit `b8db348500b65966b754d0514e9e7ad969ae2c80` ; sous-module `core` à `fcfd06058e3a560ef3e8bf2fa7e731e3f8894ca5`. |
| Binaire TeamServer du staging | SHA-256 `0edd2f60a866ff7d4fb543db487e45e8ed38a132fa647829dc9dc71dc60df20d`. Le projet CMake affiche encore `VERSION 0.0.0`. |
| Implants | Archives Windows x64 et Linux du tag `0.19.0`, dont les empreintes correspondent à `packaging/release_inputs.json`. Commits épinglés : Windows `9b506e41a2b35dba0c4efb4f52af9f1ca58bcced`, Linux `6e92c4ee831ae97b400ff45ce996978baac2ad1b`. |
| Client MCP Python | `mcp 2.3.0`, `grpcio 1.84.1`, protocole négocié `2025-11-25`. Le serveur MCP renvoie un champ `serverInfo.version` vide. |
| VM Windows | Windows 11, build `10.0.26200.9974`, interface privée `192.168.56.101`. GuestControl fonctionne ; WinRM répond sur le port 5985. L'authentification WinRM n'a pas encore été testée. |
| VM Kali | Linux `6.16.8+kali-amd64`, interface privée `192.168.56.102`. GuestControl fonctionne ; l'authentification SSH directe n'est pas encore confirmée. |

Les binaires du lab sont dans `build-codex-scratch/mcp-campaign-2026-12-09/runtime`. Leur import depuis les archives épinglées a réussi et `packaging/validate_release.py --require-implants` a validé le staging avant le premier démarrage définitif. Le TeamServer a chargé 46 modules serveur et écoute sur `0.0.0.0:50051`.

## Topologie retenue

- Les clients MCP de l'hôte joignent le TeamServer à `127.0.0.1:50051` avec TLS et l'utilisateur de lab `admin`.
- Les deux VM joignent le port 50051 via la passerelle NAT VirtualBox `10.0.2.2`. La configuration isolée annonce cette adresse aux beacons.
- Kali peut joindre `192.168.56.1` par ICMP mais sa connexion TCP vers `192.168.56.1:50051` expire. La cause exacte du filtrage de ce chemin privé reste à établir ; il n'est pas utilisé pour la campagne.
- Les secrets MCP du lab sont dans `build-codex-scratch/mcp-campaign-2026-12-09/mcp.env` (mode `0600`, ignoré par Git). L'entrée globale Codex `exploration` pointe vers ce fichier et vers le `c2mcp` du checkout.

## Découverte et appels de lecture

| Vérification | Résultat |
| --- | --- |
| Client MCP indépendant : `tools/list` | 27 outils, correspondant aux 27 enregistrements `@server.tool` du checkout. |
| Client MCP indépendant : `list_listeners`, `list_sessions` | Appels authentifiés, listes vides, sans erreur. |
| Client MCP indépendant : `get_command_help(whoami)` | Aide non vide avec syntaxe, plateforme et exemple. |
| Client MCP indépendant : `list_commands` | 53 commandes cataloguées. |
| Codex local, nouvelle session éphémère : `exploration.list_listeners` | Appel MCP réel terminé sans erreur, 0 listener. |
| Codex local, nouvelle session éphémère : `exploration.get_command_help(whoami)` et `exploration.list_sessions` | Deux appels terminés sans erreur ; aide non vide, 0 session. |
| `rdm.dll` | Présent dans `BundledTools/Any/any` et validé par le bundle. Le lancement direct du staging ne le copie pas dans `data/Tools/Any/any` ; l'installateur le fait. La copie a été reproduite dans ce lab et le catalogue MCP voit maintenant 1 tool `rdm.dll`. |

Les traces JSONL des deux sessions Codex sont conservées dans `build-codex-scratch/mcp-campaign-2026-12-09/`. Le premier essai avec le modèle Codex par défaut a échoué avant tout appel MCP avec « Selected model is at capacity » ; les deux essais suivants avec `gpt-6.1-terra` ont réussi.

## Points à suivre

1. Renseigner une version MCP exploitable dans `serverInfo.version` et une version TeamServer précise : les valeurs actuelles ne permettent pas d'identifier le binaire chargé depuis un client.
2. Garder la distinction entre staging et installation : `rdm.dll` est bien livré, mais son usage nécessite la copie faite par l'installateur ou une installation manuelle équivalente.
3. La conversation Codex déjà ouverte ne recharge pas automatiquement son catalogue MCP après l'ajout du connecteur. Une nouvelle session Codex voit et appelle correctement le serveur.
4. Les beacons et modules sont issus des mêmes archives 0.19.0, mais leur exécution et leur compatibilité effective restent à tester en phase 2.

Prochaine phase : créer un listener de lab, lancer un beacon Linux et un beacon Windows, puis comparer pour chaque route les résultats MCP, les jobs durables, la sortie et les journaux d'audit. Les commandes de départ seront bénignes (`whoami`, aide et inventaire).
