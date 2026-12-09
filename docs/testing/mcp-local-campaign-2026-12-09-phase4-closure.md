# Campagne MCP locale — clôture des parcours SSH, WinRM et Vault

Date : 2026-12-09. Le TeamServer isolé du lab a été arrêté, puis son binaire et les bibliothèques `libSshExec.so` et `libWinRM.so` ont été remplacés par les fichiers du bundle de développement validé. Il a été relancé normalement depuis son répertoire runtime, sans chargement manuel d'une bibliothèque depuis un autre chemin. Les listeners TCP 45501 et 45502 ont été recréés. Les beacons Windows 0.19.0 et Kali 0.19.0 se sont reconnectées.

`get_service_info` a confirmé le MCP `0.1.0+e6780a97f67c` et le TeamServer construit depuis le commit `4421361b6ad9bf05d68b360106cda67e66af39a0` avec `source_dirty=true` pour les modifications locales de cette étape. La négociation MCP annonce la même version. Le catalogue contient 30 outils, dont `get_service_info` et `delete_credential`.

| Parcours MCP | Beacon | Résultat durable |
| --- | --- | --- |
| `sshExec --vault` vers un `sshd` temporaire sur Kali, port 2222 | `KAOCBcRAaqNLwIH1eUMwADGFrY7aaYC1`, `responsive` | Job `395217599dc540e69c5019f7d7d2eb09` : `succeeded`, `STDOUT: kali`, `ExitCode: 0`. Le chargement préalable a répondu `Module already loaded`, puis la commande a réussi. Une connexion SSH indépendante avec le même compte et le même port avait réussi. |
| `winRm --vault` vers `http://127.0.0.1:5985/wsman` | `boHsg4roC4rDTubisJITEXAIdrTYha4N`, Windows `HIGH`, `responsive` | Job `f95744155601492b9643acda512cf4df` : `succeeded`, `windows\root`, `[Code] 0`. Le job de chargement `b87e7e7b194c42e28594fba4b6d8a10f` a réussi. |
| Suppression des deux credentials de test | Vault | `delete_credential` a renvoyé `ok=true` pour chaque ID complet ; `get_credential_metadata` a ensuite renvoyé `Credential not found.` |

Les reçus structurés sans valeurs secrètes sont conservés dans `build-codex-scratch/mcp-campaign-2026-12-09/phase4-final-replay-results.json` (dossier ignoré par Git). Le `sshd` temporaire a été arrêté et son port 2222 est fermé. La beacon Windows de test a atteint `SESSION_STATE_STOPPED` après `stop_session`, puis sa tâche planifiée temporaire a été supprimée. Les listeners et les beacons de lab préexistantes restent disponibles.

Validation de cette étape : compilation C++ complète, `ctest` 86/86, suite Python 418/418, `validate_release_bundle` et validation Python du bundle. Les tests ciblés ajoutés pour les nouveaux outils ont aussi été rejoués après l'ajout du cas d'erreur Vault.

Les points à traiter lors de la suite de campagne sont la prise en main autonome par un nouvel agent Codex, la route réellement résolue dans les reçus durables et les scénarios d'annulation après livraison d'un job. La beacon Windows doit avoir un jeton élevé pour le test WinRM local observé ici.
