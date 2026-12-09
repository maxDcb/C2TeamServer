# Investigation des chargements de modules sur une route SMB

Date : 2026-12-09. L'observation externe sur SQL07 était que `loadModule AssemblyExec.dll` et `loadModule Whoami.dll` restaient `queued`, tandis que `sleep 0` obtenait une réponse. La route SQL07 et ses journaux ne sont pas présents sur le TeamServer local ; cette investigation utilise une autre VM Windows du lab.

## Contrat et limites du code

- `loadModule` lit la DLL entière et la place dans `C2Message.data` (`core/modules/ModuleCmd/CommonCommand.hpp`). La route SMB transmet ensuite une enveloppe complète via `ListenerSmb` et `BeaconSmb` ; elle ne découpe pas le module en blocs.
- La bibliothèque de pipe Windows du dépôt `C2Implant` (`libs/libPipeHandler/src/PipeHandler.cpp`) refuse les messages de plus de 64 Mio et donne 30 secondes à chaque E/S. Les buffers déclarés du pipe font 512 octets, mais ne constituent pas une limite de taille du message ; le code lit la longueur annoncée puis alloue le message complet.
- Les DLL x64 de la livraison locale mesurent 125 440 octets (`Whoami.dll`), 165 376 octets (`AssemblyExec.dll`) et 4 667 392 octets (`SshExec.dll`). Leur taille seule ne démontre donc pas un dépassement de la limite de 64 Mio.
- Les tests automatiques SMB existants vérifient l'enregistrement, une petite tâche et un petit résultat, mais pas un chargement de module ou un gros message (`core/beacon/tests/testBeaconSmb.cpp`).

## Reproduction contrôlée

Le TeamServer local exposait un beacon Windows TCP 0.19.0 réactif. La commande `listener start smb codexsmbprobe1209` a créé le listener enfant `NRFREBXj057YZrmoVkCEzMaNXAemWqMF`. Le binaire `BeaconSmb.exe` x64 de la même livraison a été copié sur la VM Windows ; son SHA-256 a été vérifié après copie. La route SQL07 n'a pas été modifiée.

Le premier lancement WinRM ne persistait pas après la fermeture de la session. Une tâche planifiée sous `SYSTEM` a laissé le processus vivant et le pipe visible, mais aucun enfant ne s'est enregistré, avec `localhost` puis avec `.` comme hôte du pipe. La même tâche lancée sous le compte local `root` avec jeton élevé a enregistré immédiatement le beacon SMB `DW5uIGra88noYDIcIEPxzeg3nQu6vcRU`. Cette différence de contexte est observée ; elle ne prouve pas encore que l'ACL du pipe est la cause. Il faut relever les erreurs Win32 de connexion et d'E/S pour trancher.

| Action sur le beacon SMB temporaire | Job | Résultat |
| --- | --- | --- |
| `sleep 0` | `c778ff429ef0435091fa1fc6cc4dd138` | `succeeded`, sortie `0ms`. |
| `loadModule Whoami.dll`, 125 440 octets | `9bbcaa66a57d42ad82d0b1a51d950047` | `succeeded`, sortie `Success`, environ 3 s. |
| `whoami` | `8f6be66cc3034a77860e647a3a5e2d68` | `succeeded`, identité et groupes retournés, environ 2 s. |
| `loadModule AssemblyExec.dll`, 165 376 octets | `ece857e3400b4804bd57e87f5daf5b25` | `succeeded`, sortie `Success`, environ 3,3 s. Aucun outil n'a été exécuté. |
| `loadModule SshExec.dll`, 4 667 392 octets | `db4923afd126481bbd817e233643ef2b` | `succeeded`, sortie `Success`, environ 9 s. Aucun outil n'a été exécuté. |

Une commande `end` soumise ensuite sous le job `ab0f8b515be248c0ab93a0727f4db4f5` est restée `queued`. Le processus enfant a disparu ; `get_job` a indiqué `suspected_lost` et `cancel_job` a été refusé avec « Task is no longer in the TeamServer queue; delivery or execution may have started ». La livraison du `end` est donc plausible mais non confirmée par un reçu du beacon. Ce constat est distinct de la réussite des chargements ; il ne démontre pas que le gros module a causé la perte de la réponse finale.

## Conclusion et suite ciblée

Sur ce couple de binaires et cette VM, le chargement SMB fonctionne pour les deux DLL citées et pour un module de 4,67 Mio. Une limite de taille fixe sous 4,67 Mio ne peut pas expliquer à elle seule le cas SQL07. Les causes encore ouvertes sont notamment l'accès au pipe selon le compte et l'hôte, un délai ou échec d'E/S sur cette route particulière, une différence de build ou d'architecture de la beacon SQL07, et une tâche livrée dont le résultat n'est jamais remonté. `queued` ne distingue pas ces étapes.

Avant de découper les modules en blocs, reproduire sur SQL07 avec : identité, architecture, révision du binaire beacon et du module ; taille exacte du message ; horodatages par saut TeamServer → parent → pipe → enfant puis retour ; codes `GetLastError` et octets transférés dans `PipeHandler`. Comparer le même binaire SMB lancé sous `SYSTEM` et sous un compte utilisateur, localement puis depuis l'hôte du parent. Tester séparément un transfert de fichier inoffensif de taille croissante et un chargement de module pour distinguer transport et chargeur mémoire. Ajouter ensuite un test automatique Windows de gros message SMB et d'échec à chaque étape. Un transfert par blocs avec SHA-256 se justifierait si un seuil ou une interruption de transfert est mesuré.

Le beacon enfant, son listener SMB, la tâche planifiée, le fichier temporaire et le serveur HTTP de copie ont été retirés. Les deux sessions TCP préexistantes restent réactives. Le job `end` reste dans l'historique durable avec son état incertain.
