<p align="center"><img src="docs/assets/logo-horizontal.png" alt="Gognito" width="420"></p>

# Gognito — clone de Cognito en Go


Clone d'Amazon Cognito codé en **Go**, pour le **développement local
uniquement**, dockerisable, avec une **IHM web Vue 3 intégrée au binaire
final** — moderne et épurée, mais complète et humainement compréhensible.

Ce n'est **pas** un service d'authentification de production : ne pas
exposer, ne pas utiliser en production (voir
[SPEC-10](docs/specs/SPEC-10-securite-limites-non-objectifs.md)).

## État du projet

**Phase 6 — Release 1.0 et packaging** (1.0.0) : binaires
multi-plateformes reproductibles (`bash scripts/release.sh` :
linux/amd64+arm64, darwin/amd64+arm64, windows/amd64, archives avec
README/LICENSE/CHANGELOG/seed, checksums SHA256, SBOM CycloneDX),
[CHANGELOG](CHANGELOG.md), [notes de release](docs/release-1.0.0.md),
workflow de publication prêt à copier dans `ci/release.yml`
(tag `v*` → artefacts, release GitHub, image GHCR multi-arch),
durcissement (en-têtes de sécurité, `-version`), [SECURITY.md](SECURITY.md)
et [CONTRIBUTING.md](CONTRIBUTING.md). La publication (copie du
workflow, tag `v1.0.0`) reste le geste de Nicolas.

**Phase 5 — Consolidation** (0.6.0) : fermeture des tâches restantes
des phases 0-4 — Vue Router et recherche globale Ctrl+K dans l'IHM,
filtre par groupe, lien fiche utilisateur → codes, tests IHM
automatisés (Vitest), pages hébergées en Vue 3, et **conformité
externe prouvée** contre le binaire réel : jose (JWKS), openid-client
(discovery + code/PKCE), SDK AWS Go v2 et **Amplify** (signUp, SRP,
MFA TOTP) dans [`tests/conformance/`](tests/conformance/README.md) —
qui a révélé et fait corriger les suffixes d'ID de pool non
alphanumériques incompatibles SRP/Amplify. Docker multi-arch et tests
conteneur ([guide](docs/guide-docker.md)) validés en CI le
2026-12-17 par le tag `v1.0.0` : workflows Release et Docker verts,
image publique `ghcr.io/nicolachoquet06250/gognito:1.0.0`,
[guide d'intégration locale](docs/guide-integration-locale.md).
Restent ouverts, honnêtement : relecture des libellés, e2e CI du
script de provisioning.

**Phase 4 — Extensions** (0.5.0) : Hosted UI locale (`/login`,
`/signup`, `/forgotPassword`) et OAuth2/OIDC par pool (discovery,
authorization code + PKCE, implicit, `client_credentials` avec scopes
resource server, userInfo, logout, consentement simulé), fédération
simulée (IdP OIDC intégré avec utilisateurs de test, liaison de
comptes, SAML simulé non signé), triggers `LambdaConfig` simulés par
webhooks locaux (pre/post, custom message, user migration, challenge
personnalisé `CUSTOM_CHALLENGE`), identity pools simulés (`GetId`,
`GetOpenIdToken`, credentials temporaires factices, rôles par
groupe/claim), passwordless `USER_AUTH` (`EMAIL_OTP`/`SMS_OTP`) et
**WebAuthn réel** (attestation/assertion vérifiées, stdlib). Écran IHM
« Extensions ». Guide : [docs/guide-extensions.md](docs/guide-extensions.md).

**Phase 3 — Fidélité étendue** (0.4.0) : attributs et alias
(`UpdateUserAttributes`, vérification email/téléphone par code local,
`custom:*` avec schéma, alias email/téléphone, prévention
d'énumération), SMS MFA simulé avec choix du facteur
(`SELECT_MFA_TYPE`), rotation du refresh token et
`GetTokensFromRefreshToken`, appareils de confiance (remembered =
MFA contourné, challenge `DEVICE_SRP_AUTH`), import d'utilisateurs
CSV (S3 simulé localement), tags, domaines/resource servers/identity
providers simulés, limite de débit configurable
(`COGNITO_LOCAL_RATE_LIMIT`, `TooManyRequestsException`), fuzz du
protocole et écran IHM « Fonctions avancées ». Guide :
[docs/guide-fidelite-etendue.md](docs/guide-fidelite-etendue.md).

**Phase 2 — Administration complète** (0.3.0) : en plus du MVP drop-in
de la phase 1 (les 14 opérations du MVP, JWT RS256/JWKS,
TOTP réel, seed YAML idempotent, codes locaux), les opérations
d'administration au format AWS JSON 1.1 — pools, clients, groupes et
utilisateurs en CRUD (`CreateUserPool`, `AdminCreateUser`, `ListUsers`
avec filtres et pagination…), `AdminInitiateAuth` et challenge
`NEW_PASSWORD_REQUIRED`, **SRP** (`USER_SRP_AUTH` /
`PASSWORD_VERIFIER`, compatible SDK AWS/Amplify), et une IHM complète
(CRUD, export seed YAML, aide). Les appels admin SigV4 sont acceptés
sans vérification de signature (local uniquement, ADR-0009).
Provisioning d'exemple : `bash examples/provisioning.sh` (AWS CLI
`--endpoint-url` si installée, sinon curl). Guide :
[docs/guide-administration.md](docs/guide-administration.md).

## Installation

**Binaire de release** (le plus simple) : téléchargez l'archive de
votre plateforme depuis la release GitHub, vérifiez
`sha256sum -c checksums.txt`, décompressez, lancez `./gognito`
(`gognito.exe` sous Windows). Aucune dépendance.

**Docker** : `docker run --rm -p 9229:9229 ghcr.io/nicolachoquet06250/gognito:1.0.0`
(image publiée à la release ; en attendant, compose ci-dessous).

**Depuis les sources** : Go 1.26+ et Node 24, puis
`bash scripts/build.sh` (front Vue 3 + binaire dans `bin/`).

## Démarrage rapide

Avec Docker Compose (build local + Mailpit) :

```bash
docker compose -f compose.exemple.yml up --build
# API Cognito : http://localhost:9229
# IHM         : http://localhost:9229/ui/
# Mailpit     : http://localhost:8025
```

Sans Docker :

```bash
bash scripts/build.sh
COGNITO_LOCAL_SEED=cognito-seed.exemple.yaml ./bin/gognito
```

Comptes du seed d'exemple (mots de passe de test, jamais de vrais
identifiants) : `nicolas@exemple.fr` / `Owner!2026` (groupe
`super-admin`, TOTP pré-enrôlé, secret
`JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP`), `marie@exemple.fr` / `Maker!2026`,
`support@exemple.fr`, `finance@exemple.fr`.

## Brancher votre application

Changez uniquement l'endpoint ; le code Cognito reste le même :

```env
COGNITO_ENDPOINT=http://localhost:9229
COGNITO_USER_POOL_ID=eu-west-3_Exemple
COGNITO_CLIENT_ID=gognito-exemple-web
COGNITO_CLIENT_SECRET=secret-local-exemple
# Émetteur/JWKS local : http://localhost:9229/eu-west-3_Exemple/.well-known/jwks.json
```

## MCP et WebMCP (agents IA)

Toutes les fonctionnalités de la console sont accessibles à un agent
IA par deux terminaux partageant le même catalogue de 48 outils typés
(+ `operation_cognito` générique) : **serveur MCP** intégré
(`POST http://localhost:9229/mcp` en Streamable HTTP, ou `gognito -mcp`
en stdio pour les clients desktop) et **outils WebMCP** enregistrés
par l'IHM dans le navigateur (`document.modelContext`, si le
navigateur le supporte). Annotations honnêtes lecture seule vs
conséquent/destructif. Guide complet :
[docs/guide-mcp-webmcp.md](docs/guide-mcp-webmcp.md).

## Configuration (`COGNITO_LOCAL_*`)

| Variable | Défaut | Rôle |
|---|---|---|
| `PORT` / `HOST` | `9229` / `127.0.0.1` | écoute (Docker : `0.0.0.0`) |
| `DB` | `gognito.db` | fichier SQLite, ou `:memory:` éphémère |
| `SEED` | — | fichier seed YAML appliqué au démarrage |
| `CODE_DELIVERY` | `log` | livraison des codes locaux : `log` ou `log,smtp` (voir ci-dessous) |
| `SMTP_ADDR` / `SMTP_FROM` | `localhost:1025` | livraison SMTP locale |
| `ENDPOINT` | `http://<host>:<port>` | base publique pour `iss` et JWKS |
| `UI` | `on` | `off` désactive IHM et API interne |
| `UI_TOKEN` | — | jeton optionnel pour `/_ui/api/*` et `/mcp` |
| `MCP` | `on` | `off` désactive l'endpoint MCP HTTP (`POST /mcp`) |
| `DEV_CODES` | `off` | `GET /_dev/codes` pour les tests automatisés |
| `DEV_RESET` | `off` | `POST /_dev/reset` (vide + réapplique le seed) |
| `CORS_ORIGIN` | `*` | comme le vrai `cognito-idp` |
| `LOG_LEVEL` | `info` | logs JSON sur stdout, sans secret ni jeton |
| `KEY` | fichier `<db>.key` (0600) | clé AES-256 base64/hex des secrets au repos |
| `RATE_LIMIT` | `600` | requêtes/minute par opération et IP, `0` désactive (charge locale) |
| `FAST_HASH` | `off` | Argon2id réduit (1 passe, 8 Mo) : pour une suite de tests qui crée beaucoup de comptes, jamais ailleurs |

### Livraison des codes locaux (`COGNITO_LOCAL_CODE_DELIVERY`)

Là où le vrai Cognito envoie un email ou un SMS, Gognito doit te
montrer les codes (confirmation d'inscription, reset de mot de passe,
invitation, vérification d'attribut, OTP) quelque part en local.
`COGNITO_LOCAL_CODE_DELIVERY` choisit comment :

| Valeur | Effet |
|---|---|
| `log` (défaut) | Code dans les logs du processus/conteneur **et** dans l'écran « Codes locaux » de l'IHM. Aucun email envoyé. |
| `log,smtp` | Idem, **plus** un email envoyé par SMTP — pensé pour [Mailpit](https://mailpit.axllent.org/) en local, pour tester le parcours email complet comme en production. `log,mailpit` est accepté comme synonyme. |

Avec `log,smtp`, le serveur SMTP se règle par
`COGNITO_LOCAL_SMTP_ADDR` (défaut `localhost:1025`, le port SMTP de
Mailpit) et l'expéditeur par `COGNITO_LOCAL_SMTP_FROM` (défaut
`gognito@localhost`). Le `compose.exemple.yml` active ce mode et
démarre Mailpit (interface web sur http://localhost:8025). Si l'envoi
SMTP échoue, un avertissement est loggé et le code reste disponible
dans les logs et l'IHM : la livraison email ne bloque jamais le
parcours.

Image Docker lancée seule, sans variable : tu es en `log`, tes codes
sont dans `docker logs` et dans la console. Pour les tests automatisés,
`COGNITO_LOCAL_DEV_CODES=on` expose en plus `GET /_dev/codes`
(désactivé par défaut). Décision d'origine :
[ADR-0007](docs/adr/ADR-0007-codes-locaux-mailpit-logs.md).

## Limites assumées

- **Local uniquement** : pas d'exposition Internet, comptes de test.
- Signature SigV4 des appels admin acceptée mais **non vérifiée**
  (ADR-0009).
- Les JWT déjà émis restent valides jusqu'à expiration, même après
  `GlobalSignOut` — comme le vrai Cognito. Seuls les refresh tokens
  sont révoqués.
- Fédération simulée localement (IdP OIDC intégré, SAML non signé),
  credentials Identity Pools factices : rien ne parle à AWS.
- Import CSV : pas de S3 réel — CSV fourni via l'extension locale
  `CsvContent`, l'IHM, ou déposé en `PUT` sur l'URL pré-signée simulée
  `/_local/import-upload/{jobId}` ; traitement synchrone local.
- SMS simulé : aucun envoi réel, codes dans les logs/IHM/Mailpit.
- Le secret d'un client d'application est chiffré au repos (pas haché) :
  la vérification du `SecretHash` exige le clair côté serveur, comme
  chez AWS (ADR-0012).

## Documentation et planification

- [`docs/`](docs/README.md) — 14 specs fonctionnelles (SPEC-00 à
  SPEC-13) et 13 ADR avec diagrammes Mermaid.
- [`planification/`](planification/README.md) — phases 0 à 6 (release 1.0), 27 lots,
  87 fonctionnalités, 324 tâches ; [kanban](planification/KANBAN.md).
- [`web/`](web/README.md) — IHM Vue 3 + TypeScript + Vite, embarquée
  dans le binaire via `go:embed`.

## Commandes

```bash
bash scripts/build.sh   # front Vue 3 + binaire Go -> bin/gognito
bash scripts/dev.sh     # Go + Vite en rechargement à chaud
bash scripts/test.sh    # go vet + tests Go, typecheck + tests IHM, liens docs
bash scripts/docker.sh  # image Docker multi-étapes (scratch), --multiarch buildx
bash scripts/test-docker.sh  # tests conteneur + budget taille (40 Mio)
bash scripts/release.sh # artefacts multi-plateformes + checksums + SBOM -> dist/
python3 scripts/kanban.py demarrer|terminer|rouvrir <ID de tâche>
```

Conventions : [AGENTS.md](AGENTS.md) — une branche et une PR par phase,
merge réservé à Nicolas, kanban à jour à chaque tâche. Licence MIT.
