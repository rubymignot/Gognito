# SPEC-07 — Administration et provisioning

- **Statut** : Proposition — à valider par Nicolas
- **Phase** : 2 (le seed SPEC-08 couvre la phase 1)

## 1. Objectif

Tout ce qu'on fait dans la console AWS ou via l'AWS CLI pour préparer un
pool doit être faisable localement, par les mêmes opérations signées
(SigV4 accepté, non vérifié par défaut : ADR-0009).

## 2. Exigences

- **EX-07-1** — Pools et clients : CRUD complet (liste en SPEC-02,
  EX-02-9), y compris politique de mot de passe, configuration MFA,
  schéma d'attributs à la création.
- **EX-07-2** — Utilisateurs : `AdminCreateUser` (mot de passe
  temporaire ou permanent, attributs, groupes via
  `AdminAddUserToGroup`, message d'invitation livré localement),
  `AdminGetUser`, `AdminUpdateUserAttributes`,
  `AdminDeleteUserAttributes`, `AdminDeleteUser`, `AdminDisableUser`,
  `AdminEnableUser`, `AdminConfirmSignUp`, `AdminSetUserPassword`,
  `AdminResetUserPassword`, `ListUsers` (filtres `email = "…"`,
  pagination `Limit`/`PaginationToken`).
- **EX-07-2 bis** — `Username` accepte le username, un alias activé sur
  le pool, ou le `sub` d'un compte local (comme AWS) ; un compte fédéré
  ne se retrouve que par son username.
- **EX-07-3** — Un utilisateur désactivé ne peut plus se connecter ni
  rafraîchir ses jetons (`NotAuthorizedException` / `UserNotFoundException`
  selon le cas figé par test) ; ses données restent lisibles par l'admin.
- **EX-07-4** — Groupes : CRUD et membres (SPEC-02, EX-02-9).
- **EX-07-5** — Authentification admin : `AdminInitiateAuth`
  (`ADMIN_USER_PASSWORD_AUTH`, `REFRESH_TOKEN_AUTH`) et
  `AdminRespondToAuthChallenge`, y compris `NEW_PASSWORD_REQUIRED` et
  `SOFTWARE_TOKEN_MFA`.
- **EX-07-6** — `AdminUserGlobalSignOut`, `AdminSetUserMFAPreference`.
- **EX-07-7** — Phase 3 : appareils (`AdminListDevices`…), import
  utilisateurs CSV, tags (`TagResource`, `UntagResource`,
  `ListTagsForResource`), domaines simulés, resource servers.
- **EX-07-8** — Toute opération admin sur un pool/utilisateur inexistant
  répond `ResourceNotFoundException` / `UserNotFoundException`, jamais
  une erreur 500.

## 3. Critères d'acceptation

- Un script AWS CLI (`--endpoint-url http://localhost:9229`) crée pool,
  client, groupes et utilisateurs, puis l'application se connecte avec
  l'un d'eux.
- Le même script, sans `--endpoint-url`, est le script qu'on utiliserait
  contre AWS (aux identifiants près).
