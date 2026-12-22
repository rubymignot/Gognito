# Guide phase 4 — Extensions (0.5.0)

Hosted UI/OIDC, fédération simulée, triggers webhooks, identity pools
simulés, passwordless OTP et WebAuthn. Tout est **local** : aucun appel
à AWS, aucun fournisseur externe. Les niveaux de fidélité sont indiqués
honnêtement par fonctionnalité.

```mermaid
flowchart LR
  App[Application locale] -->|authorize + PKCE| Hote[Hosted UI /login]
  Hote --> Code[Code OAuth usage unique]
  Code --> Token[/oauth2/token/]
  Token --> JWT[JWT RS256 du pool]
  Hote -->|identity_provider| IdP[IdP OIDC simulé /idp]
  Hote -->|identity_provider| SAML[SAML simulé /saml]
  Pool[User Pool] -->|LambdaConfig = URL| Hook[Webhooks locaux]
  JWT --> IP[Identity Pool simulé]
  IP --> Creds[Credentials factices ASIA...]
```

## 1. Hosted UI et OAuth2/OIDC

Endpoints (domaine local du pool = l'endpoint Gognito) :

| Endpoint | Rôle |
|---|---|
| `GET /{poolId}/.well-known/openid-configuration` | discovery OIDC par pool |
| `GET /login`, `/signup`, `/forgotPassword` | pages hébergées (thème : nom du pool, `HostedUICouleur`, `HostedUILogoURL`) |
| `GET /oauth2/authorize` | code (+ PKCE S256/plain), implicit (`token`, `id_token`, `token id_token`) |
| `POST /oauth2/token` | `authorization_code`, `refresh_token` (rotation si le client l'active), `client_credentials` (scopes resource server uniquement, access token seul, `sub` = client) |
| `GET/POST /oauth2/userInfo` | claims selon scopes (`profile`, `email`, `phone`, `custom:*`, groupes) |
| `GET /logout` | supprime la session hébergée, redirige uniquement vers une `LogoutURLs` enregistrée |

Clients OAuth : `CallbackURLs`/`LogoutURLs` validées par égalité
stricte, `AllowedOAuthFlows` (`code`, `implicit`,
`client_credentials`), `AllowedOAuthScopes`, `SupportedIdentityProviders`.
Consentement simulé : champ local `OAuthConsentement: true` sur le
client (pas d'équivalent AWS direct) → page d'autorisation, refus =
`access_denied`. Erreurs OAuth fidèles (`invalid_request`,
`invalid_scope`, `unauthorized_client`, `invalid_grant`…), redirigées
vers le callback quand le `redirect_uri` est valide.

**Limites honnêtes** : les pages hébergées sont rendues côté serveur
(HTML thématisé), pas dans la SPA Vue 3 — la tâche de planification
correspondante reste ouverte. Le parcours complet (login hébergé, MFA
TOTP, code + PKCE, userInfo, refresh, implicit, client_credentials,
logout) est testé en Go ; le test avec une bibliothèque OIDC cliente
standard reste ouvert. Un code OAuth est consommé dès sa présentation,
même si le `code_verifier` PKCE est ensuite refusé.

## 2. Fédération simulée

IdP OIDC intégré : `GET /idp/{pool}/{provider}/.well-known/openid-configuration`,
`/jwks`, `/authorize` (page locale avec utilisateurs de test),
`POST /token`. Utilisateurs de test configurables dans
`ProviderDetails.testUsers` (JSON `[{"sub":…,"email":…,"name":…}]`) ou
saisis librement sur la page. Le login fédéré crée l'utilisateur
Cognito (username `Provider_sub` avec sa casse, statut
`EXTERNAL_PROVIDER`, comme AWS) ou le lie à un compte existant si
`ProviderDetails.linkByEmail = "true"` et email vérifié.
`AttributeMapping` mappe les claims vers les attributs. Le claim
`identities` apparaît dans l'ID token, et l'attribut du même nom dans
`GetUser`, `AdminGetUser` et `ListUsers`.

`AdminLinkProviderForUser` lie une identité externe à un utilisateur
(conflit refusé si déjà liée ailleurs), `AdminDisableProviderForUser`
la délie, au format d'AWS (`User` = l'identité externe) ou avec
l'extension locale `Username` + `Provider` + `ProviderUserId`.

SAML simulé : `GET /saml/{pool}/{provider}/metadata` (XML local),
`/sso` (page de saisie), `/acs` (réception). **L'assertion est un XML
local non signé** : aucune signature XML, aucune validation
cryptographique — simulation de parcours uniquement, jamais un vrai
SAML.

## 3. Triggers webhooks (LambdaConfig simulée)

`LambdaConfig` du pool contient des **URL locales** au lieu d'ARN
Lambda : `PreSignUp`, `PostConfirmation`, `PreAuthentication`,
`PostAuthentication`, `CustomMessage`, `UserMigration`,
`DefineAuthChallenge`, `CreateAuthChallenge`,
`VerifyAuthChallengeResponse`. Payload au format événement Cognito
(`version`, `triggerSource`, `userPoolId`, `userName`,
`callerContext`, `request`, `response`), réponse lue dans `response`.
Timeout configurable par le champ local `WebhookTimeoutMs` (défaut
5 s).

Comportements : pre-signup peut refuser, auto-confirmer
(`autoConfirmUser`) et auto-vérifier email/téléphone ; custom message
remplace `{####}` par le code ; pre-authentication peut bloquer ;
post-* et custom-message sont non bloquants en cas d'échec ;
user-migration crée le compte à la première connexion (ou au mot de
passe oublié) depuis `userAttributes`/`finalUserStatus`. Erreur
webhook sur un trigger bloquant = `UserLambdaValidationException`.

Challenge personnalisé : flux `CUSTOM_AUTH` piloté par
define/create/verify (paramètres publics renvoyés au client, privés
gardés côté serveur, historique de session, limite de rounds).
Exemple question/réponse testé de bout en bout dans
`internal/protocole/phase4_test.go`.

## 4. Identity Pools simulés

Protocole `cognito-identity` sur le même port
(`X-Amz-Target: AWSCognitoIdentityService.*`) : `CreateIdentityPool`,
`DescribeIdentityPool`, `ListIdentityPools`, `UpdateIdentityPool`,
`DeleteIdentityPool`, `SetIdentityPoolRoles`, `GetIdentityPoolRoles`,
`GetId`, `GetOpenIdToken`, `GetCredentialsForIdentity`.

`GetId` vérifie les ID tokens des providers configurés (audience =
`ClientId` du provider) et donne une identité stable ; invités selon
`AllowUnauthenticatedIdentities`. Pour une identité authentifiée,
`GetOpenIdToken` et `GetCredentialsForIdentity` exigent des `Logins`
valides : un `IdentityId` connu seul ne suffit pas.
`GetOpenIdToken` émet un JWT signé localement (vérifiable avec la clé
locale). `GetCredentialsForIdentity` renvoie des **credentials
temporaires factices** au format AWS (`ASIA…`, expiration 1 h) :
**jamais acceptées par AWS**. Rôles par règles de mapping
(`RoleRules` local ou `RoleMappings` AWS) sur les claims, dont
`cognito:groups` ; le champ `RoleArn` de la réponse est une extension
locale inspectable.

## 5. Passwordless : OTP et WebAuthn

`USER_AUTH` (flux client `ALLOW_USER_AUTH`) : `SELECT_CHALLENGE`
liste les facteurs, ou `PREFERRED_CHALLENGE` direct. `EMAIL_OTP` /
`SMS_OTP` envoient un code local (logs, SMTP/Mailpit, `/_dev/codes`
si activé) ; `PASSWORD` et `WEB_AUTHN` sont aussi des facteurs.
`GetUserAuthFactors` liste les facteurs enrôlés ;
`SetUserAuthFactorPreference` (extension locale) fixe la préférence.
L'OTP/WebAuthn vaut authentification complète : il ne réenchaîne pas
le MFA TOTP/SMS.

WebAuthn est **réel** (stdlib uniquement, CBOR/COSE décodés à la
main) : `StartWebAuthnRegistration` / `CompleteWebAuthnRegistration`
(attestations `none` et `packed` vérifiées, clés EC P-256, RSA,
Ed25519), `ListWebAuthnCredentials`, `DeleteWebAuthnCredential`,
challenge `WEB_AUTHN` avec vérification d'assertion (RP ID, origine
exactement celle de l'endpoint configuré — un autre port localhost est
refusé —, présence utilisateur, signature, compteur). Réponse attendue dans
`ChallengeResponses.CREDENTIAL` (JSON PublicKeyCredential en
base64url). Limites : pas de chaîne de confiance FIDO/MDS, pas
d'attestation `tpm`/`android-key`/`apple`.

## 6. IHM et seed

Écran IHM « Extensions » (FR/EN) : URLs OIDC, clients OAuth, IdP
simulés, édition des webhooks, identity pools et règles de rôle,
passkeys et identités fédérées. Le seed d'exemple déclare un client
OAuth, un IdP `GoogleSimule` et un identity pool avec règle de rôle
par groupe ; le seed accepte `lambdaWebhooks`, `identityProviders`,
`callbackUrls`/`logoutUrls`/`allowedOAuthFlows`, `identityPools`.
