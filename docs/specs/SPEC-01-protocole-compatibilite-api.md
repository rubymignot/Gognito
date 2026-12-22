# SPEC-01 — Protocole et compatibilité API

- **Statut** : Phase 1 implémentée (14 opérations + RevokeToken)
- **Phase** : 1

## 1. Objectif

Parler exactement le protocole de Cognito User Pools, pour que les SDK
AWS (Go, JS, Python…), l'AWS CLI et les clients HTTP bruts fonctionnent
en changeant uniquement l'endpoint.

## 2. Exigences

- **EX-01-1** — Endpoint unique `POST /`, corps JSON,
  `Content-Type: application/x-amz-json-1.1`, opération désignée par
  l'en-tête `X-Amz-Target: AWSCognitoIdentityProviderService.<Opération>`.
- **EX-01-2** — Les noms de champs, la casse et les types des requêtes et
  réponses suivent l'API Cognito (`ClientId`, `UserAttributes`,
  `AuthenticationResult`, `ChallengeName`, `Session`, …). Aucun champ
  inventé dans les réponses du protocole AWS.
- **EX-01-3** — Erreurs au format AWS : HTTP 400 (sauf cas documentés),
  corps `{"__type": "<Exception>", "message": "…"}` avec les mêmes noms
  d'exceptions que Cognito (`NotAuthorizedException`,
  `UserNotFoundException`, `UserNotConfirmedException`,
  `UsernameExistsException`, `CodeMismatchException`,
  `ExpiredCodeException`, `InvalidPasswordException`,
  `InvalidParameterException`, `LimitExceededException`,
  `TooManyRequestsException`, `ResourceNotFoundException`,
  `InvalidClientIdException`…).
- **EX-01-4** — Opération inconnue ou non implémentée : erreur explicite
  `UnknownOperationException` / `NotImplementedException` locale
  documentée, avec le nom de l'opération dans le message (EX-00-2).
- **EX-01-5** — `SecretHash` vérifié quand le client a un secret :
  `Base64(HMAC-SHA256(secret, username + clientId))`, comparaison en
  temps constant. Secret absent ou faux → `NotAuthorizedException`
  comme le vrai service.
- **EX-01-6** — CORS : le vrai `cognito-idp` répond
  `Access-Control-Allow-Origin: *` ; le clone fait de même par défaut
  (configurable), car les SDK navigateur en dépendent. La pré-requête
  (`OPTIONS` sur `/` et `/oauth2/*`) reprend les en-têtes demandés, et
  `x-amzn-ErrorType` est exposé, comme sur le vrai service.
- **EX-01-7** — Les requêtes signées SigV4 (API Admin, AWS CLI, SDK) sont
  acceptées ; en local, la signature n'est **pas** vérifiée par défaut
  (ADR-0009), mais l'en-tête `Authorization` ne doit jamais provoquer
  d'erreur de parsing.
- **EX-01-8** — Surfaces hors protocole AWS, clairement séparées :
  `GET /{userPoolId}/.well-known/jwks.json` (JWKS, SPEC-04),
  `GET /healthz`, et les endpoints dev optionnels préfixés `/_dev/`
  (SPEC-08). Aucune de ces surfaces ne doit être confondue avec l'API
  Cognito.
- **EX-01-9** — Identifiants au format Cognito : `userPoolId` du type
  `<région>_<suffixe>` (région configurable, défaut `eu-west-3`),
  `clientId` alphanumérique, `sub` UUID. Un client qui parse ces formats
  ne doit pas casser.
- **EX-01-10** — Dates au format epoch secondes (nombre) dans les champs
  où Cognito les émet ainsi (`UserCreateDate`, `exp`, `iat`, …).

## 3. Critères d'acceptation

- Le client HTTP brut d'une application cliente fonctionne sans modification
  de code, endpoint seul changé.
- Un appel AWS SDK Go v2 et un appel AWS CLI contre le clone réussissent
  pour chaque opération de la phase 1.
- Chaque erreur de la liste EX-01-3 est produite par au moins un test
  avec le bon `__type` et le bon code HTTP.
