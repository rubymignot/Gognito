# SPEC-05 — MFA : TOTP, préférences, challenges

- **Statut** : Phase 1 implémentée
- **Phase** : 1 (c'est un différenciateur : cognito-local ne fait que du SMS)

## 1. Parcours d'enrôlement

```mermaid
sequenceDiagram
    participant App
    participant Clone as Clone Cognito (local)
    participant Auth as Application d'authentification
    App->>Clone: AssociateSoftwareToken(AccessToken)
    Clone-->>App: SecretCode (base32)
    App->>Auth: otpauth://totp/...?secret=SecretCode
    Auth-->>App: code à 6 chiffres
    App->>Clone: VerifySoftwareToken(AccessToken, UserCode)
    Clone-->>App: Status=SUCCESS
    App->>Clone: SetUserMFAPreference(SoftwareTokenMfaSettings Enabled+Preferred)
    Clone-->>App: {}
    Note over App,Clone: Connexions suivantes : challenge SOFTWARE_TOKEN_MFA
```

## 2. Exigences

- **EX-05-1** — `AssociateSoftwareToken` génère un secret TOTP base32
  (RFC 6238, SHA-1, 30 s, 6 chiffres, fenêtre ±1 pas) ; l'enrôlement
  n'est actif qu'après vérification réussie.
- **EX-05-2** — `VerifySoftwareToken` valide le code, marque le facteur
  comme vérifié, répond `Status: SUCCESS` ; code faux →
  `EnableSoftwareTokenMFAException` (« Code mismatch »), comme AWS.
- **EX-05-3** — `SetUserMFAPreference` active/désactive le TOTP et le
  facteur préféré ; `GetUser` reflète l'état dans `UserMFASettingList`
  et `PreferredMfaSetting`.
- **EX-05-4** — Connexion d'un utilisateur avec TOTP actif (ou MFA `ON`
  au niveau du pool) → challenge `SOFTWARE_TOKEN_MFA` + `Session` ;
  `RespondToAuthChallenge` avec `SOFTWARE_TOKEN_MFA_CODE` valide émet
  les jetons ; code faux → `CodeMismatchException`, code déjà servi
  (y compris celui de l'activation) → `ExpiredCodeException` ; la
  session reste ouverte, limitée en tentatives.
- **EX-05-5** — MFA `ON` au niveau du pool et utilisateur sans facteur
  enrôlé → challenge `MFA_SETUP` avec session permettant
  `AssociateSoftwareToken` (paramètre `Session`), comme le vrai
  Cognito.
- **EX-05-6** — Le secret TOTP est stocké chiffré au repos (ADR-0012),
  jamais journalisé, jamais renvoyé après l'association.
- **EX-05-7** — SMS MFA : simulé localement (code livré comme les codes
  de confirmation, SPEC-08) en phase 3 ; aucun envoi réel, jamais.
- **EX-05-8** — Phase 2 : `AdminSetUserMFAPreference`,
  `GetUserPoolMfaConfig` / `SetUserPoolMfaConfig` (SPEC-02).

## 3. Critères d'acceptation

- Enrôlement avec une vraie application d'authentification (ou un
  générateur TOTP de test), puis connexion complète avec challenge.
- Le parcours super-admin (TOTP obligatoire pour
  l'administration) fonctionne contre le clone.
