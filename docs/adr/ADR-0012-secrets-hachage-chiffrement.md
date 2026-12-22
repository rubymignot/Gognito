# ADR-0012 — Argon2id, secrets hachés ou chiffrés au repos

- **Statut** : Décidé (Nicolas, 2026-12-17)
- **Date** : 2026-12-17

## Contexte

Même local, le clone stocke mots de passe, secrets TOTP, secrets de
clients, codes et refresh tokens. Les comptes sont des comptes de test,
mais les habitudes doivent être les bonnes et une fuite du fichier de
base ne doit rien révéler d'utilisable.

## Décision

| Donnée | Traitement au repos |
|---|---|
| Mot de passe utilisateur | **Argon2id** salé (`golang.org/x/crypto`) |
| Secret TOTP | **Chiffré** AES-256-GCM, clé locale générée et stockée hors base (fichier de clé à côté de la base, permissions 0600, ou variable d'environnement) |
| Secret de client d'application | Haché (SHA-256) ; le clair n'est affiché qu'à la création — mais la vérification du `SecretHash` exige le secret… voir conséquence ci-dessous |
| Codes (confirmation, reset) | Hachés (SHA-256), expiration et tentatives en clair |
| Refresh tokens / sessions de challenge | Hachés (SHA-256) |
| Clés privées RSA des pools | Fichier/base avec permissions restreintes ; perte = jetons invalidés (assumé) |

Point de fidélité : vérifier `SecretHash = HMAC(secret, username+clientId)`
exige de connaître le secret du client en clair côté serveur, comme le
vrai Cognito. Le secret client est donc **chiffré** (AES-256-GCM, même
clé locale que le TOTP) plutôt que haché. C'est documenté comme un
compromis de compatibilité, pas un oubli.

```mermaid
flowchart LR
    subgraph Entrees["Données sensibles"]
        PW[Mot de passe]
        TOTP[Secret TOTP]
        CS[Secret client]
        CODE[Codes / refresh / sessions]
    end
    PW -->|Argon2id salé| DB[("Base SQLite")]
    TOTP -->|AES-256-GCM| DB
    CS -->|AES-256-GCM<br/>compatibilité SecretHash| DB
    CODE -->|SHA-256| DB
    KEY[Clé locale 0600<br/>ou variable d'env] -.->|déchiffre à l'usage| DB
```

## Alternatives écartées

- **Tout en clair « parce que c'est local »** : refusé (SPEC-10).
- **bcrypt** : correct aussi ; Argon2id est le choix moderne par défaut,
  paramètres adaptés pour ne pas ralentir les tests (configurables).

## Conséquences

- Paramètres Argon2id réduits possibles en mode test
  (`COGNITO_LOCAL_FAST_HASH=on`), jamais par défaut. Le hachage garde
  ses paramètres avec lui : un compte créé d'une façon se vérifie dans
  l'autre.
- La clé locale fait partie de l'état à sauvegarder avec la base.
