package domaine

import (
	"fmt"
	"time"
)

// Erreur au format AWS : __type + message, HTTP 400 sauf mention.
type Erreur struct {
	Type    string
	Message string
	HTTP    int
}

func (e *Erreur) Error() string { return e.Type + ": " + e.Message }

func Err(typ, msg string) *Erreur { return &Erreur{Type: typ, Message: msg, HTTP: 400} }
func Errf(typ, format string, args ...any) *Erreur {
	return Err(typ, fmt.Sprintf(format, args...))
}

var (
	ErrNotAuthorized = func(m string) *Erreur { return Err("NotAuthorizedException", m) }
	ErrUserNotFound  = func() *Erreur { return Err("UserNotFoundException", "User does not exist.") }
	ErrInvalidParam  = func(m string) *Erreur { return Err("InvalidParameterException", m) }
	ErrCodeMismatch  = func() *Erreur {
		return Err("CodeMismatchException", "Invalid verification code provided, please try again.")
	}
	ErrTOTPDejaServi = func() *Erreur {
		return Err("ExpiredCodeException", "Your software token has already been used once.")
	}
	ErrExpiredCode = func() *Erreur {
		return Err("ExpiredCodeException", "Invalid code provided, please request a code again.")
	}
	ErrLimitExceeded = func() *Erreur {
		return Err("LimitExceededException", "Attempt limit exceeded, please try after some time.")
	}
	ErrTooManyRequests = func() *Erreur {
		return Err("TooManyRequestsException", "Too many requests, please try after some time.")
	}
)

type PolitiqueMotDePasse struct {
	MinimumLength    int  `json:"minimumLength"`
	RequireUppercase bool `json:"requireUppercase"`
	RequireLowercase bool `json:"requireLowercase"`
	RequireNumbers   bool `json:"requireNumbers"`
	RequireSymbols   bool `json:"requireSymbols"`
}

func PolitiqueDefaut() PolitiqueMotDePasse {
	return PolitiqueMotDePasse{MinimumLength: 8, RequireUppercase: true, RequireLowercase: true, RequireNumbers: true}
}

type Pool struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Region             string              `json:"region"`
	MFA                string              `json:"mfa"` // OFF | OPTIONAL | ON
	PasswordPolicy     PolitiqueMotDePasse `json:"passwordPolicy"`
	RequiredAttributes []string            `json:"requiredAttributes,omitempty"`
	PreventEnumeration bool                `json:"preventEnumeration,omitempty"`
	// Durée de validité du mot de passe temporaire (jours, défaut 7).
	TemporaryPasswordValidityDays int      `json:"temporaryPasswordValidityDays,omitempty"`
	AutoVerifiedAttributes        []string `json:"autoVerifiedAttributes,omitempty"`
	UsernameAttributes            []string `json:"usernameAttributes,omitempty"`
	// Phase 3 : schéma custom, alias, tags, appareils, SMS simulé.
	CustomAttributes     []SchemaAttribut  `json:"customAttributes,omitempty"`
	AliasAttributes      []string          `json:"aliasAttributes,omitempty"`
	Tags                 map[string]string `json:"tags,omitempty"`
	DeviceTracking       bool              `json:"deviceTracking,omitempty"`
	DeviceChallenge      bool              `json:"deviceChallenge,omitempty"`
	DeviceOnlyRemembered bool              `json:"deviceOnlyRemembered,omitempty"`
	SmsMFAEnabled        bool              `json:"smsMfaEnabled,omitempty"`
	// Phase 4 : triggers webhooks (LambdaConfig simulée), marque
	// Hosted UI, consentement OAuth par défaut.
	LambdaWebhooks   map[string]string `json:"lambdaWebhooks,omitempty"`
	WebhookTimeoutMs int               `json:"webhookTimeoutMs,omitempty"`
	HostedUILogoURL  string            `json:"hostedUiLogoUrl,omitempty"`
	HostedUICouleur  string            `json:"hostedUiCouleur,omitempty"`
	CreatedAt        time.Time         `json:"createdAt"`
	UpdatedAt        time.Time         `json:"updatedAt,omitempty"`
}

type Client struct {
	ID                         string   `json:"id"`
	PoolID                     string   `json:"poolId"`
	Name                       string   `json:"name"`
	SecretEnc                  string   `json:"secretEnc,omitempty"`
	Flows                      []string `json:"flows"`
	AccessTTLMin               int      `json:"accessTtlMin"`
	IDTTLMin                   int      `json:"idTtlMin"`
	RefreshTTLD                int      `json:"refreshTtlDays"`
	PreventUserExistenceErrors string   `json:"preventUserExistenceErrors,omitempty"`
	RefreshTokenRotation       bool     `json:"refreshTokenRotation,omitempty"`
	AllowedOAuthScopes         []string `json:"allowedOAuthScopes,omitempty"`
	SupportedIdentityProviders []string `json:"supportedIdentityProviders,omitempty"`
	// Phase 4 : OAuth2/OIDC hébergé.
	CallbackURLs      []string  `json:"callbackUrls,omitempty"`
	LogoutURLs        []string  `json:"logoutUrls,omitempty"`
	AllowedOAuthFlows []string  `json:"allowedOAuthFlows,omitempty"` // code|implicit|client_credentials
	OAuthConsentement bool      `json:"oauthConsentement,omitempty"`
	CreatedAt         time.Time `json:"createdAt,omitempty"`
	UpdatedAt         time.Time `json:"updatedAt,omitempty"`
}

type Groupe struct {
	PoolID      string    `json:"poolId"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Precedence  int       `json:"precedence"`
	CreatedAt   time.Time `json:"createdAt,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt,omitempty"`
}

type Utilisateur struct {
	Sub           string            `json:"sub"`
	PoolID        string            `json:"poolId"`
	Username      string            `json:"username"`
	Status        string            `json:"status"` // UNCONFIRMED | CONFIRMED | FORCE_CHANGE_PASSWORD | RESET_REQUIRED | EXTERNAL_PROVIDER
	Enabled       bool              `json:"enabled"`
	Attributes    map[string]string `json:"attributes"`
	PasswordHash  string            `json:"passwordHash"`
	Groups        []string          `json:"groups,omitempty"`
	TOTPSecretEnc string            `json:"totpSecretEnc,omitempty"`
	TOTPVerified  bool              `json:"totpVerified,omitempty"`
	TOTPEnabled   bool              `json:"totpEnabled,omitempty"`
	TOTPPreferred bool              `json:"totpPreferred,omitempty"`
	// Pas de 30 s du dernier code TOTP accepté : un code ne sert qu'une fois.
	TOTPDernierPas int64 `json:"totpDernierPas,omitempty"`
	SMSEnabled     bool  `json:"smsEnabled,omitempty"`
	SMSPreferred   bool  `json:"smsPreferred,omitempty"`
	// SRP : sel et verifier chiffrés au repos (ADR-0012), jamais en clair.
	SRPSaltEnc                 string    `json:"srpSaltEnc,omitempty"`
	SRPVerifierEnc             string    `json:"srpVerifierEnc,omitempty"`
	TemporaryPasswordExpiresAt time.Time `json:"temporaryPasswordExpiresAt,omitempty"`
	// Phase 4 : identités fédérées liées, facteur préféré (USER_AUTH).
	Identities     []IdentiteLiee `json:"identities,omitempty"`
	FacteurPrefere string         `json:"facteurPrefere,omitempty"`
	FailedLogins   int            `json:"failedLogins,omitempty"`
	LockedUntil    time.Time      `json:"lockedUntil,omitempty"`
	CreatedAt      time.Time      `json:"createdAt"`
	UpdatedAt      time.Time      `json:"updatedAt"`
	LastLoginAt    time.Time      `json:"lastLoginAt,omitempty"`
}

type Code struct {
	PoolID    string    `json:"poolId"`
	Username  string    `json:"username"`
	Type      string    `json:"type"` // confirmation | reset
	Hash      string    `json:"hash"`
	ExpiresAt time.Time `json:"expiresAt"`
	Attempts  int       `json:"attempts"`
	CreatedAt time.Time `json:"createdAt"`
}

type RefreshToken struct {
	Hash      string    `json:"hash"`
	PoolID    string    `json:"poolId"`
	Sub       string    `json:"sub"`
	ClientID  string    `json:"clientId"`
	ExpiresAt time.Time `json:"expiresAt"`
	Revoked   bool      `json:"revoked,omitempty"`
	Scope     string    `json:"scope,omitempty"` // scope OAuth d'origine (phase 4)
	CreatedAt time.Time `json:"createdAt"`
}

type SessionChallenge struct {
	Hash      string    `json:"hash"`
	PoolID    string    `json:"poolId"`
	Sub       string    `json:"sub"`
	ClientID  string    `json:"clientId"`
	Challenge string    `json:"challenge"`
	ExpiresAt time.Time `json:"expiresAt"`
	Attempts  int       `json:"attempts"`
	CreatedAt time.Time `json:"createdAt"`
	// État SRP du challenge PASSWORD_VERIFIER (b chiffré, bloc secret).
	SRPA           string `json:"srpA,omitempty"`
	SRPBPriveEnc   string `json:"srpBPriveEnc,omitempty"`
	SRPSecretBlock string `json:"srpSecretBlock,omitempty"`
	DeviceKey      string `json:"deviceKey,omitempty"`
	// Phase 4 : état libre du challenge (custom, OTP, WebAuthn).
	Etat   map[string]string `json:"etat,omitempty"`
	Rounds int               `json:"rounds,omitempty"`
}

// IdentiteLiee : identité externe fédérée rattachée à un utilisateur.
type IdentiteLiee struct {
	ProviderName string    `json:"providerName"`
	ProviderType string    `json:"providerType,omitempty"`
	UserID       string    `json:"userId"`
	Issuer       string    `json:"issuer,omitempty"`
	Primary      bool      `json:"primary,omitempty"`
	DateCreated  time.Time `json:"dateCreated,omitempty"`
}

// SchemaAttribut : attribut personnalisé custom:* d'un pool (phase 3).
type SchemaAttribut struct {
	Name        string  `json:"name"`               // sans le préfixe custom:
	DataType    string  `json:"dataType,omitempty"` // String|Number|Boolean|DateTime
	Mutable     bool    `json:"mutable"`
	Required    bool    `json:"required,omitempty"`
	MinLength   int     `json:"minLength,omitempty"`
	MaxLength   int     `json:"maxLength,omitempty"`
	MinValue    float64 `json:"minValue,omitempty"`
	MaxValue    float64 `json:"maxValue,omitempty"`
	HasMinValue bool    `json:"hasMinValue,omitempty"`
	HasMaxValue bool    `json:"hasMaxValue,omitempty"`
}

type CleSignature struct {
	PoolID     string `json:"poolId"`
	Kid        string `json:"kid"`
	PrivateEnc string `json:"privateEnc"`
}

// Stockage est l'interface de persistance du domaine (ADR-0003/0011).
type Stockage interface {
	PutPool(*Pool) error
	GetPool(id string) (*Pool, error)
	ListPools() ([]*Pool, error)
	DeletePool(id string) error
	PutClient(*Client) error
	GetClient(id string) (*Client, error)
	ListClients(poolID string) ([]*Client, error)
	DeleteClient(id string) error
	PutGroupe(*Groupe) error
	GetGroupe(poolID, name string) (*Groupe, error)
	ListGroupes(poolID string) ([]*Groupe, error)
	DeleteGroupe(poolID, name string) error
	PutUtilisateur(*Utilisateur) error
	GetUtilisateur(poolID, username string) (*Utilisateur, error)
	GetUtilisateurParSub(sub string) (*Utilisateur, error)
	ListUtilisateurs(poolID string) ([]*Utilisateur, error)
	DeleteUtilisateur(sub string) error
	PutCode(*Code) error
	GetCode(poolID, username, typ string) (*Code, error)
	DeleteCode(poolID, username, typ string) error
	PutRefresh(*RefreshToken) error
	GetRefresh(hash string) (*RefreshToken, error)
	ListRefreshParUtilisateur(sub string) ([]*RefreshToken, error)
	PutSession(*SessionChallenge) error
	GetSession(hash string) (*SessionChallenge, error)
	DeleteSession(hash string) error
	ListSessions() ([]*SessionChallenge, error)
	// Objets génériques phase 3 (appareils, jobs d'import, domaines,
	// resource servers, identity providers) : JSON indexé par kind/clé/pool.
	PutObjet(kind, cle, poolID string, data []byte) error
	GetObjet(kind, cle string) ([]byte, error)
	ListObjets(kind, poolID string) ([][]byte, error)
	DeleteObjet(kind, cle string) error
	PutCle(*CleSignature) error
	GetCle(poolID string) (*CleSignature, error)
	DeleteCle(poolID string) error
	Reset() error
}
