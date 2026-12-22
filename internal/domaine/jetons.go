package domaine

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ClePool retourne la paire RSA du pool, générée et persistée au besoin.
func (s *Service) ClePool(poolID string) (*rsa.PrivateKey, string, error) {
	existante, err := s.Stockage.GetCle(poolID)
	if err != nil {
		return nil, "", err
	}
	if existante != nil {
		pemClair, err := s.Chiffreur.Dechiffrer(existante.PrivateEnc)
		if err != nil {
			return nil, "", fmt.Errorf("clé du pool illisible (clé locale changée ?) : %w", err)
		}
		bloc, _ := pem.Decode([]byte(pemClair))
		cle, err := x509.ParsePKCS1PrivateKey(bloc.Bytes)
		return cle, existante.Kid, err
	}
	cle, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	kid, err := s.identifiant(16)
	if err != nil {
		return nil, "", err
	}
	pemTexte := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(cle)}))
	enc, err := s.Chiffreur.Chiffrer(s.Alea, pemTexte)
	if err != nil {
		return nil, "", err
	}
	if err := s.Stockage.PutCle(&CleSignature{PoolID: poolID, Kid: kid, PrivateEnc: enc}); err != nil {
		return nil, "", err
	}
	return cle, kid, nil
}

// JWKS du pool au format publié par Cognito.
func (s *Service) JWKS(poolID string) (map[string]any, error) {
	cle, kid, err := s.ClePool(poolID)
	if err != nil {
		return nil, err
	}
	pub := cle.PublicKey
	return map[string]any{"keys": []map[string]any{{
		"kid": kid, "alg": "RS256", "kty": "RSA", "use": "sig",
		"n": b64url(pub.N.Bytes()),
		"e": b64url(big.NewInt(int64(pub.E)).Bytes()),
	}}}, nil
}

func signerJWT(cle *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	entete, _ := json.Marshal(map[string]any{"kid": kid, "alg": "RS256"})
	corps, _ := json.Marshal(claims)
	entree := b64url(entete) + "." + b64url(corps)
	h := sha256.Sum256([]byte(entree))
	sig, err := rsa.SignPKCS1v15(rand.Reader, cle, crypto.SHA256, h[:])
	if err != nil {
		return "", err
	}
	return entree + "." + b64url(sig), nil
}

// Emetteur local du pool : {endpoint}/{poolId} (ADR-0004).
func (s *Service) Emetteur(poolID string) string {
	return strings.TrimSuffix(s.Endpoint, "/") + "/" + poolID
}

type Jetons struct {
	IdToken, AccessToken, RefreshToken string
	ExpiresIn                          int
}

// OptionsJetons : variantes phase 4 (OAuth scopes/nonce, client_credentials).
type OptionsJetons struct {
	AvecRefresh bool
	Scope       string // scope access explicite (sinon scopeAccess)
	Nonce       string
	SansIDToken bool   // client_credentials : access token seul
	SubAccess   string // sub access explicite (client_credentials)
}

// ClaimIdentities : les identités externes d'un compte, telles que l'ID
// token et l'attribut identities les donnent.
func ClaimIdentities(u *Utilisateur) []map[string]any {
	ids := make([]map[string]any, 0, len(u.Identities))
	for _, id := range u.Identities {
		ids = append(ids, map[string]any{
			"userId": id.UserID, "providerName": id.ProviderName,
			"providerType": id.ProviderType, "issuer": id.Issuer,
			"primary": id.Primary, "dateCreated": id.DateCreated.UnixMilli()})
	}
	return ids
}

func (s *Service) EmettreJetons(u *Utilisateur, client *Client, avecRefresh bool) (*Jetons, error) {
	return s.EmettreJetonsOptions(u, client, OptionsJetons{AvecRefresh: avecRefresh})
}

// EmettreJetonsOptions crée id + access (+ refresh si demandé).
func (s *Service) EmettreJetonsOptions(u *Utilisateur, client *Client, opts OptionsJetons) (*Jetons, error) {
	avecRefresh := opts.AvecRefresh
	cle, kid, err := s.ClePool(u.PoolID)
	if err != nil {
		return nil, err
	}
	maintenant := s.Horloge.Maintenant()
	iss := s.Emetteur(u.PoolID)
	accessTTL := client.AccessTTLMin
	if accessTTL <= 0 {
		accessTTL = 60
	}
	idTTL := client.IDTTLMin
	if idTTL <= 0 {
		idTTL = 60
	}
	jti, err := s.uuid()
	if err != nil {
		return nil, err
	}
	idClaims := map[string]any{
		"sub": u.Sub, "aud": client.ID, "iss": iss,
		"exp": maintenant.Add(time.Duration(idTTL) * time.Minute).Unix(),
		"iat": maintenant.Unix(), "auth_time": maintenant.Unix(),
		"token_use": "id", "cognito:username": u.Username, "jti": jti,
	}
	for nom, valeur := range u.Attributes {
		idClaims[nom] = valeur
	}
	if len(u.Groups) > 0 {
		idClaims["cognito:groups"] = u.Groups
	}
	if len(u.Identities) > 0 {
		idClaims["identities"] = ClaimIdentities(u)
	}
	if opts.Nonce != "" {
		idClaims["nonce"] = opts.Nonce
	}
	accessClaims := map[string]any{
		"sub": u.Sub, "client_id": client.ID, "iss": iss,
		"exp": maintenant.Add(time.Duration(accessTTL) * time.Minute).Unix(),
		"iat": maintenant.Unix(), "auth_time": maintenant.Unix(),
		"token_use": "access", "scope": scopeOuDefaut(client, opts.Scope),
		"username": u.Username, "jti": jti, "version": 2,
	}
	if len(u.Groups) > 0 {
		accessClaims["cognito:groups"] = u.Groups
	}
	if opts.SubAccess != "" {
		accessClaims["sub"] = opts.SubAccess
	}
	idToken := ""
	if !opts.SansIDToken {
		var err error
		idToken, err = signerJWT(cle, kid, idClaims)
		if err != nil {
			return nil, err
		}
	}
	accessToken, err := signerJWT(cle, kid, accessClaims)
	if err != nil {
		return nil, err
	}
	jetons := &Jetons{IdToken: idToken, AccessToken: accessToken, ExpiresIn: accessTTL * 60}
	if avecRefresh {
		brut, err := s.jetonOpaque()
		if err != nil {
			return nil, err
		}
		refreshTTL := client.RefreshTTLD
		if refreshTTL <= 0 {
			refreshTTL = 30
		}
		if err := s.Stockage.PutRefresh(&RefreshToken{
			Hash: HashSHA256(brut), PoolID: u.PoolID, Sub: u.Sub, ClientID: client.ID,
			ExpiresAt: maintenant.Add(time.Duration(refreshTTL) * 24 * time.Hour), CreatedAt: maintenant, Scope: opts.Scope,
		}); err != nil {
			return nil, err
		}
		jetons.RefreshToken = brut
	}
	return jetons, nil
}

// ValiderAccessToken vérifie signature, expiration, token_use et pool.
func (s *Service) ValiderAccessToken(token string) (*Utilisateur, map[string]any, error) {
	claims, err := s.validerJWT(token, "access")
	if err != nil {
		return nil, nil, err
	}
	sub, _ := claims["sub"].(string)
	u, err := s.Stockage.GetUtilisateurParSub(sub)
	if err != nil || u == nil {
		return nil, nil, ErrNotAuthorized("Invalid Access Token")
	}
	if iss, _ := claims["iss"].(string); iss != s.Emetteur(u.PoolID) {
		return nil, nil, ErrNotAuthorized("Invalid Access Token")
	}
	return u, claims, nil
}

func (s *Service) validerJWT(token, usage string) (map[string]any, error) {
	parties := strings.Split(token, ".")
	if len(parties) != 3 {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	enteteBrut, err := base64.RawURLEncoding.DecodeString(parties[0])
	if err != nil {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	var entete map[string]any
	if json.Unmarshal(enteteBrut, &entete) != nil {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	corpsBrut, err := base64.RawURLEncoding.DecodeString(parties[1])
	if err != nil {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	var claims map[string]any
	if json.Unmarshal(corpsBrut, &claims) != nil {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	iss, _ := claims["iss"].(string)
	poolID := iss[strings.LastIndex(iss, "/")+1:]
	pool, err := s.Stockage.GetPool(poolID)
	if err != nil || pool == nil {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	cle, kid, err := s.ClePool(poolID)
	if err != nil {
		return nil, err
	}
	if entete["kid"] != kid {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parties[2])
	if err != nil {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	h := sha256.Sum256([]byte(parties[0] + "." + parties[1]))
	if rsa.VerifyPKCS1v15(&cle.PublicKey, crypto.SHA256, h[:], sig) != nil {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	if claims["token_use"] != usage {
		return nil, ErrNotAuthorized("Invalid Access Token")
	}
	if exp, ok := claims["exp"].(float64); !ok || s.Horloge.Maintenant().Unix() >= int64(exp) {
		return nil, ErrNotAuthorized("Access Token has expired")
	}
	return claims, nil
}

// scopeAccess : scope admin par défaut + scopes OAuth du client
// (resource servers phase 3, ex. https://api.exemple.fr/lire).
func scopeAccess(client *Client) string {
	scopes := []string{"aws.cognito.signin.user.admin"}
	for _, scope := range client.AllowedOAuthScopes {
		if scope != "" && scope != scopes[0] {
			scopes = append(scopes, scope)
		}
	}
	return strings.Join(scopes, " ")
}

func scopeOuDefaut(client *Client, scope string) string {
	if scope != "" {
		return scope
	}
	return scopeAccess(client)
}

// ValiderIdToken vérifie un id token du clone (identity pools, userInfo).
func (s *Service) ValiderIdToken(token string) (map[string]any, error) {
	return s.validerJWT(token, "id")
}

// SignerJWTPool signe des claims arbitraires avec la clé d'un pool
// (IdP simulé, GetOpenIdToken) : émetteur à la charge de l'appelant.
func (s *Service) SignerJWTPool(poolID string, claims map[string]any) (string, error) {
	cle, kid, err := s.ClePool(poolID)
	if err != nil {
		return "", err
	}
	return signerJWT(cle, kid, claims)
}
