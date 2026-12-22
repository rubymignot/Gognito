package domaine

// Phase 4 — extensions locales/simulées : triggers webhooks, fédération,
// identity pools, codes OAuth et sessions hébergées. Tout est local et
// documenté comme simulation quand AWS ne peut pas être reproduit
// (SAML sans signature XML, credentials factices, SigV4 non vérifié).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// --- Triggers webhooks (LambdaConfig simulée) ---

// Noms de triggers acceptés en configuration (clés LambdaWebhooks).
var triggersConnus = map[string]string{
	"pre-signup": "PreSignUp_SignUp", "presignup": "PreSignUp_SignUp",
	"post-confirmation": "PostConfirmation_ConfirmSignUp", "postconfirmation": "PostConfirmation_ConfirmSignUp",
	"pre-authentication": "PreAuthentication_Authentication", "preauthentication": "PreAuthentication_Authentication",
	"post-authentication": "PostAuthentication_Authentication", "postauthentication": "PostAuthentication_Authentication",
	"custom-message": "CustomMessage_SignUp", "custommessage": "CustomMessage_SignUp",
	"user-migration": "UserMigration_Authentication", "usermigration": "UserMigration_Authentication",
	"define-auth-challenge": "DefineAuthChallenge_Authentication", "defineauthchallenge": "DefineAuthChallenge_Authentication",
	"create-auth-challenge": "CreateAuthChallenge_Authentication", "createauthchallenge": "CreateAuthChallenge_Authentication",
	"verify-auth-challenge": "VerifyAuthChallengeResponse_Authentication", "verifyauthchallengeresponse": "VerifyAuthChallengeResponse_Authentication",
}

var triggerCanonique = map[string]string{
	"presignup": "pre-signup", "postconfirmation": "post-confirmation",
	"preauthentication": "pre-authentication", "postauthentication": "post-authentication",
	"custommessage": "custom-message", "usermigration": "user-migration",
	"defineauthchallenge":         "define-auth-challenge",
	"createauthchallenge":         "create-auth-challenge",
	"verifyauthchallenge":         "verify-auth-challenge",
	"verifyauthchallengeresponse": "verify-auth-challenge",
}

func normaliserTrigger(nom string) string {
	cle := strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(nom))
	if canonique, ok := triggerCanonique[cle]; ok {
		return canonique
	}
	return strings.ToLower(nom)
}

// WebhookConfigure retourne l'URL du trigger pour le pool, "" si absent.
func WebhookConfigure(pool *Pool, trigger string) string {
	if pool == nil || len(pool.LambdaWebhooks) == 0 {
		return ""
	}
	cible := normaliserTrigger(trigger)
	for nom, url := range pool.LambdaWebhooks {
		if normaliserTrigger(nom) == cible && url != "" {
			return url
		}
	}
	return ""
}

// appelerWebhook POST le payload au format événement Cognito et retourne
// l'objet "response" de la réponse JSON. Erreur propre si HTTP >= 400,
// timeout ou JSON invalide : le webhook peut refuser via {"error": "..."}
// ou un statut HTTP d'erreur avec corps {"message": "..."}.
func (s *Service) appelerWebhook(pool *Pool, trigger, triggerSource, username, clientID string, requete map[string]any) (map[string]any, error) {
	url := WebhookConfigure(pool, trigger)
	if url == "" {
		return nil, nil
	}
	if requete == nil {
		requete = map[string]any{}
	}
	payload := map[string]any{
		"version": "1", "triggerSource": triggerSource, "region": pool.Region,
		"userPoolId": pool.ID, "userName": username,
		"callerContext": map[string]any{"awsSdkVersion": "gognito-local", "clientId": clientID},
		"request":       requete, "response": map[string]any{},
	}
	brut, _ := json.Marshal(payload)
	timeout := 5 * time.Second
	if pool.WebhookTimeoutMs > 0 {
		timeout = time.Duration(pool.WebhookTimeoutMs) * time.Millisecond
	}
	client := s.WebhookClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(brut))
	if err != nil {
		return nil, Err("UserLambdaValidationException", "Webhook "+trigger+" invalide : "+err.Error())
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gognito-Trigger", triggerSource)
	reponse, err := client.Do(req)
	if err != nil {
		return nil, Err("UserLambdaValidationException", "Webhook "+trigger+" injoignable : "+err.Error())
	}
	defer reponse.Body.Close()
	corps, _ := io.ReadAll(io.LimitReader(reponse.Body, 1<<20))
	var doc map[string]any
	_ = json.Unmarshal(corps, &doc)
	if reponse.StatusCode >= 400 {
		message := ""
		if doc != nil {
			message, _ = doc["error"].(string)
			if message == "" {
				message, _ = doc["message"].(string)
			}
		}
		if message == "" {
			message = fmt.Sprintf("Webhook %s a refusé (HTTP %d)", trigger, reponse.StatusCode)
		}
		return nil, Err("UserLambdaValidationException", message)
	}
	if doc == nil {
		if len(bytes.TrimSpace(corps)) == 0 {
			return map[string]any{}, nil
		}
		return nil, Err("UserLambdaValidationException", "Webhook "+trigger+" : réponse JSON invalide")
	}
	if msg, _ := doc["error"].(string); msg != "" {
		return nil, Err("UserLambdaValidationException", msg)
	}
	if resp, ok := doc["response"].(map[string]any); ok {
		return resp, nil
	}
	return doc, nil
}

func attributsAny(u *Utilisateur) map[string]any {
	out := map[string]any{}
	if u != nil {
		for k, v := range u.Attributes {
			out[k] = v
		}
	}
	return out
}

// webhookPreSignUp : peut refuser (erreur) ou auto-confirmer/vérifier.
func (s *Service) webhookPreSignUp(pool *Pool, clientID, username string, attributs map[string]string) (map[string]any, error) {
	attrs := map[string]any{}
	for k, v := range attributs {
		attrs[k] = v
	}
	return s.appelerWebhook(pool, "pre-signup", "PreSignUp_SignUp", username, clientID,
		map[string]any{"userAttributes": attrs, "validationData": map[string]any{}})
}

func (s *Service) webhookPostConfirmation(pool *Pool, clientID string, u *Utilisateur) {
	// Non bloquant : l'échec est ignoré (documenté), le compte est confirmé.
	_, _ = s.appelerWebhook(pool, "post-confirmation", "PostConfirmation_ConfirmSignUp", u.Username, clientID,
		map[string]any{"userAttributes": attributsAny(u)})
}

func (s *Service) webhookPreAuth(pool *Pool, clientID string, u *Utilisateur) error {
	_, err := s.appelerWebhook(pool, "pre-authentication", "PreAuthentication_Authentication", u.Username, clientID,
		map[string]any{"userAttributes": attributsAny(u), "validationData": map[string]any{}, "userNotFound": false})
	return err
}

func (s *Service) webhookPostAuth(pool *Pool, clientID string, u *Utilisateur) {
	_, _ = s.appelerWebhook(pool, "post-authentication", "PostAuthentication_Authentication", u.Username, clientID,
		map[string]any{"userAttributes": attributsAny(u), "newDeviceUsed": false})
}

// webhookCustomMessage personnalise le message livré localement.
// Non bloquant : en cas d'échec, le message par défaut est utilisé.
func (s *Service) webhookCustomMessage(pool *Pool, u *Utilisateur, typ, code string) string {
	source := "CustomMessage_SignUp"
	switch typ {
	case "reset":
		source = "CustomMessage_ForgotPassword"
	case "sms", "sms-otp":
		source = "CustomMessage_Authentication"
	case "email-otp":
		source = "CustomMessage_Authentication"
	}
	resp, err := s.appelerWebhook(pool, "custom-message", source, u.Username, "",
		map[string]any{"userAttributes": attributsAny(u), "codeParameter": code,
			"usernameParameter": u.Username, "linkParameter": ""})
	if err != nil || resp == nil {
		return ""
	}
	for _, cle := range []string{"emailMessage", "smsMessage", "message"} {
		if msg, _ := resp[cle].(string); msg != "" {
			return strings.ReplaceAll(msg, "{####}", code)
		}
	}
	return ""
}

// migrerUtilisateur : webhook UserMigration. Le mot de passe est vérifié
// à l'extérieur ; si le webhook répond des attributs, le compte local
// est créé confirmé avec ce mot de passe. Retourne nil si pas de webhook
// ou migration refusée sans erreur bloquante documentée.
func (s *Service) migrerUtilisateur(pool *Pool, clientID, username, motDePasse, source string) (*Utilisateur, error) {
	if WebhookConfigure(pool, "user-migration") == "" {
		return nil, nil
	}
	requete := map[string]any{"password": motDePasse, "validationData": map[string]any{}}
	resp, err := s.appelerWebhook(pool, "user-migration", source, username, clientID, requete)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, nil
	}
	attrsBruts, _ := resp["userAttributes"].(map[string]any)
	if len(attrsBruts) == 0 {
		return nil, nil
	}
	attributs := map[string]string{}
	for k, v := range attrsBruts {
		if chaine, ok := v.(string); ok {
			attributs[k] = chaine
		}
	}
	if attributs["email"] == "" && strings.Contains(username, "@") {
		attributs["email"] = username
		attributs["email_verified"] = "true"
	}
	sub, err := s.uuid()
	if err != nil {
		return nil, err
	}
	attributs["sub"] = sub
	maintenant := s.Horloge.Maintenant()
	statut := "CONFIRMED"
	if final, _ := resp["finalUserStatus"].(string); final == "RESET_REQUIRED" {
		statut = "RESET_REQUIRED"
	}
	u := &Utilisateur{Sub: sub, PoolID: pool.ID, Username: username, Status: statut,
		Enabled: true, Attributes: attributs, CreatedAt: maintenant, UpdatedAt: maintenant}
	if motDePasse != "" {
		if err := s.definirMotDePasse(u, motDePasse); err != nil {
			return nil, err
		}
	}
	if err := s.Stockage.PutUtilisateur(u); err != nil {
		return nil, err
	}
	return u, nil
}

// --- Fédération : liaison d'identités externes ---

// StatutFedere : compte créé par une connexion fédérée, sans mot de passe
// local. Un compte local relié à un fournisseur garde le sien.
const StatutFedere = "EXTERNAL_PROVIDER"

// UtilisateurParIdentite retrouve l'utilisateur lié à (provider, userId).
func (s *Service) UtilisateurParIdentite(poolID, provider, userID string) (*Utilisateur, error) {
	utilisateurs, err := s.Stockage.ListUtilisateurs(poolID)
	if err != nil {
		return nil, err
	}
	for _, u := range utilisateurs {
		for _, id := range u.Identities {
			if id.ProviderName == provider && id.UserID == userID {
				return u, nil
			}
		}
	}
	return nil, nil
}

// LierIdentite rattache une identité externe ; conflit si déjà liée à
// un autre utilisateur du pool.
func (s *Service) LierIdentite(u *Utilisateur, id IdentiteLiee) error {
	existant, err := s.UtilisateurParIdentite(u.PoolID, id.ProviderName, id.UserID)
	if err != nil {
		return err
	}
	if existant != nil && existant.Sub != u.Sub {
		return Err("InvalidParameterException",
			"Identity "+id.ProviderName+"/"+id.UserID+" is already linked to another user")
	}
	for _, deja := range u.Identities {
		if deja.ProviderName == id.ProviderName && deja.UserID == id.UserID {
			return nil
		}
	}
	if id.DateCreated.IsZero() {
		id.DateCreated = s.Horloge.Maintenant()
	}
	u.Identities = append(u.Identities, id)
	u.UpdatedAt = s.Horloge.Maintenant()
	return s.Stockage.PutUtilisateur(u)
}

// AdminLinkProviderForUser / AdminDisableProviderForUser (phase 4).
func (s *Service) AdminLinkProviderForUser(poolID, username, provider, providerUserID string) error {
	u, err := s.utilisateur(poolID, username)
	if err != nil {
		return err
	}
	// Une identité ne se relie qu'une fois : les deux refus d'AWS.
	relie, err := s.UtilisateurParIdentite(poolID, provider, providerUserID)
	if err != nil {
		return err
	}
	if relie != nil && relie.Sub == u.Sub {
		return ErrInvalidParam("SourceUser is already linked to DestinationUser")
	}
	if relie != nil && relie.PasswordHash != "" {
		return ErrInvalidParam("Invalid SourceUser: Cognito users with a username/password may not be passed in as a SourceUser, only as a DestinationUser")
	}
	typ := "OIDC"
	if idp, err := s.DescribeIdentityProvider(poolID, provider); err == nil && idp != nil {
		typ = idp.Type
	}
	return s.LierIdentite(u, IdentiteLiee{ProviderName: provider, ProviderType: typ,
		UserID: providerUserID, Issuer: s.EmetteurIdP(poolID, provider)})
}

func (s *Service) AdminDisableProviderForUser(poolID, username, provider, providerUserID string) error {
	u, err := s.utilisateur(poolID, username)
	if err != nil {
		return err
	}
	var gardees []IdentiteLiee
	trouve := false
	for _, id := range u.Identities {
		if id.ProviderName == provider && (providerUserID == "" || id.UserID == providerUserID) {
			trouve = true
			continue
		}
		gardees = append(gardees, id)
	}
	if !trouve {
		return ErrInvalidParam("Provider identity not found for user")
	}
	u.Identities = gardees
	u.UpdatedAt = s.Horloge.Maintenant()
	return s.Stockage.PutUtilisateur(u)
}

// DelierIdentite retire une identité externe du compte auquel elle est
// reliée, retrouvé par elle seule comme le fait AWS.
func (s *Service) DelierIdentite(poolID, provider, providerUserID string) error {
	u, err := s.UtilisateurParIdentite(poolID, provider, providerUserID)
	if err != nil {
		return err
	}
	if u == nil {
		return ErrInvalidParam("Account isn't linked to anyone else, verify that the account has been linked")
	}
	return s.AdminDisableProviderForUser(poolID, u.Username, provider, providerUserID)
}

// EmetteurIdP : émetteur local de l'IdP simulé intégré.
func (s *Service) EmetteurIdP(poolID, provider string) string {
	return strings.TrimSuffix(s.Endpoint, "/") + "/idp/" + poolID + "/" + provider
}

// CreerOuLierFedera : connexion fédérée. Retrouve l'identité liée, sinon
// lie à un compte existant de même email vérifié si le pool l'autorise
// (details["linkByEmail"]="true" sur l'IdP), sinon crée le compte
// fédéré (username ProviderName_userId avec sa casse, statut
// EXTERNAL_PROVIDER, comme Cognito).
func (s *Service) CreerOuLierFedera(pool *Pool, idp *IdentityProvider, claims map[string]string) (*Utilisateur, error) {
	userID := claims["sub"]
	if userID == "" {
		userID = claims["email"]
	}
	if userID == "" {
		return nil, ErrInvalidParam("Federated identity has no subject")
	}
	if u, err := s.UtilisateurParIdentite(pool.ID, idp.Name, userID); err != nil {
		return nil, err
	} else if u != nil {
		if !u.Enabled {
			return nil, ErrNotAuthorized("User is disabled.")
		}
		return u, nil
	}
	// Mapping claims -> attributs : AttributeMapping destination -> claim.
	attributs := map[string]string{}
	if len(idp.AttributeMapping) > 0 {
		for destination, claim := range idp.AttributeMapping {
			if v := claims[claim]; v != "" {
				attributs[destination] = v
			}
		}
	} else {
		for _, nom := range []string{"email", "name", "given_name", "family_name", "phone_number", "picture"} {
			if v := claims[nom]; v != "" {
				attributs[nom] = v
			}
		}
	}
	if attributs["email"] != "" {
		attributs["email"] = NormaliserUsername(attributs["email"])
		if claims["email_verified"] == "true" {
			attributs["email_verified"] = "true"
		}
	}
	identite := IdentiteLiee{ProviderName: idp.Name, ProviderType: idp.Type,
		UserID: userID, Issuer: s.EmetteurIdP(pool.ID, idp.Name), Primary: true}
	// Liaison par email vérifié, seulement si explicitement activée.
	if idp.Details["linkByEmail"] == "true" && attributs["email_verified"] == "true" {
		if existant, err := s.resoudreIdentifiant(pool, attributs["email"]); err == nil && existant != nil {
			if err := s.LierIdentite(existant, identite); err != nil {
				return nil, err
			}
			return existant, nil
		}
	}
	sub, err := s.uuid()
	if err != nil {
		return nil, err
	}
	attributs["sub"] = sub
	maintenant := s.Horloge.Maintenant()
	username := idp.Name + "_" + userID
	u := &Utilisateur{Sub: sub, PoolID: pool.ID, Username: username, Status: StatutFedere,
		Enabled: true, Attributes: attributs, Identities: []IdentiteLiee{identite},
		CreatedAt: maintenant, UpdatedAt: maintenant}
	if err := s.Stockage.PutUtilisateur(u); err != nil {
		return nil, err
	}
	return u, nil
}

// --- Identity Pools simulés ---

type RegleRole struct {
	Claim string `json:"claim"` // ex. cognito:groups ou email
	Value string `json:"value"`
	Role  string `json:"role"` // ARN simulé
}

type FournisseurIdentityPool struct {
	ProviderName string `json:"providerName"` // issuer du user pool
	ClientID     string `json:"clientId,omitempty"`
}

type IdentityPool struct {
	ID                   string                    `json:"id"`
	Name                 string                    `json:"name"`
	AllowUnauthenticated bool                      `json:"allowUnauthenticated"`
	Providers            []FournisseurIdentityPool `json:"providers,omitempty"`
	AuthenticatedRole    string                    `json:"authenticatedRole,omitempty"`
	UnauthenticatedRole  string                    `json:"unauthenticatedRole,omitempty"`
	RoleRules            []RegleRole               `json:"roleRules,omitempty"`
	CreatedAt            time.Time                 `json:"createdAt"`
	UpdatedAt            time.Time                 `json:"updatedAt,omitempty"`
}

const kindIdentityPool = "identity-pool"
const kindIdentite = "identite"

type Identite struct {
	ID             string            `json:"id"`
	IdentityPoolID string            `json:"identityPoolId"`
	Sub            string            `json:"sub,omitempty"` // sub user pool si authentifié
	Issuer         string            `json:"issuer,omitempty"`
	Groups         []string          `json:"groups,omitempty"`
	Claims         map[string]string `json:"claims,omitempty"`
	CreatedAt      time.Time         `json:"createdAt"`
}

func (s *Service) CreateIdentityPool(nom string, allowUnauth bool, providers []FournisseurIdentityPool) (*IdentityPool, error) {
	if strings.TrimSpace(nom) == "" {
		return nil, ErrInvalidParam("IdentityPoolName is required")
	}
	region := "eu-west-3"
	id, err := s.uuid()
	if err != nil {
		return nil, err
	}
	maintenant := s.Horloge.Maintenant()
	ip := &IdentityPool{ID: region + ":" + id, Name: nom, AllowUnauthenticated: allowUnauth,
		Providers: providers, CreatedAt: maintenant, UpdatedAt: maintenant,
		AuthenticatedRole:   "arn:aws:iam::000000000000:role/gognito-authenticated",
		UnauthenticatedRole: "arn:aws:iam::000000000000:role/gognito-unauthenticated"}
	return ip, s.putObjet(kindIdentityPool, ip.ID, "", ip)
}

func (s *Service) DescribeIdentityPool(id string) (*IdentityPool, error) {
	ip, err := getObjet[IdentityPool](s, kindIdentityPool, id)
	if err != nil {
		return nil, err
	}
	if ip == nil {
		return nil, Err("ResourceNotFoundException", "Identity pool "+id+" does not exist.")
	}
	return ip, nil
}

func (s *Service) ListIdentityPools(limite int, token string) ([]*IdentityPool, string, error) {
	liste, err := listObjets[IdentityPool](s, kindIdentityPool, "")
	if err != nil {
		return nil, "", err
	}
	return paginer(liste, limite, token)
}

func (s *Service) UpdateIdentityPool(id, nom string, allowUnauth *bool, providers []FournisseurIdentityPool) (*IdentityPool, error) {
	ip, err := s.DescribeIdentityPool(id)
	if err != nil {
		return nil, err
	}
	if nom != "" {
		ip.Name = nom
	}
	if allowUnauth != nil {
		ip.AllowUnauthenticated = *allowUnauth
	}
	if providers != nil {
		ip.Providers = providers
	}
	ip.UpdatedAt = s.Horloge.Maintenant()
	return ip, s.putObjet(kindIdentityPool, ip.ID, "", ip)
}

func (s *Service) DeleteIdentityPool(id string) error {
	if _, err := s.DescribeIdentityPool(id); err != nil {
		return err
	}
	identites, _ := listObjets[Identite](s, kindIdentite, "")
	for _, idn := range identites {
		if idn.IdentityPoolID == id {
			_ = s.Stockage.DeleteObjet(kindIdentite, idn.ID)
		}
	}
	return s.Stockage.DeleteObjet(kindIdentityPool, id)
}

// SetIdentityPoolRoles : rôles authentifié/invité + règles claim -> rôle.
func (s *Service) SetIdentityPoolRoles(id, authRole, unauthRole string, regles []RegleRole) (*IdentityPool, error) {
	ip, err := s.DescribeIdentityPool(id)
	if err != nil {
		return nil, err
	}
	if authRole != "" {
		ip.AuthenticatedRole = authRole
	}
	if unauthRole != "" {
		ip.UnauthenticatedRole = unauthRole
	}
	if regles != nil {
		ip.RoleRules = regles
	}
	ip.UpdatedAt = s.Horloge.Maintenant()
	return ip, s.putObjet(kindIdentityPool, ip.ID, "", ip)
}

// validerLogins vérifie les id tokens fournis (issuer -> token).
func (s *Service) validerLogins(ip *IdentityPool, logins map[string]string) (sub, issuer string, groupes []string, claims map[string]string, err error) {
	claims = map[string]string{}
	for iss, token := range logins {
		// Fournisseurs configurés pour cet issuer (revue PR #5) :
		// l'audience du token doit correspondre au ClientId configuré,
		// un token émis pour un autre client du même pool est refusé.
		var fournisseurs []FournisseurIdentityPool
		for _, p := range ip.Providers {
			if p.ProviderName == iss {
				fournisseurs = append(fournisseurs, p)
			}
		}
		if len(ip.Providers) > 0 && len(fournisseurs) == 0 {
			return "", "", nil, nil, ErrInvalidParam("Login provider " + iss + " is not configured for this identity pool")
		}
		bruts, err := s.ValiderIdToken(token)
		if err != nil {
			return "", "", nil, nil, ErrNotAuthorized("Invalid login token")
		}
		if bruts["iss"] != iss {
			return "", "", nil, nil, ErrNotAuthorized("Invalid login token issuer")
		}
		if len(fournisseurs) > 0 {
			aud, _ := bruts["aud"].(string)
			audienceOK := false
			for _, p := range fournisseurs {
				if p.ClientID == "" || p.ClientID == aud {
					audienceOK = true
				}
			}
			if !audienceOK {
				return "", "", nil, nil, ErrNotAuthorized("Invalid login token audience")
			}
		}
		sub, _ = bruts["sub"].(string)
		issuer = iss
		if gs, ok := bruts["cognito:groups"].([]any); ok {
			for _, g := range gs {
				if chaine, ok := g.(string); ok {
					groupes = append(groupes, chaine)
				}
			}
		}
		for k, v := range bruts {
			if chaine, ok := v.(string); ok {
				claims[k] = chaine
			}
		}
	}
	return sub, issuer, groupes, claims, nil
}

// GetId : identité stable par (identity pool, sub) ; invité si autorisé.
func (s *Service) GetId(identityPoolID string, logins map[string]string) (*Identite, error) {
	ip, err := s.DescribeIdentityPool(identityPoolID)
	if err != nil {
		return nil, err
	}
	sub, issuer, groupes, claims, err := s.validerLogins(ip, logins)
	if err != nil {
		return nil, err
	}
	if sub == "" && !ip.AllowUnauthenticated {
		return nil, ErrNotAuthorized("Unauthenticated identities are not allowed for this identity pool")
	}
	identites, _ := listObjets[Identite](s, kindIdentite, "")
	for _, idn := range identites {
		if idn.IdentityPoolID == ip.ID && sub != "" && idn.Sub == sub && idn.Issuer == issuer {
			idn.Groups, idn.Claims = groupes, claims
			_ = s.putObjet(kindIdentite, idn.ID, "", idn)
			return idn, nil
		}
	}
	uuid, err := s.uuid()
	if err != nil {
		return nil, err
	}
	region := strings.SplitN(ip.ID, ":", 2)[0]
	idn := &Identite{ID: region + ":" + uuid, IdentityPoolID: ip.ID, Sub: sub,
		Issuer: issuer, Groups: groupes, Claims: claims, CreatedAt: s.Horloge.Maintenant()}
	return idn, s.putObjet(kindIdentite, idn.ID, "", idn)
}

func (s *Service) identite(id string) (*Identite, error) {
	idn, err := getObjet[Identite](s, kindIdentite, id)
	if err != nil {
		return nil, err
	}
	if idn == nil {
		return nil, Err("ResourceNotFoundException", "Identity "+id+" does not exist.")
	}
	return idn, nil
}

// GetOpenIdToken : JWT signé localement (clé de l'identity pool).
func (s *Service) GetOpenIdToken(identityID string, logins map[string]string) (string, *Identite, error) {
	idn, err := s.identite(identityID)
	if err != nil {
		return "", nil, err
	}
	ip, err := s.DescribeIdentityPool(idn.IdentityPoolID)
	if err != nil {
		return "", nil, err
	}
	if len(logins) > 0 {
		sub, issuer, groupes, claims, err := s.validerLogins(ip, logins)
		if err != nil {
			return "", nil, err
		}
		if sub == "" {
			return "", nil, ErrNotAuthorized("Invalid login token")
		}
		if idn.Sub != "" && (sub != idn.Sub || (idn.Issuer != "" && issuer != idn.Issuer)) {
			return "", nil, ErrNotAuthorized("Login does not match identity")
		}
		idn.Sub, idn.Issuer, idn.Groups, idn.Claims = sub, issuer, groupes, claims
		_ = s.putObjet(kindIdentite, idn.ID, "", idn)
	} else if idn.Sub != "" {
		// Un IdentityId connu n'est pas une preuve de connexion : sans
		// Logins valides, pas de token authentifié ni de credentials
		// au rôle authentifié (revue PR #5).
		return "", nil, ErrNotAuthorized("Logins are required for an authenticated identity")
	} else if !ip.AllowUnauthenticated {
		return "", nil, ErrNotAuthorized("Unauthenticated identities are not allowed for this identity pool")
	}
	maintenant := s.Horloge.Maintenant()
	amr := []string{"unauthenticated"}
	if idn.Sub != "" {
		amr = []string{"authenticated", idn.Issuer}
	}
	token, err := s.SignerJWTPool(ip.ID, map[string]any{
		"iss": "cognito-identity.amazonaws.com", "aud": ip.ID, "sub": idn.ID,
		"exp": maintenant.Add(time.Hour).Unix(), "iat": maintenant.Unix(), "amr": amr,
	})
	return token, idn, err
}

// ResoudreRole : première règle claim/groupe correspondante, sinon rôle
// authentifié ou invité du pool.
func ResoudreRole(ip *IdentityPool, idn *Identite) string {
	for _, regle := range ip.RoleRules {
		if regle.Claim == "cognito:groups" {
			for _, g := range idn.Groups {
				if g == regle.Value {
					return regle.Role
				}
			}
			continue
		}
		if idn.Claims[regle.Claim] == regle.Value && regle.Value != "" {
			return regle.Role
		}
	}
	if idn.Sub != "" {
		return ip.AuthenticatedRole
	}
	return ip.UnauthenticatedRole
}

type CredentialsSimulees struct {
	AccessKeyID, SecretKey, SessionToken, Role string
	Expiration                                 time.Time
}

// GetCredentialsForIdentity : credentials temporaires FACTICES, bien
// formées mais jamais acceptées par AWS (simulation locale documentée).
func (s *Service) GetCredentialsForIdentity(identityID string, logins map[string]string, customRole string) (*CredentialsSimulees, *Identite, error) {
	_, idn, err := s.GetOpenIdToken(identityID, logins)
	if err != nil {
		return nil, nil, err
	}
	ip, err := s.DescribeIdentityPool(idn.IdentityPoolID)
	if err != nil {
		return nil, nil, err
	}
	role := ResoudreRole(ip, idn)
	if customRole != "" {
		role = customRole
	}
	access, err := s.identifiant(15)
	if err != nil {
		return nil, nil, err
	}
	secret, err := s.identifiant(30)
	if err != nil {
		return nil, nil, err
	}
	session, err := s.identifiant(64)
	if err != nil {
		return nil, nil, err
	}
	access = "ASIA" + strings.ToUpper(strings.NewReplacer("-", "A", "_", "B").Replace(access))[:16]
	return &CredentialsSimulees{AccessKeyID: access, SecretKey: secret,
		SessionToken: session, Role: role,
		Expiration: s.Horloge.Maintenant().Add(time.Hour)}, idn, nil
}

// --- Codes OAuth, sessions hébergées, codes IdP simulé ---

type CodeOAuth struct {
	Hash        string    `json:"hash"`
	PoolID      string    `json:"poolId"`
	ClientID    string    `json:"clientId"`
	Sub         string    `json:"sub"`
	RedirectURI string    `json:"redirectUri"`
	Scope       string    `json:"scope,omitempty"`
	Nonce       string    `json:"nonce,omitempty"`
	PKCE        string    `json:"pkce,omitempty"`
	PKCEMethod  string    `json:"pkceMethod,omitempty"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

const kindCodeOAuth = "code-oauth"
const kindSessionHotee = "session-hotee"
const kindCodeIdP = "code-idp"

type SessionHotee struct {
	Hash      string    `json:"hash"`
	PoolID    string    `json:"poolId"`
	Sub       string    `json:"sub"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Service) CreerCodeOAuth(c *CodeOAuth) (string, error) {
	brut, err := s.jetonOpaque()
	if err != nil {
		return "", err
	}
	c.Hash = HashSHA256(brut)
	c.ExpiresAt = s.Horloge.Maintenant().Add(10 * time.Minute)
	return brut, s.putObjet(kindCodeOAuth, c.Hash, c.PoolID, c)
}

// ConsommerCodeOAuth : usage unique, expiration 10 minutes.
func (s *Service) ConsommerCodeOAuth(brut string) (*CodeOAuth, error) {
	c, err := getObjet[CodeOAuth](s, kindCodeOAuth, HashSHA256(brut))
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, ErrInvalidParam("Invalid authorization code")
	}
	_ = s.Stockage.DeleteObjet(kindCodeOAuth, c.Hash)
	if s.Horloge.Maintenant().After(c.ExpiresAt) {
		return nil, ErrInvalidParam("Authorization code has expired")
	}
	return c, nil
}

func (s *Service) CreerSessionHotee(u *Utilisateur) (string, error) {
	brut, err := s.jetonOpaque()
	if err != nil {
		return "", err
	}
	sess := &SessionHotee{Hash: HashSHA256(brut), PoolID: u.PoolID, Sub: u.Sub,
		ExpiresAt: s.Horloge.Maintenant().Add(8 * time.Hour)}
	return brut, s.putObjet(kindSessionHotee, sess.Hash, u.PoolID, sess)
}

func (s *Service) UtilisateurSessionHotee(brut string) (*Utilisateur, error) {
	if brut == "" {
		return nil, nil
	}
	sess, err := getObjet[SessionHotee](s, kindSessionHotee, HashSHA256(brut))
	if err != nil || sess == nil || s.Horloge.Maintenant().After(sess.ExpiresAt) {
		return nil, err
	}
	u, err := s.Stockage.GetUtilisateurParSub(sess.Sub)
	if err != nil || u == nil || !u.Enabled {
		return nil, err
	}
	return u, nil
}

func (s *Service) SupprimerSessionHotee(brut string) {
	if brut != "" {
		_ = s.Stockage.DeleteObjet(kindSessionHotee, HashSHA256(brut))
	}
}

type CodeIdP struct {
	Hash        string            `json:"hash"`
	PoolID      string            `json:"poolId"`
	Provider    string            `json:"provider"`
	Claims      map[string]string `json:"claims"`
	RedirectURI string            `json:"redirectUri"`
	ExpiresAt   time.Time         `json:"expiresAt"`
}

func (s *Service) CreerCodeIdP(c *CodeIdP) (string, error) {
	brut, err := s.jetonOpaque()
	if err != nil {
		return "", err
	}
	c.Hash = HashSHA256(brut)
	c.ExpiresAt = s.Horloge.Maintenant().Add(10 * time.Minute)
	return brut, s.putObjet(kindCodeIdP, c.Hash, c.PoolID, c)
}

func (s *Service) ConsommerCodeIdP(brut string) (*CodeIdP, error) {
	c, err := getObjet[CodeIdP](s, kindCodeIdP, HashSHA256(brut))
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, ErrInvalidParam("Invalid IdP code")
	}
	_ = s.Stockage.DeleteObjet(kindCodeIdP, c.Hash)
	if s.Horloge.Maintenant().After(c.ExpiresAt) {
		return nil, ErrInvalidParam("IdP code has expired")
	}
	return c, nil
}
