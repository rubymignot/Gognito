package protocole

// Phase 4 : Hosted UI/OIDC, fédération simulée, webhooks, identity
// pools, OTP et WebAuthn (authentificateur virtuel de test).

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
	"github.com/nicolachoquet06250/Gognito/internal/stockage"
)

func clientSansRedirection() *http.Client {
	return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func requete(t *testing.T, client *http.Client, methode, url string, form url.Values, cookies []*http.Cookie) (*http.Response, string) {
	t.Helper()
	var corps io.Reader
	if form != nil {
		corps = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(methode, url, corps)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	reponse, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	brut, _ := io.ReadAll(reponse.Body)
	return reponse, string(brut)
}

func creerUtilisateurPhase4(t *testing.T, env *environnement, poolID, email, motDePasse string) {
	t.Helper()
	statut, corps := env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": email, "MessageAction": "SUPPRESS",
		"UserAttributes": []map[string]string{{"Name": "email", "Value": email}, {"Name": "email_verified", "Value": "true"}},
	})
	if statut != 200 {
		t.Fatalf("AdminCreateUser %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": email, "Password": motDePasse, "Permanent": true})
	if statut != 200 {
		t.Fatalf("AdminSetUserPassword %d %v", statut, corps)
	}
}

func creerClientOAuth(t *testing.T, env *environnement, poolID string, extra map[string]any) (string, string) {
	t.Helper()
	req := map[string]any{
		"UserPoolId": poolID, "ClientName": "oauth-web", "GenerateSecret": true,
		"CallbackURLs":       []string{"http://localhost:3000/callback"},
		"LogoutURLs":         []string{"http://localhost:3000/"},
		"AllowedOAuthFlows":  []string{"code", "implicit", "client_credentials"},
		"AllowedOAuthScopes": []string{"openid", "profile", "email", "https://api.exemple.fr/lire"},
		"ExplicitAuthFlows":  []string{"ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_AUTH", "ALLOW_CUSTOM_AUTH"},
	}
	for k, v := range extra {
		req[k] = v
	}
	statut, corps := env.appel(t, "CreateUserPoolClient", req)
	if statut != 200 {
		t.Fatalf("CreateUserPoolClient OAuth %d %v", statut, corps)
	}
	client := corps["UserPoolClient"].(map[string]any)
	secret, _ := client["ClientSecret"].(string)
	return client["ClientId"].(string), secret
}

func TestOAuthCodePKCEHostedUI(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, _, _ := creerPoolClient(t, env, "app-oauth", false)
	clientID, secret := creerClientOAuth(t, env, poolID, nil)
	creerUtilisateurPhase4(t, env, poolID, "lea@exemple.fr", "Definitif1")
	httpClient := clientSansRedirection()
	base := env.serveur.URL

	// Discovery par pool.
	reponse, corps := requete(t, httpClient, "GET", base+"/"+poolID+"/.well-known/openid-configuration", nil, nil)
	if reponse.StatusCode != 200 || !strings.Contains(corps, `"issuer"`) || !strings.Contains(corps, "/oauth2/token") {
		t.Fatalf("discovery %d %s", reponse.StatusCode, corps)
	}
	// redirect_uri non enregistrée refusée sans redirection.
	params := url.Values{"client_id": {clientID}, "response_type": {"code"},
		"redirect_uri": {"http://evil.exemple.fr/cb"}, "scope": {"openid"}}
	reponse, _ = requete(t, httpClient, "GET", base+"/oauth2/authorize?"+params.Encode(), nil, nil)
	if reponse.StatusCode != 400 {
		t.Fatalf("redirect_uri invalide : %d", reponse.StatusCode)
	}
	// Authorize sans session -> page hébergée.
	verifier := "verificateur-pkce-de-test-0123456789-abcdefghij"
	h := sha256.Sum256([]byte(verifier))
	params.Set("redirect_uri", "http://localhost:3000/callback")
	params.Set("scope", "openid profile email")
	params.Set("state", "etat-123")
	params.Set("nonce", "nonce-456")
	params.Set("code_challenge", base64.RawURLEncoding.EncodeToString(h[:]))
	params.Set("code_challenge_method", "S256")
	reponse, _ = requete(t, httpClient, "GET", base+"/oauth2/authorize?"+params.Encode(), nil, nil)
	if reponse.StatusCode != 302 || !strings.HasPrefix(reponse.Header.Get("Location"), "/login?") {
		t.Fatalf("authorize sans session : %d %s", reponse.StatusCode, reponse.Header.Get("Location"))
	}
	loginURL, _ := url.Parse(reponse.Header.Get("Location"))
	oauth := loginURL.Query().Get("oauth")
	// Page login hébergée.
	reponse, corps = requete(t, httpClient, "GET", base+reponse.Header.Get("Location"), nil, nil)
	if reponse.StatusCode != 200 || !strings.Contains(corps, "Connexion") {
		t.Fatalf("page login %d", reponse.StatusCode)
	}
	// Connexion hébergée -> cookie + retour authorize.
	reponse, _ = requete(t, httpClient, "POST", base+"/login", url.Values{
		"client_id": {clientID}, "oauth": {oauth},
		"username": {"lea@exemple.fr"}, "password": {"Definitif1"}}, nil)
	if reponse.StatusCode != 302 {
		t.Fatalf("POST login %d", reponse.StatusCode)
	}
	cookies := reponse.Cookies()
	if len(cookies) == 0 {
		t.Fatal("cookie de session hébergée attendu")
	}
	reponse, _ = requete(t, httpClient, "GET", base+reponse.Header.Get("Location"), nil, cookies)
	if reponse.StatusCode != 302 || !strings.HasPrefix(reponse.Header.Get("Location"), "http://localhost:3000/callback?") {
		t.Fatalf("authorize après login : %d %s", reponse.StatusCode, reponse.Header.Get("Location"))
	}
	retour, _ := url.Parse(reponse.Header.Get("Location"))
	code := retour.Query().Get("code")
	if code == "" || retour.Query().Get("state") != "etat-123" {
		t.Fatalf("code/state absents : %s", retour)
	}
	// Échange code + PKCE + secret.
	reponse, corps = requete(t, httpClient, "POST", base+"/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"http://localhost:3000/callback"},
		"client_id":    {clientID}, "client_secret": {secret},
		"code_verifier": {verifier}}, nil)
	if reponse.StatusCode != 200 {
		t.Fatalf("token %d %s", reponse.StatusCode, corps)
	}
	var jetons map[string]any
	if json.Unmarshal([]byte(corps), &jetons) != nil || jetons["access_token"] == "" || jetons["refresh_token"] == "" {
		t.Fatalf("jetons OAuth incomplets : %s", corps)
	}
	claims := decoderClaims(t, jetons["id_token"].(string))
	if claims["nonce"] != "nonce-456" || claims["email"] != "lea@exemple.fr" {
		t.Fatalf("claims id_token : %v", claims)
	}
	// Code à usage unique.
	reponse, _ = requete(t, httpClient, "POST", base+"/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"client_id": {clientID}, "client_secret": {secret}, "code_verifier": {verifier}}, nil)
	if reponse.StatusCode != 400 {
		t.Fatalf("code réutilisé accepté : %d", reponse.StatusCode)
	}
	// userInfo avec scope email/profile.
	req, _ := http.NewRequest("GET", base+"/oauth2/userInfo", nil)
	req.Header.Set("Authorization", "Bearer "+jetons["access_token"].(string))
	reponseUI, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	corpsUI, _ := io.ReadAll(reponseUI.Body)
	reponseUI.Body.Close()
	if reponseUI.StatusCode != 200 || !strings.Contains(string(corpsUI), "lea@exemple.fr") {
		t.Fatalf("userInfo %d %s", reponseUI.StatusCode, corpsUI)
	}
	// Refresh OAuth.
	reponse, corps = requete(t, httpClient, "POST", base+"/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {jetons["refresh_token"].(string)},
		"client_id": {clientID}, "client_secret": {secret}}, nil)
	if reponse.StatusCode != 200 || !strings.Contains(corps, "access_token") {
		t.Fatalf("refresh OAuth %d %s", reponse.StatusCode, corps)
	}
	// client_credentials avec scope resource server.
	reponse, corps = requete(t, httpClient, "POST", base+"/oauth2/token", url.Values{
		"grant_type": {"client_credentials"}, "scope": {"https://api.exemple.fr/lire"},
		"client_id": {clientID}, "client_secret": {secret}}, nil)
	if reponse.StatusCode != 200 || strings.Contains(corps, "id_token") {
		t.Fatalf("client_credentials %d %s", reponse.StatusCode, corps)
	}
	var cc map[string]any
	_ = json.Unmarshal([]byte(corps), &cc)
	claimsCC := decoderClaims(t, cc["access_token"].(string))
	if claimsCC["scope"] != "https://api.exemple.fr/lire" || claimsCC["sub"] != clientID {
		t.Fatalf("claims client_credentials : %v", claimsCC)
	}
	// Implicit avec session.
	params.Set("response_type", "token id_token")
	reponse, _ = requete(t, httpClient, "GET", base+"/oauth2/authorize?"+params.Encode(), nil, cookies)
	if reponse.StatusCode != 302 || !strings.Contains(reponse.Header.Get("Location"), "#") ||
		!strings.Contains(reponse.Header.Get("Location"), "access_token=") {
		t.Fatalf("implicit : %d %s", reponse.StatusCode, reponse.Header.Get("Location"))
	}
	// Logout vers URL enregistrée.
	reponse, _ = requete(t, httpClient, "GET",
		base+"/logout?client_id="+clientID+"&logout_uri="+url.QueryEscape("http://localhost:3000/")+"&state=fin",
		nil, cookies)
	if reponse.StatusCode != 302 || reponse.Header.Get("Location") != "http://localhost:3000/?state=fin" {
		t.Fatalf("logout : %d %s", reponse.StatusCode, reponse.Header.Get("Location"))
	}
}

func TestFederationSimuleeEtLiaison(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, _, _ := creerPoolClient(t, env, "app-fed", false)
	clientID, secret := creerClientOAuth(t, env, poolID, map[string]any{
		"SupportedIdentityProviders": []string{"COGNITO", "GoogleSimule", "SAMLSimule"}})
	statut, corps := env.appel(t, "CreateIdentityProvider", map[string]any{
		"UserPoolId": poolID, "ProviderName": "GoogleSimule", "ProviderType": "OIDC",
		"ProviderDetails": map[string]string{"linkByEmail": "true",
			"testUsers": `[{"sub":"g-1","email":"fed@exemple.fr","name":"Fed Erated"}]`},
		"AttributeMapping": map[string]string{"email": "email", "name": "name"},
	})
	if statut != 200 {
		t.Fatalf("CreateIdentityProvider %d %v", statut, corps)
	}
	httpClient := clientSansRedirection()
	base := env.serveur.URL
	params := url.Values{"client_id": {clientID}, "response_type": {"code"},
		"redirect_uri": {"http://localhost:3000/callback"}, "scope": {"openid email"},
		"identity_provider": {"GoogleSimule"}, "state": {"s1"}}
	reponse, _ := requete(t, httpClient, "GET", base+"/oauth2/authorize?"+params.Encode(), nil, nil)
	if reponse.StatusCode != 302 || !strings.Contains(reponse.Header.Get("Location"), "/idp/"+poolID+"/GoogleSimule/authorize") {
		t.Fatalf("redirection IdP : %d %s", reponse.StatusCode, reponse.Header.Get("Location"))
	}
	reponse, page := requete(t, httpClient, "GET", base+reponse.Header.Get("Location"), nil, nil)
	if reponse.StatusCode != 200 || !strings.Contains(page, "fed@exemple.fr") {
		t.Fatalf("page IdP simulé %d", reponse.StatusCode)
	}
	// Soumission de l'identité de test : on reconstruit le formulaire.
	idpParams, _ := url.Parse(reponse.Request.URL.String())
	_ = idpParams
	// Récupérer redirect_uri/state depuis l'URL d'authorize IdP.
	authorizeURL := base + "/idp/" + poolID + "/GoogleSimule/authorize?" + url.Values{
		"client_id": {clientID}, "response_type": {"code"},
		"redirect_uri": {"http://localhost:9229/oauth2/idpresponse"},
		"state":        {base64.RawURLEncoding.EncodeToString([]byte(params.Encode()))}}.Encode()
	_ = authorizeURL
	reponse, _ = requete(t, httpClient, "POST", base+"/idp/"+poolID+"/GoogleSimule/authorize", url.Values{
		"redirect_uri": {"http://localhost:9229/oauth2/idpresponse"},
		"state":        {base64.RawURLEncoding.EncodeToString([]byte(params.Encode()))},
		"client_id":    {clientID}, "sub": {"g-1"}, "email": {"fed@exemple.fr"}, "name": {"Fed Erated"}}, nil)
	if reponse.StatusCode != 302 || !strings.Contains(reponse.Header.Get("Location"), "/oauth2/idpresponse?") {
		t.Fatalf("retour IdP : %d %s", reponse.StatusCode, reponse.Header.Get("Location"))
	}
	retour, _ := url.Parse(reponse.Header.Get("Location"))
	reponse, _ = requete(t, httpClient, "GET", base+"/oauth2/idpresponse?"+retour.RawQuery, nil, nil)
	if reponse.StatusCode != 302 || !strings.Contains(reponse.Header.Get("Location"), "/oauth2/authorize?") {
		t.Fatalf("idpresponse : %d %s", reponse.StatusCode, reponse.Header.Get("Location"))
	}
	cookies := reponse.Cookies()
	reponse, _ = requete(t, httpClient, "GET", base+reponse.Header.Get("Location"), nil, cookies)
	retour, _ = url.Parse(reponse.Header.Get("Location"))
	code := retour.Query().Get("code")
	if code == "" {
		t.Fatalf("code fédéré absent : %s", retour)
	}
	reponse, page = requete(t, httpClient, "POST", base+"/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"client_id": {clientID}, "client_secret": {secret}}, nil)
	if reponse.StatusCode != 200 {
		t.Fatalf("token fédéré %d %s", reponse.StatusCode, page)
	}
	var jetons map[string]any
	_ = json.Unmarshal([]byte(page), &jetons)
	claims := decoderClaims(t, jetons["id_token"].(string))
	identities, _ := claims["identities"].([]any)
	if len(identities) != 1 || claims["email"] != "fed@exemple.fr" || claims["cognito:username"] != "GoogleSimule_g-1" {
		t.Fatalf("claims fédérés : %v", claims)
	}
	// GetUser expose identities.
	statut, corps = env.appel(t, "GetUser", map[string]any{"AccessToken": jetons["access_token"]})
	if statut != 200 || !strings.Contains(fmt.Sprint(corps["UserAttributes"]), "GoogleSimule") {
		t.Fatalf("GetUser identities %d %v", statut, corps)
	}
	// Liaison admin + conflit + déliaison.
	creerUtilisateurPhase4(t, env, poolID, "local@exemple.fr", "Definitif1")
	statut, corps = env.appel(t, "AdminLinkProviderForUser", map[string]any{
		"UserPoolId":      poolID,
		"DestinationUser": map[string]any{"ProviderName": "Cognito", "ProviderAttributeValue": "local@exemple.fr"},
		"SourceUser":      map[string]any{"ProviderName": "GoogleSimule", "ProviderAttributeName": "Cognito_Subject", "ProviderAttributeValue": "g-2"},
	})
	if statut != 200 {
		t.Fatalf("AdminLinkProviderForUser %d %v", statut, corps)
	}
	creerUtilisateurPhase4(t, env, poolID, "autre@exemple.fr", "Definitif1")
	statut, _ = env.appel(t, "AdminLinkProviderForUser", map[string]any{
		"UserPoolId":      poolID,
		"DestinationUser": map[string]any{"ProviderName": "Cognito", "ProviderAttributeValue": "autre@exemple.fr"},
		"SourceUser":      map[string]any{"ProviderName": "GoogleSimule", "ProviderAttributeName": "Cognito_Subject", "ProviderAttributeValue": "g-2"},
	})
	if statut != 400 {
		t.Fatalf("conflit de liaison accepté : %d", statut)
	}
	statut, corps = env.appel(t, "AdminDisableProviderForUser", map[string]any{
		"UserPoolId": poolID, "Username": "local@exemple.fr",
		"Provider": "GoogleSimule", "ProviderUserId": "g-2"})
	if statut != 200 {
		t.Fatalf("AdminDisableProviderForUser %d %v", statut, corps)
	}
	// SAML simulé : métadonnées + assertion locale.
	env.appel(t, "CreateIdentityProvider", map[string]any{
		"UserPoolId": poolID, "ProviderName": "SAMLSimule", "ProviderType": "SAML",
		"ProviderDetails": map[string]string{}})
	reponse, page = requete(t, httpClient, "GET", base+"/saml/"+poolID+"/SAMLSimule/metadata", nil, nil)
	if reponse.StatusCode != 200 || !strings.Contains(page, "EntityDescriptor") {
		t.Fatalf("métadonnées SAML %d %s", reponse.StatusCode, page)
	}
	reponse, page = requete(t, httpClient, "POST", base+"/saml/"+poolID+"/SAMLSimule/sso", url.Values{
		"nameId": {"saml-1"}, "email": {"saml@exemple.fr"}, "name": {"Sam El"}}, nil)
	if reponse.StatusCode != 200 || !strings.Contains(page, "SAMLResponse") {
		t.Fatalf("SSO SAML %d", reponse.StatusCode)
	}
	// Extraire l'assertion encodée du formulaire auto-posté.
	debut := strings.Index(page, `name="SAMLResponse" value="`)
	if debut < 0 {
		t.Fatal("SAMLResponse absente")
	}
	reste := page[debut+len(`name="SAMLResponse" value="`):]
	assertion := reste[:strings.Index(reste, `"`)]
	reponse, page = requete(t, httpClient, "POST", base+"/saml/"+poolID+"/SAMLSimule/acs",
		url.Values{"SAMLResponse": {assertion}}, nil)
	if reponse.StatusCode != 200 || !strings.Contains(page, "saml") {
		t.Fatalf("ACS SAML %d %s", reponse.StatusCode, page)
	}
	statut, corps = env.appel(t, "ListUsers", map[string]any{"UserPoolId": poolID})
	if statut != 200 || !strings.Contains(fmt.Sprint(corps), "SAMLSimule_saml-1") {
		t.Fatalf("utilisateur SAML absent : %v", corps)
	}
}

// TestComptesFederesCommeAWS : ce qu'une application lit et change par
// l'administration quand elle relie ses comptes à un fournisseur externe.
func TestComptesFederesCommeAWS(t *testing.T) {
	for nom, ouvrir := range map[string]func() domaine.Stockage{
		"mémoire": func() domaine.Stockage { return stockage.NouvelleMemoire() },
		"sqlite": func() domaine.Stockage {
			base, err := stockage.OuvrirSQLite(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			return base
		},
	} {
		t.Run(nom, func(t *testing.T) {
			env := nouvelEnvironnement(t, ouvrir())
			poolID, clientID, _ := creerPoolClient(t, env, "app-externe", false)
			pool, err := env.service.DescribeUserPool(poolID)
			if err != nil {
				t.Fatal(err)
			}
			google := &domaine.IdentityProvider{PoolID: poolID, Name: "GoogleSimule", Type: "OIDC"}
			if _, err := env.service.CreerOuLierFedera(pool, google, map[string]string{"sub": "aB-1", "email": "fed@exemple.fr"}); err != nil {
				t.Fatal(err)
			}
			identities := func(corps map[string]any) string {
				attributs, _ := corps["UserAttributes"].([]any)
				for _, brut := range attributs {
					if attribut, _ := brut.(map[string]any); attribut["Name"] == "identities" {
						return attribut["Value"].(string)
					}
				}
				return ""
			}

			// Le compte fédéré : son username garde la casse et se retrouve sans elle.
			for _, username := range []string{"GoogleSimule_aB-1", "googlesimule_ab-1"} {
				statut, corps := env.appel(t, "AdminGetUser", map[string]any{"UserPoolId": poolID, "Username": username})
				if statut != 200 || corps["Username"] != "GoogleSimule_aB-1" || corps["UserStatus"] != "EXTERNAL_PROVIDER" ||
					!strings.Contains(identities(corps), `"primary":true`) {
					t.Fatalf("AdminGetUser %s %d %v", username, statut, corps)
				}
			}
			statut, corps := env.appel(t, "ListUsers", map[string]any{"UserPoolId": poolID, "Filter": `cognito:user_status = "EXTERNAL_PROVIDER"`})
			if comptes, _ := corps["Users"].([]any); statut != 200 || len(comptes) != 1 {
				t.Fatalf("ListUsers des comptes fédérés %d %v", statut, corps)
			}
			statut, corps = env.appel(t, "ForgotPassword", map[string]any{"ClientId": clientID, "Username": "GoogleSimule_aB-1"})
			verifierType(t, statut, corps, "NotAuthorizedException")

			// Le compte local relié, puis délié au format d'AWS : l'identité externe seule.
			creerUtilisateurPhase4(t, env, poolID, "local@exemple.fr", "Definitif1")
			externe := map[string]any{"ProviderName": "GoogleSimule", "ProviderAttributeName": "Cognito_Subject", "ProviderAttributeValue": "g-2"}
			relier := func(username string) (int, map[string]any) {
				return env.appel(t, "AdminLinkProviderForUser", map[string]any{
					"UserPoolId": poolID, "SourceUser": externe,
					"DestinationUser": map[string]any{"ProviderName": "Cognito", "ProviderAttributeValue": username}})
			}
			if statut, corps = relier("local@exemple.fr"); statut != 200 {
				t.Fatalf("AdminLinkProviderForUser %d %v", statut, corps)
			}
			creerUtilisateurPhase4(t, env, poolID, "autre@exemple.fr", "Definitif1")
			for username, message := range map[string]string{
				"local@exemple.fr": "SourceUser is already linked to DestinationUser",
				"autre@exemple.fr": "Invalid SourceUser: Cognito users with a username/password may not be passed in as a SourceUser, only as a DestinationUser",
			} {
				statut, corps = relier(username)
				verifierType(t, statut, corps, "InvalidParameterException")
				if corps["message"] != message {
					t.Fatalf("refus pour %s : %v", username, corps["message"])
				}
			}
			_, corps = env.appel(t, "AdminGetUser", map[string]any{"UserPoolId": poolID, "Username": "local@exemple.fr"})
			if corps["UserStatus"] != "CONFIRMED" || !strings.Contains(identities(corps), `"userId":"g-2"`) {
				t.Fatalf("compte relié %v", corps)
			}
			delier := func() (int, map[string]any) {
				return env.appel(t, "AdminDisableProviderForUser", map[string]any{"UserPoolId": poolID, "User": externe})
			}
			if statut, corps = delier(); statut != 200 {
				t.Fatalf("AdminDisableProviderForUser %d %v", statut, corps)
			}
			_, corps = env.appel(t, "AdminGetUser", map[string]any{"UserPoolId": poolID, "Username": "local@exemple.fr"})
			if identities(corps) != "" {
				t.Fatalf("identité encore reliée %v", corps)
			}
			statut, corps = delier()
			verifierType(t, statut, corps, "InvalidParameterException")
		})
	}
}

func TestWebhooksTriggersEtCustomChallenge(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "app-webhooks", false)
	// Client avec CUSTOM_AUTH + USER_AUTH.
	statut, corps := env.appel(t, "UpdateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID,
		"ExplicitAuthFlows": []string{"ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_CUSTOM_AUTH", "ALLOW_USER_AUTH"}})
	if statut != 200 {
		t.Fatalf("UpdateUserPoolClient %d %v", statut, corps)
	}
	compteurs := map[string]int{}
	webhook := httptestNouveauWebhook(t, func(trigger string, doc map[string]any) (int, map[string]any) {
		compteurs[trigger]++
		req, _ := doc["request"].(map[string]any)
		switch trigger {
		case "PreSignUp_SignUp":
			attrs, _ := req["userAttributes"].(map[string]any)
			email, _ := attrs["email"].(string)
			if strings.HasSuffix(email, "@refuse.exemple.fr") {
				return 400, map[string]any{"error": "Domaine refusé par la logique métier"}
			}
			if strings.HasSuffix(email, "@auto.exemple.fr") {
				return 200, map[string]any{"response": map[string]any{
					"autoConfirmUser": true, "autoVerifyEmail": true}}
			}
			return 200, map[string]any{"response": map[string]any{}}
		case "CustomMessage_SignUp":
			return 200, map[string]any{"response": map[string]any{
				"emailMessage": "Votre code personnalisé : {####}"}}
		case "PreAuthentication_Authentication":
			if doc["userName"] == "bloque@exemple.fr" {
				return 400, map[string]any{"error": "Connexion bloquée par le webhook"}
			}
			return 200, map[string]any{"response": map[string]any{}}
		case "DefineAuthChallenge_Authentication":
			session, _ := req["session"].([]any)
			if len(session) == 0 {
				return 200, map[string]any{"response": map[string]any{"challengeName": "CUSTOM_CHALLENGE"}}
			}
			dernier, _ := session[len(session)-1].(map[string]any)
			if dernier["challengeResult"] == true {
				return 200, map[string]any{"response": map[string]any{"issueTokens": true}}
			}
			return 200, map[string]any{"response": map[string]any{"failAuthentication": true}}
		case "CreateAuthChallenge_Authentication":
			return 200, map[string]any{"response": map[string]any{
				"publicChallengeParameters":  map[string]any{"question": "Quel est le mot magique ?"},
				"privateChallengeParameters": map[string]any{"reponse": "sesame"},
				"challengeMetadata":          "question-1"}}
		case "VerifyAuthChallengeResponse_Authentication":
			priv, _ := req["privateChallengeParameters"].(map[string]any)
			return 200, map[string]any{"response": map[string]any{
				"answerCorrect": req["challengeAnswer"] == priv["reponse"]}}
		case "UserMigration_Authentication":
			if req["password"] == "AncienMotDePasse1" {
				return 200, map[string]any{"response": map[string]any{
					"userAttributes":  map[string]any{"email": doc["userName"], "email_verified": "true", "name": "Migré"},
					"finalUserStatus": "CONFIRMED"}}
			}
			return 200, map[string]any{"response": map[string]any{}}
		}
		return 200, map[string]any{"response": map[string]any{}}
	})
	statut, corps = env.appel(t, "UpdateUserPool", map[string]any{
		"UserPoolId": poolID,
		"LambdaConfig": map[string]string{
			"PreSignUp": webhook, "PostConfirmation": webhook,
			"PreAuthentication": webhook, "PostAuthentication": webhook,
			"CustomMessage": webhook, "UserMigration": webhook,
			"DefineAuthChallenge": webhook, "CreateAuthChallenge": webhook,
			"VerifyAuthChallengeResponse": webhook,
		}})
	if statut != 200 {
		t.Fatalf("UpdateUserPool LambdaConfig %d %v", statut, corps)
	}
	// Pre-signup refus.
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "x@refuse.exemple.fr", "Password": "Definitif1",
		"UserAttributes": []map[string]string{{"Name": "email", "Value": "x@refuse.exemple.fr"}}})
	if statut != 400 || !strings.Contains(fmt.Sprint(corps), "Domaine refusé") {
		t.Fatalf("pre-signup refus attendu : %d %v", statut, corps)
	}
	// Pre-signup auto-confirmation.
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "y@auto.exemple.fr", "Password": "Definitif1",
		"UserAttributes": []map[string]string{{"Name": "email", "Value": "y@auto.exemple.fr"}}})
	if statut != 200 || corps["UserConfirmed"] != true {
		t.Fatalf("auto-confirmation attendue : %d %v", statut, corps)
	}
	// Custom message sur inscription normale.
	statut, _ = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "z@exemple.fr", "Password": "Definitif1",
		"UserAttributes": []map[string]string{{"Name": "email", "Value": "z@exemple.fr"}}})
	if statut != 200 {
		t.Fatalf("SignUp %d", statut)
	}
	trouve := false
	for _, c := range env.codes {
		if c.Username == "z@exemple.fr" && strings.Contains(c.Message, "code personnalisé") && strings.Contains(c.Message, c.Code) {
			trouve = true
		}
	}
	if !trouve {
		t.Fatalf("message personnalisé absent : %+v", env.codes)
	}
	// Pre-auth refus + post-auth compteur.
	creerUtilisateurPhase4(t, env, poolID, "bloque@exemple.fr", "Definitif1")
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "bloque@exemple.fr", "PASSWORD": "Definitif1"}})
	if statut != 400 || !strings.Contains(fmt.Sprint(corps), "bloquée") {
		t.Fatalf("pre-auth refus attendu : %d %v", statut, corps)
	}
	creerUtilisateurPhase4(t, env, poolID, "custom@exemple.fr", "Definitif1")
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "custom@exemple.fr", "PASSWORD": "Definitif1"}})
	if statut != 200 || compteurs["PostAuthentication_Authentication"] == 0 {
		t.Fatalf("post-auth non appelé : %d %v compteurs=%v", statut, corps, compteurs)
	}
	// CUSTOM_AUTH question/réponse.
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "CUSTOM_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "custom@exemple.fr"}})
	if statut != 200 || corps["ChallengeName"] != "CUSTOM_CHALLENGE" {
		t.Fatalf("CUSTOM_CHALLENGE attendu : %d %v", statut, corps)
	}
	params := corps["ChallengeParameters"].(map[string]any)
	if params["question"] == "" {
		t.Fatalf("question publique absente : %v", params)
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "CUSTOM_CHALLENGE", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "custom@exemple.fr", "ANSWER": "sesame"}})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("custom challenge réussi attendu : %d %v", statut, corps)
	}
	// Mauvaise réponse -> échec Define.
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "CUSTOM_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "custom@exemple.fr"}})
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "CUSTOM_CHALLENGE", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "custom@exemple.fr", "ANSWER": "faux"}})
	if statut != 400 {
		t.Fatalf("custom challenge faux accepté : %d %v", statut, corps)
	}
	// Migration à la connexion.
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "migre@exemple.fr", "PASSWORD": "AncienMotDePasse1"}})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("migration attendue : %d %v", statut, corps)
	}
	statut, _ = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "inconnu@exemple.fr", "PASSWORD": "Mauvais1"}})
	if statut != 400 {
		t.Fatalf("migration refusée acceptée : %d", statut)
	}
}

func httptestNouveauWebhook(t *testing.T, handler func(trigger string, doc map[string]any) (int, map[string]any)) string {
	t.Helper()
	serveur := nouveauServeurWebhook(handler)
	t.Cleanup(serveur.Close)
	return serveur.URL
}

func TestIdentityPoolsSimules(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "app-identity", false)
	creerUtilisateurPhase4(t, env, poolID, "admin@exemple.fr", "Definitif1")
	env.appel(t, "CreateGroup", map[string]any{"UserPoolId": poolID, "GroupName": "admins"})
	env.appel(t, "AdminAddUserToGroup", map[string]any{
		"UserPoolId": poolID, "Username": "admin@exemple.fr", "GroupName": "admins"})
	statut, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "admin@exemple.fr", "PASSWORD": "Definitif1"}})
	if statut != 200 {
		t.Fatalf("login %d %v", statut, corps)
	}
	idToken := corps["AuthenticationResult"].(map[string]any)["IdToken"].(string)
	issuer := "http://localhost:9229/" + poolID

	statut, corps = env.appel(t, "CreateIdentityPool", map[string]any{
		"IdentityPoolName": "app-identity", "AllowUnauthenticatedIdentities": false,
		"CognitoIdentityProviders": []map[string]any{{"ProviderName": issuer, "ClientId": clientID}}})
	if statut != 200 {
		t.Fatalf("CreateIdentityPool %d %v", statut, corps)
	}
	identityPoolID := corps["IdentityPoolId"].(string)
	// Invité refusé.
	statut, _ = env.appel(t, "GetId", map[string]any{"IdentityPoolId": identityPoolID})
	if statut != 400 {
		t.Fatalf("invité accepté alors qu'interdit : %d", statut)
	}
	// GetId authentifié stable.
	statut, corps = env.appel(t, "GetId", map[string]any{
		"IdentityPoolId": identityPoolID, "Logins": map[string]string{issuer: idToken}})
	if statut != 200 {
		t.Fatalf("GetId %d %v", statut, corps)
	}
	identityID := corps["IdentityId"].(string)
	statut, corps = env.appel(t, "GetId", map[string]any{
		"IdentityPoolId": identityPoolID, "Logins": map[string]string{issuer: idToken}})
	if corps["IdentityId"] != identityID {
		t.Fatalf("identité instable : %v vs %s", corps, identityID)
	}
	// Règles de rôle par groupe.
	statut, corps = env.appel(t, "SetIdentityPoolRoles", map[string]any{
		"IdentityPoolId": identityPoolID,
		"Roles": map[string]string{
			"authenticated":   "arn:aws:iam::000000000000:role/auth",
			"unauthenticated": "arn:aws:iam::000000000000:role/guest"},
		"RoleRules": []map[string]any{{"Claim": "cognito:groups", "Value": "admins",
			"Role": "arn:aws:iam::000000000000:role/admins"}}})
	if statut != 200 {
		t.Fatalf("SetIdentityPoolRoles %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "GetOpenIdToken", map[string]any{
		"IdentityId": identityID, "Logins": map[string]string{issuer: idToken}})
	if statut != 200 || corps["Token"] == "" {
		t.Fatalf("GetOpenIdToken %d %v", statut, corps)
	}
	claims := decoderClaims(t, corps["Token"].(string))
	if claims["aud"] != identityPoolID || claims["sub"] != identityID {
		t.Fatalf("claims OpenIdToken : %v", claims)
	}
	statut, corps = env.appel(t, "GetCredentialsForIdentity", map[string]any{
		"IdentityId": identityID, "Logins": map[string]string{issuer: idToken}})
	if statut != 200 {
		t.Fatalf("GetCredentialsForIdentity %d %v", statut, corps)
	}
	creds := corps["Credentials"].(map[string]any)
	if !strings.HasPrefix(creds["AccessKeyId"].(string), "ASIA") || creds["SecretKey"] == "" ||
		corps["RoleArn"] != "arn:aws:iam::000000000000:role/admins" {
		t.Fatalf("credentials/rôle : %v", corps)
	}
	// Invité autorisé sur un autre pool.
	statut, corps = env.appel(t, "CreateIdentityPool", map[string]any{
		"IdentityPoolName": "invite", "AllowUnauthenticatedIdentities": true})
	inviteID := corps["IdentityPoolId"].(string)
	statut, corps = env.appel(t, "GetId", map[string]any{"IdentityPoolId": inviteID})
	if statut != 200 || corps["IdentityId"] == "" {
		t.Fatalf("GetId invité %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "GetCredentialsForIdentity", map[string]any{
		"IdentityId": corps["IdentityId"]})
	if statut != 200 || !strings.Contains(fmt.Sprint(corps["RoleArn"]), "unauthenticated") {
		t.Fatalf("credentials invité %d %v", statut, corps)
	}
}

func TestOTPUserAuthEtFacteurs(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "app-otp", false)
	env.appel(t, "UpdateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID,
		"ExplicitAuthFlows": []string{"ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_AUTH"}})
	creerUtilisateurPhase4(t, env, poolID, "otp@exemple.fr", "Definitif1")
	env.appel(t, "AdminUpdateUserAttributes", map[string]any{
		"UserPoolId": poolID, "Username": "otp@exemple.fr",
		"UserAttributes": []map[string]string{{"Name": "phone_number", "Value": "+33600000000"}}})
	// SELECT_CHALLENGE.
	statut, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "otp@exemple.fr"}})
	if statut != 200 || corps["ChallengeName"] != "SELECT_CHALLENGE" {
		t.Fatalf("SELECT_CHALLENGE attendu : %d %v", statut, corps)
	}
	params := corps["ChallengeParameters"].(map[string]any)
	if !strings.Contains(params["AVAILABLE_CHALLENGES"].(string), "EMAIL_OTP") {
		t.Fatalf("facteurs disponibles : %v", params)
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "SELECT_CHALLENGE", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "otp@exemple.fr", "ANSWER": "EMAIL_OTP"}})
	if statut != 200 || corps["ChallengeName"] != "EMAIL_OTP" {
		t.Fatalf("EMAIL_OTP attendu : %d %v", statut, corps)
	}
	code := ""
	for _, c := range env.codes {
		if c.Type == "email-otp" && c.Username == "otp@exemple.fr" {
			code = c.Code
		}
	}
	if code == "" {
		t.Fatal("code EMAIL_OTP non livré localement")
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "EMAIL_OTP", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "otp@exemple.fr", "EMAIL_OTP_CODE": code}})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("login EMAIL_OTP %d %v", statut, corps)
	}
	access := corps["AuthenticationResult"].(map[string]any)["AccessToken"].(string)
	// Facteurs + préférence SMS_OTP directe ensuite.
	statut, corps = env.appel(t, "GetUserAuthFactors", map[string]any{"AccessToken": access})
	if statut != 200 || !strings.Contains(fmt.Sprint(corps["Factors"]), "SMS_OTP") {
		t.Fatalf("GetUserAuthFactors %d %v", statut, corps)
	}
	statut, _ = env.appel(t, "SetUserAuthFactorPreference", map[string]any{
		"AccessToken": access, "PreferredFactor": "SMS_OTP"})
	if statut != 200 {
		t.Fatalf("SetUserAuthFactorPreference %d", statut)
	}
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "otp@exemple.fr"}})
	if statut != 200 || corps["ChallengeName"] != "SMS_OTP" {
		t.Fatalf("SMS_OTP préféré attendu : %d %v", statut, corps)
	}
	codeSMS := ""
	for _, c := range env.codes {
		if c.Type == "sms-otp" {
			codeSMS = c.Code
		}
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "SMS_OTP", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "otp@exemple.fr", "SMS_OTP_CODE": codeSMS}})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("login SMS_OTP %d %v", statut, corps)
	}
}

func nouveauServeurWebhook(handler func(trigger string, doc map[string]any) (int, map[string]any)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var doc map[string]any
		_ = json.NewDecoder(r.Body).Decode(&doc)
		trigger, _ := doc["triggerSource"].(string)
		statut, reponse := handler(trigger, doc)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statut)
		_ = json.NewEncoder(w).Encode(reponse)
	}))
}

// --- Authentificateur virtuel WebAuthn (test) ---

func cborEntete(majeur byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{majeur<<5 | byte(n)}
	case n < 256:
		return []byte{majeur<<5 | 24, byte(n)}
	case n < 65536:
		b := make([]byte, 3)
		b[0] = majeur<<5 | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b
	default:
		b := make([]byte, 5)
		b[0] = majeur<<5 | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b
	}
}

func cborValeur(v any) []byte {
	switch valeur := v.(type) {
	case int:
		if valeur >= 0 {
			return cborEntete(0, uint64(valeur))
		}
		return cborEntete(1, uint64(-1-valeur))
	case []byte:
		return append(cborEntete(2, uint64(len(valeur))), valeur...)
	case string:
		return append(cborEntete(3, uint64(len(valeur))), valeur...)
	case []any:
		out := cborEntete(4, uint64(len(valeur)))
		for _, item := range valeur {
			out = append(out, cborValeur(item)...)
		}
		return out
	case map[any]any:
		out := cborEntete(5, uint64(len(valeur)))
		// Ordre déterministe suffisant pour le test : clés triées par fmt.
		cles := make([]any, 0, len(valeur))
		for k := range valeur {
			cles = append(cles, k)
		}
		for i := 0; i < len(cles); i++ {
			for j := i + 1; j < len(cles); j++ {
				if fmt.Sprint(cles[j]) < fmt.Sprint(cles[i]) {
					cles[i], cles[j] = cles[j], cles[i]
				}
			}
		}
		for _, k := range cles {
			out = append(out, cborValeur(k)...)
			out = append(out, cborValeur(valeur[k])...)
		}
		return out
	}
	return nil
}

func TestWebAuthnPasskey(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "app-webauthn", false)
	env.appel(t, "UpdateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID,
		"ExplicitAuthFlows": []string{"ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_AUTH"}})
	creerUtilisateurPhase4(t, env, poolID, "passkey@exemple.fr", "Definitif1")
	statut, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "passkey@exemple.fr", "PASSWORD": "Definitif1"}})
	access := corps["AuthenticationResult"].(map[string]any)["AccessToken"].(string)

	statut, corps = env.appel(t, "StartWebAuthnRegistration", map[string]any{"AccessToken": access})
	if statut != 200 {
		t.Fatalf("StartWebAuthnRegistration %d %v", statut, corps)
	}
	var options map[string]any
	if json.Unmarshal([]byte(corps["CredentialCreationOptions"].(string)), &options) != nil {
		t.Fatal("options WebAuthn invalides")
	}
	challenge := options["challenge"].(string)
	// Clé P-256 de l'authentificateur virtuel.
	clePrivee, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := make([]byte, 32)
	y := make([]byte, 32)
	clePrivee.PublicKey.X.FillBytes(x)
	clePrivee.PublicKey.Y.FillBytes(y)
	cose := cborValeur(map[any]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	credID := []byte("credential-test-1234")
	rpHash := sha256.Sum256([]byte("localhost"))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, 0x45) // UP + UV + attested credential data
	compteur := make([]byte, 4)
	binary.BigEndian.PutUint32(compteur, 1)
	authData = append(authData, compteur...)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	longueur := make([]byte, 2)
	binary.BigEndian.PutUint16(longueur, uint16(len(credID)))
	authData = append(authData, longueur...)
	authData = append(authData, credID...)
	authData = append(authData, cose...)
	clientData, _ := json.Marshal(map[string]any{
		"type": "webauthn.create", "challenge": challenge, "origin": "http://localhost:9229"})
	attestation := cborValeur(map[any]any{
		"fmt": "none", "attStmt": map[any]any{}, "authData": authData})
	credential, _ := json.Marshal(map[string]any{
		"id": base64.RawURLEncoding.EncodeToString(credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attestation),
			"transports":        []string{"internal"}}})
	statut, corps = env.appel(t, "CompleteWebAuthnRegistration", map[string]any{
		"AccessToken": access, "Credential": string(credential)})
	if statut != 200 {
		t.Fatalf("CompleteWebAuthnRegistration %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "ListWebAuthnCredentials", map[string]any{"AccessToken": access})
	if statut != 200 || !strings.Contains(fmt.Sprint(corps), base64.RawURLEncoding.EncodeToString(credID)) {
		t.Fatalf("ListWebAuthnCredentials %d %v", statut, corps)
	}
	// Connexion USER_AUTH WEB_AUTHN.
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "passkey@exemple.fr", "PREFERRED_CHALLENGE": "WEB_AUTHN"}})
	if statut != 200 || corps["ChallengeName"] != "WEB_AUTHN" {
		t.Fatalf("challenge WEB_AUTHN attendu : %d %v", statut, corps)
	}
	params := corps["ChallengeParameters"].(map[string]any)
	var reqOptions map[string]any
	_ = json.Unmarshal([]byte(params["CREDENTIAL_REQUEST_OPTIONS"].(string)), &reqOptions)
	challengeAuth := reqOptions["challenge"].(string)
	clientDataAuth, _ := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": challengeAuth, "origin": "http://localhost:9229"})
	authDataAuth := append([]byte{}, rpHash[:]...)
	authDataAuth = append(authDataAuth, 0x05) // UP + UV
	binary.BigEndian.PutUint32(compteur, 2)
	authDataAuth = append(authDataAuth, compteur...)
	hashClient := sha256.Sum256(clientDataAuth)
	message := append(append([]byte{}, authDataAuth...), hashClient[:]...)
	h := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, clePrivee, h[:])
	if err != nil {
		t.Fatal(err)
	}
	assertion, _ := json.Marshal(map[string]any{
		"id": base64.RawURLEncoding.EncodeToString(credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataAuth),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authDataAuth),
			"signature":         base64.RawURLEncoding.EncodeToString(signature)}})
	session := corps["Session"].(string)
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "WEB_AUTHN", "Session": session,
		"ChallengeResponses": map[string]string{
			"USERNAME": "passkey@exemple.fr", "CREDENTIAL": string(assertion)}})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("login WebAuthn %d %v", statut, corps)
	}
	// Facteurs incluent WEB_AUTHN, suppression ensuite.
	access2 := corps["AuthenticationResult"].(map[string]any)["AccessToken"].(string)
	statut, corps = env.appel(t, "GetUserAuthFactors", map[string]any{"AccessToken": access2})
	if statut != 200 || !strings.Contains(fmt.Sprint(corps["Factors"]), "WEB_AUTHN") {
		t.Fatalf("facteurs WebAuthn %d %v", statut, corps)
	}
	statut, _ = env.appel(t, "DeleteWebAuthnCredential", map[string]any{
		"AccessToken": access2, "CredentialId": base64.RawURLEncoding.EncodeToString(credID)})
	if statut != 200 {
		t.Fatalf("DeleteWebAuthnCredential %d", statut)
	}
	var _ crypto.PublicKey = &clePrivee.PublicKey
	var _ = bytes.NewReader
}

func TestLoginHoteAvecMFA(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	httpClient := clientSansRedirection()
	reponse, page := requete(t, httpClient, "POST", env.serveur.URL+"/login", url.Values{
		"client_id": {"client-test"}, "username": {"nicolas@exemple.fr"}, "password": {"Owner!2026"}}, nil)
	if reponse.StatusCode != 200 || !strings.Contains(page, "SOFTWARE_TOKEN_MFA") {
		t.Fatalf("challenge hébergé attendu : %d %s", reponse.StatusCode, page)
	}
	debut := strings.Index(page, `name="session" value="`)
	session := page[debut+len(`name="session" value="`):]
	session = session[:strings.Index(session, `"`)]
	code, err := domaine.CodeTOTP("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", env.horloge.Maintenant())
	if err != nil {
		t.Fatal(err)
	}
	reponse, _ = requete(t, httpClient, "POST", env.serveur.URL+"/login/challenge", url.Values{
		"client_id": {"client-test"}, "username": {"nicolas@exemple.fr"},
		"challenge": {"SOFTWARE_TOKEN_MFA"}, "session": {session}, "code": {code}}, nil)
	if reponse.StatusCode != 302 || len(reponse.Cookies()) == 0 {
		t.Fatalf("login hébergé MFA : %d", reponse.StatusCode)
	}
}

func TestWebhookTimeoutBloquant(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "app-timeout", false)
	lent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"response":{}}`))
	}))
	defer lent.Close()
	statut, corps := env.appel(t, "UpdateUserPool", map[string]any{
		"UserPoolId": poolID, "WebhookTimeoutMs": 200,
		"LambdaConfig": map[string]string{"PreSignUp": lent.URL}})
	if statut != 200 {
		t.Fatalf("UpdateUserPool %d %v", statut, corps)
	}
	debut := time.Now()
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "lent@exemple.fr", "Password": "Definitif1",
		"UserAttributes": []map[string]string{{"Name": "email", "Value": "lent@exemple.fr"}}})
	if statut != 400 || !strings.Contains(fmt.Sprint(corps), "UserLambdaValidationException") {
		t.Fatalf("timeout webhook bloquant attendu : %d %v", statut, corps)
	}
	if time.Since(debut) > 1500*time.Millisecond {
		t.Fatalf("timeout non respecté : %v", time.Since(debut))
	}
}
