package protocole

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nicolachoquet06250/Gognito/internal/config"
	"github.com/nicolachoquet06250/Gognito/internal/domaine"
	"github.com/nicolachoquet06250/Gognito/internal/stockage"
)

const seedTest = `
pools:
  - id: eu-west-3_Test
    name: test
    region: eu-west-3
    mfa: OPTIONAL
    passwordPolicy: { minimumLength: 8, requireUppercase: true, requireLowercase: true, requireNumbers: true }
    requiredAttributes: [email]
    clients:
      - id: client-test
        name: web
        secret: secret-test
        explicitAuthFlows: [ALLOW_USER_PASSWORD_AUTH, ALLOW_REFRESH_TOKEN_AUTH, ALLOW_ADMIN_USER_PASSWORD_AUTH, ALLOW_USER_SRP_AUTH]
    groups: [super-admin, support]
    users:
      - email: nicolas@exemple.fr
        password: Owner!2026
        name: Nicolas Choquet
        groups: [super-admin]
        confirmed: true
        totpSecret: JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
      - email: marie@exemple.fr
        password: Maker!2026
        name: Marie Dupont
        confirmed: true
`

type environnement struct {
	serveur *httptest.Server
	service *domaine.Service
	horloge *domaine.HorlogeFixe
	codes   []domaine.LivraisonCode
}

func nouvelEnvironnement(t testing.TB, stockage domaine.Stockage) *environnement {
	t.Helper()
	cle := make([]byte, 32)
	for i := range cle {
		cle[i] = byte(i + 1)
	}
	chiffreur, err := domaine.NouveauChiffreur(cle)
	if err != nil {
		t.Fatal(err)
	}
	horloge := &domaine.HorlogeFixe{Instant: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	env := &environnement{horloge: horloge}
	service := &domaine.Service{
		Stockage: stockage, Horloge: horloge, Alea: domaine.AleaSysteme{},
		Chiffreur: chiffreur, Endpoint: "http://localhost:9229",
		Argon: domaine.ParamsArgonTest(), MaxEchecsConnexion: 10,
	}
	env.service = service
	seed, err := domaine.ParserSeed([]byte(seedTest))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AppliquerSeed(seed); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{UI: true, MCP: true, CORSOrigin: "*", Endpoint: "http://localhost:9229", DevCodes: true}
	srv := &Serveur{Service: service, Config: cfg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Seed: seed}
	service.LivrerCode = func(l domaine.LivraisonCode) {
		env.codes = append(env.codes, l)
		srv.NoterCode(l)
	}
	env.serveur = httptest.NewServer(srv.Handler())
	t.Cleanup(env.serveur.Close)
	return env
}

func (e *environnement) appel(t *testing.T, operation string, corps map[string]any) (int, map[string]any) {
	t.Helper()
	brut, _ := json.Marshal(corps)
	req, _ := http.NewRequest("POST", e.serveur.URL+"/", bytes.NewReader(brut))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AWSCognitoIdentityProviderService."+operation)
	reponse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	var sortie map[string]any
	_ = json.NewDecoder(reponse.Body).Decode(&sortie)
	return reponse.StatusCode, sortie
}

func secretHash(username string) string {
	return domaine.SecretHashAttendu("secret-test", username, "client-test")
}

func verifierType(t *testing.T, statut int, corps map[string]any, attendu string) {
	t.Helper()
	if statut != 400 || corps["__type"] != attendu {
		t.Fatalf("statut=%d corps=%v, attendu 400 %s", statut, corps, attendu)
	}
}

func decoderClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parties := strings.Split(token, ".")
	corps, err := base64.RawURLEncoding.DecodeString(parties[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(corps, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestParcoursComplet(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())

	// SignUp + erreurs
	statut, corps := env.appel(t, "SignUp", map[string]any{
		"ClientId": "client-test", "SecretHash": "faux", "Username": "lea@exemple.fr",
		"Password": "Lea!2026x", "UserAttributes": []map[string]string{{"Name": "email", "Value": "lea@exemple.fr"}},
	})
	verifierType(t, statut, corps, "NotAuthorizedException")

	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("lea@exemple.fr"), "Username": "lea@exemple.fr",
		"Password": "faible", "UserAttributes": []map[string]string{{"Name": "email", "Value": "lea@exemple.fr"}},
	})
	verifierType(t, statut, corps, "InvalidPasswordException")

	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("lea@exemple.fr"), "Username": "lea@exemple.fr",
		"Password": "Lea!2026x", "UserAttributes": []map[string]string{{"Name": "email", "Value": "lea@exemple.fr"}, {"Name": "name", "Value": "Léa Martin"}},
	})
	if statut != 200 || corps["UserConfirmed"] != false || corps["UserSub"] == "" {
		t.Fatalf("SignUp = %d %v", statut, corps)
	}
	if len(env.codes) != 1 {
		t.Fatalf("codes livrés = %d", len(env.codes))
	}
	code := env.codes[0].Code

	// Doublon
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("lea@exemple.fr"), "Username": "lea@exemple.fr",
		"Password": "Lea!2026x", "UserAttributes": []map[string]string{{"Name": "email", "Value": "lea@exemple.fr"}},
	})
	verifierType(t, statut, corps, "UsernameExistsException")

	// Connexion avant confirmation
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "lea@exemple.fr", "PASSWORD": "Lea!2026x", "SECRET_HASH": secretHash("lea@exemple.fr")},
	})
	verifierType(t, statut, corps, "UserNotConfirmedException")

	// Mauvais code puis bon code
	statut, corps = env.appel(t, "ConfirmSignUp", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("lea@exemple.fr"),
		"Username": "lea@exemple.fr", "ConfirmationCode": "000000",
	})
	if code != "000000" {
		verifierType(t, statut, corps, "CodeMismatchException")
	}
	statut, _ = env.appel(t, "ConfirmSignUp", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("lea@exemple.fr"),
		"Username": "lea@exemple.fr", "ConfirmationCode": code,
	})
	if statut != 200 {
		t.Fatalf("ConfirmSignUp statut=%d", statut)
	}
	// Déjà confirmé
	statut, corps = env.appel(t, "ConfirmSignUp", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("lea@exemple.fr"),
		"Username": "lea@exemple.fr", "ConfirmationCode": code,
	})
	verifierType(t, statut, corps, "NotAuthorizedException")

	// Mauvais mot de passe, utilisateur inconnu
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Mauvais!1", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	verifierType(t, statut, corps, "NotAuthorizedException")
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "inconnu@exemple.fr", "PASSWORD": "X!2026xx", "SECRET_HASH": secretHash("inconnu@exemple.fr")},
	})
	verifierType(t, statut, corps, "UserNotFoundException")

	// Connexion Nicolas : challenge TOTP
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "nicolas@exemple.fr", "PASSWORD": "Owner!2026", "SECRET_HASH": secretHash("nicolas@exemple.fr")},
	})
	if statut != 200 || corps["ChallengeName"] != "SOFTWARE_TOKEN_MFA" || corps["Session"] == "" {
		t.Fatalf("challenge = %d %v", statut, corps)
	}
	session := corps["Session"].(string)
	codeTOTP, err := domaine.CodeTOTP("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", env.horloge.Maintenant())
	if err != nil {
		t.Fatal(err)
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": "client-test", "ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": session,
		"ChallengeResponses": map[string]string{"USERNAME": "nicolas@exemple.fr", "SOFTWARE_TOKEN_MFA_CODE": codeTOTP, "SECRET_HASH": secretHash("nicolas@exemple.fr")},
	})
	if statut != 200 {
		t.Fatalf("RespondToAuthChallenge = %d %v", statut, corps)
	}
	resultat := corps["AuthenticationResult"].(map[string]any)
	idToken := resultat["IdToken"].(string)
	accessToken := resultat["AccessToken"].(string)
	refreshToken := resultat["RefreshToken"].(string)
	claims := decoderClaims(t, idToken)
	if claims["token_use"] != "id" || claims["aud"] != "client-test" ||
		claims["iss"] != "http://localhost:9229/eu-west-3_Test" || claims["email"] != "nicolas@exemple.fr" {
		t.Fatalf("claims id = %v", claims)
	}
	groupes, _ := claims["cognito:groups"].([]any)
	if len(groupes) != 1 || groupes[0] != "super-admin" {
		t.Fatalf("cognito:groups = %v", claims["cognito:groups"])
	}
	claimsAccess := decoderClaims(t, accessToken)
	if claimsAccess["token_use"] != "access" || claimsAccess["client_id"] != "client-test" {
		t.Fatalf("claims access = %v", claimsAccess)
	}

	// JWKS : vérifier la signature RS256 avec la clé publiée
	reponse, err := http.Get(env.serveur.URL + "/eu-west-3_Test/.well-known/jwks.json")
	if err != nil || reponse.StatusCode != 200 {
		t.Fatalf("JWKS = %v %v", reponse, err)
	}
	var jwks struct {
		Keys []struct{ Kid, N, E string }
	}
	if err := json.NewDecoder(reponse.Body).Decode(&jwks); err != nil {
		t.Fatal(err)
	}
	reponse.Body.Close()
	nBrut, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].N)
	eBrut, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].E)
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nBrut), E: int(new(big.Int).SetBytes(eBrut).Int64())}
	parties := strings.Split(idToken, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parties[2])
	h := sha256.Sum256([]byte(parties[0] + "." + parties[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
		t.Fatalf("signature JWKS invalide : %v", err)
	}

	// GetUser reflète le TOTP
	statut, corps = env.appel(t, "GetUser", map[string]any{"AccessToken": accessToken})
	if statut != 200 || corps["Username"] != "nicolas@exemple.fr" {
		t.Fatalf("GetUser = %d %v", statut, corps)
	}
	if liste, _ := corps["UserMFASettingList"].([]any); len(liste) != 1 || liste[0] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("UserMFASettingList = %v", corps["UserMFASettingList"])
	}
	// Jeton invalide
	statut, corps = env.appel(t, "GetUser", map[string]any{"AccessToken": "nimporte.quoi.ici"})
	verifierType(t, statut, corps, "NotAuthorizedException")

	// Refresh (SecretHash sur le sub, comme certains clients)
	sub := claims["sub"].(string)
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "REFRESH_TOKEN_AUTH",
		"AuthParameters": map[string]string{"REFRESH_TOKEN": refreshToken, "SECRET_HASH": secretHash(sub)},
	})
	if statut != 200 {
		t.Fatalf("refresh = %d %v", statut, corps)
	}

	// GlobalSignOut puis refresh refusé
	statut, _ = env.appel(t, "GlobalSignOut", map[string]any{"AccessToken": accessToken})
	if statut != 200 {
		t.Fatalf("GlobalSignOut = %d", statut)
	}
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "REFRESH_TOKEN_AUTH",
		"AuthParameters": map[string]string{"REFRESH_TOKEN": refreshToken, "SECRET_HASH": secretHash(sub)},
	})
	verifierType(t, statut, corps, "NotAuthorizedException")
	// Le JWT déjà émis reste valide jusqu'à expiration (documenté)
	statut, _ = env.appel(t, "GetUser", map[string]any{"AccessToken": accessToken})
	if statut != 200 {
		t.Fatalf("GetUser après GlobalSignOut = %d", statut)
	}
}

func TestCodeExpireEtReset(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	statut, _ := env.appel(t, "ForgotPassword", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("marie@exemple.fr"), "Username": "marie@exemple.fr",
	})
	if statut != 200 || len(env.codes) != 1 {
		t.Fatalf("ForgotPassword = %d codes=%d", statut, len(env.codes))
	}
	code := env.codes[0].Code
	env.horloge.Avancer(2 * time.Hour) // TTL reset 1 h
	statut, corps := env.appel(t, "ConfirmForgotPassword", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("marie@exemple.fr"),
		"Username": "marie@exemple.fr", "ConfirmationCode": code, "Password": "Nouveau!2026",
	})
	verifierType(t, statut, corps, "ExpiredCodeException")

	// Nouveau code, reset complet, ancien mot de passe refusé
	env.appel(t, "ForgotPassword", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("marie@exemple.fr"), "Username": "marie@exemple.fr",
	})
	code = env.codes[len(env.codes)-1].Code
	statut, _ = env.appel(t, "ConfirmForgotPassword", map[string]any{
		"ClientId": "client-test", "SecretHash": secretHash("marie@exemple.fr"),
		"Username": "marie@exemple.fr", "ConfirmationCode": code, "Password": "Nouveau!2026",
	})
	if statut != 200 {
		t.Fatalf("ConfirmForgotPassword = %d", statut)
	}
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Maker!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	verifierType(t, statut, corps, "NotAuthorizedException")
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Nouveau!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("login nouveau mot de passe = %d %v", statut, corps)
	}
}

func TestEnrolementTOTP(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	_, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Maker!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	access := corps["AuthenticationResult"].(map[string]any)["AccessToken"].(string)
	statut, corps := env.appel(t, "AssociateSoftwareToken", map[string]any{"AccessToken": access})
	if statut != 200 || corps["SecretCode"] == "" {
		t.Fatalf("Associate = %d %v", statut, corps)
	}
	secret := corps["SecretCode"].(string)
	code, _ := domaine.CodeTOTP(secret, env.horloge.Maintenant())
	statut, corps = env.appel(t, "VerifySoftwareToken", map[string]any{
		"AccessToken": access, "UserCode": code, "FriendlyDeviceName": "test",
	})
	if statut != 200 || corps["Status"] != "SUCCESS" {
		t.Fatalf("Verify = %d %v", statut, corps)
	}
	statut, _ = env.appel(t, "SetUserMFAPreference", map[string]any{
		"AccessToken":              access,
		"SoftwareTokenMfaSettings": map[string]any{"Enabled": true, "PreferredMfa": true},
	})
	if statut != 200 {
		t.Fatalf("SetUserMFAPreference = %d", statut)
	}
	// Connexion suivante : challenge
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Maker!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	if corps["ChallengeName"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("challenge attendu, reçu %v", corps)
	}
	// Session expirée
	session := corps["Session"].(string)
	env.horloge.Avancer(10 * time.Minute)
	code, _ = domaine.CodeTOTP(secret, env.horloge.Maintenant())
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": "client-test", "ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": session,
		"ChallengeResponses": map[string]string{"USERNAME": "marie@exemple.fr", "SOFTWARE_TOKEN_MFA_CODE": code, "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	verifierType(t, statut, corps, "NotAuthorizedException")
}

// TestCodeTOTPUsageUnique : AWS refuse un code qui a déjà servi, à la
// connexion comme juste après l'activation.
func TestCodeTOTPUsageUnique(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	secret := ""
	code := func() string {
		c, err := domaine.CodeTOTP(secret, env.horloge.Maintenant())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	motDePasse := func() (int, map[string]any) {
		return env.appel(t, "InitiateAuth", map[string]any{
			"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
			"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Maker!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
		})
	}
	repondre := func(session any, c string) (int, map[string]any) {
		return env.appel(t, "RespondToAuthChallenge", map[string]any{
			"ClientId": "client-test", "ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": session,
			"ChallengeResponses": map[string]string{"USERNAME": "marie@exemple.fr", "SOFTWARE_TOKEN_MFA_CODE": c, "SECRET_HASH": secretHash("marie@exemple.fr")},
		})
	}
	_, corps := motDePasse()
	access := corps["AuthenticationResult"].(map[string]any)["AccessToken"].(string)
	_, corps = env.appel(t, "AssociateSoftwareToken", map[string]any{"AccessToken": access})
	secret = corps["SecretCode"].(string)
	faux := "000000"
	if code() == faux {
		faux = "111111"
	}
	statut, corps := env.appel(t, "VerifySoftwareToken", map[string]any{"AccessToken": access, "UserCode": faux})
	verifierType(t, statut, corps, "EnableSoftwareTokenMFAException")
	activation := code()
	statut, corps = env.appel(t, "VerifySoftwareToken", map[string]any{"AccessToken": access, "UserCode": activation})
	if statut != 200 {
		t.Fatalf("Verify = %d %v", statut, corps)
	}
	env.appel(t, "SetUserMFAPreference", map[string]any{
		"AccessToken": access, "SoftwareTokenMfaSettings": map[string]any{"Enabled": true, "PreferredMfa": true}})

	// Le code de l'activation ne connecte pas ; la session reste ouverte pour le suivant.
	_, corps = motDePasse()
	session := corps["Session"]
	statut, corps = repondre(session, activation)
	verifierType(t, statut, corps, "ExpiredCodeException")
	env.horloge.Avancer(30 * time.Second)
	suivant := code()
	if statut, corps = repondre(session, suivant); statut != 200 {
		t.Fatalf("code suivant = %d %v", statut, corps)
	}
	_, corps = motDePasse()
	statut, corps = repondre(corps["Session"], suivant)
	verifierType(t, statut, corps, "ExpiredCodeException")

	// Une nouvelle application repart de zéro.
	_, corps = env.appel(t, "AssociateSoftwareToken", map[string]any{"AccessToken": access})
	secret = corps["SecretCode"].(string)
	if statut, corps = env.appel(t, "VerifySoftwareToken", map[string]any{"AccessToken": access, "UserCode": code()}); statut != 200 {
		t.Fatalf("Verify d'une nouvelle application = %d %v", statut, corps)
	}
}

func TestSeedIdempotentEtSQLite(t *testing.T) {
	chemin := filepath.Join(t.TempDir(), "gognito.db")
	base, err := stockage.OuvrirSQLite(chemin)
	if err != nil {
		t.Fatal(err)
	}
	env := nouvelEnvironnement(t, base)
	// Double application du seed : aucun doublon
	seed, _ := domaine.ParserSeed([]byte(seedTest))
	resultat, err := env.service.AppliquerSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if resultat.Pools != 0 || resultat.Utilisateurs != 0 || resultat.Clients != 0 {
		t.Fatalf("seed non idempotent : %+v", resultat)
	}
	users, _ := base.ListUtilisateurs("eu-west-3_Test")
	if len(users) != 2 {
		t.Fatalf("utilisateurs = %d", len(users))
	}
	base.Fermer()
	// Persistance entre redémarrages + migration idempotente
	base2, err := stockage.OuvrirSQLite(chemin)
	if err != nil {
		t.Fatal(err)
	}
	defer base2.Fermer()
	users, _ = base2.ListUtilisateurs("eu-west-3_Test")
	if len(users) != 2 {
		t.Fatalf("après redémarrage utilisateurs = %d", len(users))
	}
	if cle, _ := base2.GetCle("eu-west-3_Test"); cle == nil {
		t.Fatal("clé de signature non persistée")
	}
}

func TestSeedInvalide(t *testing.T) {
	if _, err := domaine.ParserSeed([]byte("pools:\n  - name: x\n    champInconnu: 1\n")); err == nil {
		t.Fatal("seed avec champ inconnu accepté")
	}
}

func TestOperationInconnueEtCORS(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	statut, corps := env.appel(t, "GetSigningCertificate", map[string]any{})
	verifierType(t, statut, corps, "UnknownOperationException")
	if !strings.Contains(corps["message"].(string), "GetSigningCertificate") {
		t.Fatalf("message = %v", corps["message"])
	}
	reponse, err := http.Get(env.serveur.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	if reponse.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("CORS = %q", reponse.Header.Get("Access-Control-Allow-Origin"))
	}
	// /_dev/codes actif dans cet environnement
	reponse2, err := http.Get(env.serveur.URL + "/_dev/codes")
	if err != nil || reponse2.StatusCode != 200 {
		t.Fatalf("dev codes = %v", err)
	}
	reponse2.Body.Close()
}

// TestCORSNavigateur : ce qu'un navigateur demande avant l'appel d'un SDK.
// Relevé sur le vrai service (cognito-idp.us-east-1.amazonaws.com) : il
// reprend les en-têtes demandés et expose le type de l'erreur.
func TestCORSNavigateur(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	preRequete := func(chemin, enTetes string) *http.Response {
		req, _ := http.NewRequest("OPTIONS", env.serveur.URL+chemin, nil)
		req.Header.Set("Origin", "http://localhost:5173")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", enTetes)
		reponse, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		reponse.Body.Close()
		return reponse
	}
	// En-têtes d'Amplify v6 : l'API sur /, l'échange du code sur /oauth2/token.
	for chemin, enTetes := range map[string]string{
		"/":             "cache-control,content-type,x-amz-target,x-amz-user-agent",
		"/oauth2/token": "x-amz-user-agent",
	} {
		reponse := preRequete(chemin, enTetes)
		if reponse.StatusCode != http.StatusNoContent || reponse.Header.Get("Access-Control-Allow-Headers") != enTetes {
			t.Fatalf("pré-requête %s : %d, en-têtes acceptés %q", chemin, reponse.StatusCode, reponse.Header.Get("Access-Control-Allow-Headers"))
		}
	}
	// Une page d'un autre site ne passe toujours pas par l'API de la console.
	if reponse := preRequete("/_ui/api/pools", "content-type"); reponse.StatusCode == http.StatusNoContent {
		t.Fatal("pré-requête acceptée sur l'API interne de la console")
	}

	req, _ := http.NewRequest("POST", env.serveur.URL+"/", strings.NewReader("{}"))
	req.Header.Set("X-Amz-Target", "AWSCognitoIdentityProviderService.InitiateAuth")
	reponse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	reponse.Body.Close()
	if reponse.Header.Get("x-amzn-ErrorType") == "" || !strings.Contains(reponse.Header.Get("Access-Control-Expose-Headers"), "x-amzn-ErrorType") {
		t.Fatalf("type de l'erreur illisible depuis un navigateur : %v", reponse.Header)
	}
}

func TestChangePasswordEtDeleteUser(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	_, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Maker!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	access := corps["AuthenticationResult"].(map[string]any)["AccessToken"].(string)
	statut, corps := env.appel(t, "ChangePassword", map[string]any{
		"AccessToken": access, "PreviousPassword": "Faux!2026", "ProposedPassword": "Nouveau!2026",
	})
	verifierType(t, statut, corps, "NotAuthorizedException")
	statut, _ = env.appel(t, "ChangePassword", map[string]any{
		"AccessToken": access, "PreviousPassword": "Maker!2026", "ProposedPassword": "Nouveau!2026",
	})
	if statut != 200 {
		t.Fatalf("ChangePassword = %d", statut)
	}
	statut, _ = env.appel(t, "DeleteUser", map[string]any{"AccessToken": access})
	if statut != 200 {
		t.Fatalf("DeleteUser = %d", statut)
	}
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Nouveau!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	verifierType(t, statut, corps, "UserNotFoundException")
}

func TestIsolationPoolsEtMFASetup(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	seed, err := domaine.ParserSeed([]byte(`
pools:
  - id: eu-west-3_Autre
    name: autre
    mfa: ON
    clients:
      - id: client-autre
        name: web
    users:
      - email: marie@exemple.fr
        password: Autre!2026
        confirmed: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.AppliquerSeed(seed); err != nil {
		t.Fatal(err)
	}
	// Même email, autre pool, autre mot de passe, MFA ON sans facteur : MFA_SETUP
	statut, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-autre", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Autre!2026"},
	})
	if statut != 200 || corps["ChallengeName"] != "MFA_SETUP" {
		t.Fatalf("MFA_SETUP attendu : %d %v", statut, corps)
	}
	session := corps["Session"].(string)
	statut, corps = env.appel(t, "AssociateSoftwareToken", map[string]any{"Session": session})
	if statut != 200 || corps["SecretCode"] == "" {
		t.Fatalf("Associate par session = %d %v", statut, corps)
	}
	secret := corps["SecretCode"].(string)
	session = corps["Session"].(string)
	code, _ := domaine.CodeTOTP(secret, env.horloge.Maintenant())
	statut, corps = env.appel(t, "VerifySoftwareToken", map[string]any{"Session": session, "UserCode": code})
	if statut != 200 || corps["Status"] != "SUCCESS" {
		t.Fatalf("Verify par session = %d %v", statut, corps)
	}
	session = corps["Session"].(string)
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": "client-autre", "ChallengeName": "MFA_SETUP", "Session": session,
		"ChallengeResponses": map[string]string{"USERNAME": "marie@exemple.fr"},
	})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("fin MFA_SETUP = %d %v", statut, corps)
	}
	// Le mot de passe de l'autre pool ne marche pas dans le premier
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Autre!2026", "SECRET_HASH": secretHash("marie@exemple.fr")},
	})
	verifierType(t, statut, corps, "NotAuthorizedException")
}

func TestUIDesactiveeEtJeton(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	_ = env
	cfg := &config.Config{UI: false, CORSOrigin: "*", Endpoint: "http://localhost:9229"}
	srv := &Serveur{Service: env.service, Config: cfg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	serveur := httptest.NewServer(srv.Handler())
	defer serveur.Close()
	reponse, _ := http.Get(serveur.URL + "/_ui/api/pools")
	if reponse.StatusCode != 404 {
		t.Fatalf("UI off : statut %d", reponse.StatusCode)
	}
	reponse.Body.Close()
	cfg.UI = true
	cfg.UIToken = "jeton-ui"
	reponse, _ = http.Get(serveur.URL + "/_ui/api/pools")
	if reponse.StatusCode != 401 {
		t.Fatalf("UI sans jeton : statut %d", reponse.StatusCode)
	}
	reponse.Body.Close()
	req, _ := http.NewRequest("GET", serveur.URL+"/_ui/api/pools", nil)
	req.Header.Set("X-Gognito-UI-Token", "jeton-ui")
	reponse, _ = http.DefaultClient.Do(req)
	if reponse.StatusCode != 200 {
		t.Fatalf("UI avec jeton : statut %d", reponse.StatusCode)
	}
	reponse.Body.Close()
}

// Régressions revue PR #2 (3 findings P1 Codex).

func TestTesteurUIPostRoute(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	seed, err := domaine.ParserSeed([]byte(`
pools:
  - id: eu-west-3_Autre
    name: autre
    mfa: ON
    clients:
      - id: client-autre
        name: web
    users:
      - email: marie@exemple.fr
        password: Autre!2026
        confirmed: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.AppliquerSeed(seed); err != nil {
		t.Fatal(err)
	}
	corps, _ := json.Marshal(map[string]string{
		"clientId": "client-autre", "email": "marie@exemple.fr", "password": "Autre!2026",
	})
	reponse, err := http.Post(env.serveur.URL+"/_ui/api/testeur/connexion", "application/json", bytes.NewReader(corps))
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	var sortie map[string]any
	_ = json.NewDecoder(reponse.Body).Decode(&sortie)
	if reponse.StatusCode != 200 {
		t.Fatalf("POST testeur = %d %v (405 = routage cassé)", reponse.StatusCode, sortie)
	}
}

func TestMFAOnExigeTOTPConnexionsSuivantes(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	seed, err := domaine.ParserSeed([]byte(`
pools:
  - id: eu-west-3_Autre
    name: autre
    mfa: ON
    clients:
      - id: client-autre
        name: web
    users:
      - email: marie@exemple.fr
        password: Autre!2026
        confirmed: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.AppliquerSeed(seed); err != nil {
		t.Fatal(err)
	}
	connexion := func() (int, map[string]any) {
		return env.appel(t, "InitiateAuth", map[string]any{
			"ClientId": "client-autre", "AuthFlow": "USER_PASSWORD_AUTH",
			"AuthParameters": map[string]string{"USERNAME": "marie@exemple.fr", "PASSWORD": "Autre!2026"},
		})
	}
	statut, corps := connexion()
	if statut != 200 || corps["ChallengeName"] != "MFA_SETUP" {
		t.Fatalf("MFA_SETUP attendu : %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "AssociateSoftwareToken", map[string]any{"Session": corps["Session"]})
	secret := corps["SecretCode"].(string)
	code, _ := domaine.CodeTOTP(secret, env.horloge.Maintenant())
	statut, corps = env.appel(t, "VerifySoftwareToken", map[string]any{"Session": corps["Session"], "UserCode": code})
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": "client-autre", "ChallengeName": "MFA_SETUP", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "marie@exemple.fr"},
	})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("fin MFA_SETUP = %d %v", statut, corps)
	}
	// Connexion suivante : le TOTP doit être exigé, pas de jetons directs.
	statut, corps = connexion()
	if statut != 200 || corps["ChallengeName"] != "SOFTWARE_TOKEN_MFA" || corps["AuthenticationResult"] != nil {
		t.Fatalf("SOFTWARE_TOKEN_MFA attendu à la reconnexion : %d %v", statut, corps)
	}
}

func TestSessionMFARefuseRemplacementFacteur(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	// nicolas a un TOTP actif (seed) : login -> session SOFTWARE_TOKEN_MFA.
	statut, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": "client-test", "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{
			"USERNAME": "nicolas@exemple.fr", "PASSWORD": "Owner!2026",
			"SECRET_HASH": secretHash("nicolas@exemple.fr"),
		},
	})
	if statut != 200 || corps["ChallengeName"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("challenge TOTP attendu : %d %v", statut, corps)
	}
	session := corps["Session"].(string)
	statut, corps = env.appel(t, "AssociateSoftwareToken", map[string]any{"Session": session})
	verifierType(t, statut, corps, "NotAuthorizedException")
	statut, corps = env.appel(t, "VerifySoftwareToken", map[string]any{"Session": session, "UserCode": "123456"})
	verifierType(t, statut, corps, "NotAuthorizedException")
}
