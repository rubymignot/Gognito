package protocole

// Phase 3 : attributs/alias, SMS MFA, rotation refresh, appareils,
// import CSV, tags, domaines/resource servers/IdP, rate limit, fuzz.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/nicolachoquet06250/Gognito/internal/config"
	"github.com/nicolachoquet06250/Gognito/internal/domaine"
	"github.com/nicolachoquet06250/Gognito/internal/stockage"
)

func creerUtilisateur(t *testing.T, env *environnement, poolID, username string, attributs map[string]string) {
	t.Helper()
	liste := []map[string]string{}
	for nom, valeur := range attributs {
		liste = append(liste, map[string]string{"Name": nom, "Value": valeur})
	}
	statut, corps := env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": username,
		"TemporaryPassword": "Temp!2026x", "UserAttributes": liste,
		"MessageAction": "SUPPRESS"})
	if statut != 200 {
		t.Fatalf("AdminCreateUser %s : %d %v", username, statut, corps)
	}
	statut, corps = env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": username,
		"Password": "MotDePasse!2026", "Permanent": true})
	if statut != 200 {
		t.Fatalf("AdminSetUserPassword : %d %v", statut, corps)
	}
}

func connexion(t *testing.T, env *environnement, clientID, username string, extra map[string]string) (int, map[string]any) {
	t.Helper()
	params := map[string]string{"USERNAME": username, "PASSWORD": "MotDePasse!2026"}
	for k, v := range extra {
		params[k] = v
	}
	return env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH", "AuthParameters": params})
}

func jetonsDe(t *testing.T, corps map[string]any) map[string]any {
	t.Helper()
	resultat, ok := corps["AuthenticationResult"].(map[string]any)
	if !ok {
		t.Fatalf("jetons attendus : %v", corps)
	}
	return resultat
}

func dernierCode(env *environnement, typ string) string {
	for i := len(env.codes) - 1; i >= 0; i-- {
		if env.codes[i].Type == typ {
			return env.codes[i].Code
		}
	}
	return ""
}

func TestAttributsEtVerification(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "attrs", false)
	// Schéma custom
	statut, corps := env.appel(t, "AddCustomAttributes", map[string]any{
		"UserPoolId": poolID,
		"CustomAttributes": []map[string]any{
			{"Name": "custom:equipe", "AttributeDataType": "String", "Mutable": true,
				"StringAttributeConstraints": map[string]any{"MinLength": "2", "MaxLength": "20"}},
			{"Name": "custom:niveau", "AttributeDataType": "Number", "Mutable": false,
				"NumberAttributeConstraints": map[string]any{"MinValue": "1", "MaxValue": "10"}},
		}})
	if statut != 200 {
		t.Fatalf("AddCustomAttributes %d %v", statut, corps)
	}
	// Attribut custom non déclaré refusé à l'inscription
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "x@exemple.fr", "Password": "MotDePasse!2026",
		"UserAttributes": []map[string]string{{"Name": "custom:inconnu", "Value": "v"}}})
	verifierType(t, statut, corps, "InvalidParameterException")
	// Valeur hors contraintes refusée
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "x@exemple.fr", "Password": "MotDePasse!2026",
		"UserAttributes": []map[string]string{{"Name": "custom:niveau", "Value": "99"}}})
	verifierType(t, statut, corps, "InvalidParameterException")

	creerUtilisateur(t, env, poolID, "lea", map[string]string{
		"email": "lea@exemple.fr", "custom:equipe": "bleue", "custom:niveau": "3"})
	_, corps = connexion(t, env, clientID, "lea", nil)
	jetons := jetonsDe(t, corps)
	access := jetons["AccessToken"].(string)
	if claims := decoderClaims(t, jetons["IdToken"].(string)); claims["custom:equipe"] != "bleue" {
		t.Fatalf("claim custom absent : %v", claims)
	}
	// Update email -> code de vérification local, verified=false
	statut, corps = env.appel(t, "UpdateUserAttributes", map[string]any{
		"AccessToken": access,
		"UserAttributes": []map[string]string{
			{"Name": "email", "Value": "lea2@exemple.fr"},
			{"Name": "custom:equipe", "Value": "rouge"}}})
	if statut != 200 || len(corps["CodeDeliveryDetailsList"].([]any)) != 1 {
		t.Fatalf("UpdateUserAttributes %d %v", statut, corps)
	}
	code := dernierCode(env, "verify:email")
	if code == "" {
		t.Fatal("code verify:email non livré")
	}
	statut, corps = env.appel(t, "VerifyUserAttribute", map[string]any{
		"AccessToken": access, "AttributeName": "email", "Code": "000000"})
	if code != "000000" {
		verifierType(t, statut, corps, "CodeMismatchException")
	}
	statut, _ = env.appel(t, "VerifyUserAttribute", map[string]any{
		"AccessToken": access, "AttributeName": "email", "Code": code})
	if statut != 200 {
		t.Fatal("VerifyUserAttribute")
	}
	// Lecture seule + immuable + inconnu
	for _, attrs := range [][]map[string]string{
		{{"Name": "sub", "Value": "autre"}},
		{{"Name": "custom:niveau", "Value": "4"}},
		{{"Name": "nimporte", "Value": "v"}},
	} {
		statut, corps = env.appel(t, "UpdateUserAttributes", map[string]any{
			"AccessToken": access, "UserAttributes": attrs})
		verifierType(t, statut, corps, "InvalidParameterException")
	}
	// GetUser reflète, DeleteUserAttributes + AdminDeleteUserAttributes
	_, corps = env.appel(t, "GetUser", map[string]any{"AccessToken": access})
	trouve := false
	for _, item := range corps["UserAttributes"].([]any) {
		paire := item.(map[string]any)
		if paire["Name"] == "email_verified" && paire["Value"] == "true" {
			trouve = true
		}
	}
	if !trouve {
		t.Fatalf("email_verified=true attendu : %v", corps)
	}
	statut, _ = env.appel(t, "DeleteUserAttributes", map[string]any{
		"AccessToken": access, "UserAttributeNames": []string{"custom:equipe"}})
	if statut != 200 {
		t.Fatal("DeleteUserAttributes")
	}
	statut, _ = env.appel(t, "AdminDeleteUserAttributes", map[string]any{
		"UserPoolId": poolID, "Username": "lea", "UserAttributeNames": []string{"custom:niveau"}})
	if statut != 200 {
		t.Fatal("AdminDeleteUserAttributes")
	}
	// GetUserAttributeVerificationCode téléphone
	env.appel(t, "UpdateUserAttributes", map[string]any{
		"AccessToken":    access,
		"UserAttributes": []map[string]string{{"Name": "phone_number", "Value": "+33612345678"}}})
	statut, corps = env.appel(t, "GetUserAttributeVerificationCode", map[string]any{
		"AccessToken": access, "AttributeName": "phone_number"})
	if statut != 200 || corps["CodeDeliveryDetails"].(map[string]any)["DeliveryMedium"] != "SMS" {
		t.Fatalf("GetUserAttributeVerificationCode %d %v", statut, corps)
	}
}

func TestAliasEtEnumeration(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	statut, corps := env.appel(t, "CreateUserPool", map[string]any{
		"PoolName": "alias", "AliasAttributes": []string{"email", "phone_number"}})
	if statut != 200 {
		t.Fatalf("CreateUserPool alias %d %v", statut, corps)
	}
	poolID := corps["UserPool"].(map[string]any)["Id"].(string)
	_, corps = env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "web",
		"PreventUserExistenceErrors": "ENABLED"})
	clientID := corps["UserPoolClient"].(map[string]any)["ClientId"].(string)
	creerUtilisateur(t, env, poolID, "lea", map[string]string{
		"email": "lea@exemple.fr", "phone_number": "+33612345678"})
	for _, identifiant := range []string{"lea", "lea@exemple.fr", "+33612345678"} {
		statut, corps = connexion(t, env, clientID, identifiant, nil)
		if statut != 200 {
			t.Fatalf("connexion alias %s : %d %v", identifiant, statut, corps)
		}
		jetonsDe(t, corps)
	}
	// Énumération : inconnu et mauvais mot de passe indistinguables
	statut, corpsInconnu := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "personne@exemple.fr", "PASSWORD": "MotDePasse!2026"}})
	verifierType(t, statut, corpsInconnu, "NotAuthorizedException")
	statut, corpsMauvais := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "lea", "PASSWORD": "Mauvais!2026"}})
	verifierType(t, statut, corpsMauvais, "NotAuthorizedException")
	if corpsInconnu["message"] != corpsMauvais["message"] {
		t.Fatal("messages énumération différents")
	}
	// ForgotPassword inconnu : succès apparent, aucun code
	avant := len(env.codes)
	statut, _ = env.appel(t, "ForgotPassword", map[string]any{
		"ClientId": clientID, "Username": "personne@exemple.fr"})
	if statut != 200 || len(env.codes) != avant {
		t.Fatalf("ForgotPassword énumération %d codes %d->%d", statut, avant, len(env.codes))
	}
	// SignUp existant : succès apparent sans nouveau compte
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "lea", "Password": "MotDePasse!2026"})
	if statut != 200 || corps["UserConfirmed"] != false {
		t.Fatalf("SignUp énumération %d %v", statut, corps)
	}
	// Sans prévention : UserNotFound / UsernameExists explicites
	pool2, client2, _ := creerPoolClient(t, env, "sans-prevention", false)
	_ = pool2
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": client2, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "personne", "PASSWORD": "MotDePasse!2026"}})
	verifierType(t, statut, corps, "UserNotFoundException")
}

func TestSMSMFAEtChoixFacteur(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "sms", false)
	creerUtilisateur(t, env, poolID, "lea", map[string]string{
		"email": "lea@exemple.fr", "phone_number": "+33612345678"})
	_, corps := connexion(t, env, clientID, "lea", nil)
	access := jetonsDe(t, corps)["AccessToken"].(string)
	// Activer SMS seul
	statut, corps := env.appel(t, "SetUserMFAPreference", map[string]any{
		"AccessToken":    access,
		"SMSMfaSettings": map[string]any{"Enabled": true, "PreferredMfa": true}})
	if statut != 200 {
		t.Fatalf("SetUserMFAPreference SMS %d %v", statut, corps)
	}
	_, corps = env.appel(t, "GetUser", map[string]any{"AccessToken": access})
	if fmt.Sprint(corps["UserMFASettingList"]) != "[SMS_MFA]" {
		t.Fatalf("UserMFASettingList SMS : %v", corps)
	}
	// Connexion -> SMS_MFA, mauvais code puis bon code local
	statut, corps = connexion(t, env, clientID, "lea", nil)
	if statut != 200 || corps["ChallengeName"] != "SMS_MFA" {
		t.Fatalf("challenge SMS attendu : %d %v", statut, corps)
	}
	session := corps["Session"].(string)
	code := dernierCode(env, "sms")
	if code == "" {
		t.Fatal("code sms non livré localement")
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "SMS_MFA", "Session": session,
		"ChallengeResponses": map[string]string{"USERNAME": "lea", "SMS_MFA_CODE": "000000"}})
	if code != "000000" {
		verifierType(t, statut, corps, "CodeMismatchException")
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "SMS_MFA", "Session": session,
		"ChallengeResponses": map[string]string{"USERNAME": "lea", "SMS_MFA_CODE": code}})
	if statut != 200 {
		t.Fatalf("SMS_MFA bon code : %d %v", statut, corps)
	}
	access = jetonsDe(t, corps)["AccessToken"].(string)
	// Ajouter TOTP sans préférence -> SELECT_MFA_TYPE
	_, corps = env.appel(t, "AssociateSoftwareToken", map[string]any{"AccessToken": access})
	secret := corps["SecretCode"].(string)
	codeTOTP, _ := domaine.CodeTOTP(secret, env.horloge.Maintenant())
	env.appel(t, "VerifySoftwareToken", map[string]any{
		"AccessToken": access, "UserCode": codeTOTP})
	env.appel(t, "SetUserMFAPreference", map[string]any{
		"AccessToken":              access,
		"SoftwareTokenMfaSettings": map[string]any{"Enabled": true, "PreferredMfa": false},
		"SMSMfaSettings":           map[string]any{"Enabled": true, "PreferredMfa": false}})
	statut, corps = connexion(t, env, clientID, "lea", nil)
	if statut != 200 || corps["ChallengeName"] != "SELECT_MFA_TYPE" {
		t.Fatalf("SELECT_MFA_TYPE attendu : %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "SELECT_MFA_TYPE", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "lea", "ANSWER": "SOFTWARE_TOKEN_MFA"}})
	if statut != 200 || corps["ChallengeName"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("choix TOTP : %d %v", statut, corps)
	}
	env.horloge.Avancer(30 * time.Second)
	codeTOTP, _ = domaine.CodeTOTP(secret, env.horloge.Maintenant())
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{"USERNAME": "lea", "SOFTWARE_TOKEN_MFA_CODE": codeTOTP}})
	if statut != 200 {
		t.Fatalf("TOTP après choix : %d %v", statut, corps)
	}
	jetonsDe(t, corps)
}

func TestRotationRefresh(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, _, _ := creerPoolClient(t, env, "rotation", false)
	_, corps := env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "rotatif",
		"RefreshTokenRotation": map[string]any{"Feature": "ENABLED"}})
	clientID := corps["UserPoolClient"].(map[string]any)["ClientId"].(string)
	creerUtilisateur(t, env, poolID, "lea", map[string]string{"email": "lea@exemple.fr"})
	_, corps = connexion(t, env, clientID, "lea", nil)
	refresh1 := jetonsDe(t, corps)["RefreshToken"].(string)
	statut, corps := env.appel(t, "GetTokensFromRefreshToken", map[string]any{
		"ClientId": clientID, "RefreshToken": refresh1})
	if statut != 200 {
		t.Fatalf("GetTokensFromRefreshToken %d %v", statut, corps)
	}
	refresh2 := jetonsDe(t, corps)["RefreshToken"].(string)
	if refresh2 == "" || refresh2 == refresh1 {
		t.Fatal("rotation : nouveau refresh attendu")
	}
	// Ancien token réutilisé : refusé
	statut, corps = env.appel(t, "GetTokensFromRefreshToken", map[string]any{
		"ClientId": clientID, "RefreshToken": refresh1})
	verifierType(t, statut, corps, "NotAuthorizedException")
	// Sans rotation : pas de nouveau refresh, ancien réutilisable
	_, corps = env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "classique"})
	client2 := corps["UserPoolClient"].(map[string]any)["ClientId"].(string)
	_, corps = connexion(t, env, client2, "lea", nil)
	refresh := jetonsDe(t, corps)["RefreshToken"].(string)
	for i := 0; i < 2; i++ {
		statut, corps = env.appel(t, "InitiateAuth", map[string]any{
			"ClientId": client2, "AuthFlow": "REFRESH_TOKEN_AUTH",
			"AuthParameters": map[string]string{"REFRESH_TOKEN": refresh}})
		if statut != 200 {
			t.Fatalf("refresh sans rotation %d %v", statut, corps)
		}
		if _, present := jetonsDe(t, corps)["RefreshToken"]; present {
			t.Fatal("refresh inattendu sans rotation")
		}
	}
}

func TestAppareilsConfiance(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	statut, corps := env.appel(t, "CreateUserPool", map[string]any{
		"PoolName": "appareils",
		"DeviceConfiguration": map[string]any{
			"ChallengeRequiredOnNewDevice": false, "DeviceOnlyRememberedOnUserPrompt": true}})
	if statut != 200 {
		t.Fatalf("CreateUserPool appareils %d %v", statut, corps)
	}
	poolID := corps["UserPool"].(map[string]any)["Id"].(string)
	_, corps = env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "web"})
	clientID := corps["UserPoolClient"].(map[string]any)["ClientId"].(string)
	creerUtilisateur(t, env, poolID, "lea", map[string]string{
		"email": "lea@exemple.fr", "phone_number": "+33612345678"})
	// Première connexion : NewDeviceMetadata
	_, corps = connexion(t, env, clientID, "lea", nil)
	jetons := jetonsDe(t, corps)
	meta, ok := jetons["NewDeviceMetadata"].(map[string]any)
	if !ok {
		t.Fatalf("NewDeviceMetadata attendu : %v", jetons)
	}
	deviceKey := meta["DeviceKey"].(string)
	access := jetons["AccessToken"].(string)
	// Activer SMS pour prouver le contournement
	env.appel(t, "SetUserMFAPreference", map[string]any{
		"AccessToken": access, "SMSMfaSettings": map[string]any{"Enabled": true}})
	// ConfirmDevice : confirmation nécessaire (DeviceOnlyRemembered)
	statut, corps = env.appel(t, "ConfirmDevice", map[string]any{
		"AccessToken": access, "DeviceKey": deviceKey, "DeviceName": "Portable"})
	if statut != 200 || corps["UserConfirmationNecessary"] != true {
		t.Fatalf("ConfirmDevice %d %v", statut, corps)
	}
	// Pas encore remembered : MFA exigé même avec DEVICE_KEY
	_, corps = connexion(t, env, clientID, "lea", map[string]string{"DEVICE_KEY": deviceKey})
	if corps["ChallengeName"] != "SMS_MFA" {
		t.Fatalf("MFA attendu avant remembered : %v", corps)
	}
	statut, _ = env.appel(t, "UpdateDeviceStatus", map[string]any{
		"AccessToken": access, "DeviceKey": deviceKey, "DeviceRememberedStatus": "remembered"})
	if statut != 200 {
		t.Fatal("UpdateDeviceStatus")
	}
	// Remembered : MFA contourné
	statut, corps = connexion(t, env, clientID, "lea", map[string]string{"DEVICE_KEY": deviceKey})
	if statut != 200 {
		t.Fatalf("connexion appareil remembered %d %v", statut, corps)
	}
	jetonsDe(t, corps)
	// List/Get/admin, puis Forget : MFA réexigé
	_, corps = env.appel(t, "ListDevices", map[string]any{"AccessToken": access, "Limit": 10})
	if len(corps["Devices"].([]any)) != 1 {
		t.Fatalf("ListDevices %v", corps)
	}
	statut, corps = env.appel(t, "AdminGetDevice", map[string]any{
		"UserPoolId": poolID, "Username": "lea", "DeviceKey": deviceKey})
	if statut != 200 {
		t.Fatalf("AdminGetDevice %d %v", statut, corps)
	}
	_, corps = env.appel(t, "AdminListDevices", map[string]any{
		"UserPoolId": poolID, "Username": "lea"})
	if len(corps["Devices"].([]any)) != 1 {
		t.Fatalf("AdminListDevices %v", corps)
	}
	statut, _ = env.appel(t, "AdminUpdateDeviceStatus", map[string]any{
		"UserPoolId": poolID, "Username": "lea", "DeviceKey": deviceKey,
		"DeviceRememberedStatus": "not_remembered"})
	if statut != 200 {
		t.Fatal("AdminUpdateDeviceStatus")
	}
	_, corps = connexion(t, env, clientID, "lea", map[string]string{"DEVICE_KEY": deviceKey})
	if corps["ChallengeName"] != "SMS_MFA" {
		t.Fatalf("MFA réexigé après not_remembered : %v", corps)
	}
	statut, _ = env.appel(t, "AdminForgetDevice", map[string]any{
		"UserPoolId": poolID, "Username": "lea", "DeviceKey": deviceKey})
	if statut != 200 {
		t.Fatal("AdminForgetDevice")
	}
	statut, corps = env.appel(t, "GetDevice", map[string]any{
		"AccessToken": access, "DeviceKey": deviceKey})
	verifierType(t, statut, corps, "ResourceNotFoundException")
}

// SRP d'appareil : verifier calculé comme un SDK (x sur groupKey+deviceKey).
func TestAppareilSRPChallenge(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	_, corps := env.appel(t, "CreateUserPool", map[string]any{
		"PoolName": "appareil-srp",
		"DeviceConfiguration": map[string]any{
			"ChallengeRequiredOnNewDevice": true, "DeviceOnlyRememberedOnUserPrompt": false}})
	poolID := corps["UserPool"].(map[string]any)["Id"].(string)
	_, corps = env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "web"})
	clientID := corps["UserPoolClient"].(map[string]any)["ClientId"].(string)
	creerUtilisateur(t, env, poolID, "lea", map[string]string{"email": "lea@exemple.fr"})
	_, corps = connexion(t, env, clientID, "lea", nil)
	jetons := jetonsDe(t, corps)
	meta := jetons["NewDeviceMetadata"].(map[string]any)
	deviceKey, groupKey := meta["DeviceKey"].(string), meta["DeviceGroupKey"].(string)
	access := jetons["AccessToken"].(string)
	// Verifier d'appareil côté client
	salt := big.NewInt(123456789)
	interne := sha256.Sum256([]byte(groupKey + deviceKey + ":" + "secret-appareil"))
	h := sha256.New()
	h.Write(padHexTest(salt))
	h.Write(interne[:])
	x := new(big.Int).SetBytes(h.Sum(nil))
	verifier := new(big.Int).Exp(big.NewInt(2), x, srpNTestValeur)
	statut, corps := env.appel(t, "ConfirmDevice", map[string]any{
		"AccessToken": access, "DeviceKey": deviceKey,
		"DeviceSecretVerifierConfig": map[string]any{
			"Salt":             base64.StdEncoding.EncodeToString(salt.Bytes()),
			"PasswordVerifier": base64.StdEncoding.EncodeToString(verifier.Bytes())}})
	if statut != 200 || corps["UserConfirmationNecessary"] != false {
		t.Fatalf("ConfirmDevice SRP %d %v", statut, corps)
	}
	// Connexion avec DEVICE_KEY -> DEVICE_SRP_AUTH -> preuve -> jetons
	statut, corps = connexion(t, env, clientID, "lea", map[string]string{"DEVICE_KEY": deviceKey})
	if statut != 200 || corps["ChallengeName"] != "DEVICE_SRP_AUTH" {
		t.Fatalf("DEVICE_SRP_AUTH attendu : %d %v", statut, corps)
	}
	params := corps["ChallengeParameters"].(map[string]any)
	grandB, _ := new(big.Int).SetString(params["SRP_B"].(string), 16)
	a := big.NewInt(987654321)
	grandA := new(big.Int).Exp(big.NewInt(2), a, srpNTestValeur)
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "DEVICE_SRP_AUTH", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{
			"USERNAME": "lea", "DEVICE_KEY": deviceKey, "SRP_A": grandA.Text(16)}})
	if statut != 200 || corps["ChallengeName"] != "DEVICE_PASSWORD_VERIFIER" {
		t.Fatalf("DEVICE_PASSWORD_VERIFIER attendu : %d %v", statut, corps)
	}
	session := corps["Session"].(string)
	k := hashTest(padHexTest(srpNTestValeur), padHexTest(big.NewInt(2)))
	uScrambling := hashTest(padHexTest(grandA), padHexTest(grandB))
	base := new(big.Int).Mod(new(big.Int).Sub(grandB,
		new(big.Int).Mod(new(big.Int).Mul(k, verifier), srpNTestValeur)), srpNTestValeur)
	exposant := new(big.Int).Add(a, new(big.Int).Mul(uScrambling, x))
	secretPartage := new(big.Int).Exp(base, exposant, srpNTestValeur)
	derive := hkdf.New(sha256.New, padHexTest(secretPartage), padHexTest(uScrambling), []byte("Caldera Derived Key"))
	cle := make([]byte, 16)
	if _, err := io.ReadFull(derive, cle); err != nil {
		t.Fatal(err)
	}
	bloc, _ := base64.StdEncoding.DecodeString(params["SECRET_BLOCK"].(string))
	timestamp := domaine.FormatTimestampSRP(env.horloge.Maintenant())
	mac := hmac.New(sha256.New, cle)
	mac.Write([]byte(groupKey + deviceKey))
	mac.Write(bloc)
	mac.Write([]byte(timestamp))
	statut, corps = env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "DEVICE_PASSWORD_VERIFIER", "Session": session,
		"ChallengeResponses": map[string]string{
			"USERNAME": "lea", "DEVICE_KEY": deviceKey, "TIMESTAMP": timestamp,
			"DEVICE_PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"].(string),
			"DEVICE_PASSWORD_CLAIM_SIGNATURE":    base64.StdEncoding.EncodeToString(mac.Sum(nil))}})
	if statut != 200 {
		t.Fatalf("preuve appareil : %d %v", statut, corps)
	}
	jetonsDe(t, corps)
	_ = hex.EncodeToString
}

func TestImportCSVTagsDomainesRSIdP(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "import", false)
	env.appel(t, "AddCustomAttributes", map[string]any{
		"UserPoolId": poolID,
		"CustomAttributes": []map[string]any{
			{"Name": "custom:equipe", "AttributeDataType": "String", "Mutable": true}}})
	statut, corps := env.appel(t, "GetCSVHeader", map[string]any{"UserPoolId": poolID})
	if statut != 200 || !strings.Contains(fmt.Sprint(corps["CSVHeader"]), "custom:equipe") {
		t.Fatalf("GetCSVHeader %d %v", statut, corps)
	}
	csvContenu := "cognito:username,email,custom:equipe\n" +
		"lea,lea@exemple.fr,bleue\n" +
		"marc,marc@exemple.fr,rouge\n" +
		",sans-nom@exemple.fr,verte\n" +
		"lea,doublon@exemple.fr,bleue\n"
	statut, corps = env.appel(t, "CreateUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobName": "migration", "CsvContent": csvContenu})
	if statut != 200 {
		t.Fatalf("CreateUserImportJob %d %v", statut, corps)
	}
	job := corps["UserImportJob"].(map[string]any)
	jobID := job["JobId"].(string)
	if job["PreSignedUrl"] == "" {
		t.Fatal("PreSignedUrl locale attendue")
	}
	statut, corps = env.appel(t, "StartUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobId": jobID})
	job = corps["UserImportJob"].(map[string]any)
	if statut != 200 || job["Status"] != "Succeeded" ||
		job["ImportedUsers"].(float64) != 2 || job["SkippedUsers"].(float64) != 1 ||
		job["FailedUsers"].(float64) != 1 {
		t.Fatalf("StartUserImportJob %d %v", statut, corps)
	}
	// Importé en FORCE_CHANGE_PASSWORD, invitation locale livrée
	_, corps = env.appel(t, "AdminGetUser", map[string]any{
		"UserPoolId": poolID, "Username": "lea"})
	if corps["UserStatus"] != "FORCE_CHANGE_PASSWORD" {
		t.Fatalf("statut importé : %v", corps)
	}
	if dernierCode(env, "invitation") == "" {
		t.Fatal("invitation locale import attendue")
	}
	// Job arrêté + dépôt via URL pré-signée simulée
	_, corps = env.appel(t, "CreateUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobName": "a-arreter"})
	job2 := corps["UserImportJob"].(map[string]any)["JobId"].(string)
	statut, corps = env.appel(t, "StopUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobId": job2})
	if statut != 200 || corps["UserImportJob"].(map[string]any)["Status"] != "Stopped" {
		t.Fatalf("StopUserImportJob %d %v", statut, corps)
	}
	_, corps = env.appel(t, "CreateUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobName": "depot"})
	job3 := corps["UserImportJob"].(map[string]any)
	req, _ := http.NewRequest("PUT", env.serveur.URL+"/_local/import-upload/"+job3["JobId"].(string),
		strings.NewReader("cognito:username,email\nzoe,zoe@exemple.fr\n"))
	reponse, err := http.DefaultClient.Do(req)
	if err != nil || reponse.StatusCode != 200 {
		t.Fatalf("dépôt CSV pré-signé : %v %v", err, reponse)
	}
	reponse.Body.Close()
	statut, corps = env.appel(t, "StartUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobId": job3["JobId"]})
	if statut != 200 || corps["UserImportJob"].(map[string]any)["ImportedUsers"].(float64) != 1 {
		t.Fatalf("import après dépôt %d %v", statut, corps)
	}
	_, corps = env.appel(t, "ListUserImportJobs", map[string]any{"UserPoolId": poolID})
	if len(corps["UserImportJobs"].([]any)) != 3 {
		t.Fatalf("ListUserImportJobs %v", corps)
	}
	// Reprise après redémarrage : InProgress -> Pending
	if err := env.service.ReprendreJobsImport(); err != nil {
		t.Fatal(err)
	}
	// Tags
	_, corps = env.appel(t, "DescribeUserPool", map[string]any{"UserPoolId": poolID})
	arn := corps["UserPool"].(map[string]any)["Arn"].(string)
	statut, _ = env.appel(t, "TagResource", map[string]any{
		"ResourceArn": arn, "Tags": map[string]string{"env": "local", "equipe": "bleue"}})
	if statut != 200 {
		t.Fatal("TagResource")
	}
	_, corps = env.appel(t, "ListTagsForResource", map[string]any{"ResourceArn": arn})
	if corps["Tags"].(map[string]any)["env"] != "local" {
		t.Fatalf("ListTagsForResource %v", corps)
	}
	env.appel(t, "UntagResource", map[string]any{
		"ResourceArn": arn, "TagKeys": []string{"equipe"}})
	_, corps = env.appel(t, "DescribeUserPool", map[string]any{"UserPoolId": poolID})
	tags := corps["UserPool"].(map[string]any)["UserPoolTags"].(map[string]any)
	if tags["env"] != "local" || tags["equipe"] != nil {
		t.Fatalf("tags Describe : %v", tags)
	}
	statut, corps = env.appel(t, "ListTagsForResource", map[string]any{
		"ResourceArn": "arn:aws:cognito-idp:eu-west-3:000000000000:userpool/eu-west-3_Nope"})
	verifierType(t, statut, corps, "ResourceNotFoundException")
	// Domaine simulé
	statut, corps = env.appel(t, "CreateUserPoolDomain", map[string]any{
		"UserPoolId": poolID, "Domain": "gognito-import"})
	if statut != 200 {
		t.Fatalf("CreateUserPoolDomain %d %v", statut, corps)
	}
	_, corps = env.appel(t, "DescribeUserPoolDomain", map[string]any{"Domain": "gognito-import"})
	if corps["DomainDescription"].(map[string]any)["Status"] != "ACTIVE" {
		t.Fatalf("DescribeUserPoolDomain %v", corps)
	}
	env.appel(t, "UpdateUserPoolDomain", map[string]any{
		"UserPoolId": poolID, "Domain": "gognito-import"})
	statut, _ = env.appel(t, "DeleteUserPoolDomain", map[string]any{
		"UserPoolId": poolID, "Domain": "gognito-import"})
	if statut != 200 {
		t.Fatal("DeleteUserPoolDomain")
	}
	// Resource server + scopes dans l'access token
	statut, corps = env.appel(t, "CreateResourceServer", map[string]any{
		"UserPoolId": poolID, "Identifier": "https://api.exemple.fr", "Name": "API",
		"Scopes": []map[string]any{{"ScopeName": "lire", "ScopeDescription": "Lecture"}}})
	if statut != 200 {
		t.Fatalf("CreateResourceServer %d %v", statut, corps)
	}
	_, corps = env.appel(t, "ListResourceServers", map[string]any{"UserPoolId": poolID})
	if len(corps["ResourceServers"].([]any)) != 1 {
		t.Fatalf("ListResourceServers %v", corps)
	}
	env.appel(t, "UpdateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "ClientName": "web",
		"AllowedOAuthScopes": []string{"https://api.exemple.fr/lire"}})
	creerUtilisateur(t, env, poolID, "admin", map[string]string{"email": "admin@exemple.fr"})
	_, corps = connexion(t, env, clientID, "admin", nil)
	claims := decoderClaims(t, jetonsDe(t, corps)["AccessToken"].(string))
	if !strings.Contains(claims["scope"].(string), "https://api.exemple.fr/lire") {
		t.Fatalf("scope resource server absent : %v", claims["scope"])
	}
	env.appel(t, "UpdateResourceServer", map[string]any{
		"UserPoolId": poolID, "Identifier": "https://api.exemple.fr", "Name": "API v2"})
	statut, _ = env.appel(t, "DeleteResourceServer", map[string]any{
		"UserPoolId": poolID, "Identifier": "https://api.exemple.fr"})
	if statut != 200 {
		t.Fatal("DeleteResourceServer")
	}
	// Identity provider simulé
	statut, corps = env.appel(t, "CreateIdentityProvider", map[string]any{
		"UserPoolId": poolID, "ProviderName": "Google", "ProviderType": "Google",
		"ProviderDetails":  map[string]string{"client_id": "local"},
		"AttributeMapping": map[string]string{"email": "email"}})
	if statut != 200 {
		t.Fatalf("CreateIdentityProvider %d %v", statut, corps)
	}
	_, corps = env.appel(t, "ListIdentityProviders", map[string]any{"UserPoolId": poolID})
	if len(corps["Providers"].([]any)) != 1 {
		t.Fatalf("ListIdentityProviders %v", corps)
	}
	env.appel(t, "UpdateIdentityProvider", map[string]any{
		"UserPoolId": poolID, "ProviderName": "Google",
		"ProviderDetails": map[string]string{"client_id": "local2"}})
	_, corps = env.appel(t, "DescribeIdentityProvider", map[string]any{
		"UserPoolId": poolID, "ProviderName": "Google"})
	if corps["IdentityProvider"].(map[string]any)["ProviderDetails"].(map[string]any)["client_id"] != "local2" {
		t.Fatalf("DescribeIdentityProvider %v", corps)
	}
	statut, _ = env.appel(t, "DeleteIdentityProvider", map[string]any{
		"UserPoolId": poolID, "ProviderName": "Google"})
	if statut != 200 {
		t.Fatal("DeleteIdentityProvider")
	}
}

func TestRateLimitEtFuzz(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	// Serveur dédié avec limite basse
	srv := &Serveur{Service: env.service,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Config: &config.Config{UI: true, CORSOrigin: "*", RateLimitPerMinute: 3}}
	serveur := httptest.NewServer(srv.Handler())
	defer serveur.Close()
	for i := 0; i < 3; i++ {
		statut, _ := appelBrut(t, serveur.URL, "ListUserPools", []byte(`{}`))
		if statut != 200 {
			t.Fatalf("appel %d statut %d", i, statut)
		}
	}
	statut, corps := appelBrut(t, serveur.URL, "ListUserPools", []byte(`{}`))
	if statut != 400 || corps["__type"] != "TooManyRequestsException" {
		t.Fatalf("rate limit attendu : %d %v", statut, corps)
	}
	// Fuzz borné : corps malformés, types absurdes, jamais 500/panic
	corpsFuzz := [][]byte{
		[]byte(`{`), []byte(`[]`), []byte(`"texte"`), []byte(`123`),
		[]byte(`{"ClientId":123,"AuthParameters":"x"}`),
		[]byte(`{"UserPoolId":["a"],"Limit":"beaucoup"}`),
		[]byte(`{"AccessToken":null}`),
		[]byte(strings.Repeat("x", 100000)),
		[]byte(`{"Username":"` + strings.Repeat("a", 5000) + `"}`),
	}
	operations := []string{"SignUp", "InitiateAuth", "ListUsers", "GetUser",
		"CreateUserPool", "UpdateUserAttributes", "ListDevices", "OperationInconnue", ""}
	for _, operation := range operations {
		for _, brut := range corpsFuzz {
			statut, corps := appelBrut(t, env.serveur.URL, operation, brut)
			if statut >= 500 {
				t.Fatalf("fuzz %s %q -> %d %v", operation, brut[:min(40, len(brut))], statut, corps)
			}
			if statut == 400 && corps["__type"] == nil {
				t.Fatalf("fuzz %s sans __type : %v", operation, corps)
			}
		}
	}
}

func appelBrut(t *testing.T, base, operation string, brut []byte) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/", bytes.NewReader(brut))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AWSCognitoIdentityProviderService."+operation)
	reponse, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer reponse.Body.Close()
	var corps map[string]any
	_ = json.NewDecoder(reponse.Body).Decode(&corps)
	if corps == nil {
		corps = map[string]any{}
	}
	return reponse.StatusCode, corps
}

// Fuzz natif borné (go test -fuzz) : le dispatch ne panique jamais.
func FuzzDispatch(f *testing.F) {
	f.Add("SignUp", []byte(`{"ClientId":"x"}`))
	f.Add("ListUsers", []byte(`{`))
	env := nouvelEnvironnement(f, stockage.NouvelleMemoire())
	f.Fuzz(func(t *testing.T, operation string, brut []byte) {
		if len(brut) > 100000 || len(operation) > 100 {
			t.Skip()
		}
		// Invocation directe du handler : un en-tête X-Amz-Target avec
		// caractères de contrôle est rejeté par le client HTTP avant
		// même d'atteindre le serveur, ce n'est pas un bug du dispatch.
		srv := &Serveur{Service: env.service,
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Config: &config.Config{UI: true, CORSOrigin: "*"}}
		req := httptest.NewRequest("POST", "/", bytes.NewReader(brut))
		req.Header.Set("X-Amz-Target", "AWSCognitoIdentityProviderService."+operation)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("statut %d pour %q", rec.Code, operation)
		}
	})
}

var srpNTestValeur, _ = new(big.Int).SetString(srpNTestHex, 16)

func TestRepriseJobImportEtErreurs(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "reprise", false)
	_, corps := env.appel(t, "CreateUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobName": "interrompu",
		"CsvContent": "cognito:username,email\nlea,lea@exemple.fr\n"})
	jobID := corps["UserImportJob"].(map[string]any)["JobId"].(string)
	// Simuler un redémarrage pendant le job : statut InProgress persisté.
	job, err := env.service.DescribeUserImportJob(poolID, jobID)
	if err != nil {
		t.Fatal(err)
	}
	job.Status = "InProgress"
	brut, _ := json.Marshal(job)
	if err := env.service.Stockage.PutObjet("job-import", jobID, poolID, brut); err != nil {
		t.Fatal(err)
	}
	if err := env.service.ReprendreJobsImport(); err != nil {
		t.Fatal(err)
	}
	_, corps = env.appel(t, "DescribeUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobId": jobID})
	if corps["UserImportJob"].(map[string]any)["Status"] != "Pending" {
		t.Fatalf("job repris attendu Pending : %v", corps)
	}
	statut, corps := env.appel(t, "StartUserImportJob", map[string]any{
		"UserPoolId": poolID, "JobId": jobID})
	if statut != 200 || corps["UserImportJob"].(map[string]any)["ImportedUsers"].(float64) != 1 {
		t.Fatalf("import après reprise %d %v", statut, corps)
	}
	// Erreurs restantes EX-01-3
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "lea", "Password": "MotDePasse!2026"})
	verifierType(t, statut, corps, "UsernameExistsException")
	statut, corps = env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "neuf@exemple.fr", "Password": "faible"})
	verifierType(t, statut, corps, "InvalidPasswordException")
	env.appel(t, "SignUp", map[string]any{
		"ClientId": clientID, "Username": "neuf@exemple.fr", "Password": "MotDePasse!2026"})
	statut, corps = connexion(t, env, clientID, "neuf@exemple.fr", nil)
	verifierType(t, statut, corps, "UserNotConfirmedException")
	env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": "lea",
		"Password": "MotDePasse!2026", "Permanent": true})
	env.appel(t, "AdminResetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": "lea"})
	statut, corps = connexion(t, env, clientID, "lea", nil)
	verifierType(t, statut, corps, "PasswordResetRequiredException")
	statut, corps = env.appel(t, "DescribeUserPool", map[string]any{"UserPoolId": "eu-west-3_Nope"})
	verifierType(t, statut, corps, "ResourceNotFoundException")
}

func TestPaginationEtParallele(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "pagination", false)
	for i := 0; i < 5; i++ {
		env.appel(t, "CreateGroup", map[string]any{
			"UserPoolId": poolID, "GroupName": fmt.Sprintf("groupe-%d", i), "Precedence": i})
		env.appel(t, "CreateUserPoolClient", map[string]any{
			"UserPoolId": poolID, "ClientName": fmt.Sprintf("client-%d", i)})
	}
	// Pagination groupes et clients sans doublon
	vus := map[string]bool{}
	token := ""
	for {
		_, corps := env.appel(t, "ListGroups", map[string]any{
			"UserPoolId": poolID, "Limit": 2, "NextToken": token})
		for _, g := range corps["Groups"].([]any) {
			nom := g.(map[string]any)["GroupName"].(string)
			if vus[nom] {
				t.Fatalf("doublon pagination groupes : %s", nom)
			}
			vus[nom] = true
		}
		suivant, _ := corps["NextToken"].(string)
		if suivant == "" {
			break
		}
		token = suivant
	}
	if len(vus) != 5 {
		t.Fatalf("groupes paginés : %d", len(vus))
	}
	statut, corps := env.appel(t, "ListGroups", map[string]any{
		"UserPoolId": poolID, "Limit": 2, "NextToken": "nimporte"})
	verifierType(t, statut, corps, "InvalidParameterException")
	statut, corps = env.appel(t, "ListUsers", map[string]any{
		"UserPoolId": poolID, "Filter": `inconnu = "x"`})
	verifierType(t, statut, corps, "InvalidParameterException")
	// Connexions parallèles : Argon2id/RSA ne bloquent pas tout
	creerUtilisateur(t, env, poolID, "lea", map[string]string{"email": "lea@exemple.fr"})
	resultats := make(chan int, 10)
	for i := 0; i < 10; i++ {
		go func() {
			statut, _ := connexion(t, env, clientID, "lea", nil)
			resultats <- statut
		}()
	}
	for i := 0; i < 10; i++ {
		if statut := <-resultats; statut != 200 {
			t.Fatalf("connexion parallèle statut %d", statut)
		}
	}
}
