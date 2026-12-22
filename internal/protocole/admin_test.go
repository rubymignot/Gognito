package protocole

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
	"github.com/nicolachoquet06250/Gognito/internal/stockage"
)

// Phase 2 : CRUD pools/clients/groupes, utilisateurs admin, auth admin, SRP.

func creerPoolClient(t *testing.T, env *environnement, nom string, secret bool) (string, string, string) {
	t.Helper()
	statut, corps := env.appel(t, "CreateUserPool", map[string]any{
		"PoolName": nom, "MfaConfiguration": "OPTIONAL",
		"Policies": map[string]any{"PasswordPolicy": map[string]any{
			"MinimumLength": 8, "RequireUppercase": true, "RequireLowercase": true, "RequireNumbers": true}},
	})
	if statut != 200 {
		t.Fatalf("CreateUserPool %d %v", statut, corps)
	}
	pool := corps["UserPool"].(map[string]any)
	poolID := pool["Id"].(string)
	statut, corps = env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "web", "GenerateSecret": secret,
	})
	if statut != 200 {
		t.Fatalf("CreateUserPoolClient %d %v", statut, corps)
	}
	client := corps["UserPoolClient"].(map[string]any)
	secretClair, _ := client["ClientSecret"].(string)
	if secret && secretClair == "" {
		t.Fatal("secret client attendu à la création")
	}
	return poolID, client["ClientId"].(string), secretClair
}

func TestCRUDPoolsClients(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, secret := creerPoolClient(t, env, "app-a", true)
	pool2, _, _ := creerPoolClient(t, env, "app-b", false)

	// Describe + secret jamais réaffiché
	statut, corps := env.appel(t, "DescribeUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID})
	if statut != 200 {
		t.Fatalf("Describe client %d %v", statut, corps)
	}
	if _, present := corps["UserPoolClient"].(map[string]any)["ClientSecret"]; present {
		t.Fatal("secret réaffiché dans Describe")
	}
	// Isolation : client de A invisible depuis B
	statut, corps = env.appel(t, "DescribeUserPoolClient", map[string]any{
		"UserPoolId": pool2, "ClientId": clientID})
	verifierType(t, statut, corps, "ResourceNotFoundException")
	// Pool inexistant : erreur fidèle, jamais 500
	statut, corps = env.appel(t, "DescribeUserPool", map[string]any{"UserPoolId": "eu-west-3_Nope"})
	verifierType(t, statut, corps, "ResourceNotFoundException")

	// List + pagination
	statut, corps = env.appel(t, "ListUserPools", map[string]any{"MaxResults": 2})
	if statut != 200 || len(corps["UserPools"].([]any)) != 2 || corps["NextToken"] == nil {
		t.Fatalf("ListUserPools page1 %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "ListUserPools", map[string]any{
		"MaxResults": 2, "NextToken": corps["NextToken"]})
	if statut != 200 || len(corps["UserPools"].([]any)) != 1 {
		t.Fatalf("ListUserPools page2 %d %v", statut, corps)
	}

	// Update pool : politique renforcée puis mot de passe faible refusé
	statut, _ = env.appel(t, "UpdateUserPool", map[string]any{
		"UserPoolId": poolID,
		"Policies": map[string]any{"PasswordPolicy": map[string]any{
			"MinimumLength": 12, "RequireUppercase": true, "RequireLowercase": true, "RequireNumbers": true}},
	})
	if statut != 200 {
		t.Fatal("UpdateUserPool")
	}
	statut, corps = env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "faible@exemple.fr", "TemporaryPassword": "Court1!"})
	verifierType(t, statut, corps, "InvalidPasswordException")

	// MFA config transitions
	statut, corps = env.appel(t, "SetUserPoolMfaConfig", map[string]any{
		"UserPoolId": poolID, "MfaConfiguration": "ON",
		"SoftwareTokenMfaConfiguration": map[string]any{"Enabled": true}})
	if statut != 200 || corps["MfaConfiguration"] != "ON" {
		t.Fatalf("SetMfa %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "GetUserPoolMfaConfig", map[string]any{"UserPoolId": poolID})
	if statut != 200 || corps["MfaConfiguration"] != "ON" {
		t.Fatalf("GetMfa %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "SetUserPoolMfaConfig", map[string]any{
		"UserPoolId": poolID, "MfaConfiguration": "OFF"})
	if statut != 200 || corps["MfaConfiguration"] != "OFF" {
		t.Fatalf("SetMfa OFF %d %v", statut, corps)
	}
	env.appel(t, "SetUserPoolMfaConfig", map[string]any{
		"UserPoolId": poolID, "MfaConfiguration": "OPTIONAL"})

	// Update client flux + durées, puis Delete client
	statut, corps = env.appel(t, "UpdateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "ClientName": "web2",
		"ExplicitAuthFlows":   []string{"ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"},
		"AccessTokenValidity": 30, "RefreshTokenValidity": 7})
	if statut != 200 || corps["UserPoolClient"].(map[string]any)["AccessTokenValidity"].(float64) != 30 {
		t.Fatalf("UpdateClient %d %v", statut, corps)
	}
	_ = secret
	statut, _ = env.appel(t, "DeleteUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID})
	if statut != 200 {
		t.Fatal("DeleteClient")
	}
	statut, corps = env.appel(t, "DescribeUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID})
	verifierType(t, statut, corps, "ResourceNotFoundException")
}

func TestSuppressionPoolCascade(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "a-supprimer", false)
	env.appel(t, "CreateGroup", map[string]any{"UserPoolId": poolID, "GroupName": "admins"})
	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "x@exemple.fr", "TemporaryPassword": "Temporaire1"})
	statut, _ := env.appel(t, "DeleteUserPool", map[string]any{"UserPoolId": poolID})
	if statut != 200 {
		t.Fatal("DeleteUserPool")
	}
	statut, corps := env.appel(t, "DescribeUserPool", map[string]any{"UserPoolId": poolID})
	verifierType(t, statut, corps, "ResourceNotFoundException")
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "x@exemple.fr", "PASSWORD": "Temporaire1"}})
	if statut == 200 {
		t.Fatalf("login après suppression pool : %v", corps)
	}
	// JWKS du pool supprimé : 404
	reponse, err := http.Get(env.serveur.URL + "/" + poolID + "/.well-known/jwks.json")
	if err != nil || reponse.StatusCode != 404 {
		t.Fatalf("JWKS pool supprimé : %v %v", reponse, err)
	}
}

func TestGroupesEtClaim(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "groupes", false)
	statut, corps := env.appel(t, "CreateGroup", map[string]any{
		"UserPoolId": poolID, "GroupName": "admins", "Description": "Admins", "Precedence": 1})
	if statut != 200 || corps["Group"].(map[string]any)["Precedence"].(float64) != 1 {
		t.Fatalf("CreateGroup %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "CreateGroup", map[string]any{
		"UserPoolId": poolID, "GroupName": "admins"})
	verifierType(t, statut, corps, "GroupExistsException")
	statut, corps = env.appel(t, "GetGroup", map[string]any{
		"UserPoolId": poolID, "GroupName": "absent"})
	verifierType(t, statut, corps, "ResourceNotFoundException")

	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "g@exemple.fr", "TemporaryPassword": "Temporaire1"})
	env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": "g@exemple.fr", "Password": "Definitif1", "Permanent": true})
	env.appel(t, "AdminAddUserToGroup", map[string]any{
		"UserPoolId": poolID, "Username": "g@exemple.fr", "GroupName": "admins"})

	login := func() map[string]any {
		statut, corps := env.appel(t, "InitiateAuth", map[string]any{
			"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
			"AuthParameters": map[string]string{"USERNAME": "g@exemple.fr", "PASSWORD": "Definitif1"}})
		if statut != 200 {
			t.Fatalf("login %d %v", statut, corps)
		}
		return decoderClaims(t, corps["AuthenticationResult"].(map[string]any)["IdToken"].(string))
	}
	claims := login()
	groupes, _ := claims["cognito:groups"].([]any)
	if len(groupes) != 1 || groupes[0] != "admins" {
		t.Fatalf("claim groupes %v", claims["cognito:groups"])
	}
	statut, corps = env.appel(t, "ListUsersInGroup", map[string]any{
		"UserPoolId": poolID, "GroupName": "admins"})
	if statut != 200 || len(corps["Users"].([]any)) != 1 {
		t.Fatalf("ListUsersInGroup %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "AdminListGroupsForUser", map[string]any{
		"UserPoolId": poolID, "Username": "g@exemple.fr"})
	if statut != 200 || len(corps["Groups"].([]any)) != 1 {
		t.Fatalf("AdminListGroupsForUser %d %v", statut, corps)
	}

	env.appel(t, "AdminRemoveUserFromGroup", map[string]any{
		"UserPoolId": poolID, "Username": "g@exemple.fr", "GroupName": "admins"})
	if _, present := login()["cognito:groups"]; present {
		t.Fatal("claim groupes encore présent après retrait")
	}
	// Suppression groupe sans casser l'utilisateur
	env.appel(t, "AdminAddUserToGroup", map[string]any{
		"UserPoolId": poolID, "Username": "g@exemple.fr", "GroupName": "admins"})
	statut, _ = env.appel(t, "DeleteGroup", map[string]any{
		"UserPoolId": poolID, "GroupName": "admins"})
	if statut != 200 {
		t.Fatal("DeleteGroup")
	}
	statut, corps = env.appel(t, "AdminGetUser", map[string]any{
		"UserPoolId": poolID, "Username": "g@exemple.fr"})
	if statut != 200 {
		t.Fatalf("utilisateur cassé après DeleteGroup %d %v", statut, corps)
	}
}

func TestAdminCreateUserNouveauMotDePasse(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "admin-users", false)

	statut, corps := env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "invite@exemple.fr",
		"TemporaryPassword": "Temporaire1",
		"UserAttributes":    []map[string]string{{"Name": "name", "Value": "Invité"}}})
	if statut != 200 || corps["User"].(map[string]any)["UserStatus"] != "FORCE_CHANGE_PASSWORD" {
		t.Fatalf("AdminCreateUser %d %v", statut, corps)
	}
	// Invitation livrée localement
	trouve := false
	for _, c := range env.codes {
		if c.Type == "invitation" && c.Username == "invite@exemple.fr" && c.Code == "Temporaire1" {
			trouve = true
		}
	}
	if !trouve {
		t.Fatal("invitation locale non livrée")
	}
	// Doublon
	statut, corps = env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "invite@exemple.fr", "TemporaryPassword": "Temporaire1"})
	verifierType(t, statut, corps, "UsernameExistsException")

	// AdminInitiateAuth -> NEW_PASSWORD_REQUIRED -> jetons
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "invite@exemple.fr", "PASSWORD": "Temporaire1"}})
	if statut != 200 || corps["ChallengeName"] != "NEW_PASSWORD_REQUIRED" {
		t.Fatalf("AdminInitiateAuth %d %v", statut, corps)
	}
	session := corps["Session"].(string)
	statut, corps = env.appel(t, "AdminRespondToAuthChallenge", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "ChallengeName": "NEW_PASSWORD_REQUIRED",
		"Session": session,
		"ChallengeResponses": map[string]string{
			"USERNAME": "invite@exemple.fr", "NEW_PASSWORD": "NouveauMotDePasse1"}})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("NEW_PASSWORD_REQUIRED %d %v", statut, corps)
	}
	// Nouveau mot de passe actif, temporaire mort
	statut, _ = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "invite@exemple.fr", "PASSWORD": "NouveauMotDePasse1"}})
	if statut != 200 {
		t.Fatal("login nouveau mot de passe")
	}
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "invite@exemple.fr", "PASSWORD": "Temporaire1"}})
	verifierType(t, statut, corps, "NotAuthorizedException")

	// Temporaire expiré : comportement figé
	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "expire@exemple.fr", "TemporaryPassword": "Temporaire1"})
	env.horloge.Instant = env.horloge.Instant.Add(8 * 24 * time.Hour)
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "expire@exemple.fr", "PASSWORD": "Temporaire1"}})
	verifierType(t, statut, corps, "NotAuthorizedException")
	if !strings.Contains(corps["message"].(string), "expired") {
		t.Fatalf("message expiration %v", corps)
	}
}

func TestAdminUtilisateursCycleDeVie(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "cycle", false)
	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr", "TemporaryPassword": "Temporaire1",
		"MessageAction": "SUPPRESS"})
	for _, c := range env.codes {
		if c.Username == "vie@exemple.fr" {
			t.Fatal("SUPPRESS doit empêcher l'invitation")
		}
	}
	// Confirm sans code
	statut, _ := env.appel(t, "AdminConfirmSignUp", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	if statut != 200 {
		t.Fatal("AdminConfirmSignUp")
	}
	// Attributs
	env.appel(t, "AdminUpdateUserAttributes", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr",
		"UserAttributes": []map[string]string{{"Name": "name", "Value": "Vie"}}})
	statut, corps := env.appel(t, "AdminGetUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	if statut != 200 || corps["UserStatus"] != "CONFIRMED" {
		t.Fatalf("AdminGetUser %d %v", statut, corps)
	}
	// Mot de passe permanent + refresh, puis désactivation
	env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr", "Password": "Definitif1", "Permanent": true})
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "vie@exemple.fr", "PASSWORD": "Definitif1"}})
	if statut != 200 {
		t.Fatalf("login %d %v", statut, corps)
	}
	refresh := corps["AuthenticationResult"].(map[string]any)["RefreshToken"].(string)
	env.appel(t, "AdminDisableUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "vie@exemple.fr", "PASSWORD": "Definitif1"}})
	verifierType(t, statut, corps, "NotAuthorizedException")
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "REFRESH_TOKEN_AUTH",
		"AuthParameters": map[string]string{"REFRESH_TOKEN": refresh}})
	if statut == 200 {
		t.Fatal("refresh accepté pour utilisateur désactivé")
	}
	// Données toujours lisibles, réactivation
	statut, corps = env.appel(t, "AdminGetUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	if statut != 200 || corps["Enabled"] != false {
		t.Fatalf("lecture désactivé %d %v", statut, corps)
	}
	env.appel(t, "AdminEnableUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	// Reset : RESET_REQUIRED + code + refresh révoqués
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "vie@exemple.fr", "PASSWORD": "Definitif1"}})
	refresh = corps["AuthenticationResult"].(map[string]any)["RefreshToken"].(string)
	statut, corps = env.appel(t, "AdminResetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	if statut != 200 {
		t.Fatalf("AdminResetUserPassword %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "AdminGetUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	if corps["UserStatus"] != "RESET_REQUIRED" {
		t.Fatalf("statut après reset %v", corps)
	}
	statut, _ = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "REFRESH_TOKEN_AUTH",
		"AuthParameters": map[string]string{"REFRESH_TOKEN": refresh}})
	if statut == 200 {
		t.Fatal("refresh survivant au reset")
	}
	// Global sign out admin + delete
	env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr", "Password": "Definitif2", "Permanent": true})
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "vie@exemple.fr", "PASSWORD": "Definitif2"}})
	refresh = corps["AuthenticationResult"].(map[string]any)["RefreshToken"].(string)
	env.appel(t, "AdminUserGlobalSignOut", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	statut, _ = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "REFRESH_TOKEN_AUTH",
		"AuthParameters": map[string]string{"REFRESH_TOKEN": refresh}})
	if statut == 200 {
		t.Fatal("refresh survivant au global sign out admin")
	}
	env.appel(t, "AdminDeleteUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	statut, corps = env.appel(t, "AdminGetUser", map[string]any{
		"UserPoolId": poolID, "Username": "vie@exemple.fr"})
	verifierType(t, statut, corps, "UserNotFoundException")
}

// TestSubCommeUsername : le sub d'un compte local vaut son username, comme
// l'annonce la documentation AWS du paramètre Username.
func TestSubCommeUsername(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "par-sub", false)
	autrePool, _, _ := creerPoolClient(t, env, "autre", false)
	creerUtilisateurPhase4(t, env, poolID, "lea@exemple.fr", "Definitif1")
	parSub := func(operation, pool, sub string, extra map[string]any) (int, map[string]any) {
		corps := map[string]any{"UserPoolId": pool, "Username": sub}
		for cle, valeur := range extra {
			corps[cle] = valeur
		}
		return env.appel(t, operation, corps)
	}
	compte, err := env.service.AdminGetUser(poolID, "lea@exemple.fr")
	if err != nil {
		t.Fatal(err)
	}

	statut, corps := parSub("AdminGetUser", poolID, compte.Sub, nil)
	if statut != 200 || corps["Username"] != "lea@exemple.fr" {
		t.Fatalf("AdminGetUser par sub %d %v", statut, corps)
	}
	statut, corps = parSub("AdminSetUserPassword", poolID, compte.Sub, map[string]any{"Password": "Definitif2", "Permanent": true})
	if statut != 200 {
		t.Fatalf("AdminSetUserPassword par sub %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": compte.Sub, "PASSWORD": "Definitif2"}})
	if statut != 200 {
		t.Fatalf("connexion par sub %d %v", statut, corps)
	}

	// Un sub ne sort pas de son pool, et ne vaut rien pour un compte fédéré.
	statut, corps = parSub("AdminGetUser", autrePool, compte.Sub, nil)
	verifierType(t, statut, corps, "UserNotFoundException")
	pool, err := env.service.DescribeUserPool(poolID)
	if err != nil {
		t.Fatal(err)
	}
	federe, err := env.service.CreerOuLierFedera(pool, &domaine.IdentityProvider{PoolID: poolID, Name: "GoogleSimule", Type: "OIDC"}, map[string]string{"sub": "g-7"})
	if err != nil {
		t.Fatal(err)
	}
	statut, corps = parSub("AdminGetUser", poolID, federe.Sub, nil)
	verifierType(t, statut, corps, "UserNotFoundException")
}

func TestListUsersFiltresPagination(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, _, _ := creerPoolClient(t, env, "liste", false)
	for i := 0; i < 35; i++ {
		statut, corps := env.appel(t, "AdminCreateUser", map[string]any{
			"UserPoolId": poolID, "Username": fmt.Sprintf("user%02d@exemple.fr", i),
			"TemporaryPassword": "Temporaire1", "MessageAction": "SUPPRESS"})
		if statut != 200 {
			t.Fatalf("création %d : %v", i, corps)
		}
	}
	// Pagination complète sans doublon ni oubli
	vus := map[string]bool{}
	token := ""
	for {
		req := map[string]any{"UserPoolId": poolID, "Limit": 10}
		if token != "" {
			req["PaginationToken"] = token
		}
		statut, corps := env.appel(t, "ListUsers", req)
		if statut != 200 {
			t.Fatalf("ListUsers %d %v", statut, corps)
		}
		for _, brut := range corps["Users"].([]any) {
			nom := brut.(map[string]any)["Username"].(string)
			if vus[nom] {
				t.Fatalf("doublon pagination %s", nom)
			}
			vus[nom] = true
		}
		suivant, _ := corps["PaginationToken"].(string)
		if suivant == "" {
			break
		}
		token = suivant
	}
	if len(vus) != 35 {
		t.Fatalf("pagination : %d utilisateurs, attendu 35", len(vus))
	}
	// Filtres
	statut, corps := env.appel(t, "ListUsers", map[string]any{
		"UserPoolId": poolID, "Filter": `email = "user07@exemple.fr"`})
	if statut != 200 || len(corps["Users"].([]any)) != 1 {
		t.Fatalf("filtre email %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "ListUsers", map[string]any{
		"UserPoolId": poolID, "Filter": `username ^= "user1"`})
	if statut != 200 || len(corps["Users"].([]any)) != 10 {
		t.Fatalf("filtre préfixe %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "ListUsers", map[string]any{
		"UserPoolId": poolID, "Filter": `status = "FORCE_CHANGE_PASSWORD"`, "Limit": 60})
	if statut != 200 || len(corps["Users"].([]any)) != 35 {
		t.Fatalf("filtre statut %d %v", statut, corps)
	}
	// Cohérence ListUsersInGroup
	env.appel(t, "CreateGroup", map[string]any{"UserPoolId": poolID, "GroupName": "equipe"})
	env.appel(t, "AdminAddUserToGroup", map[string]any{
		"UserPoolId": poolID, "Username": "user00@exemple.fr", "GroupName": "equipe"})
	statut, corps = env.appel(t, "ListUsersInGroup", map[string]any{
		"UserPoolId": poolID, "GroupName": "equipe"})
	if statut != 200 || len(corps["Users"].([]any)) != 1 {
		t.Fatalf("cohérence groupe %d %v", statut, corps)
	}
}

// --- Client SRP de test, algorithme public des SDK AWS/Amplify ---

const srpNTestHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"

func padHexTest(n *big.Int) []byte {
	hexStr := n.Text(16)
	if len(hexStr)%2 == 1 {
		hexStr = "0" + hexStr
	} else if strings.ContainsRune("89abcdefABCDEF", rune(hexStr[0])) {
		hexStr = "00" + hexStr
	}
	brut, _ := hex.DecodeString(hexStr)
	return brut
}

func hashTest(parties ...[]byte) *big.Int {
	h := sha256.New()
	for _, p := range parties {
		h.Write(p)
	}
	return new(big.Int).SetBytes(h.Sum(nil))
}

func srpLogin(t *testing.T, env *environnement, clientID, poolID, username, motDePasse, secret string) (int, map[string]any) {
	t.Helper()
	N, _ := new(big.Int).SetString(srpNTestHex, 16)
	g := big.NewInt(2)
	k := hashTest(padHexTest(N), padHexTest(g))
	aBrut := make([]byte, 128)
	if _, err := rand.Read(aBrut); err != nil {
		t.Fatal(err)
	}
	a := new(big.Int).Mod(new(big.Int).SetBytes(aBrut), N)
	A := new(big.Int).Exp(g, a, N)
	params := map[string]string{"USERNAME": username, "SRP_A": A.Text(16)}
	if secret != "" {
		params["SECRET_HASH"] = domaine.SecretHashAttendu(secret, username, clientID)
	}
	statut, corps := env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_SRP_AUTH", "AuthParameters": params})
	if statut != 200 || corps["ChallengeName"] != "PASSWORD_VERIFIER" {
		return statut, corps
	}
	challengeParams := corps["ChallengeParameters"].(map[string]any)
	userID := challengeParams["USER_ID_FOR_SRP"].(string)
	B, _ := new(big.Int).SetString(challengeParams["SRP_B"].(string), 16)
	salt, _ := new(big.Int).SetString(challengeParams["SALT"].(string), 16)
	secretBlock, _ := base64.StdEncoding.DecodeString(challengeParams["SECRET_BLOCK"].(string))
	suffixe := poolID[strings.Index(poolID, "_")+1:]
	interne := sha256.Sum256([]byte(suffixe + userID + ":" + motDePasse))
	x := hashTest(padHexTest(salt), interne[:])
	u := hashTest(padHexTest(A), padHexTest(B))
	// S = (B - k*g^x)^(a + u*x) mod N
	gx := new(big.Int).Exp(g, x, N)
	base := new(big.Int).Sub(B, new(big.Int).Mul(k, gx))
	base.Mod(base, N)
	exposant := new(big.Int).Add(a, new(big.Int).Mul(u, x))
	S := new(big.Int).Exp(base, exposant, N)
	lecteur := hkdf.New(sha256.New, padHexTest(S), padHexTest(u), []byte("Caldera Derived Key"))
	cle := make([]byte, 16)
	if _, err := io.ReadFull(lecteur, cle); err != nil {
		t.Fatal(err)
	}
	timestamp := domaine.FormatTimestampSRP(time.Now().UTC())
	mac := hmac.New(sha256.New, cle)
	mac.Write([]byte(suffixe + userID))
	mac.Write(secretBlock)
	mac.Write([]byte(timestamp))
	reponses := map[string]string{
		"USERNAME":                    userID,
		"PASSWORD_CLAIM_SECRET_BLOCK": challengeParams["SECRET_BLOCK"].(string),
		"PASSWORD_CLAIM_SIGNATURE":    base64.StdEncoding.EncodeToString(mac.Sum(nil)),
		"TIMESTAMP":                   timestamp,
	}
	if secret != "" {
		reponses["SECRET_HASH"] = domaine.SecretHashAttendu(secret, username, clientID)
	}
	return env.appel(t, "RespondToAuthChallenge", map[string]any{
		"ClientId": clientID, "ChallengeName": "PASSWORD_VERIFIER",
		"Session": corps["Session"], "ChallengeResponses": reponses})
}

func TestSRPAllerRetourEtErreurs(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, secret := creerPoolClient(t, env, "srp", true)
	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "srp@exemple.fr", "TemporaryPassword": "Temporaire1"})
	env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": poolID, "Username": "srp@exemple.fr", "Password": "MotDePasseSRP1", "Permanent": true})

	// Aller-retour complet avec SecretHash
	statut, corps := srpLogin(t, env, clientID, poolID, "srp@exemple.fr", "MotDePasseSRP1", secret)
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("SRP login %d %v", statut, corps)
	}
	claims := decoderClaims(t, corps["AuthenticationResult"].(map[string]any)["IdToken"].(string))
	if claims["email"] != "srp@exemple.fr" {
		t.Fatalf("claims SRP %v", claims)
	}
	// Mauvais mot de passe
	statut, corps = srpLogin(t, env, clientID, poolID, "srp@exemple.fr", "MauvaisMotDePasse1", secret)
	verifierType(t, statut, corps, "NotAuthorizedException")
	// SecretHash absent sur client à secret
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_SRP_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "srp@exemple.fr", "SRP_A": "abcd"}})
	verifierType(t, statut, corps, "NotAuthorizedException")
	// Flux non autorisé
	env.appel(t, "UpdateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID,
		"ExplicitAuthFlows": []string{"ALLOW_USER_PASSWORD_AUTH"}})
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientID, "AuthFlow": "USER_SRP_AUTH",
		"AuthParameters": map[string]string{
			"USERNAME": "srp@exemple.fr", "SRP_A": "abcd",
			"SECRET_HASH": domaine.SecretHashAttendu(secret, "srp@exemple.fr", clientID)}})
	verifierType(t, statut, corps, "InvalidParameterException")
	// Isolation : même email dans un autre pool, mot de passe différent
	pool2, client2, _ := creerPoolClient(t, env, "srp-b", false)
	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": pool2, "Username": "srp@exemple.fr", "TemporaryPassword": "Temporaire1"})
	env.appel(t, "AdminSetUserPassword", map[string]any{
		"UserPoolId": pool2, "Username": "srp@exemple.fr", "Password": "AutreMotDePasse1", "Permanent": true})
	statut, corps = srpLogin(t, env, client2, pool2, "srp@exemple.fr", "MotDePasseSRP1", "")
	verifierType(t, statut, corps, "NotAuthorizedException")
	statut, corps = srpLogin(t, env, client2, pool2, "srp@exemple.fr", "AutreMotDePasse1", "")
	if statut != 200 {
		t.Fatalf("SRP pool B %d %v", statut, corps)
	}
}

func TestAdminMFAEtPreference(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	// Utilisateur seedé avec TOTP : activer via AdminSetUserMFAPreference
	statut, corps := env.appel(t, "AdminSetUserMFAPreference", map[string]any{
		"UserPoolId": "eu-west-3_Test", "Username": "nicolas@exemple.fr",
		"SoftwareTokenMfaSettings": map[string]any{"Enabled": true, "PreferredMfa": true}})
	if statut != 200 {
		t.Fatalf("AdminSetUserMFAPreference %d %v", statut, corps)
	}
	statut, corps = env.appel(t, "AdminGetUser", map[string]any{
		"UserPoolId": "eu-west-3_Test", "Username": "nicolas@exemple.fr"})
	if statut != 200 || corps["PreferredMfaSetting"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("AdminGetUser MFA %d %v", statut, corps)
	}
}

func TestAdminRespondMFA(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	env.appel(t, "AdminSetUserMFAPreference", map[string]any{
		"UserPoolId": "eu-west-3_Test", "Username": "nicolas@exemple.fr",
		"SoftwareTokenMfaSettings": map[string]any{"Enabled": true, "PreferredMfa": true}})
	statut, corps := env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": "eu-west-3_Test", "ClientId": "client-test",
		"AuthFlow":       "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "nicolas@exemple.fr", "PASSWORD": "Owner!2026"}})
	if statut != 200 || corps["ChallengeName"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("AdminInitiateAuth MFA %d %v", statut, corps)
	}
	code, err := domaine.CodeTOTP("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", env.horloge.Maintenant())
	if err != nil {
		t.Fatal(err)
	}
	statut, corps = env.appel(t, "AdminRespondToAuthChallenge", map[string]any{
		"UserPoolId": "eu-west-3_Test", "ClientId": "client-test",
		"ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": corps["Session"],
		"ChallengeResponses": map[string]string{
			"USERNAME": "nicolas@exemple.fr", "SOFTWARE_TOKEN_MFA_CODE": code}})
	if statut != 200 || corps["AuthenticationResult"] == nil {
		t.Fatalf("AdminRespond MFA %d %v", statut, corps)
	}
}

func TestUIAdminCRUD(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	appelUI := func(methode, chemin string, corps map[string]any) (int, map[string]any) {
		var lecteur io.Reader
		if corps != nil {
			brut, _ := json.Marshal(corps)
			lecteur = bytes.NewReader(brut)
		}
		req, _ := http.NewRequest(methode, env.serveur.URL+chemin, lecteur)
		reponse, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer reponse.Body.Close()
		var sortie map[string]any
		_ = json.NewDecoder(reponse.Body).Decode(&sortie)
		return reponse.StatusCode, sortie
	}
	statut, corps := appelUI("POST", "/_ui/api/pools", map[string]any{
		"name": "ui-app", "mfa": "OPTIONAL", "minimumLength": 8,
		"requireUppercase": true, "requireLowercase": true, "requireNumbers": true})
	if statut != 200 {
		t.Fatalf("UI créer pool %d %v", statut, corps)
	}
	poolID := corps["pool"].(map[string]any)["id"].(string)
	statut, corps = appelUI("POST", "/_ui/api/pools/"+poolID+"/clients", map[string]any{
		"name": "web", "generateSecret": true,
		"flows": []string{"ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"}})
	if statut != 200 || corps["secret"] == nil {
		t.Fatalf("UI créer client %d %v", statut, corps)
	}
	statut, corps = appelUI("POST", "/_ui/api/pools/"+poolID+"/groupes", map[string]any{
		"name": "admins", "description": "Admins", "precedence": 1})
	if statut != 200 {
		t.Fatalf("UI créer groupe %d %v", statut, corps)
	}
	statut, corps = appelUI("POST", "/_ui/api/pools/"+poolID+"/utilisateurs", map[string]any{
		"email": "ui@exemple.fr", "name": "UI", "password": "Temporaire1",
		"temporary": true, "groups": []string{"admins"}})
	if statut != 200 {
		t.Fatalf("UI créer utilisateur %d %v", statut, corps)
	}
	statut, corps = appelUI("POST",
		"/_ui/api/pools/"+poolID+"/utilisateurs/ui%40exemple.fr/action",
		map[string]any{"action": "disable"})
	if statut != 200 {
		t.Fatalf("UI action disable %d %v", statut, corps)
	}
	statut, corps = appelUI("GET", "/_ui/api/seed/export", nil)
	if statut != 200 || !strings.Contains(corps["yaml"].(string), "ui-app") {
		t.Fatalf("UI export seed %d %v", statut, corps)
	}
	if strings.Contains(corps["yaml"].(string), "Temporaire1") {
		t.Fatal("export seed contient un vrai mot de passe")
	}
	// Réimport de l'export sur base vierge
	seed, err := domaine.ParserSeed([]byte(corps["yaml"].(string)))
	if err != nil {
		t.Fatalf("export non réimportable : %v", err)
	}
	vierge := &domaine.Service{
		Stockage: stockage.NouvelleMemoire(), Horloge: env.horloge,
		Alea: domaine.AleaSysteme{}, Chiffreur: env.service.Chiffreur,
		Endpoint: "http://localhost:9229", Argon: domaine.ParamsArgonTest(),
	}
	if _, err := vierge.AppliquerSeed(seed); err != nil {
		t.Fatalf("réimport export : %v", err)
	}
	statut, corps = appelUI("DELETE", "/_ui/api/pools/"+poolID, nil)
	if statut != 200 {
		t.Fatalf("UI supprimer pool %d %v", statut, corps)
	}
}

// Régression 2026-12-18 : un utilisateur créé sans groupe renvoyait
// "groups": null dans l'API IHM, ce qui plantait le rendu Vue
// (page blanche, .length sur null). Les tableaux IHM sont [] jamais null.
func TestUIUtilisateurSansGroupeGroupsTableauVide(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	appelBrut := func(methode, chemin string, corps map[string]any) (int, string) {
		var lecteur io.Reader
		if corps != nil {
			brut, _ := json.Marshal(corps)
			lecteur = bytes.NewReader(brut)
		}
		req, _ := http.NewRequest(methode, env.serveur.URL+chemin, lecteur)
		reponse, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer reponse.Body.Close()
		brut, _ := io.ReadAll(reponse.Body)
		return reponse.StatusCode, string(brut)
	}
	statut, corps := appelBrut("POST", "/_ui/api/pools", map[string]any{
		"name": "sans-groupe", "mfa": "OPTIONAL", "minimumLength": 8,
		"requireUppercase": true, "requireLowercase": true, "requireNumbers": true})
	if statut != 200 {
		t.Fatalf("créer pool %d %s", statut, corps)
	}
	var poolRep map[string]any
	_ = json.Unmarshal([]byte(corps), &poolRep)
	poolID := poolRep["pool"].(map[string]any)["id"].(string)
	statut, corps = appelBrut("POST", "/_ui/api/pools/"+poolID+"/utilisateurs", map[string]any{
		"email": "seul@exemple.fr", "name": "Seul", "password": "MotDePasse1",
		"temporary": false, "groups": []string{}})
	if statut != 200 {
		t.Fatalf("créer utilisateur %d %s", statut, corps)
	}
	statut, corps = appelBrut("GET", "/_ui/api/pools/"+poolID+"/utilisateurs", nil)
	if statut != 200 || !strings.Contains(corps, `"groups":[]`) || strings.Contains(corps, `"groups":null`) {
		t.Fatalf("groups doit être [] et jamais null : %d %s", statut, corps)
	}
	// Même garantie sur l'écran Fonctions avancées (listes et maps vides).
	statut, corps = appelBrut("GET", "/_ui/api/pools/"+poolID+"/avance", nil)
	if statut != 200 || strings.Contains(corps, ":null") {
		t.Fatalf("avance sans null attendu : %d %s", statut, corps)
	}
}

// Régressions revue PR #3.

func TestFluxAdminPermissionDistincte(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, _, _ := creerPoolClient(t, env, "app-flux", false)
	// Client admin uniquement.
	statut, corps := env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "admin-seul",
		"ExplicitAuthFlows": []string{"ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"},
	})
	if statut != 200 {
		t.Fatalf("CreateUserPoolClient %d %v", statut, corps)
	}
	clientAdmin := corps["UserPoolClient"].(map[string]any)["ClientId"].(string)
	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "flux@exemple.fr", "MessageAction": "SUPPRESS",
		"TemporaryPassword": "Tempo!2026",
	})
	// AdminInitiateAuth doit passer avec la seule permission admin.
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientAdmin, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "flux@exemple.fr", "PASSWORD": "Tempo!2026"},
	})
	if statut != 200 || corps["ChallengeName"] != "NEW_PASSWORD_REQUIRED" {
		t.Fatalf("flux admin attendu : %d %v", statut, corps)
	}
	// Le flux public doit être refusé sur ce client.
	statut, corps = env.appel(t, "InitiateAuth", map[string]any{
		"ClientId": clientAdmin, "AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "flux@exemple.fr", "PASSWORD": "Tempo!2026"},
	})
	verifierType(t, statut, corps, "InvalidParameterException")
	// Et inversement : client public uniquement, flux admin refusé.
	statut, corps = env.appel(t, "CreateUserPoolClient", map[string]any{
		"UserPoolId": poolID, "ClientName": "public-seul",
		"ExplicitAuthFlows": []string{"ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"},
	})
	clientPublic := corps["UserPoolClient"].(map[string]any)["ClientId"].(string)
	statut, corps = env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientPublic, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "flux@exemple.fr", "PASSWORD": "Tempo!2026"},
	})
	verifierType(t, statut, corps, "InvalidParameterException")
}

func TestDesactivationInvalideChallengeEnAttente(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	poolID, clientID, _ := creerPoolClient(t, env, "app-desact", false)
	env.appel(t, "AdminCreateUser", map[string]any{
		"UserPoolId": poolID, "Username": "bloque@exemple.fr", "MessageAction": "SUPPRESS",
		"TemporaryPassword": "Tempo!2026",
	})
	statut, corps := env.appel(t, "AdminInitiateAuth", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
		"AuthParameters": map[string]string{"USERNAME": "bloque@exemple.fr", "PASSWORD": "Tempo!2026"},
	})
	if statut != 200 || corps["ChallengeName"] != "NEW_PASSWORD_REQUIRED" {
		t.Fatalf("challenge attendu : %d %v", statut, corps)
	}
	session := corps["Session"].(string)
	// Désactivation pendant le challenge : la session ne doit plus aboutir.
	env.appel(t, "AdminDisableUser", map[string]any{"UserPoolId": poolID, "Username": "bloque@exemple.fr"})
	statut, corps = env.appel(t, "AdminRespondToAuthChallenge", map[string]any{
		"UserPoolId": poolID, "ClientId": clientID, "ChallengeName": "NEW_PASSWORD_REQUIRED",
		"Session": session,
		"ChallengeResponses": map[string]string{
			"USERNAME": "bloque@exemple.fr", "NEW_PASSWORD": "Nouveau!2026"},
	})
	if statut == 200 || corps["AuthenticationResult"] != nil {
		t.Fatalf("jetons émis pour un compte désactivé : %d %v", statut, corps)
	}
}
