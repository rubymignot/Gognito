package protocole

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
	"github.com/nicolachoquet06250/Gognito/internal/stockage"
)

// Enrôlement TOTP dans le testeur (demande Nicolas 2026-12-18) :
// annuaire MFA obligatoire, utilisateur non enrôlé → MFA_SETUP →
// secret via /_ui/api/testeur/enrolement → code faux refusé sans
// perdre la session → bon code → jetons → reconnexion en
// SOFTWARE_TOKEN_MFA. Plus le parcours volontaire OPTIONAL
// (access token après connexion).
func TestTesteurEnrolementTOTP(t *testing.T) {
	env := nouvelEnvironnement(t, stockage.NouvelleMemoire())
	appelUI := func(chemin string, corps map[string]any) (int, map[string]any) {
		t.Helper()
		brut, _ := json.Marshal(corps)
		req, _ := http.NewRequest("POST", env.serveur.URL+chemin, bytes.NewReader(brut))
		reponse, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer reponse.Body.Close()
		var sortie map[string]any
		_ = json.NewDecoder(reponse.Body).Decode(&sortie)
		return reponse.StatusCode, sortie
	}
	creerAnnuaire := func(nom, mfa, email string) string {
		t.Helper()
		statut, corps := appelUI("/_ui/api/pools", map[string]any{
			"name": nom, "mfa": mfa, "minimumLength": 8,
			"requireUppercase": true, "requireLowercase": true, "requireNumbers": true})
		if statut != 200 {
			t.Fatalf("créer annuaire %s : %d %v", nom, statut, corps)
		}
		poolID := corps["pool"].(map[string]any)["id"].(string)
		statut, corps = appelUI("/_ui/api/pools/"+poolID+"/clients", map[string]any{
			"name": "web", "flows": []string{"ALLOW_USER_PASSWORD_AUTH"}})
		if statut != 200 {
			t.Fatalf("créer client %s : %d %v", nom, statut, corps)
		}
		clientID := corps["client"].(map[string]any)["id"].(string)
		statut, corps = appelUI("/_ui/api/pools/"+poolID+"/utilisateurs", map[string]any{
			"email": email, "name": "Test", "password": "Motdepasse1"})
		if statut != 200 {
			t.Fatalf("créer utilisateur %s : %d %v", nom, statut, corps)
		}
		return clientID
	}
	connexion := func(clientID, email string) (int, map[string]any) {
		return appelUI("/_ui/api/testeur/connexion", map[string]any{
			"clientId": clientID, "email": email, "password": "Motdepasse1"})
	}

	// --- MFA obligatoire : MFA_SETUP puis enrôlement complet ---
	clientID := creerAnnuaire("mfa-obligatoire", "ON", "lea@exemple.fr")
	statut, corps := connexion(clientID, "lea@exemple.fr")
	if statut != 200 || corps["challenge"] != "MFA_SETUP" {
		t.Fatalf("connexion MFA ON : %d %v, MFA_SETUP attendu", statut, corps)
	}
	statut, corps = appelUI("/_ui/api/testeur/enrolement", map[string]any{
		"session": corps["session"]})
	if statut != 200 || corps["secret"] == "" || corps["session"] == "" {
		t.Fatalf("enrôlement : %d %v", statut, corps)
	}
	secret, session := corps["secret"].(string), corps["session"].(string)
	code, err := domaine.CodeTOTP(secret, env.horloge.Maintenant())
	if err != nil {
		t.Fatal(err)
	}
	faux := "000000"
	if code == faux {
		faux = "111111"
	}
	// Code faux : refusé, secret/session toujours valables.
	statut, corps = appelUI("/_ui/api/testeur/enrolement/valider", map[string]any{
		"clientId": clientID, "email": "lea@exemple.fr",
		"session": session, "code": faux})
	if statut != 400 || corps["type"] != "EnableSoftwareTokenMFAException" {
		t.Fatalf("code faux : %d %v", statut, corps)
	}
	statut, corps = appelUI("/_ui/api/testeur/enrolement/valider", map[string]any{
		"clientId": clientID, "email": "lea@exemple.fr",
		"session": session, "code": code})
	if statut != 200 || corps["jetons"] == nil {
		t.Fatalf("validation enrôlement : %d %v", statut, corps)
	}
	if corps["jetons"].(map[string]any)["idToken"] == "" {
		t.Fatalf("jetons incomplets : %v", corps)
	}
	// Reconnexion : le TOTP est désormais exigé.
	statut, corps = connexion(clientID, "lea@exemple.fr")
	if statut != 200 || corps["challenge"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("reconnexion : %d %v, SOFTWARE_TOKEN_MFA attendu", statut, corps)
	}
	// Le code de l'enrôlement a déjà servi : il faut le suivant.
	env.horloge.Avancer(30 * time.Second)
	if code, err = domaine.CodeTOTP(secret, env.horloge.Maintenant()); err != nil {
		t.Fatal(err)
	}
	statut, corps = appelUI("/_ui/api/testeur/challenge", map[string]any{
		"clientId": clientID, "email": "lea@exemple.fr",
		"session": corps["session"], "code": code,
		"challenge": "SOFTWARE_TOKEN_MFA"})
	if statut != 200 || corps["jetons"] == nil {
		t.Fatalf("challenge TOTP après enrôlement : %d %v", statut, corps)
	}

	// --- MFA optionnel : enrôlement volontaire via access token ---
	clientID = creerAnnuaire("mfa-optionnel", "OPTIONAL", "noa@exemple.fr")
	statut, corps = connexion(clientID, "noa@exemple.fr")
	if statut != 200 || corps["jetons"] == nil {
		t.Fatalf("connexion OPTIONAL : %d %v", statut, corps)
	}
	access := corps["jetons"].(map[string]any)["accessToken"].(string)
	statut, corps = appelUI("/_ui/api/testeur/enrolement", map[string]any{
		"accessToken": access})
	if statut != 200 || corps["secret"] == "" {
		t.Fatalf("enrôlement volontaire : %d %v", statut, corps)
	}
	secret = corps["secret"].(string)
	code, err = domaine.CodeTOTP(secret, env.horloge.Maintenant())
	if err != nil {
		t.Fatal(err)
	}
	statut, corps = appelUI("/_ui/api/testeur/enrolement/valider", map[string]any{
		"accessToken": access, "code": code})
	if statut != 200 || corps["enrole"] != true {
		t.Fatalf("validation volontaire : %d %v", statut, corps)
	}
	// La préférence est active : la reconnexion demande le TOTP.
	statut, corps = connexion(clientID, "noa@exemple.fr")
	if statut != 200 || corps["challenge"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("reconnexion OPTIONAL enrôlé : %d %v", statut, corps)
	}

	// Session invalide : erreur propre, jamais de secret.
	statut, corps = appelUI("/_ui/api/testeur/enrolement", map[string]any{
		"session": "nimporte-quoi"})
	if statut != 400 || corps["secret"] != nil {
		t.Fatalf("session invalide : %d %v", statut, corps)
	}
}
