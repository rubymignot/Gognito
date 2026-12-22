package protocole

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
)

// API interne /_ui/api/* : JSON maison, aucun secret réaffiché,
// jetons seulement via le testeur à la demande (P1-L6-F01).
func (s *Serveur) apiInterne() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_ui/api/vue-ensemble", s.uiVueEnsemble)
	mux.HandleFunc("GET /_ui/api/pools", s.uiPools)
	mux.HandleFunc("GET /_ui/api/pools/{pool}/clients", s.uiClients)
	mux.HandleFunc("GET /_ui/api/pools/{pool}/groupes", s.uiGroupes)
	mux.HandleFunc("GET /_ui/api/pools/{pool}/utilisateurs", s.uiUtilisateurs)
	mux.HandleFunc("GET /_ui/api/codes", s.uiCodes)
	mux.HandleFunc("POST /_ui/api/testeur/connexion", s.uiTesteurConnexion)
	mux.HandleFunc("POST /_ui/api/testeur/challenge", s.uiTesteurChallenge)
	mux.HandleFunc("POST /_ui/api/testeur/enrolement", s.uiTesteurEnrolement)
	mux.HandleFunc("POST /_ui/api/testeur/enrolement/valider", s.uiTesteurEnrolementValider)
	mux.HandleFunc("POST /_ui/api/pools", s.uiCreerPool)
	mux.HandleFunc("PUT /_ui/api/pools/{pool}", s.uiModifierPool)
	mux.HandleFunc("DELETE /_ui/api/pools/{pool}", s.uiSupprimerPool)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/clients", s.uiCreerClient)
	mux.HandleFunc("PUT /_ui/api/pools/{pool}/clients/{client}", s.uiModifierClient)
	mux.HandleFunc("DELETE /_ui/api/pools/{pool}/clients/{client}", s.uiSupprimerClient)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/groupes", s.uiCreerGroupe)
	mux.HandleFunc("PUT /_ui/api/pools/{pool}/groupes/{groupe}", s.uiModifierGroupe)
	mux.HandleFunc("DELETE /_ui/api/pools/{pool}/groupes/{groupe}", s.uiSupprimerGroupe)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/utilisateurs", s.uiCreerUtilisateur)
	mux.HandleFunc("PUT /_ui/api/pools/{pool}/utilisateurs/{utilisateur}", s.uiModifierUtilisateur)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/utilisateurs/{utilisateur}/action", s.uiActionUtilisateur)
	mux.HandleFunc("GET /_ui/api/pools/{pool}/avance", s.uiAvance)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/attributs-custom", s.uiAjouterAttributCustom)
	mux.HandleFunc("PUT /_ui/api/pools/{pool}/tags", s.uiTags)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/import", s.uiImportCSV)
	mux.HandleFunc("GET /_ui/api/pools/{pool}/utilisateurs/{utilisateur}/appareils", s.uiAppareils)
	mux.HandleFunc("DELETE /_ui/api/pools/{pool}/utilisateurs/{utilisateur}/appareils/{appareil}", s.uiOublierAppareil)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/domaines", s.uiCreerDomaine)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/resource-servers", s.uiCreerResourceServer)
	mux.HandleFunc("POST /_ui/api/pools/{pool}/identity-providers", s.uiCreerIdP)
	mux.HandleFunc("GET /_ui/api/pools/{pool}/extensions", s.uiExtensions)
	mux.HandleFunc("PUT /_ui/api/pools/{pool}/webhooks", s.uiWebhooks)
	mux.HandleFunc("POST /_ui/api/identity-pools", s.uiCreerIdentityPool)
	mux.HandleFunc("DELETE /_ui/api/identity-pools/{id}", s.uiSupprimerIdentityPool)
	mux.HandleFunc("GET /_ui/api/seed/export", s.uiExportSeed)
	mux.HandleFunc("POST /_ui/api/reset", s.uiReset)
	mux.HandleFunc("GET /_ui/api/outils", s.uiOutils)
	mux.HandleFunc("POST /_ui/api/outils/{nom}", s.uiExecuterOutil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Config.UIToken != "" && r.Header.Get("X-Gognito-UI-Token") != s.Config.UIToken {
			http.Error(w, "jeton IHM requis", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// listeOuVide garantit qu'un tableau de l'API IHM est sérialisé en []
// et jamais en null (un slice Go nil devient null en JSON, ce qui
// plantait le rendu Vue sur .length — bug du 2026-12-18).
func listeOuVide[T any](liste []T) []T {
	if liste == nil {
		return []T{}
	}
	return liste
}

func mapOuVide[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return map[K]V{}
	}
	return m
}

func jsonUI(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func politiqueTexte(p domaine.PolitiqueMotDePasse) string {
	parties := []string{fmt.Sprintf("%d caractères min.", p.MinimumLength)}
	if p.RequireUppercase {
		parties = append(parties, "majuscule")
	}
	if p.RequireLowercase {
		parties = append(parties, "minuscule")
	}
	if p.RequireNumbers {
		parties = append(parties, "chiffre")
	}
	if p.RequireSymbols {
		parties = append(parties, "symbole")
	}
	return strings.Join(parties, ", ")
}

func (s *Serveur) uiVueEnsemble(w http.ResponseWriter, r *http.Request) {
	pools, _ := s.Service.Stockage.ListPools()
	totalUtilisateurs, totalGroupes := 0, 0
	for _, p := range pools {
		users, _ := s.Service.Stockage.ListUtilisateurs(p.ID)
		groupes, _ := s.Service.Stockage.ListGroupes(p.ID)
		totalUtilisateurs += len(users)
		totalGroupes += len(groupes)
	}
	s.mu.Lock()
	codes := append([]domaine.LivraisonCode{}, s.codes...)
	activite := append([]Activite{}, s.activite...)
	s.mu.Unlock()
	jsonUI(w, map[string]any{
		"version": Version, "endpoint": s.Config.Endpoint,
		"pools": len(pools), "utilisateurs": totalUtilisateurs, "groupes": totalGroupes,
		"codesEnAttente": len(codes), "activite": activite,
		"devCodes": s.Config.DevCodes, "codeDelivery": s.Config.CodeDelivery,
		"db": s.Config.DB, "seed": s.Config.Seed,
	})
}

func (s *Serveur) uiPools(w http.ResponseWriter, r *http.Request) {
	pools, _ := s.Service.Stockage.ListPools()
	sortie := []map[string]any{}
	for _, p := range pools {
		users, _ := s.Service.Stockage.ListUtilisateurs(p.ID)
		clients, _ := s.Service.Stockage.ListClients(p.ID)
		groupes, _ := s.Service.Stockage.ListGroupes(p.ID)
		sortie = append(sortie, map[string]any{
			"id": p.ID, "name": p.Name, "region": p.Region, "mfa": p.MFA,
			"users": len(users), "clients": len(clients), "groups": len(groupes),
			"passwordPolicy": politiqueTexte(p.PasswordPolicy), "policy": p.PasswordPolicy,
			"created": p.CreatedAt.Format("2006-01-02"),
		})
	}
	jsonUI(w, map[string]any{"pools": sortie})
}

var libellesFlux = map[string]string{
	"ALLOW_USER_PASSWORD_AUTH":       "Connexion par mot de passe",
	"ALLOW_REFRESH_TOKEN_AUTH":       "Rafraîchissement de session",
	"ALLOW_USER_SRP_AUTH":            "SRP (Amplify)",
	"ALLOW_ADMIN_USER_PASSWORD_AUTH": "Admin",
	"ALLOW_CUSTOM_AUTH":              "Personnalisé",
}

func (s *Serveur) uiClients(w http.ResponseWriter, r *http.Request) {
	clients, _ := s.Service.Stockage.ListClients(r.PathValue("pool"))
	sortie := []map[string]any{}
	for _, c := range clients {
		flux := []string{}
		for _, f := range c.Flows {
			if libelle, ok := libellesFlux[f]; ok {
				flux = append(flux, libelle)
			} else {
				flux = append(flux, f)
			}
		}
		access := c.AccessTTLMin
		if access <= 0 {
			access = 60
		}
		refresh := c.RefreshTTLD
		if refresh <= 0 {
			refresh = 30
		}
		sortie = append(sortie, map[string]any{
			"id": c.ID, "name": c.Name, "hasSecret": c.SecretEnc != "",
			"flows": flux, "rawFlows": listeOuVide(c.Flows), "accessTtlMin": access, "refreshTtlDays": refresh, "tokenValidity": fmt.Sprintf("Jetons %d min · session %d jours", access, refresh),
		})
	}
	jsonUI(w, map[string]any{"clients": sortie})
}

func (s *Serveur) uiGroupes(w http.ResponseWriter, r *http.Request) {
	poolID := r.PathValue("pool")
	groupes, _ := s.Service.Stockage.ListGroupes(poolID)
	users, _ := s.Service.Stockage.ListUtilisateurs(poolID)
	sortie := []map[string]any{}
	for _, g := range groupes {
		membres := 0
		for _, u := range users {
			for _, nom := range u.Groups {
				if nom == g.Name {
					membres++
				}
			}
		}
		sortie = append(sortie, map[string]any{
			"name": g.Name, "description": g.Description,
			"precedence": g.Precedence, "members": membres,
		})
	}
	sort.Slice(sortie, func(i, j int) bool {
		return sortie[i]["precedence"].(int) < sortie[j]["precedence"].(int)
	})
	jsonUI(w, map[string]any{"groupes": sortie})
}

func statutHumain(u *domaine.Utilisateur) string {
	if !u.Enabled {
		return "Désactivé"
	}
	switch u.Status {
	case "CONFIRMED":
		return "Confirmé"
	case "UNCONFIRMED":
		return "À confirmer"
	case "FORCE_CHANGE_PASSWORD":
		return "Mot de passe temporaire"
	case "RESET_REQUIRED":
		return "Réinitialisation requise"
	case domaine.StatutFedere:
		return "Compte externe"
	}
	return u.Status
}

func (s *Serveur) uiUtilisateurs(w http.ResponseWriter, r *http.Request) {
	users, _ := s.Service.Stockage.ListUtilisateurs(r.PathValue("pool"))
	sortie := []map[string]any{}
	for _, u := range users {
		derniere := "jamais"
		if !u.LastLoginAt.IsZero() {
			derniere = u.LastLoginAt.Format("2006-01-02 15:04")
		}
		nom := u.Attributes["name"]
		if nom == "" {
			nom = u.Username
		}
		sortie = append(sortie, map[string]any{
			"sub": u.Sub, "name": nom, "email": u.Attributes["email"],
			"username": u.Username, "status": statutHumain(u), "rawStatus": u.Status,
			"groups": listeOuVide(u.Groups), "mfa": u.TOTPEnabled && u.TOTPVerified,
			"created": u.CreatedAt.Format("2006-01-02"), "lastLogin": derniere,
			"attributes": mapOuVide(u.Attributes),
		})
	}
	jsonUI(w, map[string]any{"utilisateurs": sortie})
}

func (s *Serveur) uiCodes(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sortie := []map[string]any{}
	for i, c := range s.codes {
		genre := "Confirmation"
		if c.Type == "reset" {
			genre = "Mot de passe oublié"
		}
		if c.Type == "invitation" {
			genre = "Invitation (mot de passe temporaire)"
		}
		expire := "expiré"
		if reste := time.Until(c.ExpiresAt); reste > 0 {
			if reste > time.Hour {
				expire = fmt.Sprintf("dans %d h", int(reste.Hours()))
			} else {
				expire = fmt.Sprintf("dans %d min", int(reste.Minutes()))
			}
		}
		sortie = append(sortie, map[string]any{
			"id": i, "kind": genre, "email": c.Username, "code": c.Code,
			"expires": expire, "used": time.Now().After(c.ExpiresAt),
		})
	}
	jsonUI(w, map[string]any{"codes": sortie})
}

type requeteTesteur struct {
	ClientID  string `json:"clientId"`
	Email     string `json:"email"`
	Password  string `json:"password"`
	Session   string `json:"session"`
	Code      string `json:"code"`
	Challenge string `json:"challenge"`
	// AccessToken : enrôlement volontaire (annuaire OPTIONAL) après
	// une connexion réussie, sans session MFA_SETUP.
	AccessToken string `json:"accessToken"`
}

// erreurTesteur écrit l'erreur au format attendu par le front
// ({erreur, type}) ; renvoie true si err était non nil.
func erreurTesteur(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if e, ok := err.(*domaine.Erreur); ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]any{"erreur": e.Message, "type": e.Type})
		return true
	}
	http.Error(w, "erreur interne", http.StatusInternalServerError)
	return true
}

func (s *Serveur) reponseTesteur(w http.ResponseWriter, res *domaine.ResultatAuth, err error) {
	if erreurTesteur(w, err) {
		return
	}
	if res.Challenge != "" {
		jsonUI(w, map[string]any{"challenge": res.Challenge, "session": res.Session})
		return
	}
	jsonUI(w, map[string]any{"jetons": map[string]any{
		"idToken": res.Jetons.IdToken, "accessToken": res.Jetons.AccessToken,
		"refreshToken": res.Jetons.RefreshToken, "expiresIn": res.Jetons.ExpiresIn,
	}})
}

func (s *Serveur) uiTesteurConnexion(w http.ResponseWriter, r *http.Request) {
	var req requeteTesteur
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "JSON invalide", http.StatusBadRequest)
		return
	}
	res, err := s.Service.InitiateAuth(req.ClientID, "USER_PASSWORD_AUTH", map[string]string{
		"USERNAME": req.Email, "PASSWORD": req.Password,
	})
	s.reponseTesteur(w, res, err)
}

func (s *Serveur) uiTesteurChallenge(w http.ResponseWriter, r *http.Request) {
	var req requeteTesteur
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "JSON invalide", http.StatusBadRequest)
		return
	}
	challenge := req.Challenge
	if challenge == "" {
		challenge = "SOFTWARE_TOKEN_MFA"
	}
	res, err := s.Service.RespondToAuthChallenge(req.ClientID, challenge, req.Session, map[string]string{
		"USERNAME": req.Email, "SOFTWARE_TOKEN_MFA_CODE": req.Code,
	})
	s.reponseTesteur(w, res, err)
}

// uiTesteurEnrolement démarre l'enrôlement TOTP depuis le testeur :
// session MFA_SETUP (annuaire MFA obligatoire, utilisateur non
// enrôlé) ou access token (enrôlement volontaire, annuaire
// optionnel). Renvoie le secret à scanner/saisir et la session
// fraîche pour la validation. Le secret n'est montré qu'ici, à la
// demande explicite, comme les jetons du testeur.
func (s *Serveur) uiTesteurEnrolement(w http.ResponseWriter, r *http.Request) {
	var req requeteTesteur
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "JSON invalide", http.StatusBadRequest)
		return
	}
	secret, session, err := s.Service.AssociateSoftwareToken(req.AccessToken, req.Session)
	if erreurTesteur(w, err) {
		return
	}
	jsonUI(w, map[string]any{"secret": secret, "session": session})
}

// uiTesteurEnrolementValider confirme le premier code TOTP. En
// parcours MFA_SETUP, il termine ensuite le challenge et renvoie
// les jetons ; en parcours volontaire (access token), il active la
// préférence TOTP et renvoie {enrole: true}. Un code faux ne
// consomme ni le secret ni la session : on peut réessayer.
func (s *Serveur) uiTesteurEnrolementValider(w http.ResponseWriter, r *http.Request) {
	var req requeteTesteur
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "JSON invalide", http.StatusBadRequest)
		return
	}
	session, err := s.Service.VerifySoftwareToken(req.AccessToken, req.Session, req.Code)
	if erreurTesteur(w, err) {
		return
	}
	if req.AccessToken != "" {
		if erreurTesteur(w, s.Service.SetUserMFAPreference(req.AccessToken, true, true)) {
			return
		}
		jsonUI(w, map[string]any{"enrole": true})
		return
	}
	res, err := s.Service.RespondToAuthChallenge(req.ClientID, "MFA_SETUP", session,
		map[string]string{"USERNAME": req.Email})
	s.reponseTesteur(w, res, err)
}
