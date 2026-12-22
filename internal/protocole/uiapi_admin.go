package protocole

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
)

// CRUD IHM phase 2 : réutilise le domaine admin, erreurs traduites en
// phrases actionnables, secret client affiché une seule fois à la création.

func erreurUI(w http.ResponseWriter, err error) {
	if e, ok := err.(*domaine.Erreur); ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]any{
			"erreur": traduireErreur(e), "type": e.Type})
		return
	}
	http.Error(w, "erreur interne", http.StatusInternalServerError)
}

func traduireErreur(e *domaine.Erreur) string {
	switch e.Type {
	case "UsernameExistsException":
		return "Un compte existe déjà avec cet identifiant. Choisissez-en un autre."
	case "UserNotFoundException":
		return "Utilisateur introuvable dans cette application."
	case "GroupExistsException":
		return "Un groupe porte déjà ce nom."
	case "ResourceNotFoundException":
		return "Élément introuvable : il a peut-être été supprimé. Rechargez la page."
	case "InvalidPasswordException":
		return "Mot de passe trop faible pour la politique de cette application : " + e.Message
	case "InvalidParameterException":
		return "Valeur invalide : " + e.Message
	}
	return e.Message
}

func corpsJSON(w http.ResponseWriter, r *http.Request, cible any) bool {
	if json.NewDecoder(r.Body).Decode(cible) != nil {
		http.Error(w, "JSON invalide", http.StatusBadRequest)
		return false
	}
	return true
}

type requetePoolUI struct {
	Name          string `json:"name"`
	MFA           string `json:"mfa"`
	MinimumLength int    `json:"minimumLength"`
	RequireUpper  bool   `json:"requireUppercase"`
	RequireLower  bool   `json:"requireLowercase"`
	RequireNumber bool   `json:"requireNumbers"`
	RequireSymbol bool   `json:"requireSymbols"`
}

func (q requetePoolUI) options() domaine.OptionsPool {
	o := domaine.OptionsPool{Name: q.Name, MFA: q.MFA}
	if q.MinimumLength > 0 {
		o.Politique = &domaine.PolitiqueMotDePasse{
			MinimumLength: q.MinimumLength, RequireUppercase: q.RequireUpper,
			RequireLowercase: q.RequireLower, RequireNumbers: q.RequireNumber,
			RequireSymbols: q.RequireSymbol,
		}
	}
	return o
}

func (s *Serveur) uiCreerPool(w http.ResponseWriter, r *http.Request) {
	var req requetePoolUI
	if !corpsJSON(w, r, &req) {
		return
	}
	pool, err := s.Service.CreateUserPool(req.options())
	if err != nil {
		erreurUI(w, err)
		return
	}
	s.noter("Application créée : " + pool.Name)
	jsonUI(w, map[string]any{"pool": map[string]any{"id": pool.ID, "name": pool.Name}})
}

func (s *Serveur) uiModifierPool(w http.ResponseWriter, r *http.Request) {
	var req requetePoolUI
	if !corpsJSON(w, r, &req) {
		return
	}
	pool, err := s.Service.UpdateUserPool(r.PathValue("pool"), req.options())
	if err != nil {
		erreurUI(w, err)
		return
	}
	jsonUI(w, map[string]any{"pool": map[string]any{"id": pool.ID, "name": pool.Name, "mfa": pool.MFA}})
}

func (s *Serveur) uiSupprimerPool(w http.ResponseWriter, r *http.Request) {
	if err := s.Service.DeleteUserPool(r.PathValue("pool")); err != nil {
		erreurUI(w, err)
		return
	}
	s.noter("Application supprimée (cascade)")
	jsonUI(w, map[string]any{"ok": true})
}

type requeteClientUI struct {
	Name           string   `json:"name"`
	GenerateSecret bool     `json:"generateSecret"`
	Flows          []string `json:"flows"`
	AccessTTLMin   int      `json:"accessTtlMin"`
	RefreshTTLD    int      `json:"refreshTtlDays"`
}

func (s *Serveur) uiCreerClient(w http.ResponseWriter, r *http.Request) {
	var req requeteClientUI
	if !corpsJSON(w, r, &req) {
		return
	}
	client, secret, err := s.Service.CreateUserPoolClient(r.PathValue("pool"), domaine.OptionsClient{
		Name: req.Name, GenerateSecret: req.GenerateSecret, Flows: req.Flows,
		AccessTTLMin: req.AccessTTLMin, IDTTLMin: req.AccessTTLMin, RefreshTTLD: req.RefreshTTLD,
	})
	if err != nil {
		erreurUI(w, err)
		return
	}
	reponse := map[string]any{"client": map[string]any{"id": client.ID, "name": client.Name}}
	if secret != "" {
		reponse["secret"] = secret // affiché une seule fois, jamais réaffiché
	}
	jsonUI(w, reponse)
}

func (s *Serveur) uiModifierClient(w http.ResponseWriter, r *http.Request) {
	var req requeteClientUI
	if !corpsJSON(w, r, &req) {
		return
	}
	client, err := s.Service.UpdateUserPoolClient(r.PathValue("pool"), r.PathValue("client"),
		domaine.OptionsClient{Name: req.Name, Flows: req.Flows,
			AccessTTLMin: req.AccessTTLMin, IDTTLMin: req.AccessTTLMin, RefreshTTLD: req.RefreshTTLD})
	if err != nil {
		erreurUI(w, err)
		return
	}
	jsonUI(w, map[string]any{"client": map[string]any{"id": client.ID, "name": client.Name}})
}

func (s *Serveur) uiSupprimerClient(w http.ResponseWriter, r *http.Request) {
	if err := s.Service.DeleteUserPoolClient(r.PathValue("pool"), r.PathValue("client")); err != nil {
		erreurUI(w, err)
		return
	}
	jsonUI(w, map[string]any{"ok": true})
}

type requeteGroupeUI struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Pointeur : absente = préserve la précédence existante (modification
	// partielle via MCP/WebMCP), présente (même 0) = appliquée.
	Precedence *int `json:"precedence"`
}

func (s *Serveur) uiCreerGroupe(w http.ResponseWriter, r *http.Request) {
	var req requeteGroupeUI
	if !corpsJSON(w, r, &req) {
		return
	}
	precedence := 0
	if req.Precedence != nil {
		precedence = *req.Precedence
	}
	g, err := s.Service.CreateGroup(r.PathValue("pool"), req.Name, req.Description, precedence)
	if err != nil {
		erreurUI(w, err)
		return
	}
	jsonUI(w, map[string]any{"groupe": map[string]any{"name": g.Name}})
}

func (s *Serveur) uiModifierGroupe(w http.ResponseWriter, r *http.Request) {
	var req requeteGroupeUI
	if !corpsJSON(w, r, &req) {
		return
	}
	g, err := s.Service.UpdateGroup(r.PathValue("pool"), r.PathValue("groupe"), req.Description, req.Precedence)
	if err != nil {
		erreurUI(w, err)
		return
	}
	jsonUI(w, map[string]any{"groupe": map[string]any{"name": g.Name}})
}

func (s *Serveur) uiSupprimerGroupe(w http.ResponseWriter, r *http.Request) {
	if err := s.Service.DeleteGroup(r.PathValue("pool"), r.PathValue("groupe")); err != nil {
		erreurUI(w, err)
		return
	}
	jsonUI(w, map[string]any{"ok": true})
}

type requeteUtilisateurUI struct {
	Email     string   `json:"email"`
	Name      string   `json:"name"`
	Password  string   `json:"password"`
	Temporary bool     `json:"temporary"`
	Groups    []string `json:"groups"`
}

func (s *Serveur) uiCreerUtilisateur(w http.ResponseWriter, r *http.Request) {
	var req requeteUtilisateurUI
	if !corpsJSON(w, r, &req) {
		return
	}
	poolID := r.PathValue("pool")
	if req.Temporary {
		u, err := s.Service.AdminCreateUser(poolID, domaine.OptionsAdminCreateUser{
			Username: req.Email, TemporaryPassword: req.Password,
			Attributes: map[string]string{"email": req.Email, "name": req.Name},
		})
		if err != nil {
			erreurUI(w, err)
			return
		}
		for _, groupe := range req.Groups {
			_ = s.Service.AdminAddUserToGroup(poolID, u.Username, groupe)
		}
		s.noter("Utilisateur créé (temporaire) : " + u.Username)
		jsonUI(w, map[string]any{"utilisateur": map[string]any{
			"username": u.Username, "status": u.Status}})
		return
	}
	// Permanent : AdminCreateUser puis mot de passe définitif + confirmé.
	u, err := s.Service.AdminCreateUser(poolID, domaine.OptionsAdminCreateUser{
		Username: req.Email, TemporaryPassword: req.Password, SuppressMessage: true,
		Attributes: map[string]string{"email": req.Email, "name": req.Name},
	})
	if err != nil {
		erreurUI(w, err)
		return
	}
	if err := s.Service.AdminSetUserPassword(poolID, u.Username, req.Password, true); err != nil {
		erreurUI(w, err)
		return
	}
	for _, groupe := range req.Groups {
		_ = s.Service.AdminAddUserToGroup(poolID, u.Username, groupe)
	}
	s.noter("Utilisateur créé : " + u.Username)
	jsonUI(w, map[string]any{"utilisateur": map[string]any{
		"username": u.Username, "status": "CONFIRMED"}})
}

func (s *Serveur) uiModifierUtilisateur(w http.ResponseWriter, r *http.Request) {
	var req requeteUtilisateurUI
	if !corpsJSON(w, r, &req) {
		return
	}
	poolID, username := r.PathValue("pool"), r.PathValue("utilisateur")
	attributs := map[string]string{}
	if req.Name != "" {
		attributs["name"] = req.Name
	}
	if req.Email != "" {
		attributs["email"] = req.Email
	}
	if len(attributs) > 0 {
		if err := s.Service.AdminUpdateUserAttributes(poolID, username, attributs); err != nil {
			erreurUI(w, err)
			return
		}
	}
	if req.Groups != nil {
		u, err := s.Service.AdminGetUser(poolID, username)
		if err != nil {
			erreurUI(w, err)
			return
		}
		for _, actuel := range u.Groups {
			if !contientChaine(req.Groups, actuel) {
				_ = s.Service.AdminRemoveUserFromGroup(poolID, username, actuel)
			}
		}
		for _, voulu := range req.Groups {
			_ = s.Service.AdminAddUserToGroup(poolID, username, voulu)
		}
	}
	jsonUI(w, map[string]any{"ok": true})
}

func contientChaine(liste []string, valeur string) bool {
	for _, v := range liste {
		if v == valeur {
			return true
		}
	}
	return false
}

type requeteActionUI struct {
	Action    string `json:"action"`
	Password  string `json:"password"`
	Permanent bool   `json:"permanent"`
}

func (s *Serveur) uiActionUtilisateur(w http.ResponseWriter, r *http.Request) {
	var req requeteActionUI
	if !corpsJSON(w, r, &req) {
		return
	}
	poolID, username := r.PathValue("pool"), r.PathValue("utilisateur")
	var err error
	switch req.Action {
	case "confirm":
		err = s.Service.AdminConfirmSignUp(poolID, username)
	case "disable":
		err = s.Service.AdminDisableUser(poolID, username)
	case "enable":
		err = s.Service.AdminEnableUser(poolID, username)
	case "reset":
		_, err = s.Service.AdminResetUserPassword(poolID, username)
	case "signout":
		err = s.Service.AdminUserGlobalSignOut(poolID, username)
	case "delete":
		err = s.Service.AdminDeleteUser(poolID, username)
	case "setPassword":
		err = s.Service.AdminSetUserPassword(poolID, username, req.Password, req.Permanent)
	default:
		err = domaine.ErrInvalidParam("Action inconnue : " + req.Action)
	}
	if err != nil {
		erreurUI(w, err)
		return
	}
	s.noter("Action " + req.Action + " sur " + username)
	jsonUI(w, map[string]any{"ok": true})
}

func (s *Serveur) noter(message string) {
	s.mu.Lock()
	s.noterActivite(message)
	s.mu.Unlock()
}

// Export seed YAML réutilisable : aucun secret réel (mots de passe et
// secrets clients remplacés par des valeurs d'exemple à changer).
func (s *Serveur) uiExportSeed(w http.ResponseWriter, r *http.Request) {
	pools, _ := s.Service.Stockage.ListPools()
	sort.Slice(pools, func(i, j int) bool { return pools[i].ID < pools[j].ID })
	var b strings.Builder
	b.WriteString("# Seed exporté depuis Gognito — mots de passe et secrets remplacés, à changer.\npools:\n")
	for _, p := range pools {
		fmt.Fprintf(&b, "  - name: %s\n    mfa: %s\n", p.Name, p.MFA)
		fmt.Fprintf(&b, "    passwordPolicy:\n      minimumLength: %d\n      requireUppercase: %t\n      requireLowercase: %t\n      requireNumbers: %t\n      requireSymbols: %t\n",
			p.PasswordPolicy.MinimumLength, p.PasswordPolicy.RequireUppercase,
			p.PasswordPolicy.RequireLowercase, p.PasswordPolicy.RequireNumbers,
			p.PasswordPolicy.RequireSymbols)
		clients, _ := s.Service.Stockage.ListClients(p.ID)
		if len(clients) > 0 {
			b.WriteString("    clients:\n")
			for _, c := range clients {
				fmt.Fprintf(&b, "      - name: %s\n        explicitAuthFlows: [%s]\n",
					c.Name, strings.Join(c.Flows, ", "))
				if c.SecretEnc != "" {
					b.WriteString("        secret: secret-a-changer-2026\n")
				}
			}
		}
		groupes, _ := s.Service.Stockage.ListGroupes(p.ID)
		if len(groupes) > 0 {
			b.WriteString("    groups:\n")
			for _, g := range groupes {
				fmt.Fprintf(&b, "      - name: %s\n        description: %q\n        precedence: %d\n",
					g.Name, g.Description, g.Precedence)
			}
		}
		utilisateurs, _ := s.Service.Stockage.ListUtilisateurs(p.ID)
		if len(utilisateurs) > 0 {
			b.WriteString("    users:\n")
			for _, u := range utilisateurs {
				email := u.Attributes["email"]
				if email == "" {
					email = u.Username
				}
				fmt.Fprintf(&b, "      - email: %s\n        password: AChanger!2026\n", email)
				if u.Attributes["name"] != "" {
					fmt.Fprintf(&b, "        name: %q\n", u.Attributes["name"])
				}
				if len(u.Groups) > 0 {
					fmt.Fprintf(&b, "        groups: [%s]\n", strings.Join(u.Groups, ", "))
				}
				fmt.Fprintf(&b, "        confirmed: %t\n", u.Status == "CONFIRMED" || u.Status == domaine.StatutFedere)
			}
		}
	}
	jsonUI(w, map[string]any{"yaml": b.String()})
}

func (s *Serveur) uiReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirmation string `json:"confirmation"`
	}
	if !corpsJSON(w, r, &req) {
		return
	}
	if req.Confirmation != "RESET" {
		erreurUI(w, domaine.ErrInvalidParam("Tapez RESET pour confirmer la réinitialisation complète"))
		return
	}
	if err := s.reinitialiser(); err != nil {
		erreurUI(w, err)
		return
	}
	jsonUI(w, map[string]any{"ok": true})
}
