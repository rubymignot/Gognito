package stockage

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
)

// Memoire : implémentation en mémoire pour les tests unitaires.
type Memoire struct {
	mu           sync.Mutex
	pools        map[string]*domaine.Pool
	clients      map[string]*domaine.Client
	groupes      map[string]*domaine.Groupe
	utilisateurs map[string]*domaine.Utilisateur
	codes        map[string]*domaine.Code
	refresh      map[string]*domaine.RefreshToken
	sessions     map[string]*domaine.SessionChallenge
	cles         map[string]*domaine.CleSignature
	objets       map[string]objetMemoire
}

type objetMemoire struct {
	poolID string
	data   []byte
}

func NouvelleMemoire() *Memoire {
	m := &Memoire{}
	m.Reset()
	return m
}

func cloner[T any](v *T) *T {
	if v == nil {
		return nil
	}
	b, _ := json.Marshal(v)
	var copie T
	_ = json.Unmarshal(b, &copie)
	return &copie
}

func (m *Memoire) Reset() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pools = map[string]*domaine.Pool{}
	m.clients = map[string]*domaine.Client{}
	m.groupes = map[string]*domaine.Groupe{}
	m.utilisateurs = map[string]*domaine.Utilisateur{}
	m.codes = map[string]*domaine.Code{}
	m.refresh = map[string]*domaine.RefreshToken{}
	m.sessions = map[string]*domaine.SessionChallenge{}
	m.cles = map[string]*domaine.CleSignature{}
	m.objets = map[string]objetMemoire{}
	return nil
}

func (m *Memoire) PutPool(p *domaine.Pool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pools[p.ID] = cloner(p)
	return nil
}
func (m *Memoire) GetPool(id string) (*domaine.Pool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.pools[id]), nil
}
func (m *Memoire) ListPools() ([]*domaine.Pool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domaine.Pool
	for _, p := range m.pools {
		out = append(out, cloner(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (m *Memoire) PutClient(c *domaine.Client) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clients[c.ID] = cloner(c)
	return nil
}
func (m *Memoire) GetClient(id string) (*domaine.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.clients[id]), nil
}
func (m *Memoire) ListClients(poolID string) ([]*domaine.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domaine.Client
	for _, c := range m.clients {
		if c.PoolID == poolID {
			out = append(out, cloner(c))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (m *Memoire) PutGroupe(g *domaine.Groupe) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groupes[g.PoolID+"|"+g.Name] = cloner(g)
	return nil
}
func (m *Memoire) ListGroupes(poolID string) ([]*domaine.Groupe, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domaine.Groupe
	for _, g := range m.groupes {
		if g.PoolID == poolID {
			out = append(out, cloner(g))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Precedence < out[j].Precedence })
	return out, nil
}
func (m *Memoire) PutUtilisateur(u *domaine.Utilisateur) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.utilisateurs[u.Sub] = cloner(u)
	return nil
}
func (m *Memoire) GetUtilisateur(poolID, username string) (*domaine.Utilisateur, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.utilisateurs {
		if u.PoolID == poolID && strings.EqualFold(u.Username, username) {
			return cloner(u), nil
		}
	}
	return nil, nil
}
func (m *Memoire) GetUtilisateurParSub(sub string) (*domaine.Utilisateur, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.utilisateurs[sub]), nil
}
func (m *Memoire) ListUtilisateurs(poolID string) ([]*domaine.Utilisateur, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domaine.Utilisateur
	for _, u := range m.utilisateurs {
		if u.PoolID == poolID {
			out = append(out, cloner(u))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}
func (m *Memoire) DeleteUtilisateur(sub string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.utilisateurs, sub)
	return nil
}
func cleCode(poolID, username, typ string) string { return poolID + "|" + username + "|" + typ }
func (m *Memoire) PutCode(c *domaine.Code) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[cleCode(c.PoolID, c.Username, c.Type)] = cloner(c)
	return nil
}
func (m *Memoire) GetCode(poolID, username, typ string) (*domaine.Code, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.codes[cleCode(poolID, username, typ)]), nil
}
func (m *Memoire) DeleteCode(poolID, username, typ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.codes, cleCode(poolID, username, typ))
	return nil
}
func (m *Memoire) PutRefresh(r *domaine.RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refresh[r.Hash] = cloner(r)
	return nil
}
func (m *Memoire) GetRefresh(hash string) (*domaine.RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.refresh[hash]), nil
}
func (m *Memoire) ListRefreshParUtilisateur(sub string) ([]*domaine.RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domaine.RefreshToken
	for _, r := range m.refresh {
		if r.Sub == sub {
			out = append(out, cloner(r))
		}
	}
	return out, nil
}
func (m *Memoire) PutSession(s *domaine.SessionChallenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.Hash] = cloner(s)
	return nil
}
func (m *Memoire) GetSession(hash string) (*domaine.SessionChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.sessions[hash]), nil
}
func (m *Memoire) DeleteSession(hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, hash)
	return nil
}
func (m *Memoire) ListSessions() ([]*domaine.SessionChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*domaine.SessionChallenge
	for _, s := range m.sessions {
		out = append(out, cloner(s))
	}
	return out, nil
}
func (m *Memoire) PutCle(c *domaine.CleSignature) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cles[c.PoolID] = cloner(c)
	return nil
}
func (m *Memoire) GetCle(poolID string) (*domaine.CleSignature, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.cles[poolID]), nil
}

func (m *Memoire) DeletePool(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pools, id)
	return nil
}
func (m *Memoire) DeleteClient(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, id)
	return nil
}
func (m *Memoire) GetGroupe(poolID, name string) (*domaine.Groupe, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloner(m.groupes[poolID+"|"+name]), nil
}
func (m *Memoire) DeleteGroupe(poolID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.groupes, poolID+"|"+name)
	return nil
}
func (m *Memoire) DeleteCle(poolID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.cles, poolID)
	return nil
}

var _ domaine.Stockage = (*Memoire)(nil)
var _ domaine.Stockage = (*SQLite)(nil)

func (m *Memoire) PutObjet(kind, cle, poolID string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objets[kind+"|"+cle] = objetMemoire{poolID: poolID, data: append([]byte{}, data...)}
	return nil
}
func (m *Memoire) GetObjet(kind, cle string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objets[kind+"|"+cle]
	if !ok {
		return nil, nil
	}
	return append([]byte{}, o.data...), nil
}
func (m *Memoire) ListObjets(kind, poolID string) ([][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var cles []string
	for k, o := range m.objets {
		if len(k) > len(kind) && k[:len(kind)+1] == kind+"|" && (poolID == "" || o.poolID == poolID) {
			cles = append(cles, k)
		}
	}
	sort.Strings(cles)
	var out [][]byte
	for _, k := range cles {
		out = append(out, append([]byte{}, m.objets[k].data...))
	}
	return out, nil
}
func (m *Memoire) DeleteObjet(kind, cle string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objets, kind+"|"+cle)
	return nil
}
