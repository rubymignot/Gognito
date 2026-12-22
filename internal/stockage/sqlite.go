// Package stockage implémente la persistance du domaine : SQLite pur Go
// (modernc.org/sqlite, CGO_ENABLED=0) et mémoire pour les tests.
package stockage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
	_ "modernc.org/sqlite"
)

// Schéma versionné : entités en JSON dans des tables indexées par clé.
var migrations = []string{
	`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);
	 CREATE TABLE IF NOT EXISTS pools (id TEXT PRIMARY KEY, data TEXT NOT NULL);
	 CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, pool_id TEXT NOT NULL, data TEXT NOT NULL);
	 CREATE TABLE IF NOT EXISTS groupes (pool_id TEXT NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (pool_id, name));
	 CREATE TABLE IF NOT EXISTS utilisateurs (sub TEXT PRIMARY KEY, pool_id TEXT NOT NULL, username TEXT NOT NULL, data TEXT NOT NULL, UNIQUE (pool_id, username));
	 CREATE TABLE IF NOT EXISTS codes (pool_id TEXT NOT NULL, username TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (pool_id, username, type));
	 CREATE TABLE IF NOT EXISTS refresh_tokens (hash TEXT PRIMARY KEY, sub TEXT NOT NULL, data TEXT NOT NULL);
	 CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, data TEXT NOT NULL);
	 CREATE TABLE IF NOT EXISTS cles (pool_id TEXT PRIMARY KEY, data TEXT NOT NULL);`,
	`CREATE TABLE IF NOT EXISTS objets (kind TEXT NOT NULL, cle TEXT NOT NULL, pool_id TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (kind, cle));
	 CREATE INDEX IF NOT EXISTS objets_pool ON objets(kind, pool_id);`,
	// Un username se cherche sans tenir compte de la casse, celui d'un
	// compte fédéré la garde (ProviderName_userId).
	`CREATE INDEX IF NOT EXISTS utilisateurs_username ON utilisateurs(pool_id, username COLLATE NOCASE);`,
}

type SQLite struct {
	db *sql.DB
	mu sync.Mutex
}

// OuvrirSQLite : chemin de fichier, ou ":memory:" pour l'éphémère.
func OuvrirSQLite(chemin string) (*SQLite, error) {
	if chemin != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(chemin), 0o700); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", chemin+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &SQLite{db: db}
	if err := s.migrer(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLite) migrer() error {
	var version int
	row := s.db.QueryRow(`SELECT version FROM schema_version LIMIT 1`)
	if err := row.Scan(&version); err != nil {
		version = 0
	}
	for i := version; i < len(migrations); i++ {
		if _, err := s.db.Exec(migrations[i]); err != nil {
			return fmt.Errorf("migration %d : %w", i+1, err)
		}
	}
	if version < len(migrations) {
		if _, err := s.db.Exec(`DELETE FROM schema_version; INSERT INTO schema_version VALUES (?)`, len(migrations)); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLite) Fermer() error { return s.db.Close() }

func encoder(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (s *SQLite) exec(requete string, args ...any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(requete, args...)
	return err
}

func lire[T any](s *SQLite, requete string, args ...any) (*T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var data string
	err := s.db.QueryRow(requete, args...).Scan(&data)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal([]byte(data), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func lister[T any](s *SQLite, requete string, args ...any) ([]*T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(requete, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sortie []*T
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var v T
		if err := json.Unmarshal([]byte(data), &v); err != nil {
			return nil, err
		}
		sortie = append(sortie, &v)
	}
	return sortie, rows.Err()
}

func (s *SQLite) PutPool(p *domaine.Pool) error {
	return s.exec(`INSERT INTO pools(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data`, p.ID, encoder(p))
}
func (s *SQLite) GetPool(id string) (*domaine.Pool, error) {
	return lire[domaine.Pool](s, `SELECT data FROM pools WHERE id=?`, id)
}
func (s *SQLite) ListPools() ([]*domaine.Pool, error) {
	return lister[domaine.Pool](s, `SELECT data FROM pools ORDER BY id`)
}
func (s *SQLite) PutClient(c *domaine.Client) error {
	return s.exec(`INSERT INTO clients(id,pool_id,data) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET pool_id=excluded.pool_id,data=excluded.data`, c.ID, c.PoolID, encoder(c))
}
func (s *SQLite) GetClient(id string) (*domaine.Client, error) {
	return lire[domaine.Client](s, `SELECT data FROM clients WHERE id=?`, id)
}
func (s *SQLite) ListClients(poolID string) ([]*domaine.Client, error) {
	return lister[domaine.Client](s, `SELECT data FROM clients WHERE pool_id=? ORDER BY id`, poolID)
}
func (s *SQLite) PutGroupe(g *domaine.Groupe) error {
	return s.exec(`INSERT INTO groupes(pool_id,name,data) VALUES(?,?,?) ON CONFLICT(pool_id,name) DO UPDATE SET data=excluded.data`, g.PoolID, g.Name, encoder(g))
}
func (s *SQLite) ListGroupes(poolID string) ([]*domaine.Groupe, error) {
	return lister[domaine.Groupe](s, `SELECT data FROM groupes WHERE pool_id=? ORDER BY name`, poolID)
}
func (s *SQLite) PutUtilisateur(u *domaine.Utilisateur) error {
	return s.exec(`INSERT INTO utilisateurs(sub,pool_id,username,data) VALUES(?,?,?,?) ON CONFLICT(sub) DO UPDATE SET pool_id=excluded.pool_id,username=excluded.username,data=excluded.data`, u.Sub, u.PoolID, u.Username, encoder(u))
}
func (s *SQLite) GetUtilisateur(poolID, username string) (*domaine.Utilisateur, error) {
	return lire[domaine.Utilisateur](s, `SELECT data FROM utilisateurs WHERE pool_id=? AND username=? COLLATE NOCASE`, poolID, username)
}
func (s *SQLite) GetUtilisateurParSub(sub string) (*domaine.Utilisateur, error) {
	return lire[domaine.Utilisateur](s, `SELECT data FROM utilisateurs WHERE sub=?`, sub)
}
func (s *SQLite) ListUtilisateurs(poolID string) ([]*domaine.Utilisateur, error) {
	return lister[domaine.Utilisateur](s, `SELECT data FROM utilisateurs WHERE pool_id=? ORDER BY username`, poolID)
}
func (s *SQLite) DeleteUtilisateur(sub string) error {
	return s.exec(`DELETE FROM utilisateurs WHERE sub=?`, sub)
}
func (s *SQLite) PutCode(c *domaine.Code) error {
	return s.exec(`INSERT INTO codes(pool_id,username,type,data) VALUES(?,?,?,?) ON CONFLICT(pool_id,username,type) DO UPDATE SET data=excluded.data`, c.PoolID, c.Username, c.Type, encoder(c))
}
func (s *SQLite) GetCode(poolID, username, typ string) (*domaine.Code, error) {
	return lire[domaine.Code](s, `SELECT data FROM codes WHERE pool_id=? AND username=? AND type=?`, poolID, username, typ)
}
func (s *SQLite) DeleteCode(poolID, username, typ string) error {
	return s.exec(`DELETE FROM codes WHERE pool_id=? AND username=? AND type=?`, poolID, username, typ)
}
func (s *SQLite) PutRefresh(r *domaine.RefreshToken) error {
	return s.exec(`INSERT INTO refresh_tokens(hash,sub,data) VALUES(?,?,?) ON CONFLICT(hash) DO UPDATE SET sub=excluded.sub,data=excluded.data`, r.Hash, r.Sub, encoder(r))
}
func (s *SQLite) GetRefresh(hash string) (*domaine.RefreshToken, error) {
	return lire[domaine.RefreshToken](s, `SELECT data FROM refresh_tokens WHERE hash=?`, hash)
}
func (s *SQLite) ListRefreshParUtilisateur(sub string) ([]*domaine.RefreshToken, error) {
	return lister[domaine.RefreshToken](s, `SELECT data FROM refresh_tokens WHERE sub=?`, sub)
}
func (s *SQLite) PutSession(sess *domaine.SessionChallenge) error {
	return s.exec(`INSERT INTO sessions(hash,data) VALUES(?,?) ON CONFLICT(hash) DO UPDATE SET data=excluded.data`, sess.Hash, encoder(sess))
}
func (s *SQLite) GetSession(hash string) (*domaine.SessionChallenge, error) {
	return lire[domaine.SessionChallenge](s, `SELECT data FROM sessions WHERE hash=?`, hash)
}
func (s *SQLite) DeleteSession(hash string) error {
	return s.exec(`DELETE FROM sessions WHERE hash=?`, hash)
}
func (s *SQLite) ListSessions() ([]*domaine.SessionChallenge, error) {
	return lister[domaine.SessionChallenge](s, `SELECT data FROM sessions`)
}
func (s *SQLite) PutCle(c *domaine.CleSignature) error {
	return s.exec(`INSERT INTO cles(pool_id,data) VALUES(?,?) ON CONFLICT(pool_id) DO UPDATE SET data=excluded.data`, c.PoolID, encoder(c))
}
func (s *SQLite) GetCle(poolID string) (*domaine.CleSignature, error) {
	return lire[domaine.CleSignature](s, `SELECT data FROM cles WHERE pool_id=?`, poolID)
}
func (s *SQLite) Reset() error {
	return s.exec(`DELETE FROM pools; DELETE FROM clients; DELETE FROM groupes; DELETE FROM utilisateurs;
		DELETE FROM codes; DELETE FROM refresh_tokens; DELETE FROM sessions; DELETE FROM cles; DELETE FROM objets`)
}

func (s *SQLite) DeletePool(id string) error   { return s.exec(`DELETE FROM pools WHERE id=?`, id) }
func (s *SQLite) DeleteClient(id string) error { return s.exec(`DELETE FROM clients WHERE id=?`, id) }
func (s *SQLite) GetGroupe(poolID, name string) (*domaine.Groupe, error) {
	return lire[domaine.Groupe](s, `SELECT data FROM groupes WHERE pool_id=? AND name=?`, poolID, name)
}
func (s *SQLite) DeleteGroupe(poolID, name string) error {
	return s.exec(`DELETE FROM groupes WHERE pool_id=? AND name=?`, poolID, name)
}
func (s *SQLite) DeleteCle(poolID string) error {
	return s.exec(`DELETE FROM cles WHERE pool_id=?`, poolID)
}

func (s *SQLite) PutObjet(kind, cle, poolID string, data []byte) error {
	return s.exec(`INSERT INTO objets(kind,cle,pool_id,data) VALUES(?,?,?,?) ON CONFLICT(kind,cle) DO UPDATE SET pool_id=excluded.pool_id,data=excluded.data`, kind, cle, poolID, string(data))
}
func (s *SQLite) GetObjet(kind, cle string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var data string
	err := s.db.QueryRow(`SELECT data FROM objets WHERE kind=? AND cle=?`, kind, cle).Scan(&data)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return []byte(data), err
}
func (s *SQLite) ListObjets(kind, poolID string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT data FROM objets WHERE kind=? AND (?='' OR pool_id=?) ORDER BY cle`, kind, poolID, poolID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		out = append(out, []byte(data))
	}
	return out, rows.Err()
}
func (s *SQLite) DeleteObjet(kind, cle string) error {
	return s.exec(`DELETE FROM objets WHERE kind=? AND cle=?`, kind, cle)
}
