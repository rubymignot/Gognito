// Package config lit les variables COGNITO_LOCAL_* (SPEC-08 EX-08-6).
package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Port               int
	Host               string
	DB                 string // chemin, ou ":memory:" éphémère
	Seed               string
	CodeDelivery       string // log | log,smtp
	SMTPAddr           string
	SMTPFrom           string
	LogLevel           string
	UI                 bool
	MCP                bool // serveur MCP (POST /mcp + stdio), phase 7
	UIToken            string
	DevCodes           bool
	DevReset           bool
	FastHash           bool   // Argon2id réduit, pour les suites de tests
	Endpoint           string // base publique pour iss/JWKS
	CORSOrigin         string
	RateLimitPerMinute int // par opération et IP, 0 = désactivé
	Key                []byte
}

func DepuisEnv() (*Config, error) {
	c := &Config{
		Port: 9229, Host: "127.0.0.1", DB: "gognito.db",
		CodeDelivery: "log", SMTPAddr: "localhost:1025", SMTPFrom: "gognito@localhost",
		LogLevel: "info", UI: true, MCP: true, CORSOrigin: "*", RateLimitPerMinute: 600,
	}
	env := func(nom string) string { return os.Getenv("COGNITO_LOCAL_" + nom) }
	if v := env("PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("COGNITO_LOCAL_PORT invalide : %q", v)
		}
		c.Port = p
	}
	if v := env("HOST"); v != "" {
		c.Host = v
	}
	if v := env("DB"); v != "" {
		c.DB = v
	}
	c.Seed = env("SEED")
	if v := env("CODE_DELIVERY"); v != "" {
		c.CodeDelivery = v
	}
	if v := env("SMTP_ADDR"); v != "" {
		c.SMTPAddr = v
	}
	if v := env("SMTP_FROM"); v != "" {
		c.SMTPFrom = v
	}
	if v := env("LOG_LEVEL"); v != "" {
		c.LogLevel = strings.ToLower(v)
	}
	booleen := func(nom string, defaut bool) (bool, error) {
		v := env(nom)
		if v == "" {
			return defaut, nil
		}
		switch strings.ToLower(v) {
		case "1", "true", "on", "yes":
			return true, nil
		case "0", "false", "off", "no":
			return false, nil
		}
		return false, fmt.Errorf("COGNITO_LOCAL_%s invalide : %q (on/off)", nom, v)
	}
	var err error
	if c.UI, err = booleen("UI", true); err != nil {
		return nil, err
	}
	if c.MCP, err = booleen("MCP", true); err != nil {
		return nil, err
	}
	if c.DevCodes, err = booleen("DEV_CODES", false); err != nil {
		return nil, err
	}
	if c.DevReset, err = booleen("DEV_RESET", false); err != nil {
		return nil, err
	}
	if c.FastHash, err = booleen("FAST_HASH", false); err != nil {
		return nil, err
	}
	if v := env("RATE_LIMIT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("COGNITO_LOCAL_RATE_LIMIT invalide : %q (0 désactive)", v)
		}
		c.RateLimitPerMinute = n
	}
	c.UIToken = env("UI_TOKEN")
	if v := env("CORS_ORIGIN"); v != "" {
		c.CORSOrigin = v
	}
	c.Endpoint = env("ENDPOINT")
	if c.Endpoint == "" {
		hote := c.Host
		if hote == "0.0.0.0" || hote == "::" {
			hote = "localhost"
		}
		c.Endpoint = fmt.Sprintf("http://%s:%d", hote, c.Port)
	}
	cle, err := chargerCle(env("KEY"), c.DB)
	if err != nil {
		return nil, err
	}
	c.Key = cle
	return c, nil
}

// Clé locale AES-256 : env (base64/hex), sinon fichier 0600 à côté de la
// base, sinon éphémère en mémoire (ADR-0012).
func chargerCle(envKey, db string) ([]byte, error) {
	if envKey != "" {
		if brut, err := base64.StdEncoding.DecodeString(envKey); err == nil && len(brut) == 32 {
			return brut, nil
		}
		if brut, err := hex.DecodeString(envKey); err == nil && len(brut) == 32 {
			return brut, nil
		}
		return nil, fmt.Errorf("COGNITO_LOCAL_KEY : 32 octets en base64 ou hexadécimal attendus")
	}
	if db == ":memory:" || db == "" {
		cle := make([]byte, 32)
		_, err := rand.Read(cle)
		return cle, err
	}
	chemin := db + ".key"
	if brut, err := os.ReadFile(chemin); err == nil {
		cle, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(brut)))
		if err != nil || len(cle) != 32 {
			return nil, fmt.Errorf("fichier de clé %s illisible", chemin)
		}
		return cle, nil
	}
	cle := make([]byte, 32)
	if _, err := rand.Read(cle); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(chemin), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(chemin, []byte(base64.StdEncoding.EncodeToString(cle)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return cle, nil
}
