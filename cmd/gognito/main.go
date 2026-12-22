// Commande gognito : clone local de Cognito, binaire unique
// (API AWS JSON + IHM Vue 3 embarquée). Développement local uniquement.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nicolachoquet06250/Gognito/internal/config"
	"github.com/nicolachoquet06250/Gognito/internal/domaine"
	"github.com/nicolachoquet06250/Gognito/internal/protocole"
	"github.com/nicolachoquet06250/Gognito/internal/stockage"
	"github.com/nicolachoquet06250/Gognito/web"
)

func main() {
	if err := run(); err != nil {
		slog.Error("arrêt", "erreur", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.DepuisEnv()
	if err != nil {
		return err
	}
	healthcheck := flag.Bool("healthcheck", false, "vérifie GET /healthz local et sort (HEALTHCHECK Docker)")
	modeMCP := flag.Bool("mcp", false, "serveur MCP en stdio (clients desktop) au lieu du serveur HTTP")
	afficherVersion := flag.Bool("version", false, "affiche la version et sort")
	port := flag.Int("port", cfg.Port, "port d'écoute (ou COGNITO_LOCAL_PORT)")
	seedChemin := flag.String("seed", cfg.Seed, "fichier seed YAML (ou COGNITO_LOCAL_SEED)")
	dbChemin := flag.String("db", cfg.DB, "base SQLite, :memory: pour éphémère (ou COGNITO_LOCAL_DB)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(),
			"Gognito %s — clone local de Cognito (développement uniquement)\n\n"+
				"Usage : gognito [-port 9229] [-seed fichier.yaml] [-db gognito.db|:memory:] [-mcp]\n"+
				"Configuration par variables COGNITO_LOCAL_* (voir README).\n\nOptions :\n",
			protocole.Version)
		flag.PrintDefaults()
	}
	flag.Parse()
	if *afficherVersion {
		fmt.Println("gognito", protocole.Version)
		return nil
	}
	cfg.Port, cfg.Seed, cfg.DB = *port, *seedChemin, *dbChemin
	if *healthcheck {
		reponse, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", cfg.Port))
		if err != nil || reponse.StatusCode != http.StatusOK {
			return fmt.Errorf("healthcheck échoué")
		}
		return reponse.Body.Close()
	}
	if os.Getenv("COGNITO_LOCAL_ENDPOINT") == "" {
		hote := cfg.Host
		if hote == "0.0.0.0" || hote == "::" {
			hote = "localhost"
		}
		cfg.Endpoint = fmt.Sprintf("http://%s:%d", hote, cfg.Port)
	}

	niveau := slog.LevelInfo
	switch cfg.LogLevel {
	case "debug":
		niveau = slog.LevelDebug
	case "warn":
		niveau = slog.LevelWarn
	case "error":
		niveau = slog.LevelError
	}
	sortieLogs := os.Stdout
	if *modeMCP {
		sortieLogs = os.Stderr // stdout réservé au JSON-RPC MCP
	}
	logger := slog.New(slog.NewJSONHandler(sortieLogs, &slog.HandlerOptions{Level: niveau}))
	slog.SetDefault(logger)
	logger.Warn("Gognito : développement local uniquement — ne pas exposer, ne pas utiliser en production",
		"version", protocole.Version, "endpoint", cfg.Endpoint, "db", cfg.DB)
	if cfg.DevCodes {
		logger.Warn("endpoint dev /_dev/codes ACTIF : les codes sont lisibles en HTTP")
	}
	if cfg.DevReset {
		logger.Warn("endpoint dev /_dev/reset ACTIF")
	}

	base, err := stockage.OuvrirSQLite(cfg.DB)
	if err != nil {
		return fmt.Errorf("base SQLite : %w", err)
	}
	defer base.Fermer()
	chiffreur, err := domaine.NouveauChiffreur(cfg.Key)
	if err != nil {
		return err
	}
	service := &domaine.Service{
		Stockage: base, Horloge: domaine.HorlogeSysteme{}, Alea: domaine.AleaSysteme{},
		Chiffreur: chiffreur, Endpoint: cfg.Endpoint, MaxEchecsConnexion: 10,
	}
	if cfg.FastHash {
		service.Argon = domaine.ParamsArgonTest()
		logger.Warn("hachage rapide ACTIF : mots de passe peu protégés au repos, pour une suite de tests seulement")
	}
	// Reprise propre : un job d'import resté InProgress redevient Pending.
	if err := service.ReprendreJobsImport(); err != nil {
		logger.Warn("reprise des jobs d'import", "erreur", err)
	}
	serveur := &protocole.Serveur{Service: service, Config: cfg, Logger: logger, IHM: web.IHM()}
	service.LivrerCode = func(l domaine.LivraisonCode) {
		logger.Info("code local livré", "utilisateur", l.Username, "type", l.Type,
			"code", l.Code, "expire", l.ExpiresAt.Format(time.RFC3339))
		serveur.NoterCode(l)
		if strings.Contains(cfg.CodeDelivery, "smtp") || strings.Contains(cfg.CodeDelivery, "mailpit") {
			if err := envoyerSMTP(cfg, l); err != nil {
				logger.Warn("envoi SMTP du code échoué", "erreur", err)
			}
		}
	}

	if cfg.Seed != "" {
		seed, err := domaine.ChargerSeed(cfg.Seed)
		if err != nil {
			return err
		}
		serveur.Seed = seed
		resultat, err := service.AppliquerSeed(seed)
		if err != nil {
			return fmt.Errorf("seed : %w", err)
		}
		for _, message := range resultat.SecretsGeneres {
			logger.Warn("secret de seed", "detail", message)
		}
		pools, _ := base.ListPools()
		for _, pool := range pools {
			clients, _ := base.ListClients(pool.ID)
			for _, client := range clients {
				logger.Info("pool seedé", "pool", pool.Name, "poolId", pool.ID,
					"client", client.Name, "clientId", client.ID)
			}
		}
		logger.Info("seed appliqué", "pools_crees", resultat.Pools, "clients_crees", resultat.Clients,
			"groupes_crees", resultat.Groupes, "utilisateurs_crees", resultat.Utilisateurs)
	}

	if *modeMCP {
		logger.Info("serveur MCP stdio prêt", "outils", len(protocole.CatalogueOutils()))
		return serveur.MCPStdio(os.Stdin, os.Stdout)
	}
	adresse := net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))
	httpServeur := &http.Server{Addr: adresse, Handler: serveur.Handler(),
		ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		logger.Info("arrêt propre demandé")
		arretCtx, annuler := context.WithTimeout(context.Background(), 10*time.Second)
		defer annuler()
		_ = httpServeur.Shutdown(arretCtx)
	}()
	logger.Info("écoute", "adresse", "http://"+adresse, "ihm", cfg.Endpoint+"/ui/")
	if err := httpServeur.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func envoyerSMTP(cfg *config.Config, l domaine.LivraisonCode) error {
	sujet := "Votre code de confirmation Gognito (local)"
	if l.Type == "reset" {
		sujet = "Votre code de réinitialisation Gognito (local)"
	}
	message := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"+
		"Bonjour,\r\n\r\nVotre code %s est : %s\r\nIl expire le %s.\r\n\r\n"+
		"Message émis par Gognito, votre Cognito local de développement.\r\n",
		cfg.SMTPFrom, l.Destination, sujet, l.Type, l.Code, l.ExpiresAt.Format(time.RFC3339))
	return smtp.SendMail(cfg.SMTPAddr, nil, cfg.SMTPFrom, []string{l.Destination}, []byte(message))
}
