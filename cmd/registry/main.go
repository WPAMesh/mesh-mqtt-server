// The node registry (nodes.wpamesh.net): members describe how their nodes are
// built. It is deployed separately from the MQTT server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // the image has no timezone files

	"github.com/gorilla/handlers"
	"github.com/jmoiron/sqlx"
	"github.com/kabili207/mesh-mqtt-server/internal/registry"
	"github.com/kabili207/mesh-mqtt-server/pkg/config"
	"github.com/kabili207/mesh-mqtt-server/pkg/login"
	sloghelper "github.com/kabili207/slog-helper"
	_ "github.com/lib/pq"
	"github.com/spf13/viper"
	"golang.org/x/oauth2"
)

type settings struct {
	ListenAddr    string
	BaseURL       string
	SessionSecret string
	LogLevel      string
	LogFormat     string
	TimeZone      string
	OAuth         struct{ Discord oauth2.Config }
	Discord       config.DiscordSettings
	Database      struct{ User, Password, Host, DB string }
	CoreScope     struct {
		URL     string
		Regions []string
	}
	// PublicPages lets people read node pages without logging in.
	PublicPages bool
	// ReportToken turns on the weekly report's API.
	ReportToken string
}

func main() {
	if err := run(); err != nil {
		slog.Error("node registry stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	path := flag.String("c", "registry.yml", "The path to the config file")
	roster := flag.String("import-roster", "", "Add the radios in this core_roster.csv, then exit")
	flag.Parse()

	v := viper.New()
	v.SetConfigFile(*path)
	v.SetConfigType("yml")
	v.SetDefault("listenAddr", ":8001")
	v.SetDefault("timeZone", "America/New_York")
	v.SetDefault("coreScope.url", "https://scope.wpamesh.net")
	v.SetDefault("coreScope.regions", []string{"PIT"})
	if err := v.ReadInConfig(); err != nil {
		return err
	}
	var cfg settings
	if err := v.Unmarshal(&cfg); err != nil {
		return err
	}
	if len(cfg.SessionSecret) < 32 {
		return errors.New("sessionSecret must be at least 32 characters")
	}
	zone, err := time.LoadLocation(cfg.TimeZone)
	if err != nil {
		return err
	}
	sloghelper.InitFromConfig(cfg.LogLevel, cfg.LogFormat, "")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// binary_parameters avoids prepared statements, which PgBouncer can't pool
	dsn := url.URL{Scheme: "postgres", Host: cfg.Database.Host, Path: cfg.Database.DB,
		User: url.UserPassword(cfg.Database.User, cfg.Database.Password), RawQuery: "binary_parameters=yes"}
	db, err := sqlx.ConnectContext(ctx, "postgres", dsn.String())
	if err != nil {
		return fmt.Errorf("connecting to the database: %w", err)
	}
	defer db.Close()
	store := registry.NewStore(db)
	if err := store.Migrate(ctx); err != nil {
		return fmt.Errorf("migrating: %w", err)
	}

	if *roster != "" {
		f, err := os.Open(*roster)
		if err != nil {
			return err
		}
		defer f.Close()
		n, err := registry.ImportRoster(ctx, store, f)
		if err != nil {
			return fmt.Errorf("importing the roster: %w", err)
		}
		slog.Info("roster imported", "radios", n)
		return nil
	}

	syncer := &registry.Syncer{Store: store, BaseURL: cfg.CoreScope.URL, Regions: cfg.CoreScope.Regions}
	go syncer.Run(ctx, 5*time.Minute)

	app := &registry.Server{
		Store: store, Syncer: syncer, BaseURL: cfg.BaseURL, Public: cfg.PublicPages, ReportToken: cfg.ReportToken, Zone: zone,
		Login: login.New(login.Options{
			BaseURL: cfg.BaseURL, SessionName: "wpamesh_nodes", SessionSecret: cfg.SessionSecret,
			OAuth: cfg.OAuth.Discord, Discord: cfg.Discord,
			Users: registry.NewMembers(db), Tokens: registry.NoTokens{},
		}),
	}
	srv := &http.Server{Addr: cfg.ListenAddr, Handler: handlers.RecoveryHandler()(app.Handler()), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	slog.Info("node registry listening", "address", cfg.ListenAddr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
