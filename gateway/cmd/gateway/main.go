package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/audit"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/auth"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/config"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/inspector"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/opa"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/proxy"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/schema"
	"github.com/KDim67/k8s-mcp-gateway/gateway/internal/vault"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		log.Error("failed to load configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}

	verifier, err := auth.NewVerifier(cfg.JWTSecret, cfg.JWTAudience)
	if err != nil {
		log.Error("failed to initialize JWT verifier", slog.String("error", err.Error()))
		os.Exit(1)
	}

	pinner := schema.NewPinner(cfg.SchemaCheckInterval, 3*time.Second)
	pinCtx, cancelPin := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelPin()
	for name, upstream := range cfg.Upstreams {
		hash, err := pinWithRetry(pinCtx, pinner, name, upstream.URL)
		if err != nil {
			log.Error("failed to pin upstream tool schema", slog.String("server", name), slog.String("error", err.Error()))
			os.Exit(1)
		}
		log.Info("pinned upstream tool schema", slog.String("server", name), slog.String("schema_hash", hash))
	}

	vaultClient := vault.NewClient(vault.Config{
		Address:       cfg.VaultAddr,
		AuthMount:     cfg.VaultAuthMount,
		AuthRole:      cfg.VaultAuthRole,
		StaticToken:   cfg.VaultToken,
		SATokenPath:   cfg.VaultSATokenPath,
		LeaseCacheTTL: cfg.VaultLeaseTTL,
	})

	var outputInspector proxy.OutputInspector
	if cfg.ClassifierURL != "" {
		outputInspector = inspector.NewClient(cfg.ClassifierURL, cfg.ClassifierTimeout)
		log.Info("semantic output inspection enabled", slog.String("classifier_url", cfg.ClassifierURL))
	}

	handler := proxy.NewHandler(proxy.Dependencies{
		Config:    cfg,
		Verifier:  verifier,
		OPA:       opa.NewClient(cfg.OPAURL, cfg.OPATimeout),
		Pinner:    pinner,
		Vault:     vaultClient,
		Inspector: outputInspector,
		Audit:     audit.NewLogger(os.Stdout),
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("k8s-mcp-gateway listening", slog.String("addr", cfg.ListenAddr))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Info("shutting down gateway", slog.String("signal", sig.String()))
	case err := <-errCh:
		log.Error("http server error", slog.String("error", err.Error()))
		os.Exit(1)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	// Revoke cached dynamic DB leases before exit so orphaned Postgres roles do not linger.
	vaultClient.RevokeAll(shutdownCtx)
}

func pinWithRetry(ctx context.Context, pinner *schema.Pinner, name, url string) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		hash, err := pinner.PinServer(ctx, name, url)
		if err == nil {
			return hash, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return "", lastErr
		case <-time.After(time.Second):
		}
	}
	return "", lastErr
}
