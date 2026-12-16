package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/stefanovazzoler/rocket/server/internal/config"
	"github.com/stefanovazzoler/rocket/server/internal/crypto"
	"github.com/stefanovazzoler/rocket/server/internal/httpapi"
	"github.com/stefanovazzoler/rocket/server/internal/store"
)

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	secrets, err := config.LoadSecrets(cfg.PersistMode)
	if err != nil {
		log.Fatalf("load secrets: %v", err)
	}

	oprfSrv, err := crypto.NewOPRFServer(secrets.OPRFKey)
	if err != nil {
		log.Fatalf("init OPRF: %v", err)
	}

	tlsCert := strings.TrimSpace(os.Getenv("TLS_CERT_FILE"))
	tlsKey := strings.TrimSpace(os.Getenv("TLS_KEY_FILE"))
	if (tlsCert == "") != (tlsKey == "") {
		log.Fatalf("both TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}

	st, err := store.NewShardedFSStore(cfg.DataDir, cfg.PersistMode, cfg.ForceEphemeralWipe, cfg.Namespaces, secrets.ServerPepper)
	if err != nil {
		log.Fatalf("init store: %v", err)
	}

	api := httpapi.NewServer(cfg, secrets, oprfSrv, st)
	if cfg.StaticDir != "" {
		staticRoot, err := os.OpenRoot(cfg.StaticDir)
		if err != nil {
			log.Fatalf("open STATIC_DIR %q: %v", cfg.StaticDir, err)
		}
		defer staticRoot.Close()
		api.SetStaticRoot(staticRoot)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var sweeperWG sync.WaitGroup
	sweeperWG.Add(1)
	go func() {
		defer sweeperWG.Done()
		runSweeper(ctx, st)
	}()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("rocket-server listening on %s (mode=%s, key_id=%s)", cfg.ListenAddr, cfg.PersistMode, oprfSrv.KeyID())
		if tlsCert != "" && tlsKey != "" {
			errCh <- srv.ListenAndServeTLS(tlsCert, tlsKey)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	select {
	case <-ctx.Done():
		log.Println("shutting down rocket-server...")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			stop()
			sweeperWG.Wait()
			_ = st.Close()
			log.Fatalf("server error: %v", err)
		}
	}

	stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("http shutdown error: %v", err)
	}
	sweeperWG.Wait()
	if err := st.Close(); err != nil {
		log.Printf("store close error: %v", err)
	}
}

func runSweeper(ctx context.Context, st *store.ShardedFSStore) {
	sweepTicker := time.NewTicker(time.Minute)
	defer sweepTicker.Stop()
	compactTicker := time.NewTicker(time.Hour)
	defer compactTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-sweepTicker.C:
			if _, err := st.SweepExpired(ctx, now.Unix()); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("sweep expired error: %v", err)
			}
		case <-compactTicker.C:
			st.MaybePeriodicCompact()
		}
	}
}
