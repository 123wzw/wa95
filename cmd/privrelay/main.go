package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"privrelay/internal/cleanup"
	"privrelay/internal/handshake"
	"privrelay/internal/storage"
	"privrelay/internal/transport"
	"privrelay/pkg/logger"
)

type AppConfig struct {
	Server    transport.Config  `yaml:"server"`
	Storage   storage.Config    `yaml:"storage"`
	Cleanup   cleanup.Config    `yaml:"cleanup"`
	Handshake handshake.Config  `yaml:"handshake"`
	Logging   logger.Config     `yaml:"logging"`
}

func loadConfig(path string) (*AppConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg AppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}

func main() {
	configPath := flag.String("c", "configs/config.yaml", "path to config file")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}

	logger.Init(cfg.Logging)
	logger.Info("=== PrivRelay starting ===")

	storageCfg := cfg.Storage
	storageCfg.DefaultTTL = cfg.Cleanup.DefaultTTL

	store := storage.New(storageCfg)
	if err := store.Open(); err != nil {
		logger.Fatal("storage open failed: %v", err)
	}

	hs := handshake.New(cfg.Handshake)
	hs.Start()

	cleanupCfg := cfg.Cleanup
	cleanupCfg.DataDir = storageCfg.DataDir
	cl := cleanup.New(cleanupCfg, store, hs)

	store.SetDestroyHook(cl)

	cl.Start()

	transportCfg := cfg.Server
	transportCfg.MaxCiphertextSize = storageCfg.MaxCiphertextSize
	transportCfg.MaxOuterTagSize = storageCfg.MaxOuterTagSize
	transportCfg.MaxHandshakePayload = cfg.Handshake.MaxPayloadSize
	srv := transport.New(transportCfg, store, hs, cl)

	cl.AttachLoadSampler(srv)

	go func() {
		if err := srv.Start(); err != nil {
			logger.Fatal("transport server failed: %v", err)
		}
	}()

	go statsLoop(store, hs, cl, srv)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Info("received signal=%v, shutting down...", sig)

	srv.Stop()
	cl.Stop()
	hs.Stop()
	_ = store.Close()

	logger.Info("=== PrivRelay stopped ===")
}

func statsLoop(store *storage.Engine, hs *handshake.Module,
	cl *cleanup.Module, srv *transport.Server) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		total, disk, mem, users := store.Stats()
		online, conns := srv.Stats()
		hsTotal, hsInit, hsResp, hsDone := hs.Stats()
		cs := cl.Stats()

		logger.Info("STORAGE msgs=%d (mem=%d disk=%d) queued_users=%d | "+
			"TRANSPORT users=%d conns=%d load=%.2f | "+
			"HANDSHAKE total=%d (init=%d resp=%d done=%d) | "+
			"CLEANUP shredded=%d bytes=%d orphans=%d tombs_queued=%d tombs_pending=%d audits=%d",
			total, mem, disk, users,
			online, conns, srv.SampleLoad(),
			hsTotal, hsInit, hsResp, hsDone,
			cs.FilesShredded, cs.BytesErased, cs.OrphansCollected,
			cs.TombstonesQueued, cs.TombstonesPending, cs.AuditEntriesTotal)
	}
}
