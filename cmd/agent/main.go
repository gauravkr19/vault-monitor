package main

import (
	"time"

	_ "github.com/go-sql-driver/mysql"
	// _ "github.com/godror/godror"
	_ "github.com/jackc/pgx/v5/stdlib"

	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/gauravkr19/vault-monitor/agent"
	gauravkr19devv1alpha1 "github.com/gauravkr19/vault-monitor/api/v1alpha1"
	"github.com/gauravkr19/vault-monitor/monitor"
)

func main() {
	var (
		configPath = flag.String("config", "/etc/vault-monitor/config.yaml", "path to config file")
		// probeInterval = flag.Int("probe-interval", 300, "probe interval seconds (fallback)")
		maxWorkers = flag.Int("max-workers", 5, "max concurrent DB probes")
		// aggregatorURL = flag.String("aggregator", os.Getenv("AGGREGATOR_URL"), "aggregator URL")
	)
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// go func() { <-sigCh; cancel() }()
	go func() {
		<-sigCh
		log.Println("shutting down")
		cancel()
	}()

	// Channel receives parsed config updates
	configCh := make(chan *gauravkr19devv1alpha1.VaultMonitorSpec)

	// Start watching mounted config (returns when ctx cancelled)
	go func() {
		if err := agent.WatchConfig(ctx, *configPath, configCh); err != nil {
			log.Printf("[ERROR] config watch failed: %v", err)
		}
	}()

	// NewManager creates a Manager with sensible defaults.
	// baseBackoff and maxBackoff control backoff; summaryInterval controls periodic summary logging.
	mgr := monitor.NewManager(30*time.Second, 15*time.Minute, 15*time.Minute)

	monitor.StartMetricsServer(ctx, ":8092")
	// http.Handle("/vault_metrics", promhttp.Handler())
	// log.Println("starting metrics server on :8092")
	// go func() {
	// 	if err := http.ListenAndServe(":8092", nil); err != nil {
	// 		log.Fatalf("failed to start metrics server: %v", err)
	// 	}
	// }()

	// Start the probe loop consuming config updates
	agent.StartProbeLoop(ctx, mgr, configCh, *maxWorkers)

	// Wait until cancelled
	<-ctx.Done()
	log.Println("agent stopped")
}
