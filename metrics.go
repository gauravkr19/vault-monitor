package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// MetricsRegistry is a placeholder abstraction for Prometheus metrics registration and updates.
// You can later replace the internals with real prometheus.CounterVec / GaugeVec / HistogramVec types.
type MetricsRegistry struct {
	mu sync.Mutex

	SyncSuccess          *prometheus.GaugeVec
	LastRunTimestamp     *prometheus.GaugeVec
	LastSuccessTimestamp *prometheus.GaugeVec
	NextVaultRotation    *prometheus.GaugeVec
	FailuresTotal        *prometheus.CounterVec
	RunDuration          prometheus.Histogram
}

// NewMetricsRegistry creates metric objects in memory
func NewMetricsRegistry() *MetricsRegistry {
	syncLabels := []string{
		"item_name",
		"vault_mount",
		"vault_path",
		"target_namespace",
		"target_secret_name",
		"vds_name",
	}

	failureLabels := append([]string{}, syncLabels...)
	failureLabels = append(failureLabels, "reason")

	return &MetricsRegistry{
		SyncSuccess: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "vso_sync_check_success",
				Help: "Whether the latest Vault to Kubernetes Secret comparison succeeded. 1 means in sync, 0 means failed.",
			},
			syncLabels,
		),

		LastRunTimestamp: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "vso_sync_check_last_run_timestamp_seconds",
				Help: "Unix timestamp of the latest sync check run for this target.",
			},
			syncLabels,
		),

		LastSuccessTimestamp: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "vso_sync_check_last_success_timestamp_seconds",
				Help: "Unix timestamp of the latest successful sync check for this target.",
			},
			syncLabels,
		),

		NextVaultRotation: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "vso_sync_check_next_vault_rotation_timestamp_seconds",
				Help: "Unix timestamp when Vault reports the current credential TTL will expire or rotate.",
			},
			syncLabels,
		),

		FailuresTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "vso_sync_check_failures_total",
				Help: "Total number of failed sync checks by bounded failure reason.",
			},
			failureLabels,
		),

		RunDuration: prometheus.NewHistogram(
			prometheus.HistogramOpts{
				Name:    "vso_sync_check_run_duration_seconds",
				Help:    "Duration of one full sync check run in seconds.",
				Buckets: prometheus.DefBuckets,
			},
		),
	}
}

// RegisterPrometheusMetrics is the placeholder where real Prometheus collectors will be created
// and registered with the default or custom registry, make metrics visible to Prometheus
func RegisterPrometheusMetrics(metrics *MetricsRegistry) error {
	collectors := []prometheus.Collector{
		metrics.SyncSuccess,
		metrics.LastRunTimestamp,
		metrics.LastSuccessTimestamp,
		metrics.NextVaultRotation,
		metrics.FailuresTotal,
		metrics.RunDuration,
	}

	// handle duplicate metrics registration
	for _, collector := range collectors {
		if err := prometheus.Register(collector); err != nil {
			if alreadyRegistered, ok := err.(prometheus.AlreadyRegisteredError); ok {
				_ = alreadyRegistered
				continue
			}

			return fmt.Errorf("register prometheus metric: %w", err)
		}
	}

	return nil
}

// RecordComparisonResult assign/update metric values
func (m *MetricsRegistry) RecordComparisonResult(result CompareResult) {
	labels := prometheus.Labels{
		"item_name":          result.ItemName,
		"vault_mount":        result.VaultMount,
		"vault_path":         result.VaultPath,
		"target_namespace":   result.Namespace,
		"target_secret_name": result.SecretName,
		"vds_name":           result.VDSName,
	}

	now := float64(time.Now().Unix())

	m.LastRunTimestamp.With(labels).Set(now)

	if result.NextVaultRotationUnix > 0 {
		m.NextVaultRotation.With(labels).Set(float64(result.NextVaultRotationUnix))
	}

	if result.Success {
		m.SyncSuccess.With(labels).Set(1)
		m.LastSuccessTimestamp.With(labels).Set(now)
		return
	}

	m.SyncSuccess.With(labels).Set(0)

	m.FailuresTotal.With(prometheus.Labels{
		"item_name":          result.ItemName,
		"vault_mount":        result.VaultMount,
		"vault_path":         result.VaultPath,
		"target_namespace":   result.Namespace,
		"target_secret_name": result.SecretName,
		"vds_name":           result.VDSName,
		"reason":             string(result.Reason),
	}).Inc()
}

func StartMetricsServer(ctx context.Context, logger *log.Logger, addr string) error {
	mux := http.NewServeMux()

	mux.Handle("/metrics", promhttp.Handler())

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	server := &http.Server{
		Addr:    addr,
		Handler: mux,
	}

	errCh := make(chan error, 1)

	go func() {
		logger.Printf("starting prometheus metrics server addr=%s path=/metrics", addr)

		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}

		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		logger.Printf("shutting down prometheus metrics server")

		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown prometheus metrics server: %w", err)
		}

		return nil

	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("prometheus metrics server failed: %w", err)
		}

		return nil
	}
}
