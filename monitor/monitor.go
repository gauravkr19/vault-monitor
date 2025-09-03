package monitor

import (
	"context"
	"fmt"
	"log"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	gauravkr19devv1alpha1 "github.com/gauravkr19/vault-monitor/api/v1alpha1"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// This implements the ConnState map, transition-logging, exponential backoff, periodic summary logging, and basic Prometheus metrics.
// ConnState holds per-connection tracking info.
type ConnState struct {
	Name        string
	Namespace   string
	LastOK      bool       // last known probe status
	LastErrKey  string     // normalized error string or code (short)
	FailCount   int        // consecutive failures
	FirstFailAt time.Time  // when continuous failure started
	LastSeenAt  time.Time  // last time we observed any result
	NextProbeAt time.Time  // used for per-conn backoff
	LastLogAt   time.Time  // last time we logged (for periodic summaries)
	inFlight    bool       // indicates a probe is currently running for this state
	mu          sync.Mutex // per-state lock for safe updates
}

// Manager controls probe state, logging, backoff and metrics.
type Manager struct {
	states          map[string]*ConnState
	mtx             sync.RWMutex
	baseBackoff     time.Duration
	maxBackoff      time.Duration
	summaryInterval time.Duration

	// Prometheus metrics
	dbUpGauge      *prometheus.GaugeVec
	dbFailCounter  *prometheus.CounterVec
	probeHistogram prometheus.Histogram
}

// NewManager creates a Manager with sensible defaults.
// baseBackoff and maxBackoff control backoff; summaryInterval controls periodic summary logging.
func NewManager(baseBackoff, maxBackoff, summaryInterval time.Duration) *Manager {
	m := &Manager{
		states:          make(map[string]*ConnState),
		baseBackoff:     baseBackoff,
		maxBackoff:      maxBackoff,
		summaryInterval: summaryInterval,
		dbUpGauge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "vault_agent_db_up",
			Help: "DB probe up (1) or down (0)",
		}, []string{"namespace", "conn"}),
		dbFailCounter: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_agent_db_failures_total",
			Help: "Total DB probe failures",
		}, []string{"namespace", "conn"}),
		probeHistogram: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "vault_agent_db_probe_duration_seconds",
			Help:    "DB probe duration seconds",
			Buckets: prometheus.DefBuckets,
		}),
	}

	// Explicitly register metrics
	prometheus.MustRegister(
		m.dbUpGauge,
		m.dbFailCounter,
		m.probeHistogram,
	)

	return m
}

func StartMetricsServer(ctx context.Context, addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())

	srv := &http.Server{
		Addr:    addr, // use ":8080" or "0.0.0.0:8080"
		Handler: mux,
	}

	// Start in goroutine so it doesn't block main flow
	go func() {
		log.Printf("starting metrics server on %s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("metrics server failed: %v", err)
		}
	}()

	// graceful shutdown on context cancel
	go func() {
		<-ctx.Done()
		ctxShut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		log.Println("shutting down metrics server")
		if err := srv.Shutdown(ctxShut); err != nil {
			log.Printf("metrics server Shutdown error: %v", err)
		}
	}()

	return srv
}

// key returns the unique map key for a DBConnection.
func keyFor(conn gauravkr19devv1alpha1.DBConnection, ns string) string {
	// Use namespace + name to disambiguate; if your DBConnection already has namespace add it there.
	return fmt.Sprintf("%s|%s", ns, conn.Name)
}

// normalizeErrKey converts an error into a short normalized key (low-cardinality).
func normalizeErrKey(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(strings.TrimSpace(err.Error()))
	// Keep first chunk before colon or newline to reduce noise
	if i := strings.IndexAny(s, ":\n"); i > 0 {
		s = s[:i]
	}
	// Shorten by removing long paths/IDs
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// backoff returns next probe delay based on consecutive failures.
func (m *Manager) backoff(failCount int) time.Duration {
	if failCount <= 0 {
		return 0
	}
	// exponential: base * 2^(failCount-1), capped at maxBackoff
	f := float64(m.baseBackoff) * math.Pow(2, float64(failCount-1))
	if f > float64(m.maxBackoff) {
		return m.maxBackoff
	}
	return time.Duration(f)
}

// getState fetches or creates ConnState
func (m *Manager) getState(k, name, namespace string) *ConnState {
	m.mtx.RLock()
	s, ok := m.states[k]
	m.mtx.RUnlock()
	if ok {
		return s
	}
	// create
	m.mtx.Lock()
	defer m.mtx.Unlock()
	// double-check
	if s, ok = m.states[k]; ok {
		return s
	}
	s = &ConnState{
		Name:      name,
		Namespace: namespace,
		LastOK:    true, // assume healthy until proven otherwise
	}
	m.states[k] = s
	return s
}

// HandleProbe is the single-entry function to call from your probe goroutine.
// It encapsulates skip-by-backoff, calling probeSingleDB, transition logging, metrics, and incident posting.
// - ctx: context for the probe call
// - conn: your DBConnection
// - namespace: namespace where the Secret lives (pass vm.Namespace or conn.Namespace)
// - probeFunc: function to actually perform probe; signature must match probeSingleDB(ctx, conn) (bool, error)
func (m *Manager) HandleProbe(ctx context.Context, conn gauravkr19devv1alpha1.DBConnection, namespace string,
	probeFunc func(context.Context, gauravkr19devv1alpha1.DBConnection) (bool, error),
	fetchEvents func(gauravkr19devv1alpha1.DBConnection) ([]string, error),
	fetchLogs func(gauravkr19devv1alpha1.DBConnection) ([]string, error),
	postIncident func(gauravkr19devv1alpha1.DBConnection, error, []string, []string) error) {

	k := keyFor(conn, namespace)
	s := m.getState(k, conn.Name, namespace)

	// === Reserve a probe slot atomically ===
	s.mu.Lock()
	now := time.Now()

	if now.Before(s.NextProbeAt) {
		// still in backoff; refresh LastSeen and skip
		s.LastSeenAt = now
		s.mu.Unlock()
		return
	}

	if s.inFlight {
		// another probe is already running for this DB/state -> skip
		s.LastSeenAt = now
		s.mu.Unlock()
		return
	}

	// Reserve the in-flight slot, then unlock to run the probe without holding lock
	s.inFlight = true
	s.mu.Unlock()

	// Ensure inFlight is cleared no matter what (panic or normal return).
	// This deferred cleanup runs when this function returns (including on panic),
	// thus preventing a permanently stuck inFlight flag.
	defer func() {
		s.mu.Lock()
		s.inFlight = false
		s.mu.Unlock()
	}()

	// run probe and capture duration for metrics
	t0 := time.Now()
	ok, err := probeFunc(ctx, conn)
	duration := time.Since(t0).Seconds()
	m.probeHistogram.Observe(duration)

	errKey := normalizeErrKey(err)

	// lock to mutate state
	s.mu.Lock()
	defer s.mu.Unlock()

	// Update LastSeen always
	s.LastSeenAt = now

	// Transition logic
	if ok {
		// success case
		if !s.LastOK {
			// recovered from failure -> log once and resolve incident
			log.Printf("[RECOVERY] [%s/%s] recovered (prevErr=%s) after %s", namespace, conn.Name, s.LastErrKey, now.Sub(s.FirstFailAt))
			// optional: resolve incident here if you maintain incident IDs
		}
		s.LastOK = true
		s.LastErrKey = ""
		s.FailCount = 0
		s.FirstFailAt = time.Time{}
		s.NextProbeAt = now.Add(m.backoff(s.FailCount))
		// metrics
		m.dbUpGauge.WithLabelValues(namespace, conn.Name).Set(1)
	} else {
		// failure case
		if s.LastOK || s.LastErrKey != errKey {
			// STATE TRANSITION: either first failure or a different error -> log & create incident
			log.Printf("[FAIL] [%s/%s] first failure or new error: %s", namespace, conn.Name, errKey)

			// call investigation fetches & incident creation asynchronously (avoid blocking)
			go func(c gauravkr19devv1alpha1.DBConnection, ns string, e error) {
				// consider adding ctx/timeouts here
				events, evErr := fetchEvents(c)
				if evErr != nil {
					log.Printf("[agent] fetchK8sEvents error: %v", evErr)
				}
				logs, logErr := fetchLogs(c)
				if logErr != nil {
					log.Printf("[agent] fetchOpenSearchLogs error: %v", logErr)
				}
				if postIncident != nil {
					if perr := postIncident(c, e, events, logs); perr != nil {
						log.Printf("[agent] postIncident error: %v", perr)
					}
				}
			}(conn, namespace, err)

			// initialize failure meta
			s.FirstFailAt = now
			s.FailCount = 1
			s.LastLogAt = now
		} else {
			// continuous failure with same error
			s.FailCount += 1
			// periodic summary logging (every summaryInterval)
			if now.Sub(s.LastLogAt) >= m.summaryInterval {
				log.Printf("[SUMMARY] [%s/%s] still failing: %s (failCount=%d, since=%s)",
					namespace, conn.Name, errKey, s.FailCount, s.FirstFailAt.Format(time.RFC3339))
				s.LastLogAt = now
			}
		}
		s.LastOK = false
		s.LastErrKey = errKey
		// compute backoff and next probe time
		delay := m.backoff(s.FailCount)
		if delay < m.baseBackoff {
			delay = m.baseBackoff
		}
		s.NextProbeAt = now.Add(delay)

		// metrics
		m.dbUpGauge.WithLabelValues(namespace, conn.Name).Set(0)
		m.dbFailCounter.WithLabelValues(namespace, conn.Name).Inc()
	}

	// on function exit the defer above will clear s.inFlight
}

// func (m *Manager) HandleProbe(ctx context.Context, conn gauravkr19devv1alpha1.DBConnection, namespace string,
// 	probeFunc func(context.Context, gauravkr19devv1alpha1.DBConnection) (bool, error),
// 	fetchEvents func(gauravkr19devv1alpha1.DBConnection) ([]string, error),
// 	fetchLogs func(gauravkr19devv1alpha1.DBConnection) ([]string, error),
// 	postIncident func(gauravkr19devv1alpha1.DBConnection, error, []string, []string) error) {

// 	k := keyFor(conn, namespace)
// 	s := m.getState(k, conn.Name, namespace)

// 	// per-state locking
// 	s.mu.Lock()
// 	now := time.Now()
// 	if now.Before(s.NextProbeAt) {
// 		// skip probe due to backoff, but refresh last seen so readiness won't age out
// 		s.LastSeenAt = now
// 		s.mu.Unlock()
// 		return
// 	}
// 	// unlock while performing probe to avoid blocking other operations
// 	s.mu.Unlock()

// 	// run probe and capture duration for metrics
// 	t0 := time.Now()
// 	ok, err := probeFunc(ctx, conn)
// 	duration := time.Since(t0).Seconds()
// 	m.probeHistogram.Observe(duration)

// 	errKey := normalizeErrKey(err)

// 	// lock to mutate state
// 	s.mu.Lock()
// 	defer s.mu.Unlock()

// 	// Update LastSeen always
// 	s.LastSeenAt = now

// 	// Transition logic
// 	if ok {
// 		// success case
// 		if !s.LastOK {
// 			// recovered from failure -> log once and resolve incident
// 			log.Printf("[RECOVERY] [%s/%s] recovered (prevErr=%s) after %s", namespace, conn.Name, s.LastErrKey, now.Sub(s.FirstFailAt))
// 			// optional: mark incident resolved in DB; use postIncident or a dedicated function
// 			// If you kept an incident ID, update it here. For now just call postIncident with nil err to indicate recovery (or implement dedicated API).
// 			// We will not call postIncident on success to avoid duplication.
// 		}
// 		s.LastOK = true
// 		s.LastErrKey = ""
// 		s.FailCount = 0
// 		s.FirstFailAt = time.Time{}
// 		s.NextProbeAt = now.Add(m.backoff(s.FailCount))
// 		// metrics
// 		m.dbUpGauge.WithLabelValues(namespace, conn.Name).Set(1)
// 	} else {
// 		// failure case
// 		if s.LastOK || s.LastErrKey != errKey {
// 			// STATE TRANSITION: either first failure or a different error -> log & create incident
// 			log.Printf("[FAIL] [%s/%s] first failure or new error: %s", namespace, conn.Name, errKey)

// 			// call investigation fetches & incident creation asynchronously (avoid blocking)
// 			go func(c gauravkr19devv1alpha1.DBConnection, ns string, e error) {
// 				events, evErr := fetchEvents(c)
// 				if evErr != nil {
// 					log.Printf("[agent] fetchK8sEvents error: %v", evErr)
// 				}
// 				logs, logErr := fetchLogs(c)
// 				if logErr != nil {
// 					log.Printf("[agent] fetchOpenSearchLogs error: %v", logErr)
// 				}
// 				if postIncident != nil {
// 					if perr := postIncident(c, e, events, logs); perr != nil {
// 						log.Printf("[agent] postIncident error: %v", perr)
// 					}
// 				}
// 			}(conn, namespace, err)

// 			// initialize failure meta
// 			s.FirstFailAt = now
// 			s.FailCount = 1
// 			s.LastLogAt = now
// 		} else {
// 			// continuous failure with same error
// 			s.FailCount += 1
// 			// periodic summary logging (every summaryInterval)
// 			if now.Sub(s.LastLogAt) >= m.summaryInterval {
// 				log.Printf("[SUMMARY] [%s/%s] still failing: %s (failCount=%d, since=%s)",
// 					namespace, conn.Name, errKey, s.FailCount, s.FirstFailAt.Format(time.RFC3339))
// 				s.LastLogAt = now
// 			}
// 		}
// 		s.LastOK = false
// 		s.LastErrKey = errKey
// 		// compute backoff and next probe time
// 		delay := m.backoff(s.FailCount)
// 		if delay < m.baseBackoff {
// 			delay = m.baseBackoff
// 		}
// 		s.NextProbeAt = now.Add(delay)

// 		// metrics
// 		m.dbUpGauge.WithLabelValues(namespace, conn.Name).Set(0)
// 		m.dbFailCounter.WithLabelValues(namespace, conn.Name).Inc()
// 	}
// 	// leave s locked until defer unlock
// }
