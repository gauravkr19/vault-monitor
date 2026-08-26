package agent

import (
	"context"
	"database/sql"
	"errors"

	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	gauravkr19devv1alpha1 "github.com/gauravkr19/vault-monitor/api/v1alpha1"
	"github.com/gauravkr19/vault-monitor/monitor"
	"github.com/jackc/pgconn"
)

// StartProbeLoop runs the periodic probe cycle. It listens for new configs on configCh
// and probes all DBs every configured interval. Probe failures are logged and reported,
// but they do not cause the agent process to exit.
//
// Behavior notes:
//   - This function blocks (does not spawn a detached goroutine). Caller should start it in a goroutine
//     only if desired; your main currently calls it and then blocks on ctx.Done(), so both are fine.
//   - Uses a timer that is safely reset when interval changes.
//   - Probe goroutines are protected by recover() to avoid process-wide panics.
func StartProbeLoop(ctx context.Context, mgr *monitor.Manager, configCh <-chan *gauravkr19devv1alpha1.VaultMonitorSpec, maxWorkers int) {
	if maxWorkers <= 0 {
		maxWorkers = 1
	}
	var (
		mu          sync.RWMutex
		currentSpec *gauravkr19devv1alpha1.VaultMonitorSpec
	)

	// helpers for safe access to spec, read lock
	getSpec := func() *gauravkr19devv1alpha1.VaultMonitorSpec {
		mu.RLock()
		defer mu.RUnlock()
		return currentSpec
	}
	setSpec := func(s *gauravkr19devv1alpha1.VaultMonitorSpec) {
		mu.Lock()
		currentSpec = s
		mu.Unlock()
	}

	// initial interval fallback (small so tests iterate quickly; in production the CR should set)
	currentInterval := 10 * time.Second

	timer := time.NewTimer(currentInterval) // NewTimer creates a new Timer that will send the current time on its channel after at least duration d.
	// stop timer immediately if it hasn't fired to avoid leak
	defer timer.Stop()
	// if !timer.Stop() {
	// 	<-timer.C
	// }

	// helper to safely reset the timer
	resetTimer := func(d time.Duration) {
		if d <= 0 {
			d = 10 * time.Second
		}
		// drain channel if needed before Reset
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
	}

	// Immediately try to read initial config if provided (non-blocking)
	// The main select below will handle subsequent updates.

	for {
		select {
		case <-ctx.Done():
			log.Println("[agent] StartProbeLoop: context cancelled; exiting probe loop")
			// make sure timer goroutine cleaned
			// timer.Stop()
			return

		case spec, ok := <-configCh:
			if !ok {
				log.Println("[agent] StartProbeLoop: config channel closed; continuing with last config")
				// do not exit; continue using currentSpec if present
				configCh = nil
				continue
			}
			if spec == nil {
				log.Println("[agent] nil config received; ignoring")
				continue
			}
			// log.Printf("[agent] config updated: probeIntervalSeconds=%d #dbs=%d", spec.ProbeIntervalSeconds, len(spec.DBConnections))
			setSpec(spec)

			// update probe interval immediately if CR provides one
			if spec.ProbeIntervalSeconds > 0 {
				newInterval := time.Duration(spec.ProbeIntervalSeconds) * time.Second
				if newInterval != currentInterval {
					currentInterval = newInterval
					// resetTimer(currentInterval)
					log.Printf("[agent] probe interval set to %s", currentInterval)
				}
			}
			// Always schedule/re-schedule after a config update.
			resetTimer(currentInterval)

		case <-timer.C: // the timer duration expires and the timer sends a value into timer.C
			spec := getSpec()
			if spec == nil {
				log.Println("[agent] no config yet; skipping probe tick and resetting timer")
				resetTimer(currentInterval)
				continue
			}

			dbConns := spec.DBConnections
			if len(dbConns) == 0 {
				log.Println("[agent] no DB connections configured; skipping probe tick")
				resetTimer(currentInterval)
				continue
			}

			// bounded concurrency
			sem := make(chan struct{}, maxWorkers)
			var wg sync.WaitGroup

			for _, dbc := range dbConns {
				wg.Add(1)
				sem <- struct{}{} // acquire slot

				// copy for closure
				conn := dbc

				// goroutine for probe
				go func() {
					defer wg.Done()
					defer func() { <-sem }() // release slot

					defer func() {
						// recover any panic in probe so we don't crash the entire agent,
						// The recover built-in function allows a program to manage behavior of a panicking goroutine
						if r := recover(); r != nil {
							log.Printf("[agent][panic-recover] probe for %s recovered: %v", conn.Name, r)
						}
					}()

					// log.Printf("[agent] probing db '%s' host=%s db=%s driver=%s", conn.Name, conn.Host, conn.DBName, conn.Driver)
					// new: use manager to handle probe, transitions, metrics, incident posting
					mgr.HandleProbe(ctx, conn, spec.Namespace, probeSingleDB, fetchK8sEvents, fetchOpenSearchLogs, postIncident)

					// log.Printf("[agent] PROBE SUCCESS for %s", conn.Name)
				}()
			}
			// wait for all probes to finish, Config updates remain pending until this wait completes.
			wg.Wait()

			// reset the timer for next tick using possibly-updated interval
			resetTimer(currentInterval)
		}
	}
}

// sanitizeEnvToken turns an arbitrary DB name into a safe token for env var names.
func sanitizeEnvToken(s string) string {
	out := strings.ToUpper(s)
	var b strings.Builder
	for _, r := range out {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "DB"
	}
	return res
}

// getCredentials attempts to resolve username/password for a DBConnection.
// 1) Environment variables set by controller: DB_<TOKEN>_USERNAME / DB_<TOKEN>_PASSWORD
func getCredentials(conn gauravkr19devv1alpha1.DBConnection) (string, string, error) {
	token := sanitizeEnvToken(conn.Name)
	userEnv := "DB_" + token + "_USERNAME"
	passEnv := "DB_" + token + "_PASSWORD"

	username := strings.TrimSpace(os.Getenv(userEnv))
	password := strings.TrimSpace(os.Getenv(passEnv))

	if username != "" && password != "" {
		return username, password, nil
	}

	return "", "", fmt.Errorf("credentials not found: env(%s,%s) or secret %q", userEnv, passEnv, conn.SecretName)
}

// probeSingleDB attempts a single DB connection and returns (ok, error).
// It never kills the agent process on DB errors; it returns false so caller can record/report.
// Notes:
// - sql.Open does not authenticate; the authentication happens at PingContext.
// - we try to extract pg-specific error details (SQLSTATE) when available.
func probeSingleDB(ctx context.Context, conn gauravkr19devv1alpha1.DBConnection) (bool, error) {
	// 1) obtain credentials from env (controller injected)
	username, password, err := getCredentials(conn)
	if err != nil {
		log.Printf("[ERROR] [%s] getCredentials: %v", conn.Name, err)
		// monitored failure (do not exit process)
		return false, nil
	}
	if username == "" || password == "" {
		log.Printf("[ERROR] [%s] empty username or password", conn.Name)
		return false, nil
	}

	// 2) build DSN (do NOT log password)
	dsn, err := BuildDSN(conn, username, password)
	if err != nil {
		log.Printf("[ERROR] [%s] build DSN: %v", conn.Name, err)
		return false, nil
	}

	// 3) map to the sql driver name
	driverName := sqlDriverName(conn.Driver)

	// 4) open DB (this does not perform auth)
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		log.Printf("[ERROR] [%s] sql.Open error: %v", conn.Name, err)
		return false, nil
	}
	defer db.Close()

	// 5) Ping with timeout to trigger authentication/validate connectivity
	probeTimeout := 5 * time.Second
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	if err := db.PingContext(pctx); err != nil {
		// Try to extract Postgres-specific details (pgconn.PgError) if possible
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			log.Printf("[ERROR] [%s] ping failed: SQLSTATE=%s, Message=%s, Detail=%s",
				conn.Name, pgErr.Code, pgErr.Message, pgErr.Detail)
		} else {
			// Generic error message
			log.Printf("[ERROR] [%s] ping failed: %v", conn.Name, err)
		}
		// return failure (no process exit)
		return false, nil
	}

	// Success
	log.Printf("[INFO] [%s] DB login and ping successful (user=%s, host=%s, db=%s)",
		conn.Name, username, conn.Host, conn.DBName)
	return true, nil
}

// sqlDriverName maps your logical driver in CR to the database/sql registered driver name.
// Agent binary blank-imports the drivers that register these names.
func sqlDriverName(driver string) string {
	switch strings.ToLower(driver) {
	case "postgres", "postgresql":
		return "pgx" // matches _ "github.com/jackc/pgx/v5/stdlib"
	case "mysql":
		return "mysql" // matches _ "github.com/go-sql-driver/mysql"
	// case "oracle", "godror":
	// 	return "godror" // matches _ "github.com/godror/godror"
	default:
		return driver
	}
}

// --- placeholders for later OpenSearch and K8s events fetching --- //

// fetchK8sEvents is a placeholder that should be implemented with client-go to list events in the namespace.
// For now it returns a small sample. You will later replace this with real filtering logic.
func fetchK8sEvents(conn gauravkr19devv1alpha1.DBConnection) ([]string, error) {
	// TODO: implement client-go event listing, filter by Type != Normal and by focus keywords
	sample := []string{
		fmt.Sprintf("Warning: Pod %s restarted due to failed mount", conn.Name),
		fmt.Sprintf("Warning: Secret %s rotation detected", conn.SecretName),
	}
	return sample, nil
}

// fetchOpenSearchLogs is a placeholder for OpenSearch query implementation.
// Replace with a call to your OpenSearch client (opensearch-go or olivere/elastic) to fetch relevant logs.
func fetchOpenSearchLogs(conn gauravkr19devv1alpha1.DBConnection) ([]string, error) {
	// TODO: Implement real OpenSearch DSL queries using conn.Host/DBName and your query patterns
	sample := []string{
		fmt.Sprintf("[%s] ERROR: password authentication failed for user", conn.Name),
		fmt.Sprintf("[%s] DEBUG: secret accessor %s not found", conn.Name, conn.SecretName),
	}
	return sample, nil
}

// postIncident is a placeholder to send the incident to the aggregator or write to DB.
// It currently just logs; later replace with real HTTP POST (mTLS) or DB insert.
func postIncident(conn gauravkr19devv1alpha1.DBConnection, probeErr error, events []string, logs []string) error {
	// Build simple incident payload (JSON/struct) and POST to aggregatorURL with mTLS
	log.Printf("[incident] namespace agent reports failure for %s: %v", conn.Name, probeErr)
	log.Printf("[incident] events: %v", sampleN(events, 5))
	log.Printf("[incident] logs: %v", sampleN(logs, 5))
	return nil
}

// sampleN returns up to n elements from the slice for concise logs
func sampleN(arr []string, n int) []string {
	if len(arr) <= n {
		return arr
	}
	return arr[:n]
}
