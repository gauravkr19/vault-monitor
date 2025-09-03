package agent

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	gauravkr19devv1alpha1 "github.com/gauravkr19/vault-monitor/api/v1alpha1"
	"sigs.k8s.io/yaml"
)

func BuildDSN(info gauravkr19devv1alpha1.DBConnection, username, password string) (string, error) {
	switch strings.ToLower(info.Driver) {
	case "postgres", "postgresql":
		return buildPostgresDSN(info, username, password), nil
	case "mysql":
		return buildMySQLDSN(info, username, password), nil
	// case "oracle", "godror":
	// 	return buildOracleDSN(info, username, password), nil
	default:
		return "", fmt.Errorf("unsupported driver: %s", info.Driver)
	}
}

func buildPostgresDSN(info gauravkr19devv1alpha1.DBConnection, username, password string) string {
	// Default DB port when none provided
	defaultPort := 5432

	host := info.Host
	port := info.Port
	if port == 0 {
		port = defaultPort
	}
	// If info.Host already contains a port(due to nodeport), use that port and remove from host.
	// net.SplitHostPort expects IPv6 addresses to be bracketed like "[::1]:5432".
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if pi, err := strconv.Atoi(p); err == nil && pi != 0 {
			port = pi
		}
	} else {
		// If SplitHostPort failed, it might be because host is "ipv6" without brackets.
		// Try a naive check for "host:port" (IPv4 / normal case)
		if strings.Count(host, ":") == 1 && !strings.Contains(host, "[") {
			// safe simple split for typical IPv4:port
			parts := strings.Split(host, ":")
			h := parts[0]
			p := parts[1]
			if pi, err := strconv.Atoi(p); err == nil {
				host = h
				port = pi
			}
		}
	}

	sslmode := info.SSLMode
	if sslmode == "" {
		sslmode = "disable"
	}

	// Build URL: postgres://user:pass@host:port/dbname?sslmode=...
	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(username, password),
		Host:   fmt.Sprintf("%s:%d", host, port),
		Path:   info.DBName,
	}
	q := u.Query()

	q.Set("sslmode", sslmode)
	u.RawQuery = q.Encode()
	return u.String()
}

func normalizeHostPort(rawHost string, specifiedPort, defaultPort int) (string, int) {
	host := rawHost
	port := specifiedPort
	if port == 0 {
		port = defaultPort
	}

	if h, p, err := net.SplitHostPort(rawHost); err == nil {
		host = h
		if pi, err := strconv.Atoi(p); err == nil && pi != 0 {
			port = pi
		}
	} else {
		if strings.Count(rawHost, ":") == 1 && !strings.Contains(rawHost, "[") {
			parts := strings.Split(rawHost, ":")
			if pi, err := strconv.Atoi(parts[1]); err == nil {
				host = parts[0]
				port = pi
			}
		}
	}
	return host, port
}

func buildMySQLDSN(info gauravkr19devv1alpha1.DBConnection, username, password string) string {
	host, port := normalizeHostPort(info.Host, info.Port, 3306)
	// user:pass@tcp(host:port)/dbname
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/%s", username, password, host, port, info.DBName)
}

// func buildOracleDSN(info gauravkr19devv1alpha1.DBConnection, username, password string) string {
//     host, port := normalizeHostPort(info.Host, info.Port, 1521)
//     // format: user/password@host:port/service
//     return fmt.Sprintf("%s/%s@%s:%d/%s", username, password, host, port, info.DBName)
// }

// LoadConfig reads the YAML file at path into VaultMonitorSpec.
func LoadConfig(path string) (*gauravkr19devv1alpha1.VaultMonitorSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	var spec gauravkr19devv1alpha1.VaultMonitorSpec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("unmarshal config yaml: %w", err)
	}
	return &spec, nil
}

// WatchConfig watches the file (path) for changes and sends the parsed config
// to updateCh whenever it changes. It returns when ctx is cancelled.
func WatchConfig(ctx context.Context, path string, updateCh chan<- *gauravkr19devv1alpha1.VaultMonitorSpec) error {
	// Ensure path is absolute
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("abs path: %w", err)
	}

	dir := filepath.Dir(absPath)
	fileName := filepath.Base(absPath)

	// fsnotify watcher watching the directory (ConfigMap mounts replace files via tmp files/symlinks)
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("creating fs watcher: %w", err)
	}
	defer w.Close()

	if err := w.Add(dir); err != nil {
		return fmt.Errorf("watch add dir %s: %w", dir, err)
	}

	// initial load (with retries until file exists)
	var lastSpec *gauravkr19devv1alpha1.VaultMonitorSpec
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		spec, err := LoadConfig(absPath)
		if err == nil {
			lastSpec = spec
			// deliver initial spec (non-blocking send)
			select {
			case updateCh <- spec:
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			break
		}
		// if file not present or parse error, retry a few times with backoff
		log.Printf("config load failed (%v). retrying in 1s", err)
		time.Sleep(1 * time.Second)
	}

	// debounce timer: reset on events, fire after quiet window
	var debounceTimer *time.Timer
	debounceInterval := 700 * time.Millisecond

	triggerReload := func() {
		spec, err := LoadConfig(absPath)
		if err != nil {
			// transient parse/read errors: log and ignore
			log.Printf("failed to reload config: %v", err)
			return
		}
		if !reflect.DeepEqual(spec, lastSpec) {
			lastSpec = spec
			select {
			case updateCh <- spec:
				log.Printf("config updated and pushed")
			case <-ctx.Done():
				return
			}
		} else {
			log.Printf("config reloaded but no change detected")
		}
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-w.Events:
			if !ok {
				return fmt.Errorf("fsnotify events channel closed")
			}
			// We watch the directory; ignore events for other files
			if filepath.Base(ev.Name) != fileName {
				continue
			}
			// Consider Create, Write, Remove, Rename as relevant
			if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove|fsnotify.Rename) == 0 {
				continue
			}

			// Reset debounce timer
			if debounceTimer == nil {
				debounceTimer = time.NewTimer(debounceInterval)
			} else {
				if !debounceTimer.Stop() {
					select {
					case <-debounceTimer.C:
					default:
					}
				}
				debounceTimer.Reset(debounceInterval)
			}

		case <-func() <-chan time.Time {
			if debounceTimer != nil {
				return debounceTimer.C
			}
			// If nil, return a nil channel that blocks forever until set
			return make(chan time.Time)
		}():
			// Debounce interval passed without new events → reload config
			triggerReload()

		case err, ok := <-w.Errors:
			if !ok {
				return fmt.Errorf("fsnotify errors channel closed")
			}
			log.Printf("fsnotify error: %v", err)
		}
	}
}
