package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	vault "github.com/hashicorp/vault/api"
	"gopkg.in/yaml.v3"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	defaultVaultTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	// defaultVaultTokenFile = "/home/cloud_user/projects/vso-sync-check/token.txt"
	defaultSecretKey      = "password"
	defaultCompareTimeout = 30 * time.Second
)

// Config is the root application configuration loaded from YAML.
type Config struct {
	Items []CompareItem `yaml:"items"`
}

// CompareItem represents one Vault secret to compare against one or more k8s secrets.
type CompareItem struct {
	Name    string      `yaml:"name,omitempty"`
	Vault   VaultSecret `yaml:"vault"`
	Targets []K8sTarget `yaml:"targets"`
}

// VaultSecret describes how to read the password from Vault.
type VaultSecret struct {
	Mount string `yaml:"mount"`
	Path  string `yaml:"path"`
	// RotationTTL string `yaml:"rotation_ttl,omitempty"`
}

// K8sTarget describes a Kubernetes secret to compare against the Vault value.
type K8sTarget struct {
	Namespace   string `yaml:"namespace"`
	SecretName  string `yaml:"secret_name"`
	VDSName     string `yaml:"vds_name"`
	StripPrefix string `yaml:"strip_prefix,omitempty"` // like CLR: for MFT
}

// VaultClient wraps the Vault API client and its login settings.
type VaultClient struct {
	Client     *vault.Client
	Role       string
	AuthMethod string
	AuthPath   string
	TokenFile  string
	AuthMutex  sync.RWMutex

	// Fields for Pattern A background watcher
	watcher     *vault.LifetimeWatcher
	watcherStop context.CancelFunc		
}

// CompareResult captures the result for a single Vault-to-secret comparison.
type CompareResult struct {
	ItemName   string
	VaultMount string
	VaultPath  string

	Namespace  string
	SecretName string
	VDSName    string

	Success               bool
	Reason                FailureReason
	NextVaultRotationUnix int64
}
type FailureReason string

type VaultPasswordReadResult struct {
	Password              string
	TTL                   time.Duration
	NextVaultRotationUnix int64
}

const (
	ReasonNone             FailureReason = ""
	ReasonVaultReadError   FailureReason = "vault_read_error"
	ReasonK8sReadError     FailureReason = "k8s_read_error"
	ReasonK8sSecretMissing FailureReason = "k8s_secret_missing"
	ReasonK8sKeyMissing    FailureReason = "k8s_key_missing"
	ReasonValueMismatch    FailureReason = "value_mismatch"
	ReasonDecodeError      FailureReason = "decode_error"
	ReasonConfigError      FailureReason = "config_error"
)

type ComparisonSummary struct {
	Total    int
	InSync   int
	Failed   int
	ByReason map[FailureReason]int
}

// main is the application entry point.
func main() {
	var configPath string
	flag.StringVar(&configPath, "config", "config.yaml", "Path to YAML config file")
	flag.Parse()

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)

	cfg, err := LoadConfig(configPath)
	if err != nil {
		logger.Fatalf("failed to load config: %v", err)
	}

	if err := ValidateConfig(cfg); err != nil {
		logger.Fatalf("invalid config: %v", err)
	}

	vaultClient, err := NewVaultClientFromEnv()
	if err != nil {
		logger.Fatalf("failed to initialize vault client: %v", err)
	}

	// Root context should live until SIGINT/SIGTERM.
	// Do not use context.WithTimeout here, otherwise the whole service exits when that timeout expires.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Use a short-lived timeout only for Vault login.
	loginCtx, loginCancel := context.WithTimeout(ctx, defaultCompareTimeout)
	defer loginCancel()

	if err := vaultClient.Login(loginCtx); err != nil {
		logger.Fatalf("failed to authenticate to vault: %v", err)
	}

	k8sClient, err := NewKubernetesClient()
	if err != nil {
		logger.Fatalf("failed to initialize kubernetes client: %v", err)
	}

	metrics := NewMetricsRegistry()
	if err := RegisterPrometheusMetrics(metrics); err != nil {
		logger.Fatalf("failed to register prometheus metrics: %v", err)
	}

	metricsAddr := strings.TrimSpace(os.Getenv("METRICS_ADDR"))
	if metricsAddr == "" {
		metricsAddr = ":8080"
	}

	go func() {
		if err := StartMetricsServer(ctx, logger, metricsAddr); err != nil {
			logger.Printf("metrics server error: %v", err)
		}
	}()

	probeIntervalStr := os.Getenv("PROBE_INTERVAL")
	ctxTimeoutStr := os.Getenv("CTX_TIMEOUT")

	probeInterval, err := time.ParseDuration(probeIntervalStr)
	if err != nil {
		fmt.Printf("Setting default PROBE_INTERVAL: %v. Falling back to 15m\n", err)
		probeInterval = 15 * time.Minute
	}
	ctxTimeout, err := time.ParseDuration(ctxTimeoutStr)
	if err != nil {
		fmt.Printf("Setting default CTX_TIMEOUT: %v. Falling back to 5m\n", err)
		ctxTimeout = 5 * time.Minute
	}
	if err := RunComparisonLoop(ctx, logger, cfg, vaultClient, k8sClient, metrics, probeInterval, ctxTimeout); err != nil && !errors.Is(err, context.Canceled) {
		logger.Fatalf("comparison loop failed: %v", err)
	}
	logger.Printf("shutdown complete")
}

// LoadConfig reads the YAML configuration file and unmarshals it into Config.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config yaml: %w", err)
	}

	return &cfg, nil
}

// ValidateConfig checks whether the configuration is complete and sane enough to run.
func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	if len(cfg.Items) == 0 {
		return errors.New("config.items is empty")
	}

	for i, item := range cfg.Items {
		if strings.TrimSpace(item.Vault.Mount) == "" {
			return fmt.Errorf("items[%d].vault.mount is required", i)
		}
		if strings.TrimSpace(item.Vault.Path) == "" {
			return fmt.Errorf("items[%d].vault.path is required", i)
		}
		if len(item.Targets) == 0 {
			return fmt.Errorf("items[%d].targets must contain at least one target", i)
		}
		for j, target := range item.Targets {
			if strings.TrimSpace(target.Namespace) == "" {
				return fmt.Errorf("items[%d].targets[%d].namespace is required", i, j)
			}
			if strings.TrimSpace(target.SecretName) == "" {
				return fmt.Errorf("items[%d].targets[%d].secret_name is required", i, j)
			}
		}
	}

	return nil
}

// NewVaultClientFromEnv builds a Vault client using runtime settings from environment variables.
func NewVaultClientFromEnv() (*VaultClient, error) {
	addr := strings.TrimSpace(os.Getenv("VAULT_ADDR"))
	role := strings.TrimSpace(os.Getenv("VAULT_ROLE"))
	authMethod := strings.TrimSpace(os.Getenv("VAULT_AUTH_METHOD"))
	authPath := strings.TrimSpace(os.Getenv("VAULT_AUTH_PATH"))
	tokenFile := strings.TrimSpace(os.Getenv("VAULT_TOKEN_FILE"))
	caCert := strings.TrimSpace(os.Getenv("VAULT_CACERT"))
	skipVerify := strings.EqualFold(strings.TrimSpace(os.Getenv("VAULT_SKIP_VERIFY")), "true")

	if addr == "" {
		return nil, errors.New("VAULT_ADDR is required")
	}
	if role == "" {
		return nil, errors.New("VAULT_ROLE is required")
	}
	if authMethod == "" {
		return nil, errors.New("VAULT_AUTH_METHOD is required")
	}
	if authPath == "" {
		authPath = authMethod
	}
	if tokenFile == "" {
		tokenFile = defaultVaultTokenFile
	}

	cfg := vault.DefaultConfig()
	cfg.Address = addr

	// Configure the Vault HTTP client TLS behavior.
	// Secure verification remains enabled unless VAULT_SKIP_VERIFY=true is explicitly set.
	if err := cfg.ConfigureTLS(&vault.TLSConfig{
		CACert:   caCert,
		Insecure: skipVerify,
	}); err != nil {
		return nil, fmt.Errorf("configure vault tls: %w", err)
	}

	client, err := vault.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create vault client: %w", err)
	}

	return &VaultClient{
		Client:     client,
		Role:       role,
		AuthMethod: authMethod,
		AuthPath:   authPath,
		TokenFile:  tokenFile,
	}, nil
}

// Login authenticates to Vault using the service account token mounted inside the pod.
func (vc *VaultClient) Login(ctx context.Context) error {
	vc.AuthMutex.Lock()
	defer vc.AuthMutex.Unlock()

	// 1. Read fresh SA JWT token from disk (Pattern B base requirement)
	jwtBytes, err := os.ReadFile(vc.TokenFile)
	if err != nil {
		return fmt.Errorf("read service account token from %q: %w", vc.TokenFile, err)
	}

	jwt := strings.TrimSpace(string(jwtBytes))
	if jwt == "" {
		return fmt.Errorf("service account token file %q is empty", vc.TokenFile)
	}

	loginPath := fmt.Sprintf("auth/%s/login", vc.AuthPath)
	secret, err := vc.Client.Logical().WriteWithContext(ctx, loginPath, map[string]interface{}{
		"role": vc.Role,
		"jwt":  jwt,
	})
	if err != nil {
		return fmt.Errorf("vault login at %q failed: %w", loginPath, err)
	}
	if secret == nil || secret.Auth == nil || strings.TrimSpace(secret.Auth.ClientToken) == "" {
		return fmt.Errorf("vault login at %q returned no client token", loginPath)
	}

	// 2. Set newly acquired token on Vault client
	vc.Client.SetToken(secret.Auth.ClientToken)

	// 3. Stop active watcher routine if performing a re-login
	if vc.watcherStop != nil {
		vc.watcherStop()
		vc.watcherStop = nil
	}

	// 4. Initialize LifetimeWatcher for the newly generated token (Pattern A)
	watcher, err := vc.Client.NewLifetimeWatcher(&vault.LifetimeWatcherInput{
		Secret: secret,
	})
	if err != nil {
		return fmt.Errorf("failed to create lifetime watcher: %w", err)
	}

	watcherCtx, watcherCancel := context.WithCancel(context.Background())
	vc.watcherStop = watcherCancel
	vc.watcher = watcher

	// 5. Start watcher goroutine
	go watcher.Start()
	go vc.monitorWatcher(watcherCtx, watcher)

	return nil
}

// monitorWatcher handles successful renewal signals and failure channels.
func (vc *VaultClient) monitorWatcher(ctx context.Context, watcher *vault.LifetimeWatcher) {
	for {
		// the select block pauses execution until one of three specific events occurs
		select {
		case <-ctx.Done():
			watcher.Stop()
			return
		case err := <-watcher.DoneCh():
			if err != nil {
				// Renewal failed (e.g., Vault unreachable over 24h, or token expired)
				log.Printf("[WARN] Vault token renewal stopped: %v. Fallback re-login will trigger on next API call.", err)
			}
			return
		case renewal := <-watcher.RenewCh():
			log.Printf("[INFO] Vault token successfully renewed. New Lease Duration: %ds", renewal.Secret.Auth.LeaseDuration)
		}
	}
}

// DoWithFallback executes Vault API operations with automatic re-login on 403/401 errors.
func (vc *VaultClient) DoWithFallback(ctx context.Context, fn func(c *vault.Client) error) error {
	vc.AuthMutex.RLock()
	err := fn(vc.Client)
	vc.AuthMutex.RUnlock() // Release read lock immediately after call completes

	if err == nil {
		return nil
	}

	// Check if the error indicates an expired or invalid token
	if strings.Contains(err.Error(), "permission denied") ||
	   strings.Contains(err.Error(), "invalid token") ||
	   strings.Contains(err.Error(), "403") {

		log.Printf("[WARN] Vault request failed due to expired token. Triggering Pattern B re-authentication from disk...")

		// Safe to call Login now because RLock was released above
		if loginErr := vc.Login(ctx); loginErr != nil {
			return fmt.Errorf("re-authentication failed after token expiry: %w (original error: %v)", loginErr, err)
		}

		// Retry original function under read lock after successful re-login
		vc.AuthMutex.RLock()
		defer vc.AuthMutex.RUnlock()
		return fn(vc.Client)
	}

	return err
}

// ReadPassword reads the password field from the given Vault secret path.
func (vc *VaultClient) ReadPasswordWithTTL(ctx context.Context, mount, path string) (VaultPasswordReadResult, error) {

	secret, err := vc.Client.Logical().ReadWithContext(ctx, mount+"/"+path)
	if err != nil {
		return VaultPasswordReadResult{}, fmt.Errorf("read vault secret mount=%q path=%q: %w", mount, path, err)
	}

	if secret == nil || secret.Data == nil {
		return VaultPasswordReadResult{}, fmt.Errorf("vault secret mount=%q path=%q returned empty response", mount, path)
	}

	passwordRaw, ok := secret.Data[defaultSecretKey]
	if !ok {
		return VaultPasswordReadResult{}, fmt.Errorf("vault secret mount=%q path=%q missing key %q", mount, path, defaultSecretKey)
	}

	password, ok := passwordRaw.(string)
	if !ok {
		return VaultPasswordReadResult{}, fmt.Errorf("vault secret mount=%q path=%q key %q is not a string", mount, path, defaultSecretKey)
	}

	ttl, err := vaultTTLFromSecret(secret)
	if err != nil {
		return VaultPasswordReadResult{}, fmt.Errorf("read vault ttl mount=%q path=%q: %w", mount, path, err)
	}

	result := VaultPasswordReadResult{
		Password: password,
		TTL:      ttl,
	}

	if ttl > 0 {
		result.NextVaultRotationUnix = time.Now().Add(ttl).Unix()
	}

	return result, nil
}

// TTL duration extraction from vault response
func vaultTTLFromSecret(secret *vault.Secret) (time.Duration, error) {
	if secret == nil {
		return 0, nil
	}

	// First check top-level lease duration.
	// Vault API client stores this as seconds.
	if secret.LeaseDuration > 0 {
		return time.Duration(secret.LeaseDuration) * time.Second, nil
	}

	if secret.Data == nil {
		return 0, nil
	}

	ttlRaw, ok := secret.Data["ttl"]
	if !ok || ttlRaw == nil {
		return 0, nil
	}

	switch ttl := ttlRaw.(type) {
	case int:
		return time.Duration(ttl) * time.Second, nil

	case int32:
		return time.Duration(ttl) * time.Second, nil

	case int64:
		return time.Duration(ttl) * time.Second, nil

	case float64:
		return time.Duration(ttl) * time.Second, nil

	case json.Number:
		seconds, err := ttl.Int64()
		if err != nil {
			return 0, fmt.Errorf("parse ttl json number %q: %w", ttl.String(), err)
		}

		return time.Duration(seconds) * time.Second, nil

	case string:
		ttl = strings.TrimSpace(ttl)
		if ttl == "" {
			return 0, nil
		}

		// Vault commonly returns ttl as seconds, but this also supports
		// duration strings such as "30s", "15m", or "1h".
		if seconds, err := strconv.ParseInt(ttl, 10, 64); err == nil {
			return time.Duration(seconds) * time.Second, nil
		}

		duration, err := time.ParseDuration(ttl)
		if err != nil {
			return 0, fmt.Errorf("parse ttl string %q: %w", ttl, err)
		}

		return duration, nil

	default:
		return 0, fmt.Errorf("unsupported ttl type %T", ttlRaw)
	}
}

// NewKubernetesClient creates a Kubernetes client.
// - Inside a Pod: uses in-cluster service account auth.
// - Outside a Pod: falls back to kubeconfig.
func NewKubernetesClient() (*kubernetes.Clientset, error) {
	cfg, err := rest.InClusterConfig()
	if err == nil {
		return kubernetes.NewForConfig(cfg)
	}

	// Not running in a cluster, so try local kubeconfig.
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return nil, fmt.Errorf("get home directory for kubeconfig fallback: %w", homeErr)
		}

		kubeconfig = filepath.Join(home, ".kube", "config")
	}

	cfg, kubeErr := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if kubeErr != nil {
		return nil, fmt.Errorf(
			"build kubernetes config: in-cluster failed: %v; kubeconfig %q failed: %w",
			err,
			kubeconfig,
			kubeErr,
		)
	}

	clientset, clientErr := kubernetes.NewForConfig(cfg)
	if clientErr != nil {
		return nil, fmt.Errorf("create kubernetes clientset: %w", clientErr)
	}

	return clientset, nil
}

// ReadK8sSecretPassword reads and decodes the password value from a Kubernetes secret.
func ReadK8sSecretPassword(ctx context.Context, clientset *kubernetes.Clientset, namespace, secretName string) (string, error) {
	secret, err := clientset.CoreV1().Secrets(namespace).Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("get secret %s/%s: %w", namespace, secretName, err)
	}

	// Prefer stringData-equivalent decoded bytes from the API object data map.
	if raw, ok := secret.Data[defaultSecretKey]; ok {
		return strings.TrimSpace(string(raw)), nil
	}

	// Fallback to manual decode if the key somehow exists in string form under annotations or other custom use.
	if rawEncoded, ok := secret.Annotations["raw."+defaultSecretKey]; ok {
		decoded, err := base64.StdEncoding.DecodeString(rawEncoded)
		if err != nil {
			return "", fmt.Errorf("base64 decode fallback annotation for %s/%s: %w", namespace, secretName, err)
		}
		return strings.TrimSpace(string(decoded)), nil
	}

	return "", fmt.Errorf("secret %s/%s missing data key %q", namespace, secretName, defaultSecretKey)
}

// NormalizeValue applies standard normalization rules before compare.
func NormalizeValue(value string, stripPrefix string) string {
	normalized := strings.TrimSpace(value)
	if stripPrefix != "" {
		normalized = strings.TrimPrefix(normalized, stripPrefix)
	}
	return strings.TrimSpace(normalized)
}

func RunComparisonLoop(
	ctx context.Context,
	logger *log.Logger,
	cfg *Config,
	vaultClient *VaultClient,
	k8sClient *kubernetes.Clientset,
	metrics *MetricsRegistry,
	interval time.Duration,
	timeout time.Duration,
) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	runOnce := func() {
		start := time.Now()
		defer metrics.RunDuration.Observe(time.Since(start).Seconds())

		// This timeout applies only to a single comparison run.
		// It must be derived from the long-lived root context.
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		results := RunComparisons(runCtx, logger, cfg, vaultClient, k8sClient, metrics)
		summary := SummarizeCompareResults(results)
		LogComparisonSummary(logger, summary)
		LogFailedComparisons(logger, results)
		logger.Printf("completed sync comparison run: results=%d duration=%s", len(results), time.Since(start))
	}

	// Run immediately on startup.
	runOnce()

	for {
		select {
		case <-ctx.Done():
			logger.Printf("stopping comparison loop: %v", ctx.Err())
			return ctx.Err()

		case <-ticker.C:
			runOnce()
		}
	}
}

// RunComparisons executes all configured comparisons and collects results.
func RunComparisons(
	ctx context.Context,
	logger *log.Logger,
	cfg *Config,
	vaultClient *VaultClient,
	k8sClient *kubernetes.Clientset,
	metrics *MetricsRegistry,
) []CompareResult {
	results := make([]CompareResult, 0)

	for _, item := range cfg.Items {
		itemName := strings.TrimSpace(item.Name)
		if itemName == "" {
			itemName = item.Vault.Path
		}

		vaultRead, err := vaultClient.ReadPasswordWithTTL(ctx, item.Vault.Mount, item.Vault.Path)
		// vaultValue := vaultRead.Password
		// nextVaultRotationUnix := vaultRead.NextVaultRotationUnix
		if err != nil {
			// Vault read happens once per item, but each target needs its own failed result
			// so Prometheus can expose which configured target is affected.
			//
			// Keep Reason as a bounded value. Do not store err.Error() in CompareResult
			// or use it as a Prometheus label, because raw errors can create high-cardinality time series.
			for _, target := range item.Targets {
				result := CompareResult{
					ItemName:   itemName,
					VaultMount: item.Vault.Mount,
					VaultPath:  item.Vault.Path,
					Namespace:  target.Namespace,
					SecretName: target.SecretName,
					VDSName:    target.VDSName,
					Success:    false,
					Reason:     ReasonVaultReadError,
					// This remains zero because Vault read failed, so TTL is unknown.
					NextVaultRotationUnix: 0,
				}

				results = append(results, result)
				metrics.RecordComparisonResult(result)

				logger.Printf(
					"compare failed: reason=%s item=%s vault=%s/%s target=%s/%s error=%v",
					result.Reason,
					itemName,
					item.Vault.Mount,
					item.Vault.Path,
					target.Namespace,
					target.SecretName,
					err,
				)
			}

			continue
		}

		vaultValue := NormalizeValue(vaultRead.Password, "")

		for _, target := range item.Targets {
			result := CompareResult{
				ItemName:              itemName,
				VaultMount:            item.Vault.Mount,
				VaultPath:             item.Vault.Path,
				Namespace:             target.Namespace,
				SecretName:            target.SecretName,
				VDSName:               target.VDSName,
				Success:               false,
				Reason:                ReasonNone,
				NextVaultRotationUnix: vaultRead.NextVaultRotationUnix,
			}

			k8sValue, err := ReadK8sSecretPassword(
				ctx,
				k8sClient,
				target.Namespace,
				target.SecretName,
			)
			if err != nil {
				// Classify Kubernetes read failures into a small bounded set of reasons.
				// Do not expose the raw error string as a metric label.
				result.Success = false
				result.Reason = classifyK8sReadFailure(err)

				results = append(results, result)
				metrics.RecordComparisonResult(result)

				logger.Printf(
					"compare failed: reason=%s item=%s vault=%s/%s target=%s/%s next_vault_rotation_unix=%d error=%v",
					result.Reason,
					itemName,
					item.Vault.Mount,
					item.Vault.Path,
					target.Namespace,
					target.SecretName,
					result.NextVaultRotationUnix,
					err,
				)

				continue
			}

			k8sValue = NormalizeValue(k8sValue, target.StripPrefix)

			if vaultValue == k8sValue {
				result.Success = true
				result.Reason = ReasonNone
			} else {
				result.Success = false
				result.Reason = ReasonValueMismatch
			}

			results = append(results, result)
			metrics.RecordComparisonResult(result)

			logger.Printf(
				"compare result: reason=%s item=%s vault=%s/%s target=%s/%s success=%t next_vault_rotation_unix=%d",
				result.Reason,
				itemName,
				item.Vault.Mount,
				item.Vault.Path,
				target.Namespace,
				target.SecretName,
				result.Success,
				result.NextVaultRotationUnix,
			)
		}
	}

	return results
}

func classifyK8sReadFailure(err error) FailureReason {
	if err == nil {
		return ReasonNone
	}

	if apierrors.IsNotFound(err) {
		return ReasonK8sSecretMissing
	}

	return ReasonK8sReadError
}

// PrintSummary logs a final summary after all comparisons have finished.
func SummarizeCompareResults(results []CompareResult) ComparisonSummary {
	summary := ComparisonSummary{
		Total:    len(results),
		ByReason: make(map[FailureReason]int),
	}

	for _, result := range results {
		if result.Success {
			summary.InSync++
			continue
		}

		summary.Failed++

		reason := result.Reason
		if reason == ReasonNone {
			// Defensive fallback. A failed result should always have a bounded reason.
			reason = "unknown"
		}

		summary.ByReason[reason]++
	}

	return summary
}
func LogComparisonSummary(logger *log.Logger, summary ComparisonSummary) {
	logger.Printf("sync summary: total=%d in_sync=%d failed=%d", summary.Total, summary.InSync, summary.Failed)

	if summary.Failed == 0 {
		return
	}

	for reason, count := range summary.ByReason {
		logger.Printf("sync failure summary: reason=%s count=%d", reason, count)
	}
}

func LogFailedComparisons(logger *log.Logger, results []CompareResult) {
	for _, result := range results {
		if result.Success {
			continue
		}

		logger.Printf(
			"sync failed: reason=%s item=%s vault=%s/%s target=%s/%s vds=%s",
			result.Reason,
			result.ItemName,
			result.VaultMount,
			result.VaultPath,
			result.Namespace,
			result.SecretName,
			result.VDSName,
		)
	}
}
