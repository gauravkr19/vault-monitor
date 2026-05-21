# vso-sync-check

`vso-sync-check` is a Go-based Kubernetes probe that validates whether secrets synced by HashiCorp Vault Secrets Operator (VSO) are in sync with their source values in Vault.

The tool compares Vault database/static credential values with Kubernetes Secret values and exposes Prometheus metrics that can be used for alerting, dashboards, and operational visibility around secret sync failures and upcoming Vault credential rotations.

## Why this exists

Vault Secrets Operator is responsible for syncing Vault secrets into Kubernetes Secrets. In some environments, especially with database static credentials and many Kubernetes workloads, it is useful to independently verify that:

- Vault has the expected current credential value.
- Kubernetes Secret contains the same credential value.
- The sync target is healthy.
- Support teams know when the next Vault rotation is approaching.
- Any sync mismatch is detected before or immediately after credential rotation.

This tool provides that validation loop.

---

## Features

- Reads source credential from Vault.
- Reads target password from Kubernetes Secret.
- Compares normalized Vault and Kubernetes values.
- Supports multiple Kubernetes targets per Vault item.
- Supports optional prefix stripping for Kubernetes Secret values.
- Exposes Prometheus metrics on `/metrics`.
- Publishes sync status per Vault path and Kubernetes Secret target.
- Publishes next Vault rotation time based on Vault-returned TTL.
- Runs continuously using a configurable probe interval.
- Supports in-cluster Kubernetes authentication.
- Can run locally using kubeconfig fallback if implemented.
- Provides low-cardinality metrics suitable for Prometheus alerting.

---

## High-level control flow

```text
main()
  ├── LoadConfig()
  ├── NewVaultClientFromEnv()
  ├── vaultClient.Login()
  ├── NewKubernetesClient()
  ├── NewMetricsRegistry()
  ├── RegisterPrometheusMetrics()
  ├── StartMetricsServer()
  └── RunComparisonLoop()
        └── RunComparisons()
              ├── Read Vault password and TTL
              ├── Read Kubernetes Secret password
              ├── Compare values
              ├── Build CompareResult
              └── RecordComparisonResult()
```
## Suggested future improvements
```text
Add explicit key support instead of assuming the password key name.
Add VDS auto-discovery cache with periodic refresh.
Add per-target comparison duration metrics if needed.
Add config validation at startup.
Add unit tests for normalization and failure classification.
Add integration tests using fake Kubernetes and Vault clients.
Add graceful handling for Vault TTL missing or malformed.
Add ServiceMonitor manifests for Prometheus Operator.
Add dashboard JSON for Grafana.
Add structured JSON logging option.
Add concurrency with worker limits for very large environments.
```

## Configs
```
export VAULT_ADDR="http://172.31.111.135:8002"
export VAULT_ROLE=vso-sync-compare
export VAULT_AUTH_METHOD=kubernetes
export VAULT_AUTH_PATH=kubernetes
export KUBERNETES_SERVICE_HOST=10.96.0.1
export KUBERNETES_SERVICE_PORT=443

export VAULT_TOKEN_FILE=/var/run/secrets/kubernetes.io/serviceaccount/token
<!-- export VAULT_CACERT=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt -->

```

```
vault write auth/kubernetes/role/vso-sync-compare \
   bound_service_account_names="vault" \
   bound_service_account_namespaces="vault" \
   token_policies=demo-auth-policy-db \
   audience=https://kubernetes.default.svc.cluster.local
   
vault write auth/kubernetes/role/vso-sync-compare-code \
   bound_service_account_names="demo-dynamic-app" \
   bound_service_account_namespaces="vault" \
   token_policies=demo-auth-policy-db \
   audience=https://kubernetes.default.svc.cluster.local

vault read database/static-creds/dev-postgres
k get secrets db-password-sync-test -n vault -ojson | jq -r '.data | map_values(@base64d)'
```
