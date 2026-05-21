```
export VAULT_ADDR="http://172.31.111.135:8002"
export VAULT_ROLE=vso-sync-compare
export VAULT_AUTH_METHOD=kubernetes
export VAULT_AUTH_PATH=kubernetes
export VAULT_SKIP_VERIFY=true

export VAULT_TOKEN_FILE=/var/run/secrets/kubernetes.io/serviceaccount/token
<!-- export VAULT_CACERT=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt -->

```