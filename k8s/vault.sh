# vault write auth/kubernetes/role/vso-sync-compare \
#    bound_service_account_names="vault" \
#    bound_service_account_namespaces="vault" \
#    token_policies=demo-auth-policy-db \
#    audience=https://kubernetes.default.svc.cluster.local

# vault policy write demo-auth-policy-db - <<EOF
# path "database/static-creds/dev-postgres" {
#    capabilities = ["read"]
# }
# EOF

vault write auth/kubernetes/role/rebootpod-db-postgres \
        bound_service_account_names="*" \
        bound_service_account_namespaces="*" \
        policies=db-policy  

vault write auth/jwt/role/rebootpod-db-postgres \
   role_type="jwt" \
   bound_audiences="https://kubernetes.default.svc.cluster.local" \
   user_claim="sub" \
   bound_subject="system:serviceaccount:rebootpod-controller-system:rebootpod-controller-controller-manager" \
   policies="db-policy" \
   ttl="1h"

vault policy write db-policy - <<EOF
path "database/static-creds/dev-postgres" {
  capabilities = [ "read" ]
}
path "database/static-creds/dev-postgres2" {
  capabilities = [ "read" ]
}
path "database/static-creds/dev-postgres3" {
  capabilities = [ "read" ]
}
EOF   

vault write database/config/demo-db \
   plugin_name=postgresql-database-plugin \
   allowed_roles="dev-postgres" \
   connection_url="postgresql://{{username}}:{{password}}@postgresql-jenkins.database:5432/jenkins?sslmode=disable" \
   username="root" \
   password="rootpassword"

vault write database/static-roles/dev-postgres \
    db_name=demo-db \
    username="vault-edu" \
    rotation_statements="ALTER USER \"{{name}}\" WITH PASSWORD '{{password}}';" \
    rotation_period="9m"    

docker pull postgres:latest
docker run \
    --detach \
    --name learn-postgres2 \
    -e POSTGRES_USER=root \
    -e POSTGRES_PASSWORD=rootpassword \
    -p 5432:5432 \
    --rm \
    postgres    

docker ps -f name=learn-postgres --format "table {{.Names}}\t{{.Status}}"
docker exec -it learn-postgres  psql
CREATE ROLE "vault-edu" NOINHERIT;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO "vault-edu";
ALTER ROLE "vault-edu" WITH LOGIN;    

helm upgrade -intsall vault-secrets-operator hashicorp/vault-secrets-operator -n vault --values  ~/learn-vault-secrets-operator/vault/vault-operator-values.yaml
helm install vault hashicorp/vault -n vault  --values vault/vault-values.yaml
helm upgrade -intsall vault-secrets-operator hashicorp/vault-secrets-operator -n vault --values  ~/learn-vault-secrets-operator/vault/vault-operator-values.yaml --version=1.2.0

helm install vault hashicorp/vault \
    --namespace vault \
    --set "server.ha.enabled=true" \
    --set "server.ha.replicas=1" \
    --set "server.ha.raft.enabled=true"

defaultVaultConnection:
  enabled: true
  address: "https://vault.vault.svc.cluster.local:8200"
  skipTLSVerify: true
  caCertSecret: "vault-ca-cert"
  tlsServerName: "vault.vault.svc.cluster.local"


k apply -f - <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: vault-pv
  namespace: vault
spec:
  capacity:
    storage: 10Gi
  volumeMode: Filesystem
  accessModes:
  - ReadWriteOnce
  persistentVolumeReclaimPolicy: Delete
  #storageClassName: local-storage
  local:
    path: /vaultData
  nodeAffinity:
    required:
      nodeSelectorTerms:
      - matchExpressions:
        - key: kubernetes.io/hostname
          operator: In
          values:
          - ad93359e9b2c.mylabserver.com
EOF

# Not needed
k apply -f - <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: local-storage
provisioner: kubernetes.io/no-provisioner
volumeBindingMode: WaitForFirstConsumer
EOF

kubectl -n vault apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: demo-dynamic-app-secret
  annotations:
    kubernetes.io/service-account.name: demo-dynamic-app
type: kubernetes.io/service-account-token
EOF

rebootpod
export VaultURL="http://172.31.122.186:8001"
#export VaultURL="https://ad93359e9b2c.mylabserver.com:8010"
export AuthPath="auth/kubernetes/login" ##--->this works with code as JWT auth role does not respect requests coming from non-namespace app like code
#export AuthPath="auth/jwt/login"
export UseTLS=true
#export VAULT_CACERT="/home/cloud_user/my-controller/vaultTLS/ca.crt"
export ReportingCRs="true"
export LOG_LEVEL_DEBUG="true"
export VERBOSE_LEVEL=2

make docker-build docker-push IMG=docker.io/gauravkr19/reboot-pod:monitor-v3
make deploy IMG=docker.io/gauravkr19/reboot-pod:monitor-v3
make undeploy