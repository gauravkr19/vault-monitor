/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	gauravkr19devv1alpha1 "github.com/gauravkr19/vault-monitor/api/v1alpha1"
)

// VaultMonitorReconciler reconciles a VaultMonitor object
type VaultMonitorReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=gauravkr19.dev,resources=vaultmonitors,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=gauravkr19.dev,resources=vaultmonitors/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=gauravkr19.dev,resources=vaultmonitors/finalizers,verbs=update

// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// TODO(user): Modify the Reconcile function to compare the state specified by
// the VaultMonitor object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/reconcile
func (r *VaultMonitorReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var vm gauravkr19devv1alpha1.VaultMonitor
	if err := r.Get(ctx, req.NamespacedName, &vm); err != nil {
		if errors.IsNotFound(err) {
			log.Info("VaultMonitor resource not found. Ignoring since object must be deleted.")
			return ctrl.Result{}, nil
		}
		log.Error(err, "Failed to get VaultMonitor")
		return ctrl.Result{}, err
	}

	// 1) Ensure ConfigMap (serialized CR spec) exists/updated
	if err := r.ensureConfigMap(ctx, &vm); err != nil {
		log.Error(err, "failed to ensure ConfigMap for VaultMonitor")
		return ctrl.Result{}, err
	}

	// 2) Ensure Deployment exists/updated (CreateOrUpdate)
	depName := vm.Name + "-agent" // deployment name
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      depName,
			Namespace: vm.Namespace,
		},
	}

	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		// Build desired deployment spec and assign to 'dep'
		desired := r.makeDeployment(&vm) // your makeDeployment should build the full Deployment.Spec and volumes mounting the ConfigMap
		dep.Labels = desired.Labels
		dep.Annotations = desired.Annotations
		dep.Spec = desired.Spec

		// Set owner reference on the deployment (so GC removes it if CR deleted)
		if err := controllerutil.SetControllerReference(&vm, dep, r.Scheme); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		log.Error(err, "failed to create/update Deployment", "deployment", depName)
		return ctrl.Result{}, err
	}
	log.Info("Deployment reconciled", "operation", op, "deployment", depName)

	// Requeue periodically to ensure desires are enforced (can be tuned)
	return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
}

// ensureConfigMap serializes vm.Spec into YAML and upserts a ConfigMap named <crname>-config
func (r *VaultMonitorReconciler) ensureConfigMap(ctx context.Context, vm *gauravkr19devv1alpha1.VaultMonitor) error {
	cmName := vm.Name + "-config"
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cmName,
			Namespace: vm.Namespace,
		},
	}

	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		// marshal vm.Spec to YAML
		data, err := yaml.Marshal(vm.Spec)
		if err != nil {
			return err
		}
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data["config.yaml"] = string(data)

		// Set controller reference so CR deletion GC's configmap
		if err := controllerutil.SetControllerReference(vm, cm, r.Scheme); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	logf.FromContext(ctx).Info("ConfigMap ensured", "name", cmName, "operation", op)
	return nil
}

// helper: sanitize DB name to be safe for env var usage
func sanitizeEnvToken(s string) string {
	// Uppercase and replace non-alphanumeric with underscore
	out := strings.ToUpper(s)
	var b strings.Builder
	for _, r := range out {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	// Trim leading/trailing underscores
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "DB"
	}
	return res
}

// addDBSecretEnvVars appends EnvVar entries to the provided container based on
// vm.Spec.DBConnections. Each DBConnection must have SecretName containing keys
// `username` and `password`.
func addDBSecretEnvVars(container *corev1.Container, dbConns []gauravkr19devv1alpha1.DBConnection) {
	for _, db := range dbConns {
		token := sanitizeEnvToken(db.Name)
		userEnv := corev1.EnvVar{
			Name: fmt.Sprintf("DB_%s_USERNAME", token),
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: db.SecretName},
					Key:                  "username",
					Optional:             func() *bool { b := true; return &b }(),
				},
			},
		}
		passEnv := corev1.EnvVar{
			Name: fmt.Sprintf("DB_%s_PASSWORD", token),
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: db.SecretName},
					Key:                  "password",
					Optional:             func() *bool { b := true; return &b }(),
				},
			},
		}

		// Append to container envs; preserve any existing envs
		container.Env = append(container.Env, userEnv, passEnv)
	}
}

// Create this Deployment agent to probe DBs
func (r *VaultMonitorReconciler) makeDeployment(vm *gauravkr19devv1alpha1.VaultMonitor) *appsv1.Deployment {
	name := fmt.Sprintf("vault-monitor-agent-%s", vm.Name)
	labels := map[string]string{
		"app":             "vault-monitor-agent",
		"vaultmonitor-cr": vm.Name,
	}
	replicas := int32(1)
	interval := vm.Spec.ProbeIntervalSeconds
	if interval == 0 {
		interval = 300 // default 5m
	}
	configMapName := vm.Name + "-config"

	// base container
	container := corev1.Container{
		Name:  "app-agent",
		Image: vm.Spec.AgentImage,
		Env: []corev1.EnvVar{
			{
				Name:  "AGGREGATOR_URL",
				Value: vm.Spec.AggregatorURL,
			},
		},
		Args: []string{
			// fmt.Sprintf("--cr-name=%s", vm.Name),
			// fmt.Sprintf("--namespace=%s", vm.Namespace),
			// fmt.Sprintf("--probe-interval=%d", interval),
			// fmt.Sprintf("--aggregator=%s", vm.Spec.AggregatorURL),
			"--config=/etc/vault-monitor/config.yaml",
		},
		Ports: []corev1.ContainerPort{
			{Name: "metrics", ContainerPort: 9090},
			{Name: "http", ContainerPort: 8080},
		},
		VolumeMounts: []corev1.VolumeMount{
			{
				Name:      "config-volume",
				MountPath: "/etc/vault-monitor",
			},
		},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("20m"),
				corev1.ResourceMemory: resource.MustParse("64Mi"),
			},
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("200m"),
				corev1.ResourceMemory: resource.MustParse("256Mi"),
			},
		},
		// SecurityContext: &corev1.SecurityContext{
		// 	RunAsNonRoot:             boolPtr(true),
		// 	AllowPrivilegeEscalation: boolPtr(false),
		// },
	}

	// Append DB secret env vars dynamically from CR
	addDBSecretEnvVars(&container, vm.Spec.DBConnections)

	// volumes (config only — secrets injected via env)
	volumes := []corev1.Volume{
		{
			Name: "config-volume",
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: configMapName,
					},
				},
			},
		},
	}

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: vm.Namespace,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{
				MatchLabels: labels,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: vm.Spec.AgentServiceAccount,
					Containers:         []corev1.Container{container},
					Volumes:            volumes,
				},
			},
		},
	}
	return dep
}

// func boolPtr(b bool) *bool { return &b }
// func intPtr(b string) int {
// 	num, _ := strconv.Atoi(b)
// 	return num
// }

// SetupWithManager sets up the controller with the Manager.
func (r *VaultMonitorReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&gauravkr19devv1alpha1.VaultMonitor{}).
		Named("vaultmonitor").
		Complete(r)
}
