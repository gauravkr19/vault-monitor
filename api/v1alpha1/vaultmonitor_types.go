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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!
// NOTE: json tags are required.  Any new fields you add must have json tags for the fields to be serialized.

// VaultMonitorSpec defines the desired state of VaultMonitor
type VaultMonitorSpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file
	// The following markers will use OpenAPI v3 schema to validate the value
	// More info: https://book.kubebuilder.io/reference/markers/crd-validation.html

	// foo is an example field of VaultMonitor. Edit vaultmonitor_types.go to remove/update
	// +optional

	// ProbeIntervalSeconds is how often the probe should run (default 300s)
	ProbeIntervalSeconds int `json:"probeIntervalSeconds,omitempty"`
	// Agent container image
	AgentImage string `json:"agentImage,omitempty"`
	// ServiceAccount for agent Pods
	AgentServiceAccount string `json:"agentServiceAccount"`
	// Optional aggregator URL (if agents push metrics/logs)
	AggregatorURL string `json:"aggregatorURL,omitempty"`
	// Namespace of workload
	Namespace string `json:"namespace,omitempty"`

	// DBConnections is a list of DBs to probe in this namespace
	DBConnections []DBConnection `json:"dbConnections,omitempty"`
}

// DBConnection defines the parameters needed to connect to one DB
type DBConnection struct {
	// Name is an identifier for this DB (used in logs/status)
	Name string `json:"name"`

	// SecretName references the Kubernetes Secret containing username/password
	SecretName string `json:"secretName"`

	// Host is the DB host address
	Host string `json:"host"`

	// Port is the DB port
	Port int `json:"port"`

	// DBName is the name of the database to connect to
	DBName string `json:"dbName"`
	Driver string `json:"driver"` // postgres or oralce or ..

	// SSLMode controls the TLS mode (disable, require, verify-ca, verify-full, etc.)
	SSLMode string `json:"sslMode,omitempty"`

	// ExtraParams is a catch-all for any connection parameter not explicitly modeled
	// ExtraParams map[string]string `json:"extraParams,omitempty"`
}

// VaultMonitorStatus defines the observed state of VaultMonitor.
type VaultMonitorStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

// VaultMonitor is the Schema for the vaultmonitors API
type VaultMonitor struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty,omitzero"`

	// spec defines the desired state of VaultMonitor
	// +required
	Spec VaultMonitorSpec `json:"spec"`

	// status defines the observed state of VaultMonitor
	// +optional
	Status VaultMonitorStatus `json:"status,omitempty,omitzero"`
}

// +kubebuilder:object:root=true

// VaultMonitorList contains a list of VaultMonitor
type VaultMonitorList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VaultMonitor `json:"items"`
}

func init() {
	SchemeBuilder.Register(&VaultMonitor{}, &VaultMonitorList{})
}
