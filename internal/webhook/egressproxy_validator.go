/*
Copyright 2026 scclabs.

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

// Package webhook implements admission validation for EgressProxy CRs and
// protocol-neutral proxy environment mutation for Pods.
package webhook

import (
	"context"
	"fmt"
	"path"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/config"
	"github.com/scclabs/egress-proxy/internal/metrics"
)

const (
	// ValidateEgressProxyPath is the webhook HTTP path registered by controller-runtime.
	ValidateEgressProxyPath = "/validate-egress-proxy-scclabs-dev-v1alpha1-egressproxy"
	minUnprivilegedPort     = 1024
	maxTCPPort              = 65535
)

// EgressProxyValidator validates EgressProxy resources on create and update.
type EgressProxyValidator struct {
	Client client.Reader
}

var _ admission.Validator[*v1alpha1.EgressProxy] = &EgressProxyValidator{}

// SetupWithManager registers the EgressProxy validating webhook with the Manager.
func (v *EgressProxyValidator) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &v1alpha1.EgressProxy{}).
		WithValidator(v).
		Complete()
}

// ValidateCreate checks invariants on new EgressProxy resources.
func (v *EgressProxyValidator) ValidateCreate(ctx context.Context, ep *v1alpha1.EgressProxy) (admission.Warnings, error) {
	start := time.Now()
	defer func() {
		metrics.WebhookDurationSeconds.WithLabelValues("validate-egressproxy").Observe(time.Since(start).Seconds())
	}()
	return v.validate(ctx, ep)
}

// ValidateUpdate checks invariants on updated EgressProxy resources.
func (v *EgressProxyValidator) ValidateUpdate(ctx context.Context, _, newEP *v1alpha1.EgressProxy) (admission.Warnings, error) {
	start := time.Now()
	defer func() {
		metrics.WebhookDurationSeconds.WithLabelValues("validate-egressproxy").Observe(time.Since(start).Seconds())
	}()
	return v.validate(ctx, newEP)
}

// ValidateDelete allows all EgressProxy deletions.
func (v *EgressProxyValidator) ValidateDelete(_ context.Context, _ *v1alpha1.EgressProxy) (admission.Warnings, error) {
	return nil, nil
}

func (v *EgressProxyValidator) validate(ctx context.Context, ep *v1alpha1.EgressProxy) (admission.Warnings, error) {
	var errs field.ErrorList

	metaName := field.NewPath("metadata", "name")
	if config.IsReservedProxyName(ep.Name) {
		errs = append(errs, field.Invalid(metaName, ep.Name, "name is reserved and cannot be used for an EgressProxy"))
	}
	if len(ep.Name) > config.MaxEgressProxyNameLength {
		errs = append(errs, field.TooLong(metaName, ep.Name, config.MaxEgressProxyNameLength))
	}

	specPath := field.NewPath("spec")
	hasWorkload := ep.Spec.Workload != nil
	hasExternal := ep.Spec.External != nil
	if hasWorkload == hasExternal {
		errs = append(errs, field.Invalid(specPath, "", "spec must specify exactly one of workload or external"))
	}
	if ep.Spec.AutoInject != nil && !ep.Spec.Default {
		errs = append(errs, field.Invalid(specPath.Child("autoInject"), *ep.Spec.AutoInject, "autoInject may only be set when spec.default is true"))
	}

	if hasWorkload {
		errs = append(errs, validateWorkloadSpec(specPath.Child("workload"), ep.Spec.Workload)...)
	}
	if hasExternal {
		errs = append(errs, validateExternalSpec(specPath.Child("external"), ep.Spec.External)...)
	}

	if ep.Spec.Default && v.Client != nil {
		list := &v1alpha1.EgressProxyList{}
		if err := v.Client.List(ctx, list, client.InNamespace(ep.Namespace)); err != nil {
			return nil, fmt.Errorf("list EgressProxy resources in namespace %s: %w", ep.Namespace, err)
		}
		for i := range list.Items {
			other := &list.Items[i]
			if other.Name == ep.Name || !other.DeletionTimestamp.IsZero() {
				continue
			}
			if other.Spec.Default {
				errs = append(errs, field.Invalid(
					specPath.Child("default"), true,
					fmt.Sprintf("namespace %q already has a default EgressProxy %q", ep.Namespace, other.Name),
				))
				break
			}
		}
	}

	if len(errs) > 0 {
		return nil, errs.ToAggregate()
	}
	return nil, nil
}

func validateWorkloadSpec(base *field.Path, w *v1alpha1.ProxyWorkloadSpec) field.ErrorList {
	var errs field.ErrorList
	if strings.TrimSpace(w.Image) == "" {
		errs = append(errs, field.Required(base.Child("image"), "image must be non-empty"))
	}
	if w.ProxyPort < minUnprivilegedPort || w.ProxyPort > maxTCPPort {
		errs = append(errs, field.Invalid(base.Child("proxyPort"), w.ProxyPort, "proxyPort must be an unprivileged port in [1024, 65535]"))
	}
	seenPortNames := map[string]struct{}{config.PrimaryPortName: {}}
	seenPorts := map[int32]struct{}{w.ProxyPort: {}}
	for i, p := range w.ExtraPorts {
		pPath := base.Child("extraPorts").Index(i)
		if p.Port < minUnprivilegedPort || p.Port > maxTCPPort {
			errs = append(errs, field.Invalid(pPath.Child("port"), p.Port, "extra port must be in [1024, 65535]"))
		}
		if _, dup := seenPortNames[p.Name]; dup {
			errs = append(errs, field.Duplicate(pPath.Child("name"), p.Name))
		}
		seenPortNames[p.Name] = struct{}{}
		if _, dup := seenPorts[p.Port]; dup {
			errs = append(errs, field.Duplicate(pPath.Child("port"), p.Port))
		}
		seenPorts[p.Port] = struct{}{}
	}
	if w.RunAsUser != nil && *w.RunAsUser <= 0 {
		errs = append(errs, field.Invalid(base.Child("runAsUser"), *w.RunAsUser, "runAsUser must be non-root (> 0)"))
	}
	if w.RunAsGroup != nil && *w.RunAsGroup <= 0 {
		errs = append(errs, field.Invalid(base.Child("runAsGroup"), *w.RunAsGroup, "runAsGroup must be non-root (> 0)"))
	}
	for i, e := range w.Env {
		if config.IsForbiddenEnvName(e.Name) {
			errs = append(errs, field.Invalid(base.Child("env").Index(i).Child("name"), e.Name, "dynamic loader override variables are forbidden"))
		}
	}
	seenMountPaths := make(map[string]struct{}, len(w.Volumes))
	for i, vol := range w.Volumes {
		vPath := base.Child("volumes").Index(i)
		sources := 0
		if strings.TrimSpace(vol.SecretName) != "" {
			sources++
		}
		if strings.TrimSpace(vol.ConfigMapName) != "" {
			sources++
		}
		if vol.EmptyDir != nil {
			sources++
		}
		if sources != 1 {
			errs = append(errs, field.Invalid(vPath, vol.Name, "volume must specify exactly one of secretName, configMapName, or emptyDir"))
		}
		mp := strings.TrimSpace(vol.MountPath)
		if !strings.HasPrefix(mp, "/") || mp == "/" || path.Clean(mp) != mp {
			errs = append(errs, field.Invalid(vPath.Child("mountPath"), vol.MountPath, "mountPath must be a clean non-root absolute path"))
		}
		if _, dup := seenMountPaths[mp]; dup {
			errs = append(errs, field.Duplicate(vPath.Child("mountPath"), vol.MountPath))
		}
		seenMountPaths[mp] = struct{}{}
	}
	return errs
}

func validateExternalSpec(base *field.Path, ext *v1alpha1.ExternalProxySpec) field.ErrorList {
	var errs field.ErrorList
	httpURL := strings.TrimSpace(ext.HTTPProxy)
	httpsURL := strings.TrimSpace(ext.HTTPSProxy)
	hasSecret := ext.AuthSecretRef != nil && strings.TrimSpace(ext.AuthSecretRef.Name) != ""
	if httpURL == "" && !hasSecret {
		errs = append(errs, field.Required(base.Child("httpProxy"), "httpProxy or authSecretRef must be provided"))
	}
	if httpURL != "" {
		if err := config.ValidateProxyURL(httpURL); err != nil {
			errs = append(errs, field.Invalid(base.Child("httpProxy"), config.SanitizeProxyURL(httpURL), err.Error()))
		}
	}
	if httpsURL != "" {
		if err := config.ValidateProxyURL(httpsURL); err != nil {
			errs = append(errs, field.Invalid(base.Child("httpsProxy"), config.SanitizeProxyURL(httpsURL), err.Error()))
		}
	}
	return errs
}
