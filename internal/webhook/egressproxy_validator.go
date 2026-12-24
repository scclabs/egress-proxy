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
// zero-allocation protocol-neutral proxy environment mutation for Pods.
package webhook

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/scclabs/egress-proxy/api/v1alpha1"
	"github.com/scclabs/egress-proxy/internal/engine"
	"github.com/scclabs/egress-proxy/internal/metrics"
)

const defaultReservationTTL = 2 * time.Second

var maxEmptyDirSizeLimit = resource.MustParse(engine.MaxEmptyDirSizeLimit)

type inFlightDefault struct {
	name      string
	expiresAt time.Time
}

// EgressProxyValidator validates EgressProxy resources on CREATE and UPDATE.
// Static single-object invariants are enforced natively by CRD OpenAPI/CEL;
// this webhook enforces cross-object uniqueness (via uncached APIReader +
// bounded per-namespace in-flight serialization against concurrent TOCTOU races),
// deep anti-SSRF URL validation, image registry allowlists, and resource guardrails.
type EgressProxyValidator struct {
	// Reader should be mgr.GetAPIReader() so unique-default checks do not suffer informer cache lag.
	Reader client.Reader
	Config *engine.CompiledConfig

	defaultMu sync.Mutex
	inFlight  map[string]inFlightDefault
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
	if engine.IsReservedProxyName(ep.Name) {
		errs = append(errs, field.Invalid(metaName, ep.Name, "name is reserved and cannot be used for an EgressProxy"))
	}
	if len(ep.Name) > v1alpha1.MaxEgressProxyNameLength {
		errs = append(errs, field.TooLong(metaName, ep.Name, v1alpha1.MaxEgressProxyNameLength))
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
		errs = append(errs, v.validateWorkload(specPath.Child("workload"), ep.Spec.Workload)...)
	}
	if hasExternal {
		errs = append(errs, validateExternal(specPath.Child("external"), ep.Spec.External)...)
	}

	if len(errs) > 0 {
		return nil, errs.ToAggregate()
	}

	if ep.Spec.Default && v.Reader != nil {
		if err := v.checkAndReserveUniqueDefault(ctx, ep, specPath); err != nil {
			return nil, err
		}
	}

	return nil, nil
}

func (v *EgressProxyValidator) checkAndReserveUniqueDefault(
	ctx context.Context, ep *v1alpha1.EgressProxy, specPath *field.Path,
) error {
	v.defaultMu.Lock()
	defer v.defaultMu.Unlock()

	now := time.Now()
	if v.inFlight != nil {
		for ns, entry := range v.inFlight {
			if !now.Before(entry.expiresAt) {
				delete(v.inFlight, ns)
			}
		}
		if entry, ok := v.inFlight[ep.Namespace]; ok && entry.name != ep.Name {
			return field.ErrorList{field.Invalid(
				specPath.Child("default"), true,
				fmt.Sprintf("namespace %q already has an in-flight default EgressProxy %q", ep.Namespace, entry.name),
			)}.ToAggregate()
		}
	}

	list := &v1alpha1.EgressProxyList{}
	if err := v.Reader.List(ctx, list, client.InNamespace(ep.Namespace)); err != nil {
		return fmt.Errorf("list EgressProxy resources in namespace %s: %w", ep.Namespace, err)
	}
	for i := range list.Items {
		other := &list.Items[i]
		if other.Name == ep.Name || !other.DeletionTimestamp.IsZero() {
			continue
		}
		if other.Spec.Default {
			return field.ErrorList{field.Invalid(
				specPath.Child("default"), true,
				fmt.Sprintf("namespace %q already has a default EgressProxy %q", ep.Namespace, other.Name),
			)}.ToAggregate()
		}
	}

	if !isDryRunAdmission(ctx) {
		if v.inFlight == nil {
			v.inFlight = make(map[string]inFlightDefault)
		}
		v.inFlight[ep.Namespace] = inFlightDefault{
			name:      ep.Name,
			expiresAt: now.Add(defaultReservationTTL),
		}
	}
	return nil
}

func isDryRunAdmission(ctx context.Context) bool {
	req, err := admission.RequestFromContext(ctx)
	return err == nil && req.DryRun != nil && *req.DryRun
}

func (v *EgressProxyValidator) validateWorkload(base *field.Path, w *v1alpha1.ProxyWorkloadSpec) field.ErrorList {
	var errs field.ErrorList

	if v.Config != nil && len(v.Config.AllowedImageRegistries) > 0 {
		if err := engine.ValidateImageAllowed(w.Image, v.Config.AllowedImageRegistries); err != nil {
			errs = append(errs, field.Invalid(base.Child("image"), w.Image, err.Error()))
		}
	}

	for i, vol := range w.Volumes {
		if vol.EmptyDir != nil && vol.EmptyDir.SizeLimit != nil {
			slPath := base.Child("volumes").Index(i).Child("emptyDir", "sizeLimit")
			if vol.EmptyDir.SizeLimit.Sign() <= 0 {
				errs = append(errs, field.Invalid(slPath, vol.EmptyDir.SizeLimit.String(), "emptyDir sizeLimit must be positive"))
			} else if vol.EmptyDir.SizeLimit.Cmp(maxEmptyDirSizeLimit) > 0 {
				errs = append(errs, field.Invalid(slPath, vol.EmptyDir.SizeLimit.String(),
					fmt.Sprintf("emptyDir sizeLimit must not exceed %s", maxEmptyDirSizeLimit.String())))
			}
		}
	}

	if w.Resources != nil {
		errs = append(errs, v.validateResources(base.Child("resources"), w.Resources)...)
	}

	return errs
}

func (v *EgressProxyValidator) validateResources(base *field.Path, res *v1alpha1.ProxyResources) field.ErrorList {
	var errs field.ErrorList

	maxCPU := resource.MustParse(engine.DefaultTenantProxyMaxCPU)
	maxMem := resource.MustParse(engine.DefaultTenantProxyMaxMemory)
	maxEph := resource.MustParse(engine.DefaultTenantProxyMaxEphemeralStorage)
	if v.Config != nil {
		maxCPU = v.Config.TenantProxyMaxCPU
		maxMem = v.Config.TenantProxyMaxMemory
		maxEph = v.Config.TenantProxyMaxEphemeralStorage
	}

	checkQty := func(p *field.Path, q *resource.Quantity, ceiling resource.Quantity) {
		if q == nil {
			return
		}
		if q.Sign() <= 0 {
			errs = append(errs, field.Invalid(p, q.String(), "resource quantity must be positive"))
			return
		}
		if q.Cmp(ceiling) > 0 {
			errs = append(errs, field.Invalid(p, q.String(), fmt.Sprintf("exceeds maximum allowed tenant proxy resource %s", ceiling.String())))
		}
	}

	if res.Requests != nil {
		checkQty(base.Child("requests", "cpu"), res.Requests.CPU, maxCPU)
		checkQty(base.Child("requests", "memory"), res.Requests.Memory, maxMem)
		checkQty(base.Child("requests", "ephemeral-storage"), res.Requests.EphemeralStorage, maxEph)
	}
	if res.Limits != nil {
		checkQty(base.Child("limits", "cpu"), res.Limits.CPU, maxCPU)
		checkQty(base.Child("limits", "memory"), res.Limits.Memory, maxMem)
		checkQty(base.Child("limits", "ephemeral-storage"), res.Limits.EphemeralStorage, maxEph)
	}
	if res.Requests != nil && res.Limits != nil {
		if res.Requests.CPU != nil && res.Limits.CPU != nil && res.Requests.CPU.Cmp(*res.Limits.CPU) > 0 {
			errs = append(errs, field.Invalid(base.Child("requests", "cpu"), res.Requests.CPU.String(), "cpu request cannot exceed cpu limit"))
		}
		if res.Requests.Memory != nil && res.Limits.Memory != nil && res.Requests.Memory.Cmp(*res.Limits.Memory) > 0 {
			errs = append(errs, field.Invalid(base.Child("requests", "memory"), res.Requests.Memory.String(), "memory request cannot exceed memory limit"))
		}
		if res.Requests.EphemeralStorage != nil && res.Limits.EphemeralStorage != nil &&
			res.Requests.EphemeralStorage.Cmp(*res.Limits.EphemeralStorage) > 0 {
			errs = append(errs, field.Invalid(base.Child("requests", "ephemeral-storage"), res.Requests.EphemeralStorage.String(), "ephemeral-storage request cannot exceed limit"))
		}
	}
	return errs
}

func validateExternal(base *field.Path, ext *v1alpha1.ExternalProxySpec) field.ErrorList {
	var errs field.ErrorList
	httpURL := strings.TrimSpace(ext.HTTPProxy)
	httpsURL := strings.TrimSpace(ext.HTTPSProxy)
	hasSecret := ext.AuthSecretRef != nil && strings.TrimSpace(ext.AuthSecretRef.Name) != ""

	if (httpURL != "") == hasSecret {
		errs = append(errs, field.Invalid(base, "", "external must specify either httpProxy or authSecretRef, not both"))
	}
	if hasSecret && httpsURL != "" {
		errs = append(errs, field.Invalid(base.Child("httpsProxy"), engine.SanitizeProxyURL(httpsURL), "httpsProxy cannot be combined with authSecretRef"))
	}
	if httpURL != "" {
		if err := engine.ValidateProxyURL(httpURL, false); err != nil {
			errs = append(errs, field.Invalid(base.Child("httpProxy"), engine.SanitizeProxyURL(httpURL), err.Error()))
		}
	}
	if httpsURL != "" {
		if err := engine.ValidateProxyURL(httpsURL, false); err != nil {
			errs = append(errs, field.Invalid(base.Child("httpsProxy"), engine.SanitizeProxyURL(httpsURL), err.Error()))
		}
	}
	return errs
}
