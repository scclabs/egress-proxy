IMG ?= ghcr.io/scclabs/egress-proxy:latest
CONTAINER_TOOL ?= docker
HELM ?= helm
HELM_CHART ?= charts/egress-proxy
GOLANGCI_LINT ?= golangci-lint
CONTROLLER_GEN ?= controller-gen
SETUP_ENVTEST ?= setup-envtest
ENVTEST_K8S_VERSION ?= 1.37.0
YEAR ?= $(shell date +%Y)

SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: ## Generate CRD and RBAC manifests.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd paths="./..." output:crd:artifacts:config=config/crd/bases output:rbac:artifacts:config=config/rbac
	@$(MAKE) --no-print-directory crds-to-chart

.PHONY: crds-to-chart
crds-to-chart: ## Copy generated CRDs into the Helm chart crds/ directory.
	mkdir -p $(HELM_CHART)/crds
	@for f in config/crd/bases/*.yaml; do \
		cp "$$f" "$(HELM_CHART)/crds/$$(basename $$f)"; \
		printf '\n# Installed once by Helm from crds/; not templated and never deleted by "helm uninstall".\n' >> "$(HELM_CHART)/crds/$$(basename $$f)"; \
	done

.PHONY: generate
generate: ## Generate DeepCopy methods.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt",year=$(YEAR) paths="./..."

.PHONY: verify-generated
verify-generated: manifests generate ## Verify generated manifests and DeepCopy files are up to date.
	git diff --exit-code -- api/ config/ $(HELM_CHART)/crds/

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: manifests generate fmt vet ## Run unit and envtest integration tests.
	KUBEBUILDER_ASSETS="$$($(SETUP_ENVTEST) use $(ENVTEST_K8S_VERSION) -p path)" go test -race -coverprofile=cover.out ./api/... ./cmd/... ./internal/...

.PHONY: test-e2e
test-e2e: manifests generate fmt vet ## Run full real-binary automated E2E test suite.
	KUBEBUILDER_ASSETS="$$($(SETUP_ENVTEST) use $(ENVTEST_K8S_VERSION) -p path)" go test -v -race -count=1 ./test/e2e/...

.PHONY: bench
bench: ## Run performance benchmarks with allocation stats.
	go test -run=^$$ -bench=. -benchmem ./internal/engine ./internal/webhook

.PHONY: build
build: fmt vet ## Build operator manager binary into bin/.
	mkdir -p bin
	go build -o bin/egress-proxy ./cmd/manager

.PHONY: lint
lint: ## Run golangci-lint.
	$(GOLANGCI_LINT) run

.PHONY: helm-lint
helm-lint: ## Lint the Helm chart.
	$(HELM) lint $(HELM_CHART)

.PHONY: helm-template
helm-template: ## Render the Helm chart for both direct-egress and air-gapped modes.
	$(HELM) template egress-proxy $(HELM_CHART) --namespace egress-proxy-system >/dev/null
	$(HELM) template egress-proxy $(HELM_CHART) --namespace egress-proxy-system \
		--set publicProxy.enabled=true \
		--set publicProxy.hpa.enabled=true \
		--set publicProxy.networkPolicy.ciliumNodeLocalDNS=true \
		--set injector.defaultEnabled=true \
		--set injector.tenantProxyNetworkPolicy.ciliumNodeLocalDNS=true \
		--set webhook.certManager.enabled=true \
		--set webhook.certManager.issuerRef.name=selfsigned-cluster-issuer >/dev/null

.PHONY: docker-build
docker-build: ## Build manager container image.
	$(CONTAINER_TOOL) build -t $(IMG) .
