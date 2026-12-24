IMG ?= ghcr.io/scclabs/egress-proxy-injector:latest
CONTAINER_TOOL ?= docker
HELM ?= helm
HELM_CHART ?= charts/egress-proxy
GOLANGCI_LINT ?= golangci-lint

SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: fmt vet ## Run unit tests.
	go test -race -coverprofile=cover.out ./...

.PHONY: build
build: fmt vet ## Build injector binary into bin/.
	mkdir -p bin
	go build -o bin/egress-proxy-injector ./cmd/injector

.PHONY: lint
lint: ## Run golangci-lint.
	$(GOLANGCI_LINT) run

.PHONY: helm-lint
helm-lint: ## Lint the Helm chart.
	$(HELM) lint $(HELM_CHART)

.PHONY: docker-build
docker-build: ## Build injector container image.
	$(CONTAINER_TOOL) build -t $(IMG) .
