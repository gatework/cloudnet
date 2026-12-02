GO ?= go
PACKAGES := ./... ./providers/aliyun/... ./cli/...

.PHONY: build test vet race check
build:
	$(GO) build -o bin/cloudnet ./cli/cmd/cloudnet

test:
	$(GO) test $(PACKAGES)

vet:
	$(GO) vet $(PACKAGES)

race:
	$(GO) test -race $(PACKAGES)

check: test vet

.PHONY: catalog
catalog: build
	python3 tools/update_catalog.py
	$(GO) build -o bin/cloudnet ./cli/cmd/cloudnet

.PHONY: verify-cli
verify-cli: build
	python3 tools/verify_cli.py
