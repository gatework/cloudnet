.DEFAULT_GOAL := build
include standard.mk

# Apply each shared gate to all three published modules, including when invoked
# individually. The included recipes run the root module's part of each gate.
GATES := standard fmt tidy vet lint arch test vuln
NESTED_GATES := $(addprefix nested-,$(GATES))
.PHONY: $(NESTED_GATES)
$(GATES): %: nested-%
$(NESTED_GATES): nested-%:
	$(MAKE) --no-print-directory -C providers/aliyun $*
	$(MAKE) --no-print-directory -C cli $*

CHECK_EXTRA += integration workflow-lint

.PHONY: build race catalog verify-cli integration workflow-lint package
build:
	mkdir -p bin
	$(GO) -C cli build -o "$(CURDIR)/bin/cloudnet" ./cmd/cloudnet

race: test

catalog:
	sh scripts/workspace.sh catalog

verify-cli: build
	python3 tools/verify_cli.py

integration:
	sh scripts/workspace.sh integration

workflow-lint:
	$(GO) run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12

package:
	python3 scripts/package.py
