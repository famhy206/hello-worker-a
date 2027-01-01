.PHONY: validate verify test test_fancy acceptance-test coverage setup make_necessary_dirs build compile check clean install lint validate-log-fields ssh-audit-test ssh-audit-generate-policy

# Use bash with pipefail so failures in a pipeline (e.g. `curl | tar`) are not
# masked by the exit status of the last command in the pipe.
SHELL := /usr/bin/env bash
.SHELLFLAGS := -o pipefail -c

FIPS_MODE ?= 0
OS := $(shell uname | tr A-Z a-z)
GO_SOURCES := $(shell git ls-files \*.go)
VERSION_STRING := $(shell git describe --match v* 2>/dev/null || awk '$$0="v"$$0' VERSION 2>/dev/null || echo unknown)
DATE_FMT = +%Y%m%d.%H%M%S
ifdef SOURCE_DATE_EPOCH
	BUILD_TIME := $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" "$(DATE_FMT)" 2>/dev/null || date -u -r "$(SOURCE_DATE_EPOCH)" "$(DATE_FMT)" 2>/dev/null || date -u "$(DATE_FMT)")
else
	BUILD_TIME := $(shell date -u "$(DATE_FMT)")
endif
GO_TAGS := tracer_static tracer_static_jaeger continuous_profiler_stackdriver

ARCH ?= $(shell uname -m | sed -e 's/x86_64/amd64/' | sed -e 's/aarch64/arm64/')

GOTESTSUM_VERSION := 1.12.0
GOTESTSUM_FILE := support/bin/gotestsum-${GOTESTSUM_VERSION}

# Read from .tool-versions so Renovate updates there also apply to `make lint`.
GOLANGCI_LINT_VERSION := $(shell awk '$$1 == "golangci-lint" { print $$2 }' .tool-versions 2>/dev/null)
GOLANGCI_LINT_FILE := support/bin/golangci-lint-${GOLANGCI_LINT_VERSION}

LABKIT_VALIDATE_VERSION := v2.72.1

SSH_AUDIT_VERSION := 3.9.0
SSH_AUDIT_DIR := support/bin/ssh-audit-${SSH_AUDIT_VERSION}
SSH_AUDIT_FILE := ${SSH_AUDIT_DIR}/ssh-audit.py

# ssh-audit policy to check against / regenerate. Override for the FIPS build.
SSH_AUDIT_POLICY ?= support/ssh-audit/gitlab-sshd.policy

export GOFLAGS := -mod=readonly

ifeq (${FIPS_MODE}, 1)
    GO_TAGS += fips

    # Keep cgo on so FIPS builds still include GSSAPI support.
    export CGO_ENABLED=1

    # FIPS builds use the Go Cryptographic Module. Keep the module version the
    # environment or the toolchain's go.env selects, as CNG's does, and default
    # to v1.26.0-cd900eea otherwise. Its CMVP certificate, #5581, covers only
    # that snapshot, which ships with Go 1.26.12, 1.27.5 and later. Go refuses
    # the pinned hash on earlier releases, which carry an uncertified v1.26.0.
    # See https://go.dev/doc/security/fips140.
    # Omnibus and CNG no longer build with golang-fips and
    # GOEXPERIMENT=boringcrypto.
    ifeq ($(filter-out off,$(shell go env GOFIPS140 2>/dev/null)),)
        export GOFIPS140 := v1.26.0-cd900eea
    endif
endif

ifneq (${CGO_ENABLED}, 0)
	GO_TAGS += gssapi
endif

ifeq (${OS}, darwin) # Mac OS
    BREW_PREFIX := $(shell brew --prefix 2>/dev/null || echo "/opt/homebrew")

    # To be able to compile gssapi library
    export CGO_CFLAGS="-I$(BREW_PREFIX)/opt/heimdal/include"
endif

GOBUILD_FLAGS := -ldflags "-X main.Version=$(VERSION_STRING) -X main.BuildTime=$(BUILD_TIME)" -tags "$(GO_TAGS)" -mod=mod

PREFIX ?= /usr/local

build: compile

validate: verify test

verify: 
	gofmt -s -l $(GO_SOURCES) | awk '{ print } END { if (NR > 0) { print "Please run make fmt"; exit 1 } }'

fmt:
	gofmt -w -s $(GO_SOURCES)

test: 
	go test -cover -coverprofile=cover.out -count 1 -tags "$(GO_TAGS)" ./...

test_fancy: ${GOTESTSUM_FILE}
	@${GOTESTSUM_FILE} --version
	@${GOTESTSUM_FILE} --junitfile ./cover.xml --format pkgname -- -coverprofile=./cover.out -covermode=atomic -timeout 1m -count 1 -tags "$(GO_TAGS)" ./...

${GOTESTSUM_FILE}:
	mkdir -p $(shell dirname ${GOTESTSUM_FILE})
	curl -fL --retry 5 --retry-all-errors https://github.com/gotestyourself/gotestsum/releases/download/v${GOTESTSUM_VERSION}/gotestsum_${GOTESTSUM_VERSION}_${OS}_${ARCH}.tar.gz | tar -zOxf - gotestsum > ${GOTESTSUM_FILE} && chmod +x ${GOTESTSUM_FILE}

test_race:
	go test -race -timeout 1m -count 1 ./... -v

acceptance-test:
	go test -tags=acceptance -count=1 -timeout=5m ./acceptance/...

# ssh-audit ships as a package (ssh-audit.py is a thin launcher that imports the
# ssh_audit package next to it), so we extract the whole release tree.
${SSH_AUDIT_FILE}:
	mkdir -p ${SSH_AUDIT_DIR}
	curl -fL --retry 5 --retry-all-errors https://github.com/jtesta/ssh-audit/releases/download/v${SSH_AUDIT_VERSION}/v${SSH_AUDIT_VERSION}.tar.gz | tar -zxf - -C ${SSH_AUDIT_DIR} --strip-components=1
	chmod +x ${SSH_AUDIT_FILE}

# Verify gitlab-sshd's negotiated algorithms against the committed ssh-audit policy.
ssh-audit-test: compile ${SSH_AUDIT_FILE}
	SSH_AUDIT="${SSH_AUDIT_FILE}" support/ssh-audit/run.sh check "${SSH_AUDIT_POLICY}"

# Regenerate the ssh-audit policy after an intentional algorithm change.
ssh-audit-generate-policy: compile ${SSH_AUDIT_FILE}
	SSH_AUDIT="${SSH_AUDIT_FILE}" support/ssh-audit/run.sh make-policy "${SSH_AUDIT_POLICY}"

coverage:
	[ -f cover.out ] && go tool cover -func cover.out

lint:
	@support/lint.sh ./...

validate-log-fields:
	go run gitlab.com/gitlab-org/labkit/v2/cmd/validate-log-fields@${LABKIT_VALIDATE_VERSION} .

golangci: ${GOLANGCI_LINT_FILE}
	@${GOLANGCI_LINT_FILE} run --issues-exit-code 0 --output.text.print-issued-lines=false ${GOLANGCI_LINT_ARGS}

${GOLANGCI_LINT_FILE}:
	@[ -n "${GOLANGCI_LINT_VERSION}" ] || { echo "golangci-lint version not found in .tool-versions" >&2; exit 1; }
	@mkdir -p $(shell dirname ${GOLANGCI_LINT_FILE})
	@curl -fL --retry 5 --retry-all-errors https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}/golangci-lint-${GOLANGCI_LINT_VERSION}-${OS}-${ARCH}.tar.gz | tar --strip-components 1 -zOxf - golangci-lint-${GOLANGCI_LINT_VERSION}-${OS}-${ARCH}/golangci-lint > ${GOLANGCI_LINT_FILE} && chmod +x ${GOLANGCI_LINT_FILE}

setup: make_necessary_dirs bin/gitlab-shell

make_necessary_dirs:
	go run ./support/make_necessary_dirs

compile: bin/gitlab-shell bin/gitlab-sshd

bin:
	mkdir -p bin

bin/gitlab-shell: bin $(GO_SOURCES)
	go build $(GOBUILD_FLAGS) -o $(CURDIR)/bin ./cmd/...

bin/gitlab-sshd: bin $(GO_SOURCES)
	go build $(GOBUILD_FLAGS) -o $(CURDIR)/bin/gitlab-sshd ./cmd/gitlab-sshd

check:
	bin/gitlab-shell-check

clean:
	rm -f bin/*

install: compile
	mkdir -p $(DESTDIR)$(PREFIX)/bin/
	install -m755 bin/gitlab-shell-check $(DESTDIR)$(PREFIX)/bin/
	install -m755 bin/gitlab-shell $(DESTDIR)$(PREFIX)/bin/
	install -m755 bin/gitlab-shell-authorized-keys-check $(DESTDIR)$(PREFIX)/bin/
	install -m755 bin/gitlab-shell-authorized-principals-check $(DESTDIR)$(PREFIX)/bin/
	install -m755 bin/gitlab-sshd $(DESTDIR)$(PREFIX)/bin/
