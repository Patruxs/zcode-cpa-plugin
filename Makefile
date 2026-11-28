# zcode-cpa-plugin Makefile
#
#   make build          → zcode-v<ver>.dylib|.so for the host OS (cgo)
#   make install        → copy the host build into $(PLUGINS_DIR)/$(GOOS)/$(GOARCH)/
#   make build-linux    → dist/zcode-v<ver>-linux-$(ARCH).so, built in $(GO_IMAGE) via docker
#                         (Debian 12 glibc: needs only GLIBC ≤ 2.34 → runs on Ubuntu 22.04+)
#   make zcode-api      → fetch the pinned zcode-api solver source into zcode-api/
#   make solver         → captcha-sidecar/captcha-solver for the host OS (bun)
#   make solver-linux   → dist/captcha-solver-linux-<x64|arm64> (bun cross-compile)
#   make dist           → linux plugin + solver for $(ARCH) + checksums.txt in dist/
#   make test / vet / smoke / clean
#
# The plugin version has one source of truth: pluginVersion in state.go.

PLUGIN_ID   := zcode
VERSION     := $(shell sed -n 's/^[[:space:]]*pluginVersion[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' state.go)
GO          ?= go
GOOS        := $(shell $(GO) env GOOS)
GOARCH      := $(shell $(GO) env GOARCH)
EXT         := $(if $(filter darwin,$(GOOS)),.dylib,$(if $(filter windows,$(GOOS)),.dll,.so))
OUT         := $(PLUGIN_ID)-v$(VERSION)$(EXT)
PLUGINS_DIR ?= $(HOME)/.cli-proxy-api/plugins

ARCH        ?= amd64
BUN_ARCH    := $(if $(filter arm64,$(ARCH)),arm64,x64)
GO_IMAGE    ?= golang:1.26-bookworm
BUN         ?= bun
SHA256      := $(if $(shell command -v sha256sum 2>/dev/null),sha256sum,shasum -a 256)

# captcha-sidecar/main.ts imports ../zcode-api/src/proxy/captcha-happy.ts.
# Pinned: upstream main moves and the solver API it exposes is not stable.
ZCODE_API_REPO ?= https://github.com/TriDefender/zcode-api.git
ZCODE_API_REF  ?= 5b1c1b56e478deced11cc56a9149daa4ce08dabb

.PHONY: build install build-linux zcode-api solver solver-linux dist test vet smoke clean version

version:
	@echo $(VERSION)

build:
	CGO_ENABLED=1 $(GO) build -trimpath -buildmode=c-shared -o $(OUT) .
	@rm -f $(basename $(OUT)).h

install: build
	mkdir -p "$(PLUGINS_DIR)/$(GOOS)/$(GOARCH)"
	cp "$(OUT)" "$(PLUGINS_DIR)/$(GOOS)/$(GOARCH)/"
	@echo "installed: $(PLUGINS_DIR)/$(GOOS)/$(GOARCH)/$(OUT)"

build-linux:
	@mkdir -p dist
	docker run --rm --platform linux/$(ARCH) -v "$(CURDIR):/src" -w /src \
		-u "$$(id -u):$$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/.gocache -e GOMODCACHE=/tmp/.gomod \
		-e CGO_ENABLED=1 -e GOOS=linux -e GOARCH=$(ARCH) \
		$(GO_IMAGE) sh -ec '\
			go build -trimpath -buildvcs=false -buildmode=c-shared \
				-o dist/$(PLUGIN_ID)-v$(VERSION)-linux-$(ARCH).so . ; \
			rm -f dist/$(PLUGIN_ID)-v$(VERSION)-linux-$(ARCH).h'
	@echo "built: dist/$(PLUGIN_ID)-v$(VERSION)-linux-$(ARCH).so"

zcode-api/.ready:
	rm -rf zcode-api
	git init -q zcode-api
	git -C zcode-api fetch -q --depth 1 $(ZCODE_API_REPO) $(ZCODE_API_REF)
	git -C zcode-api checkout -q --detach FETCH_HEAD
	cd zcode-api && $(BUN) install --frozen-lockfile && $(BUN) run scripts/build-fork-worker.ts
	touch $@

zcode-api: zcode-api/.ready

solver: zcode-api/.ready
	cd captcha-sidecar && $(BUN) build --compile --outfile captcha-solver main.ts

solver-linux: zcode-api/.ready
	@mkdir -p dist
	cd captcha-sidecar && $(BUN) build --compile --target=bun-linux-$(BUN_ARCH) \
		--outfile ../dist/captcha-solver-linux-$(BUN_ARCH) main.ts

dist: build-linux solver-linux
	cd dist && $(SHA256) $(PLUGIN_ID)-v$(VERSION)-linux-$(ARCH).so captcha-solver-linux-$(BUN_ARCH) > checksums.txt
	@echo "dist/ ready:" && ls -l dist

test:
	$(GO) test ./... -count=1

vet:
	$(GO) vet ./...

smoke: build
	cd tools/plugintest && $(GO) build -o plugintest . && ./plugintest ../../$(OUT)

clean:
	rm -f $(OUT) $(basename $(OUT)).h tools/plugintest/plugintest captcha-sidecar/captcha-solver*
	rm -rf dist
