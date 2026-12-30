GO      ?= go
LDFLAGS := -s -w
VERSION := $(shell cat internal/version/VERSION)

.PHONY: all linux windows macos mac-app mac-install check resources
all: check linux windows macos

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/wgsplit ./cmd/wgsplit

windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/wgsplit.exe ./cmd/wgsplit
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -tags desktop,production -ldflags "$(LDFLAGS) -H windowsgui" -o dist/wgsplit-gui.exe ./cmd/wgsplit-gui

# Командная строка и служба для Mac; собирается на любой ОС.
macos:
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/wgsplit-macos-arm64 ./cmd/wgsplit
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/wgsplit-macos-amd64 ./cmd/wgsplit

# Окно для Mac; собирается только на самом Mac с Xcode Command Line Tools.
APP     := dist/wgsplit.app
MAC_MIN := -mmacosx-version-min=13.0
mac-app:
	@test "$$(uname)" = Darwin || { echo "wgsplit.app собирается только на Mac"; exit 1; }
	@xcode-select -p >/dev/null 2>&1 || { echo "Установите инструменты Apple: xcode-select --install"; exit 1; }
	rm -rf $(APP)
	mkdir -p $(APP)/Contents/MacOS $(APP)/Contents/Resources
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(APP)/Contents/MacOS/wgsplit ./cmd/wgsplit
	CGO_ENABLED=1 CGO_CFLAGS="$(MAC_MIN)" CGO_LDFLAGS="-framework UniformTypeIdentifiers $(MAC_MIN)" \
		$(GO) build -trimpath -tags desktop,production -ldflags "$(LDFLAGS)" -o $(APP)/Contents/MacOS/wgsplit-gui ./cmd/wgsplit-gui
	cp cmd/wgsplit-gui/macos/Info.plist $(APP)/Contents/
	plutil -replace CFBundleShortVersionString -string $(VERSION) $(APP)/Contents/Info.plist
	plutil -replace CFBundleVersion -string $(VERSION) $(APP)/Contents/Info.plist
	cp cmd/wgsplit-gui/macos/icon.icns $(APP)/Contents/Resources/
	codesign --force --sign - $(APP)/Contents/MacOS/wgsplit
	codesign --force --sign - $(APP)

mac-install: mac-app
	rm -rf /Applications/wgsplit.app
	ditto $(APP) /Applications/wgsplit.app
	open /Applications/wgsplit.app

check:
	$(GO) vet ./...
	GOOS=windows $(GO) vet -tags desktop,production ./...
	CGO_ENABLED=0 GOOS=darwin $(GO) vet ./cmd/wgsplit ./internal/...
	$(GO) test ./...

# Значок, манифест и версия окна в свойствах файла; нужен после смены
# internal/version/VERSION и правки cmd/wgsplit-gui/winres.
resources:
	cd cmd/wgsplit-gui && $(GO) run github.com/tc-hib/go-winres@latest make --arch amd64 --out rsrc --file-version $(VERSION).0 --product-version $(VERSION).0
