#!/usr/bin/env bash
set -euo pipefail
export CGO_ENABLED=0 GOTOOLCHAIN=local
go version
export GOFLAGS="-trimpath"
go mod download
go mod verify
go mod tidy -diff
gofmt -d cmd internal
test -z "$(gofmt -l cmd internal)"
go vet ./...
go test -timeout 90s -count=1 -v ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -show verbose ./cmd/proxychecker
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -scan=package ./cmd/proxychecker
mkdir -p dist
go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.version=0.3.3-win.${GITHUB_SHA:0:12}" -o dist/ProxyChecker.exe ./cmd/proxychecker
go version -m dist/ProxyChecker.exe
dist/ProxyChecker.exe -version
# Smoke checks use synthetic data only. No credentials or external endpoints.
if dist/ProxyChecker.exe 'https://example.com/do-not-print' > denied.log 2>&1; then exit 1; fi
if grep -q 'do-not-print' denied.log; then exit 1; fi
printf '%s\n' 'vless://test@127.0.0.1:443?security=tls#Local' | dist/ProxyChecker.exe -speed-mb 0 | grep -F 'BLOCKED'
printf '%s\n' 'vless://test@127.0.0.1:443?security=tls#SensitiveLabel' | dist/ProxyChecker.exe -diagnose > check.log
grep -F '[OK]' check.log
if grep -q 'SensitiveLabel' check.log; then exit 1; fi
if printf '%s\n' 'https://127.0.0.1/private-token' | dist/ProxyChecker.exe -diagnose > deny.log 2>&1; then exit 1; fi
grep -F '[ADDRESS]' deny.log
if grep -q 'private-token' deny.log; then exit 1; fi
cp README.md dist/
printf '@echo off\r\n"%%~dp0ProxyChecker.exe" -follow-same-origin -speed-mb 0\r\npause\r\n' > dist/Check-Servers.cmd
printf '@echo off\r\n"%%~dp0ProxyChecker.exe" -follow-same-origin\r\npause\r\n' > dist/Check-Speed.cmd
(cd dist && sha256sum ProxyChecker.exe | tee SHA256SUMS.txt)
