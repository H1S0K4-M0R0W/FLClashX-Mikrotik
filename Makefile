.PHONY: build test lint docker-build docker-arm64 docker-amd64 export-arm64 export-amd64 release
build:
	mkdir -p dist
	CGO_ENABLED=0 go build -buildvcs=false -o dist/flclashx-router .
test:
	sh scripts/test.sh
lint:
	go vet -buildvcs=false ./...
	test -z "$$(gofmt -l *.go)"
docker-build: docker-amd64
docker-arm64 docker-amd64:
	sh scripts/build.sh
	docker buildx build --platform linux/$(@:docker-%=%) --load -t flclashx-router:0.1.0-fcx4-$(@:docker-%=%) .
export-arm64 export-amd64:
	sh scripts/build.sh
	sh scripts/export.sh $(@:export-%=%)
release: export-amd64 export-arm64 source
	python3 tests/archives.py
	python3 scripts/sbom.py
	cd dist && sha256sum flclashx-router-linux-*.tar flclashx-router-0.1.0-fcx4-src.tar.gz sbom-amd64.json sbom-arm64.json > SHA256SUMS

.PHONY: source
source:
	mkdir -p dist
	tar --owner=0 --group=0 --numeric-owner -czf dist/flclashx-router-0.1.0-fcx4-src.tar.gz --exclude='*.pyc' --exclude='__pycache__' *.go README.md CHANGELOG.md LICENSE Dockerfile Makefile go.mod go.sum docker-compose.yml .dockerignore .env.example .gitignore .github docs scripts configs tests vendor web

.PHONY: gateway
gateway:
	sh scripts/build.sh
	sh scripts/gateway.sh amd64 arm64
	python3 tests/archives.py --gateway
	python3 scripts/sbom.py --gateway
	cd dist && sha256sum flclashx-router-gateway-*.tar sbom-gateway-*.json > SHA256SUMS.gateway

.PHONY: fcx4
fcx4: release gateway
	cd dist && sha256sum -c SHA256SUMS && sha256sum -c SHA256SUMS.gateway
