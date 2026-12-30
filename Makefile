.PHONY: help install-hooks test benchmark vulncheck build clean

help:
	@echo "aegispay-sec-engine (Repo 5) - Comandos principales:"
	@echo "  make install-hooks   Activa el hook pre-commit (Betterleaks v2 + go vet)"
	@echo "  make test            Ejecuta gofmt check, go vet y tests con -race"
	@echo "  make benchmark       Ejecuta el benchmark de precision/FN sobre fixtures versionados"
	@echo "  make vulncheck       Ejecuta govulncheck ./..."
	@echo "  make build           Compila bin/sec-engine (Go puro, cero dependencias externas)"
	@echo "  make clean           Elimina bin/"

install-hooks:
	chmod +x scripts/git-hooks/pre-commit
	git config core.hooksPath scripts/git-hooks
	@echo "Betterleaks v2 + go vet pre-commit hook enabled."

test:
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "Unformatted Go files:"; echo "$$unformatted"; exit 1; fi
	go vet ./...
	go test -race -count=1 -v ./...

benchmark:
	go test -race -count=1 -v ./internal/policy -run TestGateBenchmarkPrecisionAndFalseNegatives

vulncheck:
	govulncheck ./...

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=0.1.0" -o bin/sec-engine ./cmd/sec-engine
	@echo "Built bin/sec-engine"

clean:
	rm -rf bin/
