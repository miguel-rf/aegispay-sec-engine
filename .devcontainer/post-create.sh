#!/usr/bin/env bash
set -euo pipefail

go version
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install github.com/betterleaks/betterleaks/v2@v2.0.3
betterleaks config check --config .betterleaks.toml

if [ -d ".git" ]; then
  chmod +x scripts/git-hooks/pre-commit
  git config core.hooksPath scripts/git-hooks
fi
