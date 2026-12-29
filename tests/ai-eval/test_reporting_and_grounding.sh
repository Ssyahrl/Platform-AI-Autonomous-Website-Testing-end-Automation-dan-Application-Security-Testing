#!/usr/bin/env bash
# SENTRIQ AI Evaluation Suite: ReportingAgent grounding/fallback, Security/SourceAudit agents,
# Orchestrator engine, Router Privacy Gate, and live Ollama reachability check.
set -euo pipefail

echo "[ai-eval] Running AI orchestrator, router Privacy Gate, engine, and agents tests"
go test -race ./services/ai-orchestrator/...

echo "[ai-eval] Running deterministic confirmation validator tests (outside E7-T04-1 checkpoint)"
go test -v ./apps/api/internal/secassessment -run 'TestValidateAutomatedConfirmation|TestContradictionGuard'

echo "[ai-eval] Probing local Ollama endpoint (127.0.0.1:11434)"
curl -fsS --max-time 5 http://127.0.0.1:11434/api/tags | head -c 300
echo ""
echo "[ai-eval] PASS"
