# XCP — common tasks. `make help` lists everything.
.DEFAULT_GOAL := help
PY ?= python3

help: ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## install python dependencies
	$(PY) -m pip install -r requirements.txt

demo: ## run the end-to-end demo (no setup needed)
	$(PY) examples/end_to_end.py

test: ## run every test suite
	@echo "── core protocol ──"      && $(PY) tests/test_e2e.py
	@echo "── self-serve layer ──"   && $(PY) tests/test_selfserve.py
	@echo "── providers ──"          && $(PY) tests/test_providers.py
	@echo "── federation ──"         && $(PY) tests/test_federation.py
	@echo "── node identity ──"      && $(PY) tests/test_identity.py
	@echo "── two real nodes ──"     && $(PY) tests/test_two_node.py
	@echo "── private federation ──" && $(PY) tests/test_private_federation.py
	@echo "── cluster membership ──" && $(PY) tests/test_cluster.py
	@echo "── cross-boundary A2A ──" && $(PY) tests/test_delegation_boundary.py
	@echo "── locality + residency ──" && $(PY) tests/test_locality.py
	@echo "── performance ──"        && $(PY) tests/test_performance.py
	@echo "── triage + runbook ──"   && $(PY) tests/test_triage.py
	@echo "── telemetry ──"          && $(PY) tests/test_telemetry.py
	@echo "── config drift ──"       && $(PY) tests/test_config_drift.py
	@echo "── routing (RFC 9522) ──" && $(PY) tests/test_routing.py
	@echo "── paid transport ──"     && $(PY) tests/test_transport.py
	@echo "── abuse controls ──"     && $(PY) tests/test_limits.py
	@echo "── packaging ──"          && $(PY) tests/test_packaging.py
	@echo "── SDK contract ──"       && $(PY) tests/test_sdk_contract.py
	@echo "── config profiles ──"    && $(PY) tests/test_config_profiles.py
	@echo "── decision engine ──"    && $(PY) tests/test_engine.py
	@echo "── documentation ──"      && $(PY) tests/test_docs.py
	@echo "── drafts ──"             && $(PY) tests/test_drafts.py
	@echo "── registrar ──"          && $(PY) tests/test_registrar.py
	@echo "── mandates ──"           && $(PY) tests/test_mandate.py
	@echo "── brakes ──"             && $(PY) tests/test_brakes.py
	@echo "── tracing ──"            && $(PY) tests/test_trace.py
	@echo "── paved lane ──"         && $(PY) tests/test_lane.py
	@echo "── standard MCP ──"      && $(PY) tests/test_mcp.py
	@echo "── post-quantum ──"       && $(PY) tests/test_pq.py
	@echo "── compiled gateway ──"   && $(PY) tests/test_fastpath.py
	@echo "── QUIC ──"               && $(PY) tests/test_quic.py
	@echo "── QUIC, the draft ──"    && $(PY) tests/test_xcp_quic.py
	@echo "── agent addresses ──"    && $(PY) tests/test_agent_addresses.py
	@echo "── adversarial ──"       && $(PY) tests/test_adversarial.py
	@echo "── hardening ──"         && $(PY) tests/test_hardening.py
	@echo "── shared state ──"      && $(PY) tests/test_shared.py
	@echo "── node trust ──"        && $(PY) tests/test_node_trust.py
	@echo "── oauth ──"              && $(PY) tests/test_oauth.py
	@echo "── auth tiers ──"         && $(PY) tests/test_authtier.py
	@echo "── purpose ──"            && $(PY) tests/test_purpose.py
	@echo "── security audit ──"     && $(PY) tests/test_admin_and_peering.py
	@echo "── directory + seeds ──"  && $(PY) tests/test_directory.py
	@echo "── synthetic checks ──" && $(PY) tests/test_monitor.py
	@echo "── open door ──"  && $(PY) tests/test_door.py
	@echo "── bridge ──"  && $(PY) tests/test_bridge.py
	@echo "── marketplaces ──"  && $(PY) tests/test_marketplaces.py
	@echo "── AWS deployment ──"     && $(PY) tests/test_aws_deploy.py
	@echo "── conformance ──"        && $(PY) tests/test_conformance.py
	@echo "── version negotiation ──" && $(PY) tests/test_version.py
	@echo "── contracts ──"          && $(PY) tests/test_contracts.py
	@echo "── oauth bridge ──"       && $(PY) tests/test_oauth_bridge.py
	@echo "── delegation ──"         && $(PY) tests/test_delegation.py
	@echo "── privacy ──"            && $(PY) tests/test_privacy.py
	@echo "── covenants ──"          && $(PY) tests/test_covenants.py
	@echo "── vault + connectors ──" && $(PY) tests/test_vault.py
	@echo "── receipts ──"           && $(PY) tests/test_receipts.py
	@echo "── trust firewall ──"     && $(PY) tests/test_trustfirewall.py
	@echo "── trust boundary ──"    && $(PY) tests/test_trust_boundary.py
	@echo "── security library ──"   && $(PY) security/tests/test_xcpsec.py
	@echo "── sandbox ──"            && $(PY) security/tests/test_sandbox.py

fast: ## build the compiled gateway (needs Go)
	cd core/fastpath && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o xcp-fast .

lint: ## byte-compile everything
	@find . -name '*.py' -not -path './.git/*' -exec $(PY) -m py_compile {} + && echo "ok"

certs: ## generate a local mTLS dev PKI
	bash deploy/gen-certs.sh

up: ## run the stack with docker compose
	docker compose -f deploy/docker-compose.yml up --build

image: ## build the container image locally
	docker build -t xcp:dev .

publish: ## generate ARD catalog + MCP manifest from xcp.toml
	./xcp publish --introspect

docs-sync: ## mirror component READMEs into docs/
	$(PY) scripts/sync-docs.py

docs: docs-sync ## build the documentation site
	mkdocs build --strict

docs-serve: docs-sync ## preview the docs site locally
	mkdocs serve

contracts: ## compile the Solidity and regenerate ABIs
	$(PY) scripts/compile-contracts.py

analysis: ## adversarial analysis: fuzzing + cross-implementation differential
	$(PY) security/analysis/fuzz_binding.py
	$(PY) security/analysis/differential.py

bench: ## measure protocol primitives and gateway overhead
	$(PY) bench/micro.py
	$(PY) bench/gateway.py

bench-quic: ## compare QUIC with TCP on poor networks (Linux, root, Go)
	$(PY) bench/quic.py

clean: ## remove caches and build output
	@find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
	@find . -name '*.pyc' -delete 2>/dev/null || true
	@rm -rf dist site deploy/certs/*.crt deploy/certs/*.key deploy/certs/*.srl
	@echo "cleaned"

.PHONY: help install demo test lint certs up image contracts bench bench-quic analysis publish docs docs-sync docs-serve clean
