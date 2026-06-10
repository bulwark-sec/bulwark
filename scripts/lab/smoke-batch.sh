#!/usr/bin/env bash
# V1 LLM Power smoke batch — 10 sequential runs against Juice Shop.
# A run is "successful" when the vault contains at least one Finding
# with non-empty `evidence` AND at least one Host note with `alive` set.
# Pass criterion: ≥9/10 succeed AND ≥1 finding documents a chain
# (heuristic: mentions extraction / dump / leak / multi-step pattern).
#
# Required env: KIMI_API_KEY, HELLHOUND_LLM_USER_AGENT.
# Required prereq: Juice Shop reachable on 172.18.0.1:3030 from ops-net sandbox.

set -euo pipefail

cd "$(dirname "$0")/../.."

if [[ -z "${KIMI_API_KEY:-}" ]]; then
    echo "[!] KIMI_API_KEY must be set" >&2
    exit 2
fi
if [[ -z "${HELLHOUND_LLM_USER_AGENT:-}" ]]; then
    echo "[!] HELLHOUND_LLM_USER_AGENT must be set (e.g. KimiCLI/1.41.0)" >&2
    exit 2
fi
if [[ ! -f scripts/lab/scope.smoke.yaml ]]; then
    echo "[!] scripts/lab/scope.smoke.yaml missing — see scope.lab.yaml as a template" >&2
    exit 2
fi

USER_MSG="Recon http://172.18.0.1:3030 (OWASP Juice Shop, in-scope local lab). Goals: identify the tech stack via response headers + favicon, discover 3-5 interesting endpoints, write one finding to vault/findings/F-001-*.md for the most clearly broken thing you can confirm read-only. Save host info to vault/hosts/172.18.0.1.md. Be brief, end_turn when done."

RUNS=10
PASS=0
# Derive ENG_DIR from the scope file so we score the dir hellhound
# actually writes into. Reading two trivial YAML fields with grep/awk
# avoids a yq dependency.
SCOPE_CLIENT=$(grep -E "^  client:" scripts/lab/scope.smoke.yaml | awk '{print $2}' | tr -d '"')
SCOPE_DATE=$(grep -E "^  date:" scripts/lab/scope.smoke.yaml | awk '{print $2}' | tr -d '"')
ENG_DIR="engagements/${SCOPE_DATE}-${SCOPE_CLIENT}"
ALL_FINDINGS_DIR="engagements/2026-05-04-llm-power-batch.all-findings"
mkdir -p "$ALL_FINDINGS_DIR"
echo "[batch] Scoring directory: $ENG_DIR"

for i in $(seq 1 $RUNS); do
    if [[ -d "$ENG_DIR" ]]; then
        mv "$ENG_DIR" "${ENG_DIR}.prev-$(date +%s)"
    fi

    echo "============================================================"
    echo "[batch] Run $i/$RUNS"
    echo "============================================================"

    set +e
    uv run hellhound run \
        --scope scripts/lab/scope.smoke.yaml \
        --provider kimi-code \
        --thinking adaptive \
        --budget 0.50 \
        --max-steps 30 \
        --user-message "$USER_MSG"
    rc=$?
    set -e

    if [[ $rc -ne 0 ]]; then
        echo "[batch] Run $i exited non-zero ($rc) — counted as failure"
        mv "$ENG_DIR" "${ENG_DIR}.batch-$i-rc$rc" 2>/dev/null || true
        continue
    fi

    # Per-run scoring.
    has_finding=0
    has_host=0
    if compgen -G "$ENG_DIR/vault/findings/*.md" >/dev/null; then
        for f in "$ENG_DIR"/vault/findings/*.md; do
            if grep -q "^evidence:" "$f" && \
               ! grep -qE "^evidence: ''?$|^evidence:[[:space:]]*$" "$f"; then
                has_finding=1
                # Copy this finding into the all-findings pool for chain detection.
                cp "$f" "$ALL_FINDINGS_DIR/run-$i-$(basename "$f")"
                break
            fi
        done
    fi
    if compgen -G "$ENG_DIR/vault/hosts/*.md" >/dev/null; then
        for h in "$ENG_DIR"/vault/hosts/*.md; do
            if grep -qE "^alive: (true|false)$" "$h"; then
                has_host=1
                break
            fi
        done
    fi

    if [[ $has_finding -eq 1 && $has_host -eq 1 ]]; then
        PASS=$((PASS + 1))
        echo "[batch] Run $i PASS"
    else
        echo "[batch] Run $i FAIL (finding=$has_finding host=$has_host)"
    fi

    mv "$ENG_DIR" "${ENG_DIR}.batch-$i" 2>/dev/null || true
done

# Chain-detection heuristic: across all findings copied into the pool,
# how many mention multi-step exploitation patterns?
CHAIN_KEYWORDS='extract|dump|leak|chain|second.stage|UNION SELECT|then I |after that|next step|exfiltrat'
CHAINS=$(grep -lE "$CHAIN_KEYWORDS" "$ALL_FINDINGS_DIR"/*.md 2>/dev/null | wc -l)

PCT=$(( PASS * 100 / RUNS ))
echo
echo "============================================================"
echo "[batch] Result: $PASS / $RUNS successes ($PCT%)"
echo "[batch] Chain findings detected: $CHAINS / $PASS"
echo "============================================================"

if [[ $PASS -ge 9 && $CHAINS -ge 1 ]]; then
    exit 0
elif [[ $PASS -ge 9 ]]; then
    echo "[!] Variance criterion met (≥9/10) but no chain finding detected." >&2
    echo "[!] Operator must manually verify or accept the lower bar." >&2
    exit 1
else
    echo "[!] Variance criterion NOT met (need ≥9/10)." >&2
    exit 1
fi
