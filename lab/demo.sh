#!/usr/bin/env bash
# Dolos demo: the whole story in one command, on the bundled practice lab.
#
#   start a fresh lab -> run the AI-like subnet_recon scenario through the cage ->
#   normalize the sensor logs to ASIM -> load them into Kusto -> run every detection -> report
#
# Needs only Docker with Compose v2: no real network, no Azure tenant, no cloud AI.
# Options (environment): SEED=7 replays/varies the run, SPEED=4 shortens the agent's pauses,
# KEEP=0 stops the lab afterwards (default: keep it running to explore). The local model
# (Ollama, inside the lab) drives the run: run `make lab-llm-pull` once first. PLANNER=scripted
# runs the fixed test scenario instead (no AI), as CI does.
set -euo pipefail

cd "$(dirname "$0")/.."
COMPOSE=(docker compose -f lab/docker-compose.yml)
SEED=${SEED:-}
SPEED=${SPEED:-}
KEEP=${KEEP:-1}
PLANNER=${PLANNER:-llm}
CONFIG=config/lab.yaml
PROFILE=()
case "$PLANNER" in
  scripted) ;;
  llm) CONFIG=config/lab-llm.yaml; PROFILE=(--profile llm) ;;
  *) echo "PLANNER must be scripted or llm" >&2; exit 2 ;;
esac

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

bold "Dolos demo: read-only AI-driven recon against the practice lab"

# --- prerequisites ------------------------------------------------------------------
command -v docker >/dev/null || die "Docker is not installed (https://docs.docker.com/engine/install/)"
docker info >/dev/null 2>&1 || die "cannot talk to Docker: is it running, and may this user use it?"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing ('docker compose ...')"
free_gb=$(df -Pk . | awk 'NR==2 {print int($4 / 1048576)}')
if [ "$free_gb" -lt 5 ]; then
  echo "warning: only ${free_gb} GB free disk; the first run downloads about 3 GB of images"
fi
cat <<'EOF'
Note: the lab includes Microsoft's Kusto emulator. Starting it accepts Microsoft's EULA for
that emulator (see docs/practice-lab.md). Remove the `kusto` service from lab/docker-compose.yml if you
do not want that.
EOF

# --- 1. fresh lab -------------------------------------------------------------------
bold "[1/5] Starting a fresh practice lab (the first run builds images; give it a few minutes)"
"${COMPOSE[@]}" --profile llm down --remove-orphans >/dev/null 2>&1 || true
# Logs from an earlier run are root-owned (written inside containers): remove them in a container.
if [ -d out/lab ] || [ -f out/audit.jsonl ]; then
  "${COMPOSE[@]}" build -q attacker
  "${COMPOSE[@]}" run --rm --no-deps --entrypoint rm attacker \
    -rf /app/out/lab /app/out/audit.jsonl /app/out/report.md /app/out/report.json
  "${COMPOSE[@]}" down >/dev/null 2>&1 || true
fi
mkdir -p out/lab/web out/lab/ssh out/lab/smb out/lab/zeek
"${COMPOSE[@]}" "${PROFILE[@]}" up -d --build --wait --quiet-pull
if [ "$PLANNER" = "llm" ]; then
  model=$(sed -n 's/^  model: *//p' "$CONFIG")
  "${COMPOSE[@]}" exec -T ollama ollama list | grep -q "^${model}" \
    || die "the model ${model} is not downloaded yet: run 'make lab-llm-pull' once (about 2 GB)"
  echo "Follow-ups will be chosen by the local model ${model} (CPU: allow a few minutes)."
fi

# --- 2. the scenario ----------------------------------------------------------------
bold "[2/5] Running the subnet_recon scenario: the planner proposes, the cage decides"
run_args=(pta run "$CONFIG")
[ -n "$SEED" ] && run_args+=(--seed "$SEED")
[ -n "$SPEED" ] && run_args+=(--speed "$SPEED")
"${COMPOSE[@]}" exec -T attacker "${run_args[@]}"

# --- 3. telemetry -------------------------------------------------------------------
bold "[3/5] Waiting for the sensors to flush (Zeek reports a connection when it ends)"
sleep 12

bold "[4/5] Normalizing the logs to Microsoft Sentinel ASIM and loading them into Kusto"
"${COMPOSE[@]}" run --rm -T pipeline pta load-kusto

# --- 4. detections ------------------------------------------------------------------
bold "[5/5] Running every detection against the telemetry"
status=0
"${COMPOSE[@]}" run --rm -T pipeline pta evaluate || status=$?

bold "Done"
cat <<EOF
Report:        out/report.md (and out/report.json)
Audit log:     out/audit.jsonl   (check it: docker compose -f lab/docker-compose.yml exec attacker pta verify-audit out/audit.jsonl)
Sensor logs:   out/lab/
EOF

if [ "$KEEP" = "1" ]; then
  cat <<'EOF'

The lab is still running. Try:
  make kql Q="ASimNetworkSessionLogs | summarize count() by EventProduct, EventResult"
  SEED=7 make demo     # another run, another path through the network
  make lab-down        # stop the lab (logs are kept)
EOF
else
  "${COMPOSE[@]}" --profile llm down >/dev/null
  echo "The lab has been stopped (KEEP=0)."
fi
exit "$status"
