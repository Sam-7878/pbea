#!/usr/bin/env bash
# Task 208 Linux campaigns, one at a time (timing-sensitive; no GPU work meanwhile).
# Order: main drift, main ops (P-heal-nb, D7, P-heal+B5t, 207 modes), sensitivity drift/ops,
# T-flap on the transition plane. A CPU probe logs the load average every 60 s.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
R=projects/pbea/results/208_pre_submission/raw
E=projects/pbea/evaluation/p208
mkdir -p $R/blame/linux $R/fairness/linux $R/selftest
( while true; do echo "$(date -Iseconds) $(cut -d' ' -f1-3 /proc/loadavg) nproc=$(nproc)"; sleep 60; done ) > $R/cpu_probe.log 2>&1 &
PROBE=$!
trap 'kill $PROBE 2>/dev/null || true' EXIT
python3 $E/run_p208.py $R/blame/linux/drift.jsonl --family drift > $R/blame/linux/drift.log 2>&1
echo "drift done $(date +%H:%M)"
python3 $E/run_p208.py $R/blame/linux/ops.jsonl --family ops > $R/blame/linux/ops.log 2>&1
echo "ops done $(date +%H:%M)"
python3 $E/run_p208.py $R/fairness/linux/sens-drift.jsonl --family sens-drift > $R/fairness/linux/sens-drift.log 2>&1
echo "sens-drift done $(date +%H:%M)"
python3 $E/run_p208.py $R/fairness/linux/sens-ops.jsonl --family sens-ops --profile $R/fairness/linux/profile.json > $R/fairness/linux/sens-ops.log 2>&1
echo "sens-ops done $(date +%H:%M)"
python3 $E/selftest_flap_transition.py $R/selftest/flap_transition.jsonl > $R/selftest/flap_transition.log 2>&1
echo "flap done $(date +%H:%M)"
gzip -9 $R/blame/linux/drift.jsonl $R/blame/linux/ops.jsonl $R/fairness/linux/sens-drift.jsonl $R/fairness/linux/sens-ops.jsonl \
        $R/fairness/linux/profile_training.jsonl $R/selftest/flap_transition.jsonl
echo ALLDONE
