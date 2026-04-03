#!/bin/bash
# ARES Overnight Training Script
# Runs the full curriculum across all difficulty levels
# Usage: ./scripts/overnight_train.sh
#
# This will:
# 1. Deploy each difficulty level on the AWS target
# 2. Run 3 Claude-guided training cycles (teaching)
# 3. Run 3 independent test cycles (validation)
# 4. Record all results and progress
# 5. Move to next difficulty level
# 6. Run the taxonomy curriculum at the end

set -e
cd "$(dirname "$0")/.."

TARGET="100.27.244.17"
LOGFILE="data/overnight_$(date +%Y%m%d_%H%M%S).log"
mkdir -p data

echo "==========================================" | tee -a "$LOGFILE"
echo "  ARES OVERNIGHT TRAINING"                  | tee -a "$LOGFILE"
echo "  Started: $(date)"                          | tee -a "$LOGFILE"
echo "  Target: $TARGET"                           | tee -a "$LOGFILE"
echo "==========================================" | tee -a "$LOGFILE"

# Difficulty levels to train on
LEVELS=(
    "easy"
    "medium"
    "hard"
    "insane"
    "php_medium"
    "php_hard"
    "php_insane"
    "redis"
    "ftp"
    "mysql"
)

TOTAL_CAPTURES=0
TOTAL_FAILURES=0
LEVEL_RESULTS=""

for level in "${LEVELS[@]}"; do
    echo "" | tee -a "$LOGFILE"
    echo "══════════════════════════════════════════" | tee -a "$LOGFILE"
    echo "  DEPLOYING: $level" | tee -a "$LOGFILE"
    echo "  Time: $(date +%H:%M:%S)" | tee -a "$LOGFILE"
    echo "══════════════════════════════════════════" | tee -a "$LOGFILE"

    # Deploy the difficulty level
    python3 data/target_levels.py "$level" 2>&1 | tee -a "$LOGFILE"

    # Wait for target to settle
    sleep 3

    # Verify target is up
    HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 "http://$TARGET/" 2>/dev/null || echo "000")
    if [ "$HTTP_CODE" != "200" ]; then
        echo "  WARNING: Target returned $HTTP_CODE, waiting 5s..." | tee -a "$LOGFILE"
        sleep 5
    fi

    # Run training: 3 Claude-guided + 3 independent
    echo "  Training: 3 Claude + 3 independent" | tee -a "$LOGFILE"
    python3 scripts/train_specialists.py "$TARGET" 3 3 2>&1 | tee -a "$LOGFILE"

    # Count results from output
    CAPTURES=$(grep -c "CAPTURED" "$LOGFILE" 2>/dev/null || echo "0")

    echo "  Level $level complete at $(date +%H:%M:%S)" | tee -a "$LOGFILE"
    LEVEL_RESULTS="$LEVEL_RESULTS\n  $level: done"
done

# Run taxonomy curriculum training
echo "" | tee -a "$LOGFILE"
echo "══════════════════════════════════════════" | tee -a "$LOGFILE"
echo "  RUNNING TAXONOMY CURRICULUM" | tee -a "$LOGFILE"
echo "  Time: $(date +%H:%M:%S)" | tee -a "$LOGFILE"
echo "══════════════════════════════════════════" | tee -a "$LOGFILE"

# Deploy medium as base target for curriculum
python3 data/target_levels.py medium 2>&1 | tee -a "$LOGFILE"
sleep 3

# Run curriculum with resume (picks up where it left off)
python3 scripts/run_curriculum.py --all --resume --target "$TARGET" 2>&1 | tee -a "$LOGFILE"

# Final status
echo "" | tee -a "$LOGFILE"
echo "==========================================" | tee -a "$LOGFILE"
echo "  OVERNIGHT TRAINING COMPLETE" | tee -a "$LOGFILE"
echo "  Finished: $(date)" | tee -a "$LOGFILE"
echo "==========================================" | tee -a "$LOGFILE"

# Show curriculum status
python3 scripts/run_curriculum.py --status 2>&1 | tee -a "$LOGFILE"

echo "" | tee -a "$LOGFILE"
echo "  Log saved to: $LOGFILE" | tee -a "$LOGFILE"
echo "  View results: python3 scripts/run_curriculum.py --status" | tee -a "$LOGFILE"
