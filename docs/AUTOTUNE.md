# NEMESIS Autotune

`scripts/autotune_nemesis.py` retrains, tests, and optionally runs live
battle exercises until the configured defensive thresholds are met.

## Example

```bash
python3 scripts/autotune_nemesis.py \
  --cycles 10 \
  --epochs 200 \
  --battle-rounds 2 \
  --lockout \
  --countermeasures \
  --countermeasure-config data/force_on_force/countermeasure_targets.json \
  --countermeasure-mode dry-run \
  --target-train-det-rate 99 \
  --target-fp-rate 1 \
  --target-battle-det-rate 95 \
  --target-battle-fp-rate 1 \
  --require-lockouts 3 \
  --require-countermeasures 3 \
  --require-zero-bypass
```

Outputs:
- `data/force_on_force/autotune_history.json`
- `data/force_on_force/autotune_latest.json`
- `data/force_on_force/autotune_battle_cycle_<n>.json`

## Fast smoke run

```bash
python3 scripts/autotune_nemesis.py \
  --cycles 1 \
  --epochs 5 \
  --skip-battle \
  --target-train-det-rate 0 \
  --target-fp-rate 100
```
