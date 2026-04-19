# NEMESIS Countermeasures

`NEMESIS` can now apply bounded countermeasures against explicitly
allowlisted lab targets only.

Supported targets:
- Local Docker containers you own
- AWS EC2 instances/security groups you own

## Config

Create `data/force_on_force/countermeasure_targets.json` from
`data/force_on_force/countermeasure_targets.example.json`.

Modes:
- `off` — do nothing
- `dry-run` — log exact commands without executing them
- `enforce` — execute the configured containment steps

## Battle integration

```bash
python3 scripts/battle.py \
  --lockout \
  --countermeasures \
  --countermeasure-config data/force_on_force/countermeasure_targets.json \
  --countermeasure-mode dry-run
```

When an attacker hits the lockout threshold, `NEMESIS` will:
- capture evidence
- apply the configured Docker and/or AWS containment steps
- append a JSONL event to `data/force_on_force/countermeasure_logs/countermeasure_events.jsonl`

## Docker actions

Supported fields:
- `container`
- `disconnect_network`
- `pause`
- `stop`
- `capture_logs_tail`

## AWS actions

Supported fields:
- `instance_id`
- `region`
- `quarantine_security_group`
- `tag_key`
- `tag_value`
- `stop_instance`

The AWS path quarantines by replacing the instance's security groups
with the configured quarantine SG, then tagging the instance for
incident tracking.
