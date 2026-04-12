# ARES Live Fire Range — AWS Deployment Guide

## Overview

Two EC2 instances in an isolated VPC. NEMESIS (defender) on one box, the vulnerable target (attacker) on the other. Real network, real latency, real iptables. This is how we validate ARES against live infrastructure.

## Prerequisites

- AWS CLI configured (`aws configure` — region us-east-1)
- SSH key: `~/.ssh/curahee-ec2.pem` (matches `curahee-key` in AWS)
- Docker images already built locally (the deploy script uploads the Python files and builds on EC2)
- Account: 663130434891 (free tier — use t3.micro instances)

## Quick Start

```bash
# Deploy everything (5-8 minutes)
bash infra/deploy.sh

# Tear down when done (IMPORTANT — saves money)
bash infra/deploy.sh teardown
```

## What the Deploy Script Does (Step by Step)

If Claude isn't available and you need to do this manually:

### Step 1: Create the CloudFormation Stack

```bash
aws cloudformation deploy \
    --stack-name ares-live-range \
    --template-file infra/cloudformation.yml \
    --parameter-overrides KeyName=curahee-key \
    --region us-east-1
```

This creates:
- VPC: `10.0.0.0/16` with subnet `10.0.1.0/24`
- Internet gateway + route table
- NEMESIS instance (t3.micro) at `10.0.1.x` — security group allows SSH(22), NEMESIS API(9100), dashboard(8080), all internal
- Target instance (t3.micro) at `10.0.1.x` — security group allows SSH(22), HTTP(80), Red API(9200), all internal

### Step 2: Get the IPs

```bash
# NEMESIS public IP
aws cloudformation describe-stacks --stack-name ares-live-range \
    --query "Stacks[0].Outputs[?OutputKey=='NemesisPublicIP'].OutputValue" --output text

# Target public IP
aws cloudformation describe-stacks --stack-name ares-live-range \
    --query "Stacks[0].Outputs[?OutputKey=='TargetPublicIP'].OutputValue" --output text

# Private IPs (for container env vars)
aws cloudformation describe-stacks --stack-name ares-live-range \
    --query "Stacks[0].Outputs[?OutputKey=='NemesisPrivateIP'].OutputValue" --output text

aws cloudformation describe-stacks --stack-name ares-live-range \
    --query "Stacks[0].Outputs[?OutputKey=='TargetPrivateIP'].OutputValue" --output text
```

### Step 3: SSH In and Verify Docker

```bash
# SSH to NEMESIS
ssh -i ~/.ssh/curahee-ec2.pem ec2-user@<NEMESIS_PUBLIC_IP>

# Check Docker is running (UserData installs it automatically)
docker info

# If Docker isn't ready yet, wait — UserData runs on first boot:
cat /var/log/nemesis-setup.log
```

Same for Target:
```bash
ssh -i ~/.ssh/curahee-ec2.pem ec2-user@<TARGET_PUBLIC_IP>
```

### Step 4: Upload and Build NEMESIS Container

From your Mac:
```bash
# Upload Purple defender
scp -i ~/.ssh/curahee-ec2.pem \
    docker/purple/purple_defender.py \
    docker/purple/Dockerfile \
    ec2-user@<NEMESIS_PUBLIC_IP>:/tmp/

# SSH in and build
ssh -i ~/.ssh/curahee-ec2.pem ec2-user@<NEMESIS_PUBLIC_IP>
mkdir -p /tmp/purple-build
cp /tmp/purple_defender.py /tmp/Dockerfile /tmp/purple-build/
cd /tmp/purple-build
sudo docker build -t ares-nemesis .
```

### Step 5: Upload and Build Target Container

From your Mac:
```bash
# Upload Red service
scp -i ~/.ssh/curahee-ec2.pem \
    docker/red/attack_service.py \
    docker/red/Dockerfile \
    ec2-user@<TARGET_PUBLIC_IP>:/tmp/

# SSH in and build
ssh -i ~/.ssh/curahee-ec2.pem ec2-user@<TARGET_PUBLIC_IP>
mkdir -p /tmp/red-build
cp /tmp/attack_service.py /tmp/Dockerfile /tmp/red-build/
cd /tmp/red-build
sudo docker build -t ares-target .
```

### Step 6: Start NEMESIS

On the NEMESIS box:
```bash
sudo docker run -d \
    --name nemesis-live \
    --restart unless-stopped \
    -p 9100:9100 \
    -e RED_HOST=<TARGET_PRIVATE_IP> \
    -e RED_PORT=9200 \
    -e PURPLE_PORT=9100 \
    -e THREAT_THRESHOLD=15 \
    ares-nemesis
```

### Step 7: Start Target (Attacks NEMESIS)

On the Target box:
```bash
sudo docker run -d \
    --name target-live \
    --restart unless-stopped \
    --cap-add NET_ADMIN \
    -p 9200:9200 \
    -e PURPLE_HOST=<NEMESIS_PRIVATE_IP> \
    -e PURPLE_PORT=9100 \
    -e ADMIN_PORT=9200 \
    ares-target
```

### Step 8: Start the Dashboard (Optional)

On the NEMESIS box:
```bash
# Upload dashboard files first (from Mac)
scp -i ~/.ssh/curahee-ec2.pem -r dashboard/ ec2-user@<NEMESIS_PUBLIC_IP>:/tmp/dashboard/

# Then on NEMESIS box:
nohup python3 /tmp/dashboard/serve.py > /tmp/dashboard.log 2>&1 &
```

Dashboard: `http://<NEMESIS_PUBLIC_IP>:8080`

## Monitoring the Battle

```bash
# NEMESIS logs (watch defense escalation)
ssh -i ~/.ssh/curahee-ec2.pem ec2-user@<NEMESIS_PUBLIC_IP> \
    'sudo docker logs -f nemesis-live'

# Red logs (watch attack mutations)
ssh -i ~/.ssh/curahee-ec2.pem ec2-user@<TARGET_PUBLIC_IP> \
    'sudo docker logs -f target-live'

# NEMESIS API (full state)
curl http://<NEMESIS_PUBLIC_IP>:9100/api/dashboard | python3 -m json.tool

# Red status (attack stats, mutation stats, generation)
curl http://<TARGET_PUBLIC_IP>:9200/status | python3 -m json.tool

# New API endpoints on NEMESIS:
curl http://<NEMESIS_PUBLIC_IP>:9100/api/learned-rules     # Rules learned mid-battle
curl http://<NEMESIS_PUBLIC_IP>:9100/api/escalation         # Per-IP escalation levels
curl http://<NEMESIS_PUBLIC_IP>:9100/api/honeypot           # Honeypot interactions
curl http://<NEMESIS_PUBLIC_IP>:9100/api/detection-stats    # Tier 1/2/3 block counts
```

## Teardown (DO THIS WHEN DONE)

```bash
# Automated
bash infra/deploy.sh teardown

# Manual
aws cloudformation delete-stack --stack-name ares-live-range --region us-east-1

# Verify it's gone
aws cloudformation describe-stacks --stack-name ares-live-range 2>&1
# Should return "does not exist"
```

## Cost

- t3.micro: $0.0104/hr each = ~$0.50/day for both
- Free tier: 750 hrs/month of t3.micro included
- EBS: 30GB + 20GB gp3 = ~$4/month
- Data transfer: negligible (internal VPC traffic is free)
- ALWAYS tear down when not testing

## Architecture

```
┌─────────────────────── AWS VPC 10.0.0.0/16 ───────────────────────┐
│                                                                     │
│  ┌──────── Subnet 10.0.1.0/24 ────────┐                           │
│  │                                      │                           │
│  │  ┌─────────────────┐                │                           │
│  │  │ NEMESIS          │                │                           │
│  │  │ t3.micro         │                │                           │
│  │  │ :9100 API        │◄──── attacks ──┤                           │
│  │  │ :8080 Dashboard  │               │                           │
│  │  │ ML-KEM-1024      │── counter ────►│                           │
│  │  │ AES-256-GCM      │   strike      │                           │
│  │  │ ML-DSA-65        │               │                           │
│  │  └─────────────────┘                │                           │
│  │                                      │                           │
│  │  ┌─────────────────┐                │                           │
│  │  │ TARGET           │                │                           │
│  │  │ t3.micro         │                │                           │
│  │  │ :9200 Red API    │                │                           │
│  │  │ 7 buried vulns   │                │                           │
│  │  │ Genetic mutations│                │                           │
│  │  │ --cap-add NET_ADM│                │                           │
│  │  └─────────────────┘                │                           │
│  └──────────────────────────────────────┘                           │
│                     │                                                │
│              Internet Gateway                                        │
└─────────────────────┼────────────────────────────────────────────────┘
                      │
               Your Mac (SSH + Dashboard)
```

## Files

| File | Purpose |
|------|---------|
| `infra/cloudformation.yml` | CloudFormation template — VPC, subnets, SGs, EC2 instances |
| `infra/deploy.sh` | One-command deploy + teardown script |
| `infra/authorization.txt` | Auto-generated pentest authorization doc (created by deploy.sh) |
| `docker/purple/purple_defender.py` | NEMESIS v2 — 3-tier detection, 5-level escalation, real PQC |
| `docker/purple/Dockerfile` | NEMESIS container (Python 3.12 + liboqs + cryptography) |
| `docker/red/attack_service.py` | Red v4 — genetic mutations, 7 vulns, adaptive attacks |
| `docker/red/Dockerfile` | Red container (Python 3.12 + liboqs + pyyaml + iptables) |
| `dashboard/index.html` | NEMESIS web dashboard |
| `dashboard/serve.py` | Dashboard HTTP server + battle reset API |

## Troubleshooting

**Stack fails with "not eligible for Free Tier"**
- Use t3.micro (confirmed free tier eligible in us-east-1)
- Check: `aws ec2 describe-instance-types --filters "Name=free-tier-eligible,Values=true" --query 'InstanceTypes[*].InstanceType' --output text`

**Stack fails with "non-ASCII characters"**
- Security group descriptions can't have em-dashes (—). Use regular hyphens (-).

**SSH timeout after deploy**
- UserData takes 2-3 minutes to install Docker. Wait and retry.
- Check: `aws ec2 describe-instance-status --instance-ids <id>`

**Docker not running on EC2**
- Check setup log: `cat /var/log/nemesis-setup.log`
- Manual install: `sudo dnf install -y docker && sudo systemctl start docker`

**Container build fails (OOM on t3.micro)**
- liboqs compiles from source and needs RAM. If OOM, use `--build-arg MAKEFLAGS="-j1"` instead of `-j$(nproc)`
- Or build locally, `docker save | gzip`, scp the tarball, `docker load` on EC2

**NEMESIS can't reach Target (or vice versa)**
- Both must be in the same subnet (10.0.1.0/24)
- Use PRIVATE IPs in container env vars, not public IPs
- Check security groups allow all traffic within 10.0.1.0/24
