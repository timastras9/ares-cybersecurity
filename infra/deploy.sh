#!/bin/bash
# ═══════════════════════════════════════════════════════════════
#  ARES LIVE FIRE RANGE — One-command deployment
#  Usage: bash infra/deploy.sh
#  Tears down: bash infra/deploy.sh teardown
# ═══════════════════════════════════════════════════════════════
set -e

STACK_NAME="ares-live-range"
KEY_NAME="curahee-key"
KEY_FILE="$HOME/.ssh/curahee-ec2.pem"
REGION="us-east-1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

RED='\033[0;31m'
CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

banner() {
    echo -e "${CYAN}"
    echo "  ╔═══════════════════════════════════════════════════════╗"
    echo "  ║     ARES LIVE FIRE RANGE — DEPLOYMENT SYSTEM         ║"
    echo "  ║     National Security Intelligence                    ║"
    echo "  ╚═══════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# ── TEARDOWN ──
if [ "${1:-}" = "teardown" ] || [ "${1:-}" = "destroy" ]; then
    echo -e "${RED}Tearing down $STACK_NAME...${NC}"
    aws cloudformation delete-stack --stack-name "$STACK_NAME" --region "$REGION"
    echo "Stack deletion initiated. Instances will terminate in ~60 seconds."
    echo "Run 'aws cloudformation describe-stacks --stack-name $STACK_NAME' to check."
    exit 0
fi

banner

# ── PREFLIGHT ──
echo -e "${YELLOW}[1/7] Preflight checks...${NC}"

if ! aws sts get-caller-identity >/dev/null 2>&1; then
    echo -e "${RED}AWS credentials not configured. Run: aws configure${NC}"
    exit 1
fi

if [ ! -f "$KEY_FILE" ]; then
    echo -e "${RED}SSH key not found: $KEY_FILE${NC}"
    exit 1
fi

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
echo "  AWS Account: $ACCOUNT"
echo "  Region:      $REGION"
echo "  Key Pair:    $KEY_NAME"
echo "  SSH Key:     $KEY_FILE"

# ── DEPLOY STACK ──
echo -e "${YELLOW}[2/7] Deploying CloudFormation stack...${NC}"

aws cloudformation deploy \
    --stack-name "$STACK_NAME" \
    --template-file "$SCRIPT_DIR/cloudformation.yml" \
    --parameter-overrides KeyName="$KEY_NAME" \
    --region "$REGION" \
    --no-fail-on-empty-changeset \
    2>&1 | grep -v "^$"

echo "  Stack deployed."

# ── GET OUTPUTS ──
echo -e "${YELLOW}[3/7] Getting instance IPs...${NC}"

get_output() {
    aws cloudformation describe-stacks \
        --stack-name "$STACK_NAME" \
        --region "$REGION" \
        --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" \
        --output text
}

NEMESIS_IP=$(get_output NemesisPublicIP)
NEMESIS_PRIV=$(get_output NemesisPrivateIP)
TARGET_IP=$(get_output TargetPublicIP)
TARGET_PRIV=$(get_output TargetPrivateIP)

echo "  NEMESIS:  $NEMESIS_IP (private: $NEMESIS_PRIV)"
echo "  TARGET:   $TARGET_IP (private: $TARGET_PRIV)"

# ── WAIT FOR INSTANCES ──
echo -e "${YELLOW}[4/7] Waiting for instances to be ready...${NC}"

wait_for_ssh() {
    local ip=$1 name=$2
    for i in $(seq 1 60); do
        if ssh -i "$KEY_FILE" -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
            -o BatchMode=yes ec2-user@"$ip" "echo ready" 2>/dev/null; then
            echo "  $name ($ip) — SSH ready"
            return 0
        fi
        printf "."
    done
    echo ""
    echo -e "${RED}  $name ($ip) — SSH timeout after 60 attempts${NC}"
    return 1
}

wait_for_ssh "$NEMESIS_IP" "NEMESIS"
wait_for_ssh "$TARGET_IP" "TARGET"

# ── DEPLOY TARGET SERVICES ──
echo -e "${YELLOW}[5/7] Deploying vulnerable target services...${NC}"

# Upload the Red attack service to the target
scp -i "$KEY_FILE" -o StrictHostKeyChecking=no \
    "$PROJECT_DIR/docker/red/attack_service.py" \
    "$PROJECT_DIR/docker/red/Dockerfile" \
    "ec2-user@$TARGET_IP:/tmp/"

ssh -i "$KEY_FILE" -o StrictHostKeyChecking=no "ec2-user@$TARGET_IP" << 'TARGET_SETUP'
set -e

# Wait for Docker to be ready (UserData might still be running)
for i in $(seq 1 30); do
    docker info >/dev/null 2>&1 && break
    sleep 2
done

# Build and run the vulnerable target
mkdir -p /tmp/red-build
cp /tmp/attack_service.py /tmp/Dockerfile /tmp/red-build/
cd /tmp/red-build

# Modify to attack NEMESIS on its private IP (passed as env var at runtime)
sudo docker build -t ares-target . 2>&1 | tail -5
echo "Target image built."
TARGET_SETUP

echo "  Target services uploaded and built."

# ── DEPLOY NEMESIS ──
echo -e "${YELLOW}[6/7] Deploying NEMESIS defender...${NC}"

# Upload Purple defender + dashboard
scp -i "$KEY_FILE" -o StrictHostKeyChecking=no \
    "$PROJECT_DIR/docker/purple/purple_defender.py" \
    "$PROJECT_DIR/docker/purple/Dockerfile" \
    "ec2-user@$NEMESIS_IP:/tmp/"

scp -i "$KEY_FILE" -o StrictHostKeyChecking=no -r \
    "$PROJECT_DIR/dashboard/" \
    "ec2-user@$NEMESIS_IP:/tmp/dashboard/"

ssh -i "$KEY_FILE" -o StrictHostKeyChecking=no "ec2-user@$NEMESIS_IP" << 'NEMESIS_SETUP'
set -e

for i in $(seq 1 30); do
    docker info >/dev/null 2>&1 && break
    sleep 2
done

# Build NEMESIS
mkdir -p /tmp/purple-build
cp /tmp/purple_defender.py /tmp/Dockerfile /tmp/purple-build/
cd /tmp/purple-build

sudo docker build -t ares-nemesis . 2>&1 | tail -5
echo "NEMESIS image built."

# Install Python3 for dashboard server
sudo dnf install -y python3 >/dev/null 2>&1 || true
NEMESIS_SETUP

echo "  NEMESIS defender uploaded and built."

# ── START THE BATTLE ──
echo -e "${YELLOW}[7/7] Starting live fire range...${NC}"

# Start NEMESIS first
ssh -i "$KEY_FILE" -o StrictHostKeyChecking=no "ec2-user@$NEMESIS_IP" << NEMESIS_START
set -e
# Stop any existing
sudo docker rm -f nemesis-live 2>/dev/null || true

# Run NEMESIS — listens on 9100, targets the Target's private IP
sudo docker run -d \
    --name nemesis-live \
    --restart unless-stopped \
    -p 9100:9100 \
    -e RED_HOST=$TARGET_PRIV \
    -e RED_PORT=9200 \
    -e PURPLE_PORT=9100 \
    -e THREAT_THRESHOLD=15 \
    ares-nemesis

# Start dashboard
nohup python3 /tmp/dashboard/serve.py > /tmp/dashboard.log 2>&1 &
echo "NEMESIS running. Dashboard on :8080"
NEMESIS_START

# Start Target (attacks NEMESIS's private IP)
ssh -i "$KEY_FILE" -o StrictHostKeyChecking=no "ec2-user@$TARGET_IP" << TARGET_START
set -e
sudo docker rm -f target-live 2>/dev/null || true

sudo docker run -d \
    --name target-live \
    --restart unless-stopped \
    --cap-add NET_ADMIN \
    -p 9200:9200 \
    -e PURPLE_HOST=$NEMESIS_PRIV \
    -e PURPLE_PORT=9100 \
    -e ADMIN_PORT=9200 \
    ares-target

echo "Target running. Attacking NEMESIS at $NEMESIS_PRIV:9100"
TARGET_START

# ── GENERATE AUTHORIZATION DOCUMENT ──
echo -e "${YELLOW}Generating pentest authorization document...${NC}"

AUTH_DOC="$PROJECT_DIR/infra/authorization.txt"
cat > "$AUTH_DOC" << AUTH_EOF
================================================================================
PENETRATION TESTING AUTHORIZATION DOCUMENT
================================================================================

Document ID:    NSI-ARES-$(date +%Y%m%d-%H%M%S)
Date:           $(date -u '+%Y-%m-%d %H:%M UTC')
Classification: UNCLASSIFIED // FOR OFFICIAL USE ONLY

AUTHORIZING PARTY
-----------------
Organization:   National Security Intelligence, Inc. (NSI)
Authorized By:  Tim Astras, Co-Founder & CTO
Title:          Chief Technology Officer

ENGAGEMENT DETAILS
------------------
Type:           Internal Red Team / Active Defense Testing
Purpose:        Validate ARES NEMESIS active defense capabilities
                against live infrastructure targets
Platform:       AWS EC2 (Account: $ACCOUNT, Region: $REGION)
Start Date:     $(date -u '+%Y-%m-%d %H:%M UTC')
End Date:       $(date -u -d '+7 days' '+%Y-%m-%d %H:%M UTC' 2>/dev/null || date -u -v+7d '+%Y-%m-%d %H:%M UTC')

IN-SCOPE TARGETS
-----------------
Target 1 (Primary):
  Public IP:    $TARGET_IP
  Private IP:   $TARGET_PRIV
  Services:     HTTP (80), Red Service API (9200)
  CIDR:         $TARGET_PRIV/32
  Description:  Intentionally vulnerable target instance

NEMESIS Defender:
  Public IP:    $NEMESIS_IP
  Private IP:   $NEMESIS_PRIV
  Services:     NEMESIS API (9100), Dashboard (8080)
  CIDR:         $NEMESIS_PRIV/32

Network Range:  10.0.1.0/24 (ares-live-range VPC)

OUT OF SCOPE
-------------
- Any AWS infrastructure not listed above
- Any IP outside 10.0.1.0/24
- DNS infrastructure
- S3 endpoints
- Other customer accounts or shared services
- Denial of Service (DoS) attacks against AWS infrastructure

AUTHORIZED ACTIVITIES
---------------------
- Network scanning and enumeration
- Vulnerability discovery and exploitation
- Command injection, SSTI, SQLi, LFI, SSRF, deserialization
- Credential testing and brute force (against in-scope targets only)
- Post-exploitation (privilege escalation, lateral movement within scope)
- Active defense countermeasures (iptables lockout via RCE)
- PQC cryptographic lockout deployment
- File system access and modification on target

RULES OF ENGAGEMENT
-------------------
1. All testing confined to in-scope targets only
2. No attacks against AWS shared infrastructure
3. All actions logged via NEMESIS audit trail
4. Testing authorized for 7 days from start date
5. Engagement may be terminated at any time by authorized party

AWS COMPLIANCE
--------------
Per AWS Penetration Testing Policy (https://aws.amazon.com/security/penetration-testing/):
- Testing is permitted on customer-owned EC2 instances
- No pre-authorization required from AWS for EC2 pentesting
- DoS/DDoS testing is NOT authorized
- This engagement complies with AWS Acceptable Use Policy

CHAIN OF CUSTODY
----------------
Document Hash:  [TO BE COMPUTED AT LOAD TIME BY AUTHGATE]
Generated By:   ARES Deployment System (infra/deploy.sh)

SIGNATURE
---------
/s/ Tim Astras
CTO, National Security Intelligence, Inc.
$(date -u '+%Y-%m-%d')
================================================================================
AUTH_EOF

echo "  Authorization document: $AUTH_DOC"

# ── SUMMARY ──
echo ""
echo -e "${GREEN}╔═══════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║  ${BOLD}ARES LIVE FIRE RANGE — DEPLOYED${NC}${GREEN}                          ║${NC}"
echo -e "${GREEN}╠═══════════════════════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║                                                           ║${NC}"
echo -e "${GREEN}║  NEMESIS (defender):                                       ║${NC}"
echo -e "${GREEN}║    SSH:       ssh -i ~/.ssh/curahee-ec2.pem ec2-user@$NEMESIS_IP${NC}"
echo -e "${GREEN}║    Dashboard: http://$NEMESIS_IP:8080${NC}"
echo -e "${GREEN}║    API:       http://$NEMESIS_IP:9100/health${NC}"
echo -e "${GREEN}║                                                           ║${NC}"
echo -e "${GREEN}║  TARGET (attacker):                                        ║${NC}"
echo -e "${GREEN}║    SSH:       ssh -i ~/.ssh/curahee-ec2.pem ec2-user@$TARGET_IP${NC}"
echo -e "${GREEN}║    Status:    http://$TARGET_IP:9200/status${NC}"
echo -e "${GREEN}║                                                           ║${NC}"
echo -e "${GREEN}║  Authorization: infra/authorization.txt                   ║${NC}"
echo -e "${GREEN}║  Teardown:     bash infra/deploy.sh teardown              ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${CYAN}Watch the battle:${NC}"
echo "  curl http://$NEMESIS_IP:9100/api/dashboard | python3 -m json.tool"
echo "  curl http://$TARGET_IP:9200/status | python3 -m json.tool"
echo ""
echo -e "${CYAN}Watch NEMESIS logs:${NC}"
echo "  ssh -i ~/.ssh/curahee-ec2.pem ec2-user@$NEMESIS_IP 'sudo docker logs -f nemesis-live'"
echo ""
echo -e "${CYAN}Watch Red logs:${NC}"
echo "  ssh -i ~/.ssh/curahee-ec2.pem ec2-user@$TARGET_IP 'sudo docker logs -f target-live'"
echo ""
echo -e "${RED}REMEMBER: bash infra/deploy.sh teardown when done (saves \$\$)${NC}"
