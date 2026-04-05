#!/bin/bash
# ARES — Deploy a hardened target to AWS EC2 for real-world red team testing
#
# Usage: bash scripts/deploy_aws_target.sh <EC2_IP> <KEY_FILE> [target_port]
#
# Example:
#   bash scripts/deploy_aws_target.sh 54.123.45.67 ~/.ssh/mykey.pem
#   bash scripts/deploy_aws_target.sh 54.123.45.67 ~/.ssh/mykey.pem 9005
#
# After deployment, run:
#   python3 ares.py ctf <EC2_IP> 80
# OR
#   python3 scripts/real_world_attack.py <EC2_IP>

EC2_IP="${1:-}"
KEY_FILE="${2:-~/.ssh/id_rsa}"
TARGET_PORT="${3:-9005}"   # Config Panel by default (has good mix of vulns)

if [ -z "$EC2_IP" ]; then
    echo "Usage: $0 <EC2_IP> <KEY_FILE> [target_port]"
    echo ""
    echo "Available targets:"
    echo "  9001 - Blog (PHP+MySQL, SQLi+LFI+CMDi)"
    echo "  9002 - FileServer (Flask, SSTI+LFI)"
    echo "  9003 - API Gateway (Node, CMDi+Proto Pollution+SSRF)"
    echo "  9004 - User Mgmt (PHP, auth bypass)"
    echo "  9005 - Config Panel (PHP, WAF+CMDi+Deser+Upload) ← RECOMMENDED"
    echo "  9006 - Java Enterprise (Log4Shell-style)"
    echo "  9007 - Node Proto Pollution"
    echo "  9008 - PHP File Upload"
    exit 1
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${RED}ARES — AWS Target Deployment${NC}"
echo "EC2: $EC2_IP | Key: $KEY_FILE | Target: :$TARGET_PORT"
echo ""

# Pack the target and send to EC2
TARGET_NAME=$(case $TARGET_PORT in
    9001) echo "blog" ;;
    9002) echo "fileserver" ;;
    9003) echo "api-gateway" ;;
    9004) echo "user-mgmt" ;;
    9005) echo "config-panel" ;;
    9006) echo "java-log4j" ;;
    9007) echo "node-proto" ;;
    9008) echo "php-upload" ;;
    *) echo "config-panel" ;;
esac)

echo -e "${YELLOW}Packing target: $TARGET_NAME${NC}"
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="$SCRIPT_DIR/data/curriculum_targets/targets/$TARGET_NAME"

if [ ! -d "$TARGET_DIR" ]; then
    echo "Target directory not found: $TARGET_DIR"
    exit 1
fi

# Create deployment tarball
tar -czf /tmp/ares_target.tar.gz -C "$SCRIPT_DIR/data/curriculum_targets" \
    "targets/$TARGET_NAME" \
    docker-compose.yml 2>/dev/null || \
tar -czf /tmp/ares_target.tar.gz -C "$(dirname $TARGET_DIR)" "$TARGET_NAME"

echo -e "${YELLOW}Uploading to EC2...${NC}"
scp -i "$KEY_FILE" -o StrictHostKeyChecking=no \
    /tmp/ares_target.tar.gz \
    "ec2-user@$EC2_IP:/tmp/ares_target.tar.gz"

echo -e "${YELLOW}Installing Docker and deploying target...${NC}"
ssh -i "$KEY_FILE" -o StrictHostKeyChecking=no "ec2-user@$EC2_IP" << REMOTE_SCRIPT
set -e

# Install Docker if not present
if ! command -v docker &> /dev/null; then
    sudo yum update -y 2>/dev/null || sudo apt-get update -y 2>/dev/null
    sudo yum install -y docker 2>/dev/null || sudo apt-get install -y docker.io 2>/dev/null
    sudo systemctl start docker
    sudo systemctl enable docker
    sudo usermod -aG docker ec2-user
fi

# Install docker compose plugin
if ! docker compose version &>/dev/null; then
    sudo mkdir -p /usr/local/lib/docker/cli-plugins
    sudo curl -SL https://github.com/docker/compose/releases/download/v2.24.0/docker-compose-linux-x86_64 \
        -o /usr/local/lib/docker/cli-plugins/docker-compose 2>/dev/null
    sudo chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
fi

# Stop any existing target
sudo docker stop ares-target 2>/dev/null || true
sudo docker rm ares-target 2>/dev/null || true

# Extract and deploy
mkdir -p /tmp/ares_deploy
cd /tmp/ares_deploy
tar -xzf /tmp/ares_target.tar.gz

# Start the specific target on port 80
DOCKERFILE="targets/${TARGET_NAME:-config-panel}/Dockerfile"
if [ -f "\$DOCKERFILE" ]; then
    sudo docker build -t ares-target "targets/${TARGET_NAME:-config-panel}" 2>&1 | tail -5
    sudo docker run -d \
        --name ares-target \
        --restart unless-stopped \
        -p 80:80 \
        ares-target
    echo "Target deployed on port 80"
    sudo docker ps | grep ares-target
else
    echo "Dockerfile not found: \$DOCKERFILE"
    ls targets/
fi
REMOTE_SCRIPT

if [ $? -eq 0 ]; then
    echo ""
    echo -e "${GREEN}╔═══════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}  TARGET DEPLOYED SUCCESSFULLY               ${NC}"
    echo -e "${GREEN}  URL: http://$EC2_IP                        ${NC}"
    echo -e "${GREEN}╚═══════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${RED}Now run the attack:${NC}"
    echo ""
    echo "  # Full zero-day hunt (changes the website when it finds RCE):"
    echo "  python3 scripts/real_world_attack.py $EC2_IP"
    echo ""
    echo "  # Or use the CTF command:"
    echo "  python3 ares.py ctf $EC2_IP 80"
    echo ""
    echo "  # Watch live:"
    echo "  curl http://$EC2_IP/"
else
    echo -e "${RED}Deployment failed. Check SSH key and EC2 security group (port 22 and 80 must be open).${NC}"
fi
