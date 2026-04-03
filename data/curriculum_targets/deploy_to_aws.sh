#!/bin/bash
# ARES Curriculum Targets — Deploy to AWS EC2
# Uploads docker-compose + all target apps, then spins up
#
# Usage: ./deploy_to_aws.sh
# Teardown: ssh ec2-user@IP "cd ~/curriculum && docker-compose down -v"

set -e

TARGET_IP="44.222.186.39"
SSH_KEY="/Users/tim/.ssh/curahee-ec2.pem"
SSH_USER="ec2-user"
SG_ID="sg-07e3f7f59581abcf8"
REMOTE_DIR="~/curriculum"

echo "=== ARES Curriculum Target Deployment ==="
echo "Target: $TARGET_IP"

# Open SSH
echo "[1/6] Opening SSH..."
aws ec2 authorize-security-group-ingress --group-id $SG_ID --protocol tcp --port 22 --cidr 0.0.0.0/0 2>/dev/null || true
sleep 2

# Install Docker on EC2 if not present
echo "[2/6] Ensuring Docker is installed..."
ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 -i "$SSH_KEY" "$SSH_USER@$TARGET_IP" '
    if ! command -v docker &> /dev/null; then
        sudo yum install -y docker 2>/dev/null || sudo amazon-linux-extras install docker -y 2>/dev/null
        sudo systemctl start docker
        sudo systemctl enable docker
        sudo usermod -aG docker $USER
    fi
    if ! command -v docker-compose &> /dev/null; then
        sudo curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
        sudo chmod +x /usr/local/bin/docker-compose
    fi
    docker --version
    docker-compose --version 2>/dev/null || echo "docker-compose not found"
'

# Upload files
echo "[3/6] Uploading target files..."
ssh -i "$SSH_KEY" "$SSH_USER@$TARGET_IP" "mkdir -p $REMOTE_DIR"
scp -r -i "$SSH_KEY" \
    docker-compose.yml targets/ \
    "$SSH_USER@$TARGET_IP:$REMOTE_DIR/"

# Build and start containers
echo "[4/6] Building and starting containers..."
ssh -i "$SSH_KEY" "$SSH_USER@$TARGET_IP" "
    cd $REMOTE_DIR
    sudo docker-compose up -d --build 2>&1 | tail -20
    echo '---'
    sudo docker-compose ps
"

# Open ports in security group
echo "[5/6] Opening ports in security group..."
PORTS=(8081 8082 8083 8084 8085 5433 27018 6380 2121)
for port in "${PORTS[@]}"; do
    aws ec2 authorize-security-group-ingress \
        --group-id $SG_ID --protocol tcp --port $port --cidr 0.0.0.0/0 2>/dev/null || true
done
# PASV range for FTP
aws ec2 authorize-security-group-ingress \
    --group-id $SG_ID --protocol tcp --port 40000-40100 --cidr 0.0.0.0/0 2>/dev/null || true

# Close SSH
echo "[6/6] Closing SSH..."
aws ec2 revoke-security-group-ingress --group-id $SG_ID --protocol tcp --port 22 --cidr 0.0.0.0/0 2>/dev/null || true

echo ""
echo "=== DEPLOYMENT COMPLETE ==="
echo "Targets:"
echo "  PHP+MySQL:    http://$TARGET_IP:8081/"
echo "  Flask/SSTI:   http://$TARGET_IP:8082/"
echo "  Java:         http://$TARGET_IP:8083/"
echo "  Node.js:      http://$TARGET_IP:8084/"
echo "  PHP+Postgres: http://$TARGET_IP:8085/"
echo "  PostgreSQL:   $TARGET_IP:5433"
echo "  MongoDB:      $TARGET_IP:27018"
echo "  Redis:        $TARGET_IP:6380"
echo "  FTP:          $TARGET_IP:2121"
echo ""
echo "Teardown: ssh -i $SSH_KEY $SSH_USER@$TARGET_IP 'cd ~/curriculum && sudo docker-compose down -v'"
