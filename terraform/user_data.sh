#!/bin/bash
set -euo pipefail

# Log all output for debugging
exec > >(tee /var/log/evaa-setup.log) 2>&1

echo "=== EVAA setup started at $(date) ==="

# =============================================================================
# System packages
# =============================================================================

echo "Updating system packages..."
dnf update -y

echo "Installing Docker..."
dnf install -y docker
systemctl start docker
systemctl enable docker
usermod -aG docker ec2-user

echo "Installing Docker Compose v2 plugin..."
mkdir -p /usr/local/lib/docker/cli-plugins
curl -SL "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" \
  -o /usr/local/lib/docker/cli-plugins/docker-compose
chmod +x /usr/local/lib/docker/cli-plugins/docker-compose

echo "Installing utilities..."
dnf install -y git jq htop unzip

# AWS CLI v2 (may already be on AL2023, install if missing)
if ! command -v aws &>/dev/null; then
  echo "Installing AWS CLI v2..."
  curl -s "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o /tmp/awscliv2.zip
  unzip -q /tmp/awscliv2.zip -d /tmp
  /tmp/aws/install
  rm -rf /tmp/aws /tmp/awscliv2.zip
fi

# =============================================================================
# Application directory
# =============================================================================

APP_DIR=/home/evaa
mkdir -p "$APP_DIR"/{data,logs}
cd "$APP_DIR"

# =============================================================================
# Environment files
# =============================================================================

# proxy-api env — holds third-party API keys (never exposed to main app)
cat > .env.proxy <<'ENVPROXY'
TAVILY_API_KEY=${tavily_api_key}
VIRUSTOTAL_API_KEY=${virustotal_api_key}
ENDPOINT_CENTRAL_API_URL=${endpoint_central_url}
ENDPOINT_CENTRAL_USERNAME=${endpoint_central_username}
ENDPOINT_CENTRAL_PASSWORD=${endpoint_central_password}
ENDPOINT_CENTRAL_AUTH_TYPE=${endpoint_central_auth_type}
PROXY_INTERNAL_TOKEN=${proxy_internal_token}
ENVPROXY

# Main app env — no third-party keys
cat > .env <<'ENVFILE'
# LLM
OPENAI_API_KEY=${openai_api_key}
OPENAI_API_BASE=${openai_api_base}

# AWS / DynamoDB
AWS_REGION=${aws_region}
DYNAMODB_TABLE=${dynamodb_table_name}
USE_DYNAMODB=true
DYNAMO_DUAL_WRITE=false

# Internal proxy
PROXY_BASE_URL=http://proxy-api:9000
PROXY_INTERNAL_TOKEN=${proxy_internal_token}

# Third-party keys explicitly blanked
TAVILY_API_KEY=
VIRUSTOTAL_API_KEY=
ENDPOINT_CENTRAL_API_KEY=
ENDPOINT_CENTRAL_API_URL=
ENDPOINT_CENTRAL_URL=
ENDPOINT_CENTRAL_USERNAME=
ENDPOINT_CENTRAL_PASSWORD=
ENDPOINT_CENTRAL_DOMAIN=

# O365 email ingestion
O365_TENANT_ID=${o365_tenant_id}
O365_CLIENT_ID=${o365_client_id}
O365_CLIENT_SECRET=${o365_client_secret}
O365_MAILBOX=${o365_mailbox}
O365_POLL_INTERVAL=${o365_poll_interval}
O365_FOLDER=Inbox

# Application
EVAA_PORT=8000
EVAA_LOG_LEVEL=info
EVAA_AUTH_ENABLED=${evaa_auth_token != "" ? "true" : "false"}
EVAA_AUTH_TOKEN=${evaa_auth_token}
DEFAULT_MODEL=gpt-4o-mini
DEFAULT_TEMPERATURE=0.7
DEFAULT_MAX_TOKENS=1000
ENVFILE

chmod 600 .env .env.proxy

# =============================================================================
# Docker Compose
# =============================================================================

cat > docker-compose.yml <<'COMPOSE'
services:
  proxy-api:
    image: ${ecr_proxy_image}
    container_name: evaa-proxy-api
    command: ["uvicorn", "proxy_api.app:app", "--host", "0.0.0.0", "--port", "9000"]
    env_file: [.env.proxy]
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-sf", "http://localhost:9000/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 512M
        reservations:
          cpus: '0.25'
          memory: 256M
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"
    networks: [evaa-internal]

  evaa:
    image: ${ecr_evaa_image}
    container_name: evaa-mdr-analyst
    ports: ["8000:8000"]
    env_file: [.env]
    depends_on:
      proxy-api:
        condition: service_healthy
    volumes:
      - evaa_data:/home/evaa/data
      - evaa_logs:/home/evaa/logs
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-sf", "http://localhost:8000/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 40s
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
        reservations:
          cpus: '1'
          memory: 2G
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "10"
    networks: [evaa-internal, evaa-public]

networks:
  evaa-internal:
    driver: bridge
    internal: true
  evaa-public:
    driver: bridge

volumes:
  evaa_data:
  evaa_logs:
COMPOSE

# =============================================================================
# Helper scripts
# =============================================================================

cat > start-evaa.sh <<'SCRIPT'
#!/bin/bash
set -euo pipefail
cd /home/evaa

# Authenticate to ECR and pull latest images
REGION=$(grep '^AWS_REGION=' .env | cut -d= -f2)
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
aws ecr get-login-password --region "$REGION" \
  | docker login --username AWS --password-stdin "$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"

docker compose pull
docker compose up -d
echo "EVAA started. Check: docker ps"
SCRIPT

cat > stop-evaa.sh <<'SCRIPT'
#!/bin/bash
cd /home/evaa
docker compose down
echo "EVAA stopped."
SCRIPT

cat > update-evaa.sh <<'SCRIPT'
#!/bin/bash
set -euo pipefail
cd /home/evaa

REGION=$(grep '^AWS_REGION=' .env | cut -d= -f2)
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
aws ecr get-login-password --region "$REGION" \
  | docker login --username AWS --password-stdin "$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"

docker compose pull
docker compose up -d --remove-orphans
echo "EVAA updated and restarted."
SCRIPT

chmod +x start-evaa.sh stop-evaa.sh update-evaa.sh

# =============================================================================
# Systemd service (auto-start on boot)
# =============================================================================

cat > /etc/systemd/system/evaa.service <<'SERVICE'
[Unit]
Description=EVAA MDR Security Analyst
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/home/evaa
ExecStartPre=/bin/bash -c 'REGION=$(grep "^AWS_REGION=" /home/evaa/.env | cut -d= -f2) && ACCOUNT=$(aws sts get-caller-identity --query Account --output text) && aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"'
ExecStart=/usr/bin/docker compose up -d
ExecStop=/usr/bin/docker compose down
User=root
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
systemctl enable evaa.service

# =============================================================================
# Permissions
# =============================================================================

chown -R ec2-user:ec2-user "$APP_DIR"

# =============================================================================
# First boot: pull images and start
# =============================================================================

echo "Authenticating to ECR..."
aws ecr get-login-password --region "${aws_region}" \
  | docker login --username AWS --password-stdin "${aws_account_id}.dkr.ecr.${aws_region}.amazonaws.com"

echo "Starting EVAA..."
cd "$APP_DIR"
docker compose pull
docker compose up -d

echo "=== EVAA setup completed at $(date) ==="
