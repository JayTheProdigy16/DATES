# EVAA Terraform Deployment

This directory contains Terraform configuration to deploy the EVAA MDR Security Ticket Processing System to AWS.

## Architecture

- **EC2 Instance**: t3a.medium in public subnet with 100GB encrypted EBS volume
- **Security Group**: SSH access only from specified IP addresses
- **DynamoDB**: Serverless database with on-demand billing
- **IAM**: EC2 role with DynamoDB access permissions
- **VPC**: Simple VPC with public subnet and internet gateway

## Prerequisites

1. **AWS CLI** installed and configured
   ```bash
   aws configure
   ```

2. **Terraform** installed (>= 1.0.0)
   ```bash
   terraform version
   ```

3. **Docker** installed for building images
   ```bash
   docker --version
   ```

## Deployment Steps

### Step 1: Get Your Public IP

```bash
curl -4 ifconfig.me
# Example output: 203.0.113.10
```

### Step 2: Create SSH Key Pair

```bash
# Create a new key pair in AWS
aws ec2 create-key-pair \
  --key-name evaa-ssh-key \
  --query 'KeyMaterial' \
  --output text > ~/.ssh/evaa-ssh-key.pem

# Set proper permissions
chmod 400 ~/.ssh/evaa-ssh-key.pem
```

### Step 3: Create ECR Repository

```bash
# Create ECR repository
aws ecr create-repository --repository-name evaa

# Get your AWS account ID
AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
AWS_REGION="us-east-1"

echo "ECR Repository: $AWS_ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/evaa"
```

### Step 4: Build and Push Docker Image

```bash
# Navigate to project root
cd ..

# Authenticate Docker with ECR
aws ecr get-login-password --region us-east-1 | \
  docker login --username AWS --password-stdin \
  $AWS_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com

# Build Docker image
docker build -t evaa:latest .

# Tag for ECR
docker tag evaa:latest $AWS_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com/evaa:latest

# Push to ECR
docker push $AWS_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com/evaa:latest
```

### Step 5: Configure Terraform Variables

```bash
# Navigate to terraform directory
cd terraform

# Copy example file
cp terraform.tfvars.example terraform.tfvars

# Edit with your values
nano terraform.tfvars
```

Update the following in `terraform.tfvars`:

```hcl
# Your public IP address (from Step 1)
allowed_ssh_ips = ["YOUR_IP_ADDRESS/32"]

# SSH key name (from Step 2)
ssh_key_name = "evaa-ssh-key"

# Docker image (from Step 3)
docker_image = "YOUR_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com/evaa:latest"

# API Keys (from your .env file)
openai_api_key     = "your-actual-openai-key"
tavily_api_key     = "your-actual-tavily-key"
virustotal_api_key = "your-actual-virustotal-key"
```

### Step 6: Deploy Infrastructure

```bash
# Initialize Terraform
terraform init

# Validate configuration
terraform validate

# Preview changes
terraform plan

# Apply configuration
terraform apply
# Type 'yes' when prompted
```

### Step 7: Verify Deployment

```bash
# Get outputs
terraform output

# Get the public IP
EC2_IP=$(terraform output -raw ec2_public_ip)

# SSH into the instance
ssh -i ~/.ssh/evaa-ssh-key.pem ec2-user@$EC2_IP

# Once connected, check the setup
cat /var/log/evaa-setup.log
cd /home/evaa
cat README.md
```

### Step 8: Start the Application

```bash
# On the EC2 instance
cd /home/evaa
./start-evaa.sh

# Check if it's running
docker ps

# View logs
docker logs evaa-mdr-analyst

# Test the application
curl http://localhost:8000/api/dashboard
```

## Managing the Infrastructure

### View Current State

```bash
terraform show
```

### Update Infrastructure

```bash
# After making changes to .tf files
terraform plan
terraform apply
```

### Destroy Infrastructure

```bash
# WARNING: This will delete all resources
terraform destroy
# Type 'yes' when prompted
```

## Accessing the Application

### SSH Access

```bash
ssh -i ~/.ssh/evaa-ssh-key.pem ec2-user@$(terraform output -raw ec2_public_ip)
```

### Application Commands

```bash
# Start application
cd /home/evaa && ./start-evaa.sh

# Stop application
cd /home/evaa && ./stop-evaa.sh

# View logs
docker logs evaa-mdr-analyst

# Follow logs
docker logs -f evaa-mdr-analyst

# Restart application
cd /home/evaa
docker-compose restart
```

## DynamoDB Access

### View Table

```bash
# List tables
aws dynamodb list-tables

# Describe table
aws dynamodb describe-table --table-name SecurityTickets

# Scan table (view all items)
aws dynamodb scan --table-name SecurityTickets

# Get specific item
aws dynamodb get-item \
  --table-name SecurityTickets \
  --key '{"case_number": {"S": "CASE-12345"}}'
```

## Troubleshooting

### Can't SSH into instance

1. Check security group allows your IP:
   ```bash
   aws ec2 describe-security-groups \
     --group-ids $(terraform output -raw security_group_id)
   ```

2. Verify your current IP hasn't changed:
   ```bash
   curl -4 ifconfig.me
   ```

3. Update security group if needed:
   ```bash
   # Update terraform.tfvars with new IP
   terraform apply
   ```

### Docker container not starting

```bash
# SSH into instance
ssh -i ~/.ssh/evaa-ssh-key.pem ec2-user@$(terraform output -raw ec2_public_ip)

# Check Docker status
sudo systemctl status docker

# Check container logs
docker logs evaa-mdr-analyst

# Check if image was pulled
docker images

# Manually pull image
cd /home/evaa
docker-compose pull
```

### DynamoDB connection issues

```bash
# Check IAM role is attached
aws ec2 describe-instances \
  --instance-ids $(terraform output -raw ec2_instance_id) \
  --query 'Reservations[0].Instances[0].IamInstanceProfile'

# Test DynamoDB access from EC2
ssh -i ~/.ssh/evaa-ssh-key.pem ec2-user@$(terraform output -raw ec2_public_ip)
aws dynamodb list-tables
```

## Cost Estimation

- **EC2 t3a.medium**: ~$30/month
- **EBS 100GB gp3**: ~$8/month
- **DynamoDB**: Pay-per-request (varies with usage)
- **Elastic IP**: Free while attached
- **Data Transfer**: Varies with usage

**Total**: ~$40-50/month (excluding DynamoDB usage)

## Security Notes

1. **SSH Access**: Only allowed from IPs specified in `allowed_ssh_ips`
2. **No Public Web Access**: Application port 8000 is NOT exposed in security group
3. **Encrypted Storage**: EBS volume is encrypted at rest
4. **DynamoDB Encryption**: Server-side encryption enabled
5. **IAM Least Privilege**: EC2 role only has DynamoDB access

## Files

- [`main.tf`](main.tf) - Main infrastructure configuration
- [`variables.tf`](variables.tf) - Variable declarations
- [`outputs.tf`](outputs.tf) - Output values
- [`user_data.sh`](user_data.sh) - EC2 initialization script
- [`terraform.tfvars.example`](terraform.tfvars.example) - Example variables file
- [`.gitignore`](.gitignore) - Git ignore rules

## Support

For issues or questions, refer to the main project README or check the logs:
- Setup logs: `/var/log/evaa-setup.log`
- Application logs: `docker logs evaa-mdr-analyst`
