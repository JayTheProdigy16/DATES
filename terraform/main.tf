# EVAA MDR System - Production AWS Infrastructure

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # --- Remote State (uncomment for production) ---
  # Create the bucket + lock table first:
  #   aws s3api create-bucket --bucket evaa-tfstate-<ACCOUNT_ID> --region us-east-1
  #   aws s3api put-bucket-versioning --bucket evaa-tfstate-<ACCOUNT_ID> \
  #       --versioning-configuration Status=Enabled
  #   aws s3api put-public-access-block --bucket evaa-tfstate-<ACCOUNT_ID> \
  #       --public-access-block-configuration \
  #       BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  #   aws dynamodb create-table --table-name evaa-terraform-lock \
  #       --attribute-definitions AttributeName=LockID,AttributeType=S \
  #       --key-schema AttributeName=LockID,KeyType=HASH \
  #       --billing-mode PAY_PER_REQUEST
  #
  # backend "s3" {
  #   bucket         = "evaa-tfstate-<ACCOUNT_ID>"
  #   key            = "evaa/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   dynamodb_table = "evaa-terraform-lock"
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "EVAA"
      Environment = var.environment
      ManagedBy   = "Terraform"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# =============================================================================
# AMI
# =============================================================================

data "aws_ami" "amazon_linux_2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# =============================================================================
# Networking
# =============================================================================

resource "aws_vpc" "evaa" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = { Name = "evaa-${var.environment}-vpc" }
}

resource "aws_internet_gateway" "evaa" {
  vpc_id = aws_vpc.evaa.id
  tags   = { Name = "evaa-${var.environment}-igw" }
}

resource "aws_subnet" "public_a" {
  vpc_id                  = aws_vpc.evaa.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "${var.aws_region}a"
  map_public_ip_on_launch = true
  tags                    = { Name = "evaa-${var.environment}-public-a" }
}

resource "aws_subnet" "public_b" {
  vpc_id                  = aws_vpc.evaa.id
  cidr_block              = "10.0.2.0/24"
  availability_zone       = "${var.aws_region}b"
  map_public_ip_on_launch = true
  tags                    = { Name = "evaa-${var.environment}-public-b" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.evaa.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.evaa.id
  }

  tags = { Name = "evaa-${var.environment}-public-rt" }
}

resource "aws_route_table_association" "public_a" {
  subnet_id      = aws_subnet.public_a.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "public_b" {
  subnet_id      = aws_subnet.public_b.id
  route_table_id = aws_route_table.public.id
}

# =============================================================================
# VPC Flow Logs
# =============================================================================

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  count             = var.enable_vpc_flow_logs ? 1 : 0
  name              = "/aws/vpc/evaa-${var.environment}"
  retention_in_days = 30
  tags              = { Name = "evaa-${var.environment}-vpc-flow-logs" }
}

resource "aws_iam_role" "vpc_flow_logs" {
  count = var.enable_vpc_flow_logs ? 1 : 0
  name  = "evaa-${var.environment}-vpc-flow-logs"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  count = var.enable_vpc_flow_logs ? 1 : 0
  name  = "vpc-flow-logs-publish"
  role  = aws_iam_role.vpc_flow_logs[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ]
      Resource = "${aws_cloudwatch_log_group.vpc_flow_logs[0].arn}:*"
    }]
  })
}

resource "aws_flow_log" "vpc" {
  count                = var.enable_vpc_flow_logs ? 1 : 0
  vpc_id               = aws_vpc.evaa.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs[0].arn
  iam_role_arn         = aws_iam_role.vpc_flow_logs[0].arn
  tags                 = { Name = "evaa-${var.environment}-flow-log" }
}

# =============================================================================
# Security Groups
# =============================================================================

resource "aws_security_group" "evaa" {
  name        = "evaa-${var.environment}-sg"
  description = "EVAA - SSH and optional application access"
  vpc_id      = aws_vpc.evaa.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.allowed_ssh_ips
  }

  # Application port - only created when allowed_app_cidr_blocks is set.
  # Default access model is SSH tunnel (ssh -L 8000:localhost:8000).
  dynamic "ingress" {
    for_each = length(var.allowed_app_cidr_blocks) > 0 ? [1] : []
    content {
      description = "EVAA app (port 8000)"
      from_port   = 8000
      to_port     = 8000
      protocol    = "tcp"
      cidr_blocks = var.allowed_app_cidr_blocks
    }
  }

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "evaa-${var.environment}-sg" }
}

# =============================================================================
# IAM
# =============================================================================

resource "aws_iam_role" "ec2" {
  name = "evaa-${var.environment}-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })

  tags = { Name = "evaa-${var.environment}-ec2-role" }
}

# DynamoDB access - scoped to EVAA tables only
resource "aws_iam_role_policy" "dynamodb" {
  name = "evaa-dynamodb-access"
  role = aws_iam_role.ec2.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "TableReadWrite"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:DeleteItem",
          "dynamodb:Query",
          "dynamodb:Scan",
          "dynamodb:BatchGetItem",
          "dynamodb:BatchWriteItem"
        ]
        Resource = [
          aws_dynamodb_table.security_tickets.arn,
          "${aws_dynamodb_table.security_tickets.arn}/index/*",
          aws_dynamodb_table.audit_log.arn,
          "${aws_dynamodb_table.audit_log.arn}/index/*",
          aws_dynamodb_table.recommendations.arn,
          aws_dynamodb_table.feedback.arn,
          aws_dynamodb_table.metrics.arn,
          aws_dynamodb_table.campaigns.arn,
        ]
      },
      {
        Sid    = "TableDescribe"
        Effect = "Allow"
        Action = [
          "dynamodb:ListTables",
          "dynamodb:DescribeTable"
        ]
        Resource = "arn:aws:dynamodb:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:table/*"
      }
    ]
  })
}

# ECR pull - so the instance can pull Docker images
resource "aws_iam_role_policy" "ecr" {
  name = "evaa-ecr-pull"
  role = aws_iam_role.ec2.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ECRAuth"
        Effect   = "Allow"
        Action   = "ecr:GetAuthorizationToken"
        Resource = "*"
      },
      {
        Sid    = "ECRPull"
        Effect = "Allow"
        Action = [
          "ecr:BatchGetImage",
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchCheckLayerAvailability"
        ]
        Resource = [
          aws_ecr_repository.evaa.arn,
          aws_ecr_repository.proxy.arn,
        ]
      }
    ]
  })
}

# CloudWatch Logs - for container log shipping
resource "aws_iam_role_policy" "cloudwatch_logs" {
  name = "evaa-cloudwatch-logs"
  role = aws_iam_role.ec2.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ]
      Resource = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/evaa/*"
    }]
  })
}

resource "aws_iam_instance_profile" "ec2" {
  name = "evaa-${var.environment}-ec2-profile"
  role = aws_iam_role.ec2.name
}

# =============================================================================
# ECR Repositories
# =============================================================================

resource "aws_ecr_repository" "evaa" {
  name                 = "evaa"
  image_tag_mutability = "MUTABLE"
  force_delete         = false

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }

  tags = { Name = "evaa-app" }
}

resource "aws_ecr_repository" "proxy" {
  name                 = "evaa-proxy"
  image_tag_mutability = "MUTABLE"
  force_delete         = false

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }

  tags = { Name = "evaa-proxy" }
}

resource "aws_ecr_lifecycle_policy" "evaa" {
  repository = aws_ecr_repository.evaa.name

  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep last 10 images"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 10
      }
      action = { type = "expire" }
    }]
  })
}

resource "aws_ecr_lifecycle_policy" "proxy" {
  repository = aws_ecr_repository.proxy.name

  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep last 10 images"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 10
      }
      action = { type = "expire" }
    }]
  })
}

# =============================================================================
# DynamoDB Tables
# =============================================================================

resource "aws_dynamodb_table" "security_tickets" {
  name                        = var.dynamodb_table_name
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "case_number"
  deletion_protection_enabled = var.enable_deletion_protection

  attribute {
    name = "case_number"
    type = "S"
  }

  attribute {
    name = "status"
    type = "S"
  }

  attribute {
    name = "priority_score"
    type = "N"
  }

  attribute {
    name = "created_date"
    type = "S"
  }

  global_secondary_index {
    name            = "GSI_StatusSeverity"
    hash_key        = "status"
    range_key       = "priority_score"
    projection_type = "ALL"
  }

  global_secondary_index {
    name            = "GSI_CreatedDate"
    hash_key        = "created_date"
    range_key       = "case_number"
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled = true
  }

  point_in_time_recovery {
    enabled = var.enable_dynamodb_pitr
  }

  tags = { Name = "evaa-security-tickets" }
}

resource "aws_dynamodb_table" "audit_log" {
  name                        = "AuditLog"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "event_id"
  deletion_protection_enabled = var.enable_deletion_protection

  attribute {
    name = "event_id"
    type = "S"
  }

  attribute {
    name = "ticket_id"
    type = "S"
  }

  attribute {
    name = "timestamp"
    type = "S"
  }

  global_secondary_index {
    name            = "GSI_TicketTimestamp"
    hash_key        = "ticket_id"
    range_key       = "timestamp"
    projection_type = "ALL"
  }

  server_side_encryption { enabled = true }

  point_in_time_recovery {
    enabled = var.enable_dynamodb_pitr
  }

  ttl {
    attribute_name = "ttl_expiry"
    enabled        = true
  }

  tags = { Name = "evaa-audit-log" }
}

resource "aws_dynamodb_table" "recommendations" {
  name                        = "Recommendations"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "recommendation_id"
  deletion_protection_enabled = var.enable_deletion_protection

  attribute {
    name = "recommendation_id"
    type = "S"
  }

  server_side_encryption { enabled = true }
  tags = { Name = "evaa-recommendations" }
}

resource "aws_dynamodb_table" "feedback" {
  name                        = "Feedback"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "feedback_id"
  deletion_protection_enabled = var.enable_deletion_protection

  attribute {
    name = "feedback_id"
    type = "S"
  }

  server_side_encryption { enabled = true }
  tags = { Name = "evaa-feedback" }
}

resource "aws_dynamodb_table" "metrics" {
  name                        = "Metrics"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "metric_id"
  deletion_protection_enabled = var.enable_deletion_protection

  attribute {
    name = "metric_id"
    type = "S"
  }

  server_side_encryption { enabled = true }

  ttl {
    attribute_name = "ttl_expiry"
    enabled        = true
  }

  tags = { Name = "evaa-metrics" }
}

resource "aws_dynamodb_table" "campaigns" {
  name                        = "Campaigns"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "campaign_id"
  deletion_protection_enabled = var.enable_deletion_protection

  attribute {
    name = "campaign_id"
    type = "S"
  }

  server_side_encryption { enabled = true }
  tags = { Name = "evaa-campaigns" }
}

# =============================================================================
# EC2 Instance
# =============================================================================

resource "aws_instance" "evaa" {
  ami                    = data.aws_ami.amazon_linux_2023.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public_a.id
  vpc_security_group_ids = [aws_security_group.evaa.id]
  iam_instance_profile   = aws_iam_instance_profile.ec2.name
  key_name               = var.ssh_key_name

  # Enforce IMDSv2 (token-based metadata access)
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2 # >=2 required for Docker containers
  }

  root_block_device {
    volume_size           = var.root_volume_size
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
    tags                  = { Name = "evaa-${var.environment}-root" }
  }

  user_data = base64encode(templatefile("${path.module}/user_data.sh", {
    aws_region                 = var.aws_region
    aws_account_id             = data.aws_caller_identity.current.account_id
    dynamodb_table_name        = aws_dynamodb_table.security_tickets.name
    ecr_evaa_image             = "${aws_ecr_repository.evaa.repository_url}:latest"
    ecr_proxy_image            = "${aws_ecr_repository.proxy.repository_url}:latest"
    openai_api_key             = var.openai_api_key
    openai_api_base            = var.openai_api_base
    tavily_api_key             = var.tavily_api_key
    virustotal_api_key         = var.virustotal_api_key
    proxy_internal_token       = var.proxy_internal_token
    endpoint_central_url       = var.endpoint_central_url
    endpoint_central_username  = var.endpoint_central_username
    endpoint_central_password  = var.endpoint_central_password
    endpoint_central_auth_type = var.endpoint_central_auth_type
    o365_tenant_id             = var.o365_tenant_id
    o365_client_id             = var.o365_client_id
    o365_client_secret         = var.o365_client_secret
    o365_mailbox               = var.o365_mailbox
    o365_poll_interval         = var.o365_poll_interval
    evaa_auth_token            = var.evaa_auth_token
  }))

  tags = { Name = "evaa-${var.environment}-server" }

  # Prevent replacement when a newer AMI appears or user_data is tweaked.
  # To force replacement, taint the resource explicitly.
  lifecycle {
    ignore_changes = [ami, user_data]
  }
}

resource "aws_eip" "evaa" {
  instance = aws_instance.evaa.id
  domain   = "vpc"
  tags     = { Name = "evaa-${var.environment}-eip" }
}

# =============================================================================
# CloudWatch Alarms
# =============================================================================

resource "aws_cloudwatch_metric_alarm" "status_check" {
  count               = var.enable_cloudwatch_alarms ? 1 : 0
  alarm_name          = "evaa-${var.environment}-status-check-failed"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "StatusCheckFailed"
  namespace           = "AWS/EC2"
  period              = 300
  statistic           = "Maximum"
  threshold           = 1
  alarm_description   = "EVAA EC2 instance failed status check"

  dimensions = { InstanceId = aws_instance.evaa.id }
  tags       = { Name = "evaa-${var.environment}-status-alarm" }
}

resource "aws_cloudwatch_metric_alarm" "high_cpu" {
  count               = var.enable_cloudwatch_alarms ? 1 : 0
  alarm_name          = "evaa-${var.environment}-high-cpu"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 3
  metric_name         = "CPUUtilization"
  namespace           = "AWS/EC2"
  period              = 300
  statistic           = "Average"
  threshold           = 85
  alarm_description   = "EVAA CPU above 85% for 15 minutes"

  dimensions = { InstanceId = aws_instance.evaa.id }
  tags       = { Name = "evaa-${var.environment}-cpu-alarm" }
}
