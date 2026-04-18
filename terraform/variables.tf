# =============================================================================
# AWS
# =============================================================================

variable "aws_region" {
  description = "AWS region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Environment name (production, staging, dev)"
  type        = string
  default     = "production"

  validation {
    condition     = contains(["production", "staging", "dev"], var.environment)
    error_message = "Environment must be one of: production, staging, dev."
  }
}

# =============================================================================
# Network / Access
# =============================================================================

variable "allowed_ssh_ips" {
  description = "CIDR blocks allowed to SSH into the EC2 instance"
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.allowed_ssh_ips) > 0
    error_message = "At least one IP address must be specified for SSH access."
  }
}

variable "allowed_app_cidr_blocks" {
  description = "CIDR blocks allowed to reach EVAA on port 8000 directly. Leave empty to require SSH tunnel (recommended)."
  type        = list(string)
  default     = []
}

variable "ssh_key_name" {
  description = "Name of the AWS EC2 key pair"
  type        = string
}

variable "enable_vpc_flow_logs" {
  description = "Enable VPC flow logs to CloudWatch"
  type        = bool
  default     = true
}

# =============================================================================
# Compute
# =============================================================================

variable "instance_type" {
  description = "EC2 instance type"
  type        = string
  default     = "t3a.medium"
}

variable "root_volume_size" {
  description = "Root EBS volume size in GB"
  type        = number
  default     = 100
}

# =============================================================================
# DynamoDB
# =============================================================================

variable "dynamodb_table_name" {
  description = "Name of the main SecurityTickets DynamoDB table"
  type        = string
  default     = "SecurityTickets"
}

variable "enable_dynamodb_pitr" {
  description = "Enable point-in-time recovery for DynamoDB tables"
  type        = bool
  default     = true
}

variable "enable_deletion_protection" {
  description = "Enable deletion protection on DynamoDB tables (recommended for production)"
  type        = bool
  default     = true
}

# =============================================================================
# Monitoring
# =============================================================================

variable "enable_cloudwatch_alarms" {
  description = "Create CloudWatch alarms for instance health and CPU"
  type        = bool
  default     = true
}

# =============================================================================
# OpenAI / LLM
# =============================================================================

variable "openai_api_key" {
  description = "OpenAI / Azure OpenAI API key"
  type        = string
  sensitive   = true
}

variable "openai_api_base" {
  description = "OpenAI API base URL"
  type        = string
  default     = "https://cyber-analyst-agent.openai.azure.com/openai/v1/"
}

# =============================================================================
# Proxy / Third-party API keys
# =============================================================================

variable "proxy_internal_token" {
  description = "Shared secret between EVAA and proxy-api for internal auth"
  type        = string
  sensitive   = true
}

variable "tavily_api_key" {
  description = "Tavily Search API key (proxy-api only)"
  type        = string
  default     = ""
  sensitive   = true
}

variable "virustotal_api_key" {
  description = "VirusTotal API key (proxy-api only)"
  type        = string
  default     = ""
  sensitive   = true
}

# =============================================================================
# Endpoint Central
# =============================================================================

variable "endpoint_central_url" {
  description = "ManageEngine Endpoint Central API URL"
  type        = string
  default     = ""
}

variable "endpoint_central_username" {
  description = "Endpoint Central service account username"
  type        = string
  default     = ""
}

variable "endpoint_central_password" {
  description = "Endpoint Central service account password"
  type        = string
  default     = ""
  sensitive   = true
}

variable "endpoint_central_auth_type" {
  description = "Authentication type: local_authentication or ad_authentication"
  type        = string
  default     = "local_authentication"

  validation {
    condition     = contains(["local_authentication", "ad_authentication"], var.endpoint_central_auth_type)
    error_message = "Must be local_authentication or ad_authentication."
  }
}

# =============================================================================
# O365 Email Ingestion
# =============================================================================

variable "o365_tenant_id" {
  description = "Azure AD tenant ID for O365 email ingestion"
  type        = string
  default     = ""
}

variable "o365_client_id" {
  description = "Azure AD app client ID for O365 email ingestion"
  type        = string
  default     = ""
}

variable "o365_client_secret" {
  description = "Azure AD app client secret for O365 email ingestion"
  type        = string
  default     = ""
  sensitive   = true
}

variable "o365_mailbox" {
  description = "Shared mailbox address for alert ingestion"
  type        = string
  default     = ""
}

variable "o365_poll_interval" {
  description = "Email polling interval in seconds"
  type        = number
  default     = 60
}

# =============================================================================
# EVAA Application
# =============================================================================

variable "evaa_auth_token" {
  description = "Auth token for EVAA web UI (set to enable auth)"
  type        = string
  default     = ""
  sensitive   = true
}
