# =============================================================================
# Compute
# =============================================================================

output "ec2_public_ip" {
  description = "Elastic IP of the EVAA EC2 instance"
  value       = aws_eip.evaa.public_ip
}

output "ec2_instance_id" {
  description = "EC2 instance ID"
  value       = aws_instance.evaa.id
}

output "ssh_command" {
  description = "SSH into the instance"
  value       = "ssh -i ~/.ssh/${var.ssh_key_name}.pem ec2-user@${aws_eip.evaa.public_ip}"
}

output "ssh_tunnel_command" {
  description = "SSH tunnel to access the EVAA UI locally at http://localhost:8000"
  value       = "ssh -L 8000:localhost:8000 -i ~/.ssh/${var.ssh_key_name}.pem ec2-user@${aws_eip.evaa.public_ip}"
}

output "application_url" {
  description = "EVAA application URL (requires SSH tunnel or allowed_app_cidr_blocks)"
  value       = "http://${aws_eip.evaa.public_ip}:8000"
}

# =============================================================================
# ECR
# =============================================================================

output "ecr_evaa_url" {
  description = "ECR repository URL for the EVAA app image"
  value       = aws_ecr_repository.evaa.repository_url
}

output "ecr_proxy_url" {
  description = "ECR repository URL for the proxy-api image"
  value       = aws_ecr_repository.proxy.repository_url
}

# =============================================================================
# DynamoDB
# =============================================================================

output "dynamodb_table_name" {
  description = "Main SecurityTickets table name"
  value       = aws_dynamodb_table.security_tickets.name
}

output "dynamodb_table_arn" {
  description = "Main SecurityTickets table ARN"
  value       = aws_dynamodb_table.security_tickets.arn
}

# =============================================================================
# Networking
# =============================================================================

output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.evaa.id
}

output "security_group_id" {
  description = "Security group ID"
  value       = aws_security_group.evaa.id
}
