output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.this.id
}

output "public_subnet_ids" {
  description = "Public subnet IDs (one per AZ)"
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "Private subnet IDs (one per AZ) — EKS nodes run here"
  value       = aws_subnet.private[*].id
}

output "all_subnet_ids" {
  description = "All subnet IDs (public + private) — passed to aws_eks_cluster vpc_config"
  value       = concat(aws_subnet.public[*].id, aws_subnet.private[*].id)
}

output "nat_gateway_ip" {
  description = "Elastic IP of the NAT gateway"
  value       = aws_eip.nat.public_ip
}
