variable "name" {
  description = "Name prefix applied to all VPC resources"
  type        = string
}

variable "cidr" {
  description = "VPC CIDR block"
  type        = string
  default     = "10.0.0.0/16"
}

variable "azs" {
  description = "Availability zones to use (must have at least 2 for EKS)"
  type        = list(string)
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public subnets (one per AZ) — used for NAT gateways and external load balancers"
  type        = list(string)
}

variable "private_subnet_cidrs" {
  description = "CIDR blocks for private subnets (one per AZ) — EKS nodes run here"
  type        = list(string)
}

variable "cluster_name" {
  description = "EKS cluster name — used to tag subnets so the AWS load balancer controller can discover them"
  type        = string
}

variable "tags" {
  description = "Tags applied to all resources"
  type        = map(string)
  default     = {}
}
