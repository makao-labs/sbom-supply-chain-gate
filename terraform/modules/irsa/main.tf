locals {
  oidc_provider_url_stripped = replace(var.oidc_provider_url, "https://", "")
}

# Build the inline policy document from the validated statement list (Req 11.5)
# Wildcard rejection is enforced in variables.tf validation blocks (Req 11.6)
data "aws_iam_policy_document" "this" {
  dynamic "statement" {
    for_each = var.policy_statements
    content {
      sid       = statement.value.sid
      effect    = statement.value.effect
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

# IRSA role — assumable only by the designated service account in the designated namespace
resource "aws_iam_role" "this" {
  name = var.role_name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = var.oidc_provider_arn
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_provider_url_stripped}:sub" = "system:serviceaccount:${var.namespace}:${var.service_account_name}"
          "${local.oidc_provider_url_stripped}:aud" = "sts.amazonaws.com"
        }
      }
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "this" {
  name   = "irsa-policy"
  role   = aws_iam_role.this.id
  policy = data.aws_iam_policy_document.this.json
}
