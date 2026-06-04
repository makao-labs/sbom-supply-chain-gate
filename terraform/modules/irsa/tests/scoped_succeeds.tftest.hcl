# Tests that a correctly scoped policy_statements list produces a valid plan (Req 11.5).
# Uses mock_provider so no AWS credentials are required.

mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"mock\",\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::mock\"]}]}"
    }
  }
}

variables {
  oidc_provider_arn = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/TESTID"
  oidc_provider_url = "oidc.eks.us-east-1.amazonaws.com/id/TESTID"
}

# ── single scoped statement succeeds ─────────────────────────────────────────
run "single_scoped_statement_accepted" {
  command = plan

  variables {
    role_name            = "dependency-track-dev"
    namespace            = "dependency-track"
    service_account_name = "dependency-track"
    policy_statements = [
      {
        sid       = "AllowSecretsRead"
        actions   = ["secretsmanager:GetSecretValue"]
        resources = ["arn:aws:secretsmanager:us-east-1:123456789012:secret:dependency-track/db-AbCdEf"]
      }
    ]
  }

  assert {
    condition     = aws_iam_role.this.name == "dependency-track-dev"
    error_message = "Expected IAM role name to match var.role_name."
  }

  assert {
    condition     = can(jsondecode(aws_iam_role.this.assume_role_policy))
    error_message = "Expected assume_role_policy to be valid JSON."
  }

  assert {
    condition = contains(
      keys(jsondecode(aws_iam_role.this.assume_role_policy).Statement[0].Condition.StringEquals),
      "oidc.eks.us-east-1.amazonaws.com/id/TESTID:sub"
    )
    error_message = "Expected trust policy to scope sub to the designated namespace/service-account."
  }
}

# ── multiple scoped statements succeed ───────────────────────────────────────
run "multiple_scoped_statements_accepted" {
  command = plan

  variables {
    role_name            = "my-service-dev"
    namespace            = "my-service"
    service_account_name = "my-service"
    policy_statements = [
      {
        sid       = "AllowSpecificS3Read"
        actions   = ["s3:GetObject", "s3:ListBucket"]
        resources = [
          "arn:aws:s3:::my-service-assets",
          "arn:aws:s3:::my-service-assets/config/settings.json",
        ]
      },
      {
        sid       = "AllowSpecificSecretRead"
        actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
        resources = ["arn:aws:secretsmanager:us-east-1:123456789012:secret:my-service/config-AbCdEf"]
      }
    ]
  }

  assert {
    condition     = aws_iam_role.this.name == "my-service-dev"
    error_message = "Expected IAM role name to match var.role_name."
  }
}

# ── trust policy is scoped to the correct service account ─────────────────────
run "trust_policy_scoped_to_service_account" {
  command = plan

  variables {
    role_name            = "scoped-sa-test"
    namespace            = "payments"
    service_account_name = "payments-api"
    policy_statements = [
      {
        sid       = "AllowDynamoRead"
        actions   = ["dynamodb:GetItem", "dynamodb:Query"]
        resources = ["arn:aws:dynamodb:us-east-1:123456789012:table/payments-orders"]
      }
    ]
  }

  assert {
    condition = strcontains(
      aws_iam_role.this.assume_role_policy,
      "system:serviceaccount:payments:payments-api"
    )
    error_message = "Expected trust policy sub condition to reference namespace:service_account_name."
  }

  assert {
    condition = strcontains(
      aws_iam_role.this.assume_role_policy,
      "sts.amazonaws.com"
    )
    error_message = "Expected trust policy aud condition to reference sts.amazonaws.com."
  }
}
