# Tests that the IRSA factory fails the plan when policy_statements contain wildcards (Req 11.6).
# These tests use mock_provider so no AWS credentials are required.

mock_provider "aws" {}

# ── shared variable defaults ─────────────────────────────────────────────────
variables {
  role_name            = "test-role"
  namespace            = "default"
  service_account_name = "test-sa"
  oidc_provider_arn    = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/TESTID"
  oidc_provider_url    = "oidc.eks.us-east-1.amazonaws.com/id/TESTID"
}

# ── wildcard action is rejected ───────────────────────────────────────────────
run "wildcard_action_rejected" {
  command = plan

  variables {
    policy_statements = [
      {
        sid       = "WildcardActionTest"
        actions   = ["s3:*"]
        resources = ["arn:aws:s3:::specific-bucket"]
      }
    ]
  }

  expect_failures = [var.policy_statements]
}

# ── wildcard resource is rejected ─────────────────────────────────────────────
run "wildcard_resource_rejected" {
  command = plan

  variables {
    policy_statements = [
      {
        sid       = "WildcardResourceTest"
        actions   = ["s3:GetObject"]
        resources = ["*"]
      }
    ]
  }

  expect_failures = [var.policy_statements]
}

# ── wildcard in a multi-statement list is still caught ───────────────────────
run "wildcard_in_one_of_many_statements_rejected" {
  command = plan

  variables {
    policy_statements = [
      {
        sid       = "ScopedStatement"
        actions   = ["secretsmanager:GetSecretValue"]
        resources = ["arn:aws:secretsmanager:us-east-1:123456789012:secret:myapp/db-AbCdEf"]
      },
      {
        sid       = "WildcardStatement"
        actions   = ["s3:*"]
        resources = ["arn:aws:s3:::my-bucket"]
      }
    ]
  }

  expect_failures = [var.policy_statements]
}

# ── wildcard in action alongside wildcard in resource is caught ───────────────
run "wildcard_action_and_resource_rejected" {
  command = plan

  variables {
    policy_statements = [
      {
        sid       = "FullWildcard"
        actions   = ["*"]
        resources = ["*"]
      }
    ]
  }

  expect_failures = [var.policy_statements]
}
