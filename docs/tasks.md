# Implementation Plan

## Overview

This plan builds the SBOM Supply Chain Gate bottom-up: platform foundation first (so signing identity and registry exist), then the CI build plane (so signed/attested images can be produced), then enforcement (so the gate can verify them), then monitoring, rollout, and the documented future-enhancement hooks. Each task references the requirements it implements and maps back to the components defined in the design.

## Task Dependency Graph

```json
{
  "waves": [
    { "wave": 1, "tasks": ["1"], "description": "Scaffold the Terraform platform repo and CI for plan/validate" },
    { "wave": 2, "tasks": ["2.1", "2.2"], "description": "EKS cluster, IRSA OIDC provider, least-privilege role factory" },
    { "wave": 3, "tasks": ["3.1", "3.2", "4", "5"], "description": "KMS signing key, GitHub OIDC identity, ECR repos, Syft SBOM step (parallel)" },
    { "wave": 4, "tasks": ["3.3", "6.1", "6.2", "10.1", "11.1"], "description": "Identity tests, Grype gate + exceptions, Dependency-Track install, Kyverno install" },
    { "wave": 5, "tasks": ["7", "11.2"], "description": "cosign sign/attest step and the verifyImages ClusterPolicy" },
    { "wave": 6, "tasks": ["8", "11.3"], "description": "ECR publish step and enforce-mode decision behavior" },
    { "wave": 7, "tasks": ["9.1", "9.2", "10.2", "12.1", "12.2"], "description": "Golden CI Template assembly, SBOM upload, audit/enforce control, policy ownership" },
    { "wave": 8, "tasks": ["13", "14"], "description": "E2E + negative test suite and platform idempotency/partial-failure validation" },
    { "wave": 9, "tasks": ["15"], "description": "Future-enhancement documentation (keyless signing, Amazon Inspector)" }
  ]
}
```

Critical path: 1 → 2 → 3 → 7 → 8 → 9 → 13. Task 15 is independent and may proceed any time after the design is fixed. Within wave 3, tasks 4 and 5 have no dependency on the signing key and can run alongside 3.1/3.2.

## Tasks

- [x] 1. Scaffold Terraform platform repository and module skeleton
  - Create the `terraform/` root with `modules/` and `envs/{dev,staging,prod}` layout from the design
  - Configure remote state backend, required providers (aws, helm, kubernetes), and version pins
  - Add `terraform validate` + `plan` to CI for the platform repo
  - _Requirements: 11.1, 11.7_

- [x] 2. Provision the EKS cluster and IRSA OIDC provider (Terraform)
- [x] 2.1 Implement the `eks` module
  - Define the cluster, node groups, and the cluster OIDC provider needed for IRSA
  - Output cluster name, endpoint, OIDC issuer URL, and kubeconfig data for downstream modules
  - _Requirements: 11.1_
- [x] 2.2 Implement the least-privilege `irsa` role factory module
  - Accept explicit action/resource lists; reject (fail the plan) any request that cannot express a minimal set or asks for wildcards
  - Add unit tests / `plan` assertions proving a wildcard request fails and a scoped request succeeds
  - _Requirements: 11.5, 11.6_

- [x] 3. Provision the centralized signing key and CI identity (Terraform)
- [x] 3.1 Implement the `kms-signing` module
  - Create an asymmetric `SIGN_VERIFY` KMS key with `KeyUsage=SIGN_VERIFY`
  - Write a key policy granting only `kms:Sign` and `kms:GetPublicKey` to the CI federated role
  - Output the key ARN and the public key PEM for Kyverno consumption
  - _Requirements: 4.1, 4.2_
- [x] 3.2 Implement the `github-oidc` module
  - Create the GitHub OIDC IAM identity provider
  - Define the CI federated role with a trust policy constraining `sub` to the authorized repo/branch
  - Verify CloudTrail is enabled as a precondition so signing operations are auditable
  - _Requirements: 4.3, 4.4, 4.6_
- [x] 3.3 Add identity authorization tests
  - Integration test: the federated role can `kms:Sign`; an out-of-scope OIDC token is denied
  - Confirm no API path can export raw private key material
  - _Requirements: 4.5, 4.6, 4.7_

- [x] 4. Provision Amazon ECR repositories (Terraform)
  - Implement the `ecr` module: per-service repos with tag immutability enabled
  - Configure lifecycle policy so deleting an image digest removes its signature/attestation referrers, and referrers persist while the digest persists
  - Output repository URIs for the CI template
  - _Requirements: 5.2, 5.5, 5.6_

- [x] 5. Build the SBOM generation step (Syft)
  - Create a composite action / script that runs Syft against the built image digest and emits CycloneDX JSON
  - Validate output against the CycloneDX schema; fail on non-zero exit or invalid schema
  - Enforce a 300s timeout; record components with `"unknown"` version when unresolved
  - Unit-test the unknown-version handling and schema-validation failure path
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5_

- [x] 6. Build the vulnerability gating step (Grype)
- [x] 6.1 Implement the scan + gate action
  - Run Grype against the SBOM with a configurable `fail_on_severity` (default `critical`)
  - Write the scan result record (threshold, pass/fail, per-finding id+severity) as a build artifact
  - Fail the build closed on scanner error or 300s timeout
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.6_
- [x] 6.2 Implement the exception mechanism
  - Parse `exceptions.yaml` (vuln IDs + `expires`); apply only non-expired entries to the gate
  - Unit-test expired vs non-expired exception handling and threshold parsing/default
  - _Requirements: 2.5, 2.3_

- [x] 7. Build the signing and attestation step (cosign + KMS)
  - Implement `cosign sign` against the image digest using the `awskms://` key reference
  - Implement `cosign attest --type cyclonedx` attaching the SBOM, bound to the digest
  - Retry KMS operations up to 3 times; on exhaustion fail the build with no partial artifacts published
  - Integration-test that `cosign verify` / `verify-attestation` succeed against the KMS public key and that artifacts are digest-bound, not tag-bound
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6_

- [x] 8. Build the registry publish step (ECR)
  - Push the image first; push signature/attestation referrers only after the image push succeeds
  - Retry each push up to 3 times; on image-push exhaustion fail and skip sig/attestation push; on sig/attestation exhaustion fail but retain already-pushed artifacts
  - Integration-test that referrers are attached to the digest after a successful run
  - _Requirements: 5.1, 5.3, 5.4_

- [x] 9. Assemble the Golden CI Template (reusable GitHub Actions workflow)
- [x] 9.1 Compose the reusable `workflow_call` workflow
  - Wire jobs in strict sequential order with `needs:`: validate-inputs → build → sbom → scan → sign-and-attest → publish → monitor
  - Set `permissions: id-token: write`; pass the federated `AWS_ROLE_ARN`
  - Make any step failure halt the chain and skip publish; fail on Critical/High scan findings before signing
  - _Requirements: 9.1, 9.2, 9.5, 9.6_
- [x] 9.2 Implement input validation and versioning
  - Require `image_name` and `ecr_repository`; reject missing/empty inputs before any supply chain step with a status naming the missing input
  - Publish the template under immutable version tags plus a moving major alias; retain prior tags for pinned consumers
  - _Requirements: 9.3, 9.4, 9.7_

- [x] 10. Deploy Dependency-Track and integrate SBOM upload
- [x] 10.1 Provision Dependency-Track via Terraform Helm release
  - Install API server, frontend, and PostgreSQL into EKS with an IRSA role from the factory
  - Expose a private endpoint reachable by CI
  - _Requirements: 11.2, 10.1_
- [x] 10.2 Implement the non-blocking SBOM upload (monitor job)
  - Upload the CycloneDX SBOM to a project mapped 1:1 to `team/service`; route unmapped uploads to an "unassigned" project with a recorded mapping failure
  - Retry up to 3 times; on failure log the image id and allow publish to complete (`continue-on-error`)
  - Integration-test that the SBOM lands in the mapped project and that an upload outage does not block publish
  - _Requirements: 10.1, 10.2, 10.3, 10.5_

- [x] 11. Deploy Kyverno and the admission policy (Terraform)
- [x] 11.1 Install Kyverno via Helm with HA configuration
  - Helm release with multiple replicas and a PodDisruptionBudget
  - Exclude `kube-system` and `kyverno` namespaces so the controller can recover itself
  - _Requirements: 11.2, 8.3_
- [x] 11.2 Author the `verifyImages` ClusterPolicy
  - Match all Pods; verify image signature and the CycloneDX SBOM attestation against the KMS public key (`Trusted_CI_Identity`)
  - Set `failurePolicy: Fail` and `webhookTimeoutSeconds: 30` for fail-closed verification
  - Treat any attestation not signed by the trusted key and bound to the digest as invalid
  - _Requirements: 6.1, 6.2, 6.3, 6.5_
- [x] 11.3 Implement enforce-mode decision behavior
  - In enforce mode, deny pods whose images fail signature or SBOM-attestation verification with a message naming each failed image and verification type; admit when all images pass
  - _Requirements: 6.4, 6.6, 7.5_

- [x] 12. Implement audit/enforce mode control and policy ownership (Terraform)
- [x] 12.1 Wire the `enforcement_mode` variable
  - Drive `validationFailureAction` and per-rule `failureAction` from a single Terraform variable; default to audit
  - Confirm a mode change applies live without cluster restart within the propagation bound
  - In audit mode, record a PolicyReport violation per failed verification type and admit the pod
  - _Requirements: 7.1, 7.2, 7.3, 7.4_
- [x] 12.2 Enforce cluster-wide, platform-only policy ownership
  - Manage the ClusterPolicy and its mode exclusively through Terraform; keep the Golden CI Template out of Terraform ownership
  - Apply RBAC so only Platform_Team identities can create/update/delete the policy; unauthorized attempts are rejected and leave the policy unchanged
  - Honor only Platform_Team-designated namespace exemptions; apply policy regardless of Service_Team-supplied pod spec/annotations/labels
  - _Requirements: 8.1, 8.2, 8.5, 8.6, 8.7, 11.3, 11.4_

- [x] 13. End-to-end and negative test suite on a test cluster
  - E2E: full CI run → signed/attested image in ECR → admitted in audit and enforce modes
  - Negative: unsigned image denied; missing SBOM attestation denied; non-trusted-key signature denied; tag-bound attestation treated invalid
  - Fail-closed: kill the Kyverno webhook / unreachable registry → pods denied in enforce mode
  - Exemption: designated namespace bypasses, non-designated cannot regardless of annotations
  - _Requirements: 6.2, 6.3, 6.5, 8.3, 8.5, 8.6_
  - Live tests: scripts/tests/test_e2e_admission.sh (requires E2E_KUBE_CONTEXT + E2E_ECR_REPO + E2E_KMS_KEY_ARN + E2E_KMS_PUBKEY_FILE; enforce-mode cases gated on E2E_ENFORCE_MODE=true)

- [x] 14. Idempotency and partial-failure validation for the platform
  - Assert re-applying unchanged Terraform reports zero changes
  - Simulate a mid-apply resource failure and confirm the apply halts, identifies the failed resource, and leaves recoverable state for retry
  - _Requirements: 11.7, 11.8_
  - Mock tests: terraform/modules/kyverno/tests/idempotency.tftest.hcl (apply→re-plan cycle, all 17 pass)
  - Live tests: scripts/tests/test_platform_idempotency.sh (requires PLATFORM_TF_DIR)

- [x] 15. Document future-enhancement hooks (keyless signing, Amazon Inspector)
  - _Requirements: 12.1, 12.2, 12.3, 12.4_

  **Status: Out of scope for v1. Neither enhancement is implemented. Documentation only.**

  #### 15.1 Keyless OIDC/Sigstore signing (Req 12.1, 12.3)

  **What it is:** Replace the AWS KMS-backed signing key with Sigstore keyless signing. Instead of a
  persistent asymmetric key stored in KMS, the CI pipeline would request a short-lived signing
  certificate from Fulcio (Sigstore's certificate authority) using the GitHub Actions OIDC token.
  The certificate is scoped to the exact OIDC identity (`repo:<org>/<repo>:ref:refs/heads/<branch>`)
  and has a TTL of ~10 minutes. Signatures and attestations are recorded in Rekor (Sigstore's
  transparency log) for auditability.

  **Migration path — what changes vs. what stays the same (Req 12.3):**

  The `Trusted_CI_Identity` abstraction in the Kyverno ClusterPolicy is the only configuration
  surface that changes. The rule structure, match/exclude, fail-closed settings, two-rule split,
  and admission flow are identical. Only the `attestors.entries` block is swapped:

  | Component | v1 (KMS) | Future (keyless) |
  |---|---|---|
  | `sign-and-attest.sh` | `cosign sign --key awskms:///...` | `cosign sign` (no `--key`; OIDC ambient) |
  | Kyverno ClusterPolicy `attestors` | `keys: { publicKeys: <KMS PEM> }` | `keyless: { subject: <OIDC regex>, issuer: https://token.actions.githubusercontent.com }` |
  | `trusted_public_key_pem` variable | Required | Removed (no persistent key) |
  | Rekor transparency log | Not used | Signatures/attestations logged automatically |

  Everything else — the job order in the Golden CI Template, the SBOM generation and scan steps,
  the Kyverno rule names, the audit/enforce mode variable, the RBAC, the ECR publish flow — is
  unchanged. The admission verification steps performed by Kyverno are identical; only the trust
  anchor is different.

  **Why not in v1:** Keyless signing adds a runtime dependency on Sigstore's public Fulcio and
  Rekor infrastructure (or requires hosting them). The KMS approach is self-contained within AWS,
  has no external dependencies, and is auditable via CloudTrail. Keyless is the preferred long-term
  model but introduces operational complexity that is not warranted for the initial deployment.

  #### 15.2 Amazon Inspector continuous ECR scanning (Req 12.2)

  **What it is:** Amazon Inspector can be configured to automatically scan every image pushed to ECR
  for CVEs, using an up-to-date vulnerability database that is refreshed independently of CI runs.
  This provides a second, asynchronous detection layer: if a new CVE is published after an image
  was built and deployed, Inspector finds it without requiring a rebuild.

  **How it complements the v1 CI-time scanner:**

  | Dimension | v1 CI-time scan (Grype) | Future Amazon Inspector scan |
  |---|---|---|
  | Timing | At build time, blocks publish | After push, non-blocking; generates findings |
  | Vulnerability DB freshness | DB at build time | Continuously refreshed by AWS |
  | Scope | Images being built now | All images currently in ECR |
  | Response | Fails the build; prevents signing | Generates an Inspector finding; triggers alerts |
  | Implementation | `scripts/scan-and-gate.sh` in Golden CI Template | ECR integration enabled per-registry in AWS console/Terraform |

  The two layers are complementary, not redundant: CI-time scanning gates new images before they are
  signed and published; Inspector catches post-publish CVE disclosures on images already in the registry.

  **Integration sketch (not implemented):**
  - Enable Inspector ECR scanning on the ECR repositories managed by the `ecr` Terraform module.
  - Configure an EventBridge rule to route Inspector findings (`aws.inspector2` source,
    `Inspector2 Finding` detail type) to SNS or Security Hub.
  - Define a finding severity threshold above which Platform_Team is paged; Critical findings on
    production images should trigger a rebuild-and-redeploy workflow.
  - No changes to the Kyverno admission policy or the Golden CI Template are required.

  **Why not in v1:** Inspector continuous scanning requires enabling the service in each AWS account
  and region and setting up alerting pipelines. These are valid operational concerns, but the v1
  design satisfies the vulnerability detection requirement (Req 2) with CI-time scanning. Inspector
  is a monitoring enhancement, not a gating one; it does not block deployment of vulnerable images
  already in the registry, so it is a complementary layer rather than a v1 prerequisite.

  #### Out-of-scope declaration (Req 12.4)

  The v1 implementation of the SBOM Supply Chain Gate:
  - Does **not** implement keyless Sigstore/Fulcio/Rekor signing. All signing uses AWS KMS via
    `cosign --key awskms:///`. No Fulcio certificate requests are made; no Rekor entries are written.
  - Does **not** implement Amazon Inspector continuous ECR scanning. Vulnerability detection is
    performed exclusively at CI time by Grype scanning the CycloneDX SBOM (`scripts/scan-and-gate.sh`).

  Both enhancements are planned for a future iteration and are documented here solely to satisfy
  Req 12 and to guide the eventual implementation. No code, Terraform resource, or workflow step
  implementing either enhancement exists in this repository.

## Notes

- **Ownership split:** Tasks 1–4, 10.1, 11, 12, 14 are Platform_Team work in the Terraform platform repo. Tasks 5–9, 10.2 are the build-plane CI assets (the Golden CI Template repo) and are intentionally not Terraform-owned (Req 11.4).
- **Rollout discipline:** Always deploy the policy in audit mode (task 12.1 default) and complete a soak that confirms coverage via PolicyReports before flipping `enforcement_mode = "enforce"`. Do not enable enforce mode in a production cluster until audit-mode violations are remediated.
- **Fail-closed trade-off:** Task 11.1's HA configuration and namespace exclusions are mandatory mitigations for the `failurePolicy: Fail` availability risk — do not skip them.
- **Secrets/credentials:** No static AWS keys in CI; all signing access is via GitHub OIDC → federated role (tasks 3.2, 9.1). Flag any deviation during review.
- **Out of scope for v1:** keyless Sigstore signing and Amazon Inspector remain documentation-only (task 15); do not implement them in this iteration.

