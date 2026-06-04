# Design Document

## Overview

The SBOM Supply Chain Gate is an open-source-native security control for Amazon EKS that guarantees only container images carrying a valid cryptographic signature and a signed Software Bill of Materials (SBOM) from trusted CI are allowed to run. It spans three planes that are deliberately owned by different parties:

- **Build plane** (owned by Service_Teams, standardized by Platform_Team): A reusable GitHub Actions workflow (the Golden CI Template) that builds the image, generates a CycloneDX SBOM with Syft, scans it with Grype, signs the image and attaches the SBOM as an attestation with cosign (AWS KMS key), pushes everything to Amazon ECR, and uploads the SBOM to Dependency-Track.
- **Enforcement plane** (owned by Platform_Team): A Kyverno `verifyImages` policy on EKS that intercepts every pod admission request and verifies the signature and SBOM attestation against the trusted KMS key, operating in audit mode first and enforce mode after rollout.
- **Platform plane** (owned by Platform_Team, managed by Terraform): EKS, ECR, the KMS signing key, IAM/IRSA roles, the GitHub OIDC federation, and the Helm-installed Kyverno and Dependency-Track deployments.

The design directly satisfies the requirements: centralized non-exportable signing identity (Req 3, 4), digest-bound signatures and attestations (Req 3, 5), fail-closed cluster-wide enforcement with audit-then-enforce rollout (Req 6, 7, 8), reusable CI with sequential fail-fast gating (Req 1, 2, 9), non-blocking continuous monitoring (Req 10), and a reproducible least-privilege Terraform platform (Req 11). Keyless signing and Amazon Inspector are accommodated as future swaps without changing the verification flow (Req 12).

### Design Goals and Non-Goals

| Goal | Rationale |
|---|---|
| Verification artifacts travel with the image | Signatures/attestations stored as OCI referrers in ECR so verification needs no external lookup (Req 5) |
| Trust anchored to one centrally controlled identity | A single KMS key reference is the `Trusted_CI_Identity`; teams never hold private keys (Req 4) |
| Safe progressive rollout | Audit mode surfaces coverage gaps before enforce mode blocks workloads (Req 7) |
| Future-proof trust model | `Trusted_CI_Identity` is an abstraction so KMS→keyless is a config change, not a flow change (Req 12) |

Non-goals for v1: keyless Sigstore/Fulcio/Rekor signing, Amazon Inspector continuous scanning, multi-region key replication, and runtime (post-admission) enforcement. These are documented as enhancements.

## Architecture

```
                          BUILD PLANE (per service, GitHub Actions)
  ┌────────────────────────────────────────────────────────────────────────┐
  │  build ─► syft (SBOM) ─► grype (scan/gate) ─► cosign sign+attest ─► push │
  │                                  │                    │            │     │
  └──────────────────────────────────┼────────────────────┼────────────┼─────┘
                                      │ fail on Crit/High  │ KMS sign   │
                                      ▼                    ▼            ▼
                               build fails        AWS KMS key    Amazon ECR
                               (no publish)     (Signing_Key)   (img+sig+att)
                                                                     │
                          ┌──────────────────────────────────────────┤
                          │ upload SBOM (non-blocking)                │ pull
                          ▼                                           ▼
                  Dependency-Track                          EKS + Kyverno
                  (continuous CVE,                          (verifyImages:
                   cross-team impact)                        sig + SBOM att
                                                             vs KMS pubkey)
                                                                  │
                                                       audit ─► enforce
                                                       (admit/deny pod)

         PLATFORM PLANE (Terraform): EKS · ECR · KMS key · IAM/IRSA ·
         GitHub OIDC provider · Helm: Kyverno + Dependency-Track · ClusterPolicy
```

### Trust Chain

The entire system reduces to one chain of custody:

1. CI assumes a **federated IAM role** via GitHub OIDC (no static credentials). The role's trust policy restricts `sub` to the authorized repo/branch.
2. That role is the only principal granted `kms:Sign` / `kms:GetPublicKey` on the **signing key**. The key's `Origin` prevents private key export.
3. cosign signs the image digest and the SBOM attestation with that key. ECR stores both as OCI referrers on the digest.
4. Kyverno holds the **KMS public key** and verifies that the signature and attestation on each admitted image were produced by that key. A match means "produced by trusted CI."

Because trust is anchored to the KMS key reference (the `Trusted_CI_Identity`), migrating to keyless later only swaps what Kyverno compares against (a certificate identity + OIDC issuer) — the admission flow is unchanged (Req 12.3).

### Technology Choices

| Concern | Choice | Alternatives considered | Why |
|---|---|---|---|
| SBOM format/generator | CycloneDX via Syft | SPDX; Trivy SBOM | CycloneDX is security-focused and natively consumed by Dependency-Track; Syft is a single binary, easy in CI |
| Vulnerability scan | Grype (primary), Trivy (optional) | Trivy-only | Grype pairs natively with Syft SBOMs and has simple fail-on-severity semantics |
| Signing | cosign + AWS KMS | cosign keyless; raw key pairs | KMS gives a non-exportable, auditable, centrally managed key with no key distribution to teams (Req 4) |
| Registry | Amazon ECR | GHCR; self-hosted | AWS-native, supports OCI referrers for sig/attestation, Terraform-managed |
| Admission control | Kyverno `verifyImages` | Sigstore policy-controller; OPA/Gatekeeper | Native cosign+KMS verification, audit/enforce per-rule, simplest Helm install |
| Continuous monitoring | OWASP Dependency-Track | DefectDojo | Purpose-built for SBOM ingestion and cross-project CVE impact analysis |
| IaC | Terraform (+ Helm/Kubernetes providers) | eksctl + raw manifests | Single reproducible, version-controlled platform definition (Req 11) |

## Components and Interfaces

### 1. Golden CI Template (Build Plane)

A reusable GitHub Actions workflow (`workflow_call`) that Service_Teams reference by version tag. It encapsulates the full generate→scan→sign→store→monitor flow so teams inherit it rather than reimplementing it (Req 9).

**Inputs (required):** `image_name`, `ecr_repository`. **Inputs (optional):** `fail_on_severity` (default `critical`), `dependency_track_project`, `exceptions_file`.

**Interface (job ordering, strictly sequential, fail-fast — Req 9.2, 9.5):**

```yaml
# .github/workflows/supply-chain-gate.yml  (reusable, referenced as org/repo/.github/workflows/...@v1)
on:
  workflow_call:
    inputs:
      image_name:        { required: true,  type: string }
      ecr_repository:    { required: true,  type: string }
      fail_on_severity:  { required: false, type: string, default: "critical" }
    secrets:
      AWS_ROLE_ARN:      { required: true }   # federated role, assumed via OIDC
permissions:
  id-token: write   # required for GitHub OIDC -> AWS
  contents: read
jobs:
  validate-inputs:   # Req 9.4 - reject missing/empty before any step
  build:             # produces local image + digest
  sbom:              # syft -> CycloneDX (Req 1)
  scan:              # grype --fail-on <severity> (Req 2, 9.6)
  sign-and-attest:   # cosign sign + attest, KMS key (Req 3)
  publish:           # push image then sig/attestation to ECR (Req 5)
  monitor:           # upload SBOM to Dependency-Track, non-blocking (Req 10)
```

Each job declares `needs:` on the prior job, so a failure halts the chain and skips `publish` (Req 9.5). The `scan` job fails the workflow on Critical/High findings before signing (Req 9.6). The `monitor` job uses `continue-on-error: true` so a monitoring outage never blocks a publish (Req 10.5).

**Versioning:** the template is published under immutable tags (`@v1`, `@v1.2.0`) and a moving `@v1` major alias; prior tags are retained so pinned consumers are unaffected by updates (Req 9.7).

### 2. SBOM Generator (Syft)

Wraps `syft` to emit CycloneDX JSON for the built image, keyed to the image digest.

- Command: `syft <image>@<digest> -o cyclonedx-json=sbom.cdx.json`
- Validates output against the CycloneDX schema; non-zero exit or invalid schema fails the build (Req 1.1, 1.3).
- Enforces a 300s generation budget via step timeout (Req 1.4).
- Components missing a resolvable version are recorded with version `"unknown"` rather than omitted (Req 1.5).

### 3. Vulnerability Scanner (Grype)

Consumes the SBOM and applies the gate.

- Command: `grype sbom:sbom.cdx.json --fail-on <fail_on_severity> --output json > scan.json`
- Threshold accepts `critical|high|medium|low`, default `critical` (Req 2.3); the Golden Template additionally fails on `high` (Req 9.6), so the effective gate is the stricter of the two.
- Exceptions: an `exceptions.yaml` (vuln IDs + `expires` date) is passed via Grype's ignore rules; expired entries are not applied (Req 2.5).
- Scan results (threshold, pass/fail, per-finding id+severity) are written as a build artifact and step summary (Req 2.4).
- Scan timeout or scanner error fails the build closed (Req 2.6).

**Exception file shape:**

```yaml
# exceptions.yaml
ignore:
  - vulnerability: CVE-2024-12345
    reason: "False positive, not reachable in our config"
    expires: 2026-09-01      # excluded only while non-expired (Req 2.5)
```

### 4. Image Signer (cosign + AWS KMS)

Signs the image digest and attaches the SBOM as an attestation, both bound to the digest.

- Sign: `cosign sign --key awskms:///<key-arn> <image>@<digest>`
- Attest: `cosign attest --key awskms:///<key-arn> --type cyclonedx --predicate sbom.cdx.json <image>@<digest>`
- Both reference the **immutable digest**, never a tag (Req 3.3).
- KMS calls are retried up to 3 times; exhaustion fails the build with no partial artifacts published (Req 3.4, 3.5).
- The `awskms://` provider means cosign never sees private key material; KMS performs the signing operation (Req 4.1).

### 5. Signing Key Service (AWS KMS) + Identity (GitHub OIDC → IAM)

- An asymmetric KMS key (`KeyUsage=SIGN_VERIFY`, e.g. `ECC_NIST_P256`) with a key policy granting `kms:Sign`/`kms:GetPublicKey` only to the CI federated role (Req 4.1, 4.2).
- A GitHub OIDC identity provider in IAM; the CI role's trust policy constrains `token.actions.githubusercontent.com:sub` to the authorized `repo:<org>/<repo>:ref:refs/heads/<branch>` (Req 4.3, 4.6).
- CloudTrail records every `Sign` call with caller identity, timestamp, outcome (Req 4.4). If audit logging is unavailable the signing path is treated as failed (Req 4.7) — implemented by requiring CloudTrail to be enabled as a platform precondition and treating KMS errors (including throttling that prevents logging) as build failures.
- KMS has no API to export private key material, satisfying the non-exportability and rejection requirements (Req 4.1, 4.5) by construction.

### 6. Container Registry (Amazon ECR)

- One repository per service, image-tag-immutability enabled, scan-on-push optional.
- Publish order: image first; signature and attestation referrers pushed only after the image push succeeds (Req 5.1). Each push retries up to 3 times (Req 5.3, 5.4).
- Signatures/attestations are stored as OCI referrers tied to the digest (Req 5.2); ECR lifecycle policy is configured so deleting a digest removes its referrers (Req 5.6) and referrers persist while the digest persists (Req 5.5).

### 7. Admission Controller (Kyverno)

A cluster-wide `ClusterPolicy` using `verifyImages` with the KMS public key. Installed via Helm by Terraform.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-signed-sbom
spec:
  validationFailureAction: Audit        # Req 7.1 default; flipped to Enforce on rollout
  webhookTimeoutSeconds: 30             # Req 6.5 bound
  failurePolicy: Fail                   # Req 6.5 fail-closed
  background: false
  rules:
    - name: verify-signature-and-sbom
      match:
        any:
          - resources: { kinds: [Pod] }
      exclude:                          # Req 8.3 platform-owned exemptions only
        any:
          - resources: { namespaces: [kube-system, kyverno] }
      verifyImages:
        - imageReferences: ["*"]
          failureAction: Audit          # mirrors policy mode; Terraform-driven
          attestors:
            - entries:
                - keys:
                    publicKeys: |-       # Trusted_CI_Identity (KMS public key)
                      -----BEGIN PUBLIC KEY-----
                      ...
                      -----END PUBLIC KEY-----
          attestations:                 # Req 6.3 require SBOM attestation
            - type: https://cyclonedx.org/bom
              attestors:
                - entries:
                    - keys: { publicKeys: "<same KMS public key>" }
```

- Verifies signature (Req 6.2) **and** the CycloneDX SBOM attestation (Req 6.3) for every image reference.
- `failurePolicy: Fail` + `webhookTimeoutSeconds: 30` make unreachable/slow verification fail closed in enforce mode (Req 6.5).
- Verification decisions resolve before scheduling because admission webhooks are synchronous (Req 6.1).

**Availability note (design decision):** `failurePolicy: Fail` means a Kyverno outage blocks all pod creation in covered namespaces. Mitigations: run Kyverno with multiple replicas and a PodDisruptionBudget, exclude the Kyverno and kube-system namespaces (Req 8.3) so the controller can always recover itself, and cache verification results. This is the intended trade-off — a verification gap must not become an admission bypass.

### 8. Audit/Enforce Mode Control

Mode is a single Terraform variable (`enforcement_mode = "audit" | "enforce"`) that sets `validationFailureAction` and the per-rule `failureAction`. Kyverno reloads policy changes live, so mode flips apply to subsequent requests with no cluster restart (Req 7.3, within the 10s propagation bound). Audit mode records a PolicyReport violation per failed verification type and admits the pod (Req 7.2, 7.4); enforce mode denies with a message naming each failed verification (Req 7.5, 6.4).

### 9. Monitoring Service (OWASP Dependency-Track)

- Deployed via Helm (API server + frontend + PostgreSQL) into EKS; reachable by CI over a private endpoint.
- CI uploads the CycloneDX SBOM via the Dependency-Track API, keyed to a project that maps 1:1 to `team/service` (Req 10.1, 10.2). Unmapped uploads land in an "unassigned" project with a recorded mapping failure rather than being dropped (Req 10.3).
- Dependency-Track continuously re-evaluates stored SBOMs against new vulnerability feeds and exposes affected projects/teams (Req 10.4).
- Upload is best-effort with 3 retries; failure is logged with the image id and does not block publish (Req 10.5).

**Project naming convention:** `team-<team>/<service>` derived from `dependency_track_project` input or defaulted from the repo, giving the deterministic mapping required for cross-team impact analysis.

### 10. Platform Infrastructure (Terraform)

Terraform is the single source of truth for the platform plane (Req 11). Suggested module layout:

```
terraform/
  modules/
    eks/                 # cluster, node groups, OIDC provider for IRSA
    ecr/                 # per-service repos, immutability, lifecycle (Req 5.6)
    kms-signing/         # asymmetric SIGN_VERIFY key + key policy (Req 4)
    github-oidc/         # IAM OIDC provider + CI federated role (Req 4.3)
    kyverno/             # Helm release + ClusterPolicy + mode variable (Req 6,7,8,11.2,11.3)
    dependency-track/    # Helm release + IRSA + PostgreSQL (Req 10,11.2)
    irsa/                # least-privilege role factory (Req 11.5, 11.6)
  envs/
    dev/  staging/  prod/
```

- Provisions EKS, ECR, KMS key, IAM/IRSA in one apply (Req 11.1); installs Kyverno and Dependency-Track via Helm/Kubernetes providers (Req 11.2).
- Admission policy and its mode are Terraform-managed only (Req 11.3); the Golden CI Template is explicitly **not** Terraform-owned (Req 11.4).
- IRSA roles are generated with least privilege; the role factory fails the plan if a minimal permission set can't be expressed rather than emitting a wildcard (Req 11.5, 11.6).
- Re-apply with unchanged inputs yields zero changes (idempotency, Req 11.7); partial-failure leaves recoverable state for retry (Req 11.8).

## Data Models

### SBOM (CycloneDX, abridged)

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": { "type": "container", "name": "payments-api",
                   "version": "sha256:abc123..." }
  },
  "components": [
    { "type": "library", "name": "log4j-core", "version": "2.17.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1" },
    { "type": "library", "name": "internal-lib", "version": "unknown" }
  ]
}
```

### cosign SBOM Attestation (in-toto envelope, conceptual)

```
predicateType: https://cyclonedx.org/bom
subject:      [{ name: <ecr-repo>, digest: { sha256: <image-digest> } }]
predicate:    <CycloneDX SBOM>
signature:    <produced by AWS KMS key>     # bound to digest, verified by Kyverno
```

### Scan Result Record (CI artifact, Req 2.4)

```json
{
  "image": "payments-api@sha256:abc123...",
  "threshold": "high",
  "outcome": "fail",
  "findings": [
    { "id": "CVE-2024-12345", "severity": "Critical", "component": "log4j-core" }
  ],
  "appliedExceptions": [
    { "id": "CVE-2023-0001", "expires": "2026-09-01", "applied": true }
  ]
}
```

### Kyverno PolicyReport Violation (Audit mode, Req 7.4)

```
namespace/policyreport:
  policy: require-signed-sbom
  result: fail
  resource: <namespace>/<pod>
  image:   <ecr-repo>@<digest>
  failedVerification: "signature" | "sbomAttestation"
```

### Trusted_CI_Identity (abstraction, Req 12.3)

| v1 (KMS) | Future (keyless) |
|---|---|
| `publicKeys: <KMS public key PEM>` | `subject: <OIDC identity regex>` + `issuer: <Fulcio issuer>` |

Kyverno's `attestors` block is the only thing that changes; rule structure, match/exclude, and mode handling are identical.

## Error Handling

| Failure point | Behavior | Requirement |
|---|---|---|
| SBOM generation error or >300s | Fail build, no publish | 1.3, 1.4 |
| Scan finds ≥ threshold (or Crit/High in template) | Fail build before signing | 2.2, 9.6 |
| Scanner error or >300s | Fail build closed, no publish | 2.6 |
| Signing fails after 3 retries | Fail build, no partial artifacts | 3.4 |
| Attestation attach fails after 3 retries | Fail build, no partial attestation | 3.5 |
| Unauthorized key-export attempt | KMS rejects; key unchanged | 4.5 |
| Invalid/expired/mis-scoped OIDC token | Deny signing, authz error | 4.6 |
| Audit log unrecordable | Fail signing operation | 4.7 |
| Image push fails after 3 retries | Fail build, skip sig/attestation push | 5.3 |
| Sig/attestation push fails after 3 retries | Fail build, retain pushed artifacts | 5.4 |
| Verification can't complete <30s (enforce) | Reject pod, fail closed | 6.5 |
| Unauthorized policy modification | Reject, policy unchanged | 8.7 |
| Missing/empty required CI input | Reject before any step | 9.4 |
| Any pipeline step fails | Halt, skip remaining incl. publish | 9.5 |
| Dependency-Track upload fails after 3 retries | Log with image id, do not block publish | 10.5 |
| IRSA minimal permission undeterminable | Fail Terraform plan, no wildcard role | 11.6 |
| Terraform partial provisioning failure | Halt, recoverable state for retry | 11.8 |

**Cross-cutting principles:** the build plane fails *closed and early* (no partial publishes), the enforcement plane fails *closed* (no verification gap becomes a bypass), and the monitoring plane fails *open* (never blocks a deploy, since it is observational).

## Correctness Properties

These are invariants the implementation must uphold; each is traceable to a requirement and is the basis for the negative/integration tests below.

### Property 1: No unverified image runs in enforce mode
In Enforce_Mode, a pod is admitted only if every container image is signed by `Trusted_CI_Identity` and carries a valid digest-bound SBOM attestation. There is no input (annotation, label, pod spec) a Service_Team can supply to bypass this.

**Validates: Requirements 6.2, 6.3, 6.4, 6.6, 8.6**

### Property 2: No verification gap becomes a bypass
Any inability to complete verification (timeout, webhook down, registry unreachable) results in denial in enforce mode — the gate fails closed via `failurePolicy: Fail`.

**Validates: Requirements 6.5**

### Property 3: No partial artifact is ever published
If signing, attestation, or any push step fails after its bounded retries, the build fails and no image/signature/attestation is left in a half-published state that could later pass verification.

**Validates: Requirements 3.4, 3.5, 5.1, 5.3, 9.5**

### Property 4: Signatures and attestations are immutable-digest-bound
A signature or attestation is only valid for the exact image digest it was produced against; re-tagging or substituting an image invalidates verification.

**Validates: Requirements 3.3, 6.3**

### Property 5: Private key material never leaves KMS
No component — CI, cosign, or a Service_Team — can obtain the raw private key; signing is always delegated to KMS and authorized via the scoped federated identity.

**Validates: Requirements 4.1, 4.2, 4.5**

### Property 6: Trust is anchored to a single swappable identity
Exactly one `Trusted_CI_Identity` reference governs both signing authorization and admission verification, so migrating KMS→keyless changes only that reference, not the flow.

**Validates: Requirements 4.3, 12.3**

### Property 7: Monitoring never blocks delivery
A Dependency-Track outage or upload failure degrades observability only; it never prevents a vulnerability-clean, signed image from publishing.

**Validates: Requirements 10.5**

### Property 8: The platform is reproducible and least-privilege
Re-applying unchanged Terraform yields zero changes, and no IRSA role is created with broader-than-required permissions.

**Validates: Requirements 11.5, 11.6, 11.7**

## Testing Strategy

### Unit / Component
- Golden Template input validation: missing/empty `image_name`/`ecr_repository` rejected pre-step (Req 9.4).
- Grype gate logic: threshold parsing, default-to-critical, expired vs non-expired exceptions (Req 2.3, 2.5).
- SBOM "unknown" version handling for unresolved components (Req 1.5).
- Terraform `terraform validate` + `plan` assertions; IRSA factory rejects wildcard requests (Req 11.6); idempotent re-plan shows no changes (Req 11.7).

### Integration
- End-to-end CI run against a test ECR repo: build→sbom→scan→sign→attest→push→upload, asserting referrers exist on the digest (Req 5.2) and SBOM lands in the mapped Dependency-Track project (Req 10.2).
- KMS signing via the federated role only; verify an out-of-scope OIDC token is denied (Req 4.6).
- cosign `verify` / `verify-attestation` against the KMS public key confirms digest binding (Req 3.3).

### Admission (kind/EKS test cluster)
- Audit mode: deploy a signed image and an unsigned image — both admitted, unsigned produces a PolicyReport violation per failed type (Req 7.2, 7.4).
- Enforce mode: signed+attested admitted; missing signature denied; missing SBOM attestation denied; message names the failed verification (Req 6.2–6.4).
- Fail-closed: kill the Kyverno webhook / point at an unreachable registry and confirm pods are denied in enforce mode (Req 6.5).
- Exemption: a designated namespace bypasses; a non-designated one cannot, regardless of pod annotations (Req 8.3, 8.5, 8.6).
- Mode flip via Terraform applies without restart within the propagation bound (Req 7.3).

### Negative / Security
- Image signed by a non-trusted key is denied (Req 6.2).
- Attestation bound to a tag instead of digest is treated invalid (Req 6.3).
- Unauthorized attempt to edit the ClusterPolicy is rejected (Req 8.7).

### Rollout Validation
- Run a full audit-mode soak across all namespaces, review PolicyReports to confirm coverage, remediate violating teams, then flip to enforce. This operationalizes Req 7's audit-then-enforce intent before any workload can be blocked.
