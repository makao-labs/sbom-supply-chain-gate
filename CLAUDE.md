# SBOM Supply Chain Gate — Claude Code Guide

## What this project is

An open-source-native software supply chain security gate for Amazon EKS.
The hard guarantee: **no container image runs in the cluster unless it carries a valid cryptographic signature and a signed CycloneDX SBOM produced by trusted CI.**

Three deliberately separated ownership planes:

| Plane | Owner | What lives here |
|---|---|---|
| **Build** | Service_Teams (standardized by Platform_Team) | Golden CI Template (GitHub Actions reusable workflow) |
| **Enforcement** | Platform_Team | Kyverno `verifyImages` ClusterPolicy on EKS |
| **Platform** | Platform_Team via Terraform | EKS, ECR, KMS key, IAM/IRSA, Kyverno + Dependency-Track Helm installs |

## Authoritative sources (read these before writing any code)

| File | Purpose |
|---|---|
| `docs/requirements.md` | Requirements 1–12 with acceptance criteria — the source of truth for what must be true |
| `docs/design.md` | Architecture, component interfaces, data models, error handling, correctness properties, testing strategy |
| `docs/tasks.md` | Wave-ordered implementation plan; each task maps back to requirements |

**Never implement something that contradicts requirements.md. If a design detail and a requirement conflict, the requirement wins.**

## Repo layout

```
.
├── CLAUDE.md                        ← you are here
├── docs/
│   ├── requirements.md
│   ├── design.md
│   └── tasks.md
├── terraform/
│   ├── modules/
│   │   ├── eks/                     # cluster, node groups, OIDC provider
│   │   ├── ecr/                     # per-service repos, immutability, lifecycle
│   │   ├── kms-signing/             # asymmetric SIGN_VERIFY key + key policy
│   │   ├── github-oidc/             # IAM OIDC provider + CI federated role
│   │   ├── kyverno/                 # Helm release + ClusterPolicy + mode var
│   │   ├── dependency-track/        # Helm release + IRSA + PostgreSQL
│   │   └── irsa/                    # least-privilege role factory
│   └── envs/
│       ├── dev/
│       ├── staging/
│       └── prod/
├── .github/
│   └── workflows/
│       ├── supply-chain-gate.yml    # Golden CI Template (reusable workflow_call)
│       └── platform-ci.yml          # terraform validate + plan on PRs
└── scripts/
    ├── generate-sbom.sh             # Syft wrapper (Task 5)
    ├── scan-and-gate.sh             # Grype wrapper + exception handling (Task 6)
    └── upload-sbom.sh               # Dependency-Track upload (Task 10.2)
```

## Implementation waves (do not skip ahead)

Follow the wave order in `docs/tasks.md`. The critical path is:

```
Wave 1 (scaffold) → Wave 2 (EKS + IRSA) → Wave 3 (KMS + OIDC + ECR + Syft)
→ Wave 4 (Grype + Dep-Track + Kyverno install) → Wave 5 (cosign + ClusterPolicy)
→ Wave 6 (ECR publish) → Wave 7 (Golden Template + SBOM upload + mode control)
→ Wave 8 (E2E + negative tests) → Wave 9 (future-enhancement docs)
```

**Never implement Wave N+1 components until Wave N tasks are complete and passing.**

## Non-negotiable implementation rules

### Trust and identity
- **No static AWS credentials anywhere.** All CI signing access is via GitHub OIDC → federated IAM role. Flag any deviation immediately.
- The KMS key `Origin` must prevent private key export. cosign uses `awskms:///` — it never sees raw key material.
- The federated role trust policy must constrain `sub` to the exact authorized `repo:<org>/<repo>:ref:refs/heads/<branch>`.

### Signing and attestations
- Sign and attest against the **image digest**, never a tag. (`<image>@sha256:<digest>`)
- KMS operations retry up to 3 times. On exhaustion: fail the build, no partial artifacts published.
- Push order: image first → signature/attestation referrers only after image push succeeds.

### Admission policy
- `failurePolicy: Fail` — never relax this. A verification gap must not become a bypass.
- `webhookTimeoutSeconds: 30` — hard bound.
- Default mode: `validationFailureAction: Audit`. Only flip to `Enforce` after audit-mode soak.
- Exempt namespaces are Platform_Team-designated only. No pod annotation/label can bypass the policy.
- Exclude `kube-system` and `kyverno` namespaces so the controller can always recover itself.

### Terraform
- IRSA role factory: if minimal permission set cannot be expressed, **fail the plan**. Never emit a wildcard.
- Re-applying unchanged config must produce **zero changes**.
- The Golden CI Template is **not** Terraform-owned (Req 11.4). Do not create or modify it from Terraform.

### CI template
- Job order is strictly sequential with `needs:`: validate-inputs → build → sbom → scan → sign-and-attest → publish → monitor.
- Any failure halts the chain and skips publish.
- The `monitor` job uses `continue-on-error: true` — a Dependency-Track outage must never block a publish.
- Reject missing/empty `image_name` or `ecr_repository` before any supply chain step runs.

### Out of scope for v1
- **Do not implement** keyless Sigstore/Fulcio/Rekor signing.
- **Do not implement** Amazon Inspector continuous scanning.
- Document both as future enhancements in `docs/tasks.md` Task 15 only.

## Key correctness properties (invariants to uphold)

These are the things tests must prove. Do not break them.

1. **No unverified image runs in enforce mode** — no pod spec, annotation, or label can bypass Kyverno.
2. **No verification gap becomes a bypass** — timeout/webhook-down/registry-unreachable → pod denied.
3. **No partial artifact is ever published** — if any sign/push step exhausts retries, the whole build fails.
4. **Signatures and attestations are digest-bound** — re-tagging invalidates verification.
5. **Private key material never leaves KMS** — signing is always delegated, never local.
6. **Trust is anchored to one swappable identity** — one `Trusted_CI_Identity` reference governs both signing and admission; KMS→keyless is a config swap, not a flow change.
7. **Monitoring never blocks delivery** — Dependency-Track failure degrades observability only.
8. **Platform is reproducible and least-privilege** — idempotent Terraform, no wildcard IRSA roles.

## Error handling reference

| Failure | Required behavior |
|---|---|
| SBOM generation error or >300s | Fail build, no publish |
| Scan finds ≥ threshold severity | Fail build before signing |
| Scanner error or >300s | Fail build closed |
| Signing fails after 3 retries | Fail build, no partial artifacts |
| Image push fails after 3 retries | Fail build, skip sig/attestation push |
| Sig/attestation push fails after 3 retries | Fail build, retain pushed image |
| Verification timeout in enforce mode | Reject pod, fail closed |
| Missing required CI input | Reject before any step |
| IRSA wildcard requested | Fail Terraform plan |
| Dep-Track upload fails after 3 retries | Log image id, do not block publish |

## Testing checklist (must pass before Wave 9)

### Unit
- [ ] Grype gate: threshold parsing, default-to-critical, expired vs non-expired exceptions
- [ ] SBOM: unknown-version handling for unresolved components
- [ ] CI template: missing/empty `image_name`/`ecr_repository` rejected pre-step
- [ ] Terraform: IRSA factory rejects wildcard requests; idempotent re-plan shows zero changes

### Integration
- [ ] E2E: build→sbom→scan→sign→attest→push→upload; referrers exist on digest; SBOM in mapped Dep-Track project
- [ ] KMS: federated role can sign; out-of-scope OIDC token is denied
- [ ] cosign `verify` + `verify-attestation` against KMS public key confirms digest binding

### Admission (test cluster)
- [ ] Audit mode: signed image admitted; unsigned image admitted but PolicyReport violation recorded
- [ ] Enforce mode: signed+attested admitted; unsigned denied; missing SBOM attestation denied
- [ ] Fail-closed: Kyverno webhook killed → pods denied in enforce mode
- [ ] Exemption: designated namespace bypasses; non-designated cannot regardless of pod annotations
- [ ] Mode flip via Terraform applies without cluster restart

### Negative / security
- [ ] Image signed by non-trusted key → denied
- [ ] Attestation bound to tag (not digest) → treated invalid
- [ ] Unauthorized ClusterPolicy edit → rejected, policy unchanged

## Definition of done for each task

A task is done when:
1. Implementation matches the requirements it references (column in tasks.md).
2. All tests listed for that task pass.
3. `terraform validate` passes for any Terraform task.
4. No static credentials or wildcard permissions introduced.
5. The correctness properties it touches remain unbroken.
