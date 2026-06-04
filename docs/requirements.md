# Requirements Document

## Introduction

This document specifies the requirements for an open-source-native software supply chain security gate built on AWS and Amazon EKS. The system establishes a hard guarantee: no container image runs in an EKS cluster unless it carries a signed, verifiable Software Bill of Materials (SBOM) and a valid cryptographic signature produced by trusted CI.

The system implements a per-service flow of generate → sign → store → verify:

1. CI builds the container image.
2. CI generates a CycloneDX SBOM with Syft.
3. CI scans the SBOM with Grype (and/or Trivy) and fails the build on critical vulnerabilities.
4. CI signs the image and attaches the SBOM as an attestation using cosign with an AWS KMS-backed signing key.
5. CI pushes the image, signature, and SBOM attestation to Amazon ECR (signatures and attestations stored as OCI referrers).
6. EKS admits the workload only after a Kyverno admission policy verifies the image signature and SBOM attestation against trusted CI identity.

The system is designed for a large, multi-team organization: signing identity is centralized, admission policy is platform/security-team owned and cluster-wide, rollout proceeds from audit mode to enforce mode, SBOMs feed a central OWASP Dependency-Track instance for continuous monitoring and cross-team CVE impact analysis, and a reusable golden CI template drives consistent adoption. Terraform owns the platform (EKS, ECR, KMS signing key, IAM/IRSA, and Helm/Kubernetes installation of Kyverno and Dependency-Track).

Keyless OIDC/Sigstore signing and Amazon Inspector continuous scanning are documented as future enhancements and are out of scope for v1.

## Glossary

- **Supply_Chain_Gate**: The complete system described by this document, comprising CI tooling, signing infrastructure, registry storage, admission enforcement, continuous monitoring, and the Terraform-managed platform.
- **CI_Pipeline**: The continuous integration execution (GitHub Actions) that builds, scans, signs, and publishes a service's container image.
- **Golden_CI_Template**: The reusable, centrally maintained GitHub Actions workflow that encapsulates the SBOM generation, scanning, signing, and publishing steps for consuming teams to inherit.
- **SBOM**: Software Bill of Materials, a machine-readable inventory of components and dependencies contained in a container image, expressed in CycloneDX format.
- **SBOM_Generator**: The component (Syft) that produces a CycloneDX SBOM from a built container image.
- **Vulnerability_Scanner**: The component (Grype, and optionally Trivy) that evaluates an SBOM or image for known vulnerabilities (CVEs).
- **Image_Signer**: The component (cosign) that produces a cryptographic signature for a container image and attaches the SBOM as an attestation.
- **Signing_Key_Service**: The AWS KMS service that holds the centralized signing key used by Image_Signer in v1.
- **Container_Registry**: The Amazon ECR registry that stores container images, signatures, and SBOM attestations.
- **Attestation**: A signed statement (produced by cosign) that binds an SBOM to a specific container image digest, stored as an OCI referrer in Container_Registry.
- **Admission_Controller**: The Kyverno deployment in EKS that intercepts pod admission requests and evaluates verifyImages policies.
- **Admission_Policy**: The cluster-wide Kyverno verifyImages policy, owned by the platform/security team, that requires a valid signature and SBOM attestation for admitted images.
- **Audit_Mode**: An Admission_Policy operating state in which policy violations are recorded but workloads are still admitted.
- **Enforce_Mode**: An Admission_Policy operating state in which policy violations cause the workload to be rejected.
- **Trusted_CI_Identity**: The identity criteria (KMS key reference in v1) that an image signature must match to be considered produced by trusted CI.
- **Monitoring_Service**: The central OWASP Dependency-Track instance that ingests SBOMs for continuous monitoring and cross-team CVE impact analysis.
- **Platform_Infrastructure**: The Terraform-managed infrastructure that provisions EKS, Container_Registry, the KMS signing key, IAM/IRSA roles, and installs Admission_Controller and Monitoring_Service via Helm/Kubernetes providers.
- **Critical_Vulnerability**: A vulnerability whose severity meets or exceeds the configured fail-on-severity threshold (Critical by default).
- **Service_Team**: A team that owns one or more services and consumes the Golden_CI_Template to publish images.
- **Platform_Team**: The platform/security team that owns Admission_Policy, the Signing_Key_Service key, Monitoring_Service, and Platform_Infrastructure.

## Requirements

### Requirement 1: SBOM Generation

**User Story:** As a Service_Team engineer, I want every container image to have a CycloneDX SBOM generated during CI, so that the exact component inventory of each image is known and auditable.

#### Acceptance Criteria

1. WHEN CI_Pipeline completes a container image build, THE SBOM_Generator SHALL produce, within 300 seconds of build completion, an SBOM for that image that validates against the CycloneDX schema.
2. WHEN SBOM_Generator produces an SBOM, THE SBOM_Generator SHALL associate that SBOM with the image digest produced by the build.
3. IF SBOM generation reports an explicit error, THEN THE CI_Pipeline SHALL fail the build with an indication of the SBOM generation error and SHALL NOT publish the container image.
4. IF SBOM generation does not complete within 300 seconds of build completion, THEN THE CI_Pipeline SHALL fail the build with an indication of the SBOM generation timeout and SHALL NOT publish the container image.
5. THE SBOM SHALL enumerate every component and dependency detected in the image, recording the component name and version for each detected component, and SHALL record a version value indicating "unknown" for any detected component whose version cannot be determined.

### Requirement 2: Vulnerability Gating

**User Story:** As a Service_Team engineer, I want the build to fail when an image contains critical vulnerabilities, so that vulnerable images are never published or deployed.

#### Acceptance Criteria

1. WHEN an SBOM is generated, THE Vulnerability_Scanner SHALL scan every component listed in the SBOM against the vulnerability database and SHALL complete the scan within 300 seconds.
2. IF the Vulnerability_Scanner detects one or more findings at or above the configured fail-on-severity threshold, THEN THE CI_Pipeline SHALL fail the build and SHALL NOT publish or deploy the image before any image signing or publishing step runs.
3. THE Vulnerability_Scanner SHALL accept a fail-on-severity threshold value of Critical, High, Medium, or Low, and SHALL default the threshold to Critical when it is not set.
4. WHEN the Vulnerability_Scanner completes a scan, THE CI_Pipeline SHALL record the configured fail-on-severity threshold, the overall pass or fail outcome, and each finding's vulnerability identifier and severity.
5. WHERE a Service_Team configures a documented vulnerability exception that contains one or more vulnerability identifiers and an expiration date, THE Vulnerability_Scanner SHALL exclude the specified vulnerability identifiers from the fail-on-severity evaluation only while the exception is non-expired.
6. IF the Vulnerability_Scanner fails to complete or exceeds the 300-second scan timeout, THEN THE CI_Pipeline SHALL fail the build and SHALL NOT publish or deploy the image.

### Requirement 3: Image Signing and SBOM Attestation

**User Story:** As a Platform_Team engineer, I want each published image to be signed and to carry its SBOM as a signed attestation, so that downstream consumers can cryptographically verify image provenance and contents.

#### Acceptance Criteria

1. WHEN an image passes vulnerability gating, THE Image_Signer SHALL sign the image, referenced by its immutable digest, using the centralized key held by Signing_Key_Service within 60 seconds.
2. WHEN an image is signed, THE Image_Signer SHALL attach the image's CycloneDX SBOM to the image as a signed Attestation using the same centralized key held by Signing_Key_Service.
3. THE Image_Signer SHALL bind both the signature and the SBOM Attestation to the image's immutable digest and SHALL NOT bind them to any mutable tag.
4. IF the signing operation fails after 3 retry attempts, THEN THE CI_Pipeline SHALL fail the build, SHALL NOT publish any partial signature or Attestation, and SHALL surface an error indication identifying the failed signing operation.
5. IF attaching the SBOM Attestation fails after 3 retry attempts, THEN THE CI_Pipeline SHALL fail the build, SHALL NOT publish a partial Attestation, and SHALL surface an error indication identifying the failed attestation operation.
6. WHERE the deployment is v1, THE Image_Signer SHALL use AWS KMS-backed signing keys for all signing and attestation operations.

### Requirement 4: Centralized Signing Identity

**User Story:** As a Platform_Team engineer, I want the signing key to be centrally managed so that Service_Teams never hold raw private keys, so that signing identity is controlled and auditable.

#### Acceptance Criteria

1. THE Signing_Key_Service SHALL store the signing key such that no interface exists to export or retrieve the raw private key material outside the Signing_Key_Service.
2. WHEN CI_Pipeline performs a signing operation, THE Signing_Key_Service SHALL authorize the operation through an IAM identity scoped to CI_Pipeline rather than through a distributed private key.
3. THE Platform_Infrastructure SHALL grant CI_Pipeline access to the signing key through a federated IAM role that is assumable only via GitHub Actions OIDC tokens issued for the authorized repository identity.
4. WHEN the signing key is used, THE Signing_Key_Service SHALL record the signing operation in an audit log entry that identifies the calling identity, the timestamp of the operation, and the operation outcome.
5. IF any caller other than the authorized CI identity requests export or retrieval of the raw private key material, THEN THE Signing_Key_Service SHALL reject the request, return an error indicating the operation is not permitted, and retain the key without modification.
6. IF a signing request presents an OIDC token or IAM identity that is invalid, expired, or not scoped to the authorized CI identity, THEN THE Signing_Key_Service SHALL deny the signing operation and return an error indicating authorization failure.
7. IF the audit log entry for a signing operation cannot be recorded, THEN THE Signing_Key_Service SHALL fail the signing operation and return an error indicating the operation could not be audited.

### Requirement 5: Registry Storage

**User Story:** As a Service_Team engineer, I want images, signatures, and SBOM attestations stored together in Amazon ECR, so that verification artifacts travel with the image.

#### Acceptance Criteria

1. WHEN an image is signed and attested, THE CI_Pipeline SHALL push the image to Container_Registry before pushing its signature and SBOM Attestation, and SHALL push the signature and SBOM Attestation only after the image push succeeds.
2. THE Container_Registry SHALL store signatures and SBOM attestations as OCI referrers associated with the image digest.
3. IF the push of the image does not succeed within a maximum of 3 push attempts, THEN THE CI_Pipeline SHALL fail the build, report the image push error through an observable build failure indication, and not attempt to push the signature or Attestation.
4. IF the push of the signature or Attestation does not succeed within a maximum of 3 push attempts, THEN THE CI_Pipeline SHALL fail the build, report the push error through an observable build failure indication that identifies which artifact (signature or Attestation) failed, and retain any already-pushed artifacts in Container_Registry.
5. WHILE an image digest is retained in Container_Registry, THE Container_Registry SHALL retain that image's signature and SBOM Attestation.
6. WHEN an image digest is deleted from Container_Registry, THE Container_Registry SHALL delete the signature and Attestation referrers associated with that image digest.

### Requirement 6: EKS Admission Enforcement

**User Story:** As a Platform_Team engineer, I want EKS to reject any pod whose image lacks a valid signature and SBOM attestation, so that only verified images run in the cluster.

#### Acceptance Criteria

1. WHEN a pod admission request is received, THE Admission_Controller SHALL evaluate the request against Admission_Policy and return an admission decision before the pod is scheduled.
2. WHEN evaluating a pod admission request, THE Admission_Controller SHALL verify, for each container image referenced in the request, that the image is signed by Trusted_CI_Identity.
3. WHEN evaluating a pod admission request, THE Admission_Controller SHALL verify, for each container image referenced in the request, that the image has an SBOM Attestation signed by Trusted_CI_Identity and bound to the image digest, and SHALL treat any other SBOM Attestation as invalid.
4. WHILE Admission_Policy operates in Enforce_Mode, IF any container image in the request is not signed by Trusted_CI_Identity OR lacks a valid SBOM Attestation, THEN THE Admission_Controller SHALL reject the pod admission request and return a message identifying each container image that failed verification and which verification (signature or SBOM Attestation) failed.
5. WHILE Admission_Policy operates in Enforce_Mode, IF the Admission_Controller cannot complete verification of an admission request within 30 seconds, THEN THE Admission_Controller SHALL reject the pod admission request and return a message indicating that verification could not be completed.
6. WHILE Admission_Policy operates in Enforce_Mode, WHEN every container image in a request is signed by Trusted_CI_Identity and has a valid SBOM Attestation, THE Admission_Controller SHALL admit the pod unless another admission control rule rejects the request.

### Requirement 7: Audit-Then-Enforce Rollout

**User Story:** As a Platform_Team engineer, I want to roll out admission policy in audit mode before enforce mode, so that I can measure coverage and surface violations without breaking running workloads.

#### Acceptance Criteria

1. THE Admission_Policy SHALL support Audit_Mode and Enforce_Mode as mutually exclusive selectable operating states, with exactly one state active at any time and Audit_Mode as the default operating state when no operating state is explicitly configured.
2. WHILE Admission_Policy operates in Audit_Mode, IF a container image fails signature or SBOM Attestation verification, THEN THE Admission_Controller SHALL record a violation report and admit the pod, without denying admission for any verification failure.
3. WHEN the Platform_Team changes the Admission_Policy operating state, THE Admission_Controller SHALL apply the new state to all admission requests received more than 10 seconds after the change is committed, without requiring a cluster restart.
4. WHILE Admission_Policy operates in Audit_Mode, THE Admission_Controller SHALL record a separate violation for each failed verification type, identifying the offending image reference and the failed verification type.
5. WHILE Admission_Policy operates in Enforce_Mode, IF a container image fails signature or SBOM Attestation verification, THEN THE Admission_Controller SHALL deny admission of the pod and return an error response that identifies each failed verification type.

### Requirement 8: Cluster-Wide Policy Ownership

**User Story:** As a Platform_Team engineer, I want the admission policy to be cluster-wide and owned by the platform/security team, so that Service_Teams cannot opt out of the gate.

#### Acceptance Criteria

1. THE Admission_Policy SHALL apply to all pod create and update admission requests in every namespace that is not designated as exempt by the Platform_Team.
2. THE Platform_Infrastructure SHALL permit create, update, and delete operations on the Admission_Policy only from identities authorized by the Platform_Team.
3. WHERE the Platform_Team designates a namespace as exempt, THE Admission_Controller SHALL exclude that namespace from Admission_Policy evaluation.
4. WHEN the exempt status of a namespace changes, THE Admission_Controller SHALL apply the updated exempt status to all pod admission requests received more than 60 seconds after the change is committed, without requiring a cluster restart.
5. THE Admission_Controller SHALL exclude a namespace from Admission_Policy evaluation only when that namespace is explicitly designated as exempt by the Platform_Team.
6. THE Admission_Controller SHALL evaluate Admission_Policy against a Service_Team workload regardless of any pod specification, annotation, or label supplied by the Service_Team.
7. IF an identity not authorized by the Platform_Team attempts to create, update, or delete the Admission_Policy, THEN THE Platform_Infrastructure SHALL reject the operation, return an error indicating the operation is not authorized, and preserve the existing Admission_Policy unchanged.

### Requirement 9: Golden CI Template

**User Story:** As a Service_Team engineer, I want a reusable CI template that performs SBOM generation, scanning, signing, and publishing, so that I inherit the supply chain steps instead of reimplementing them.

#### Acceptance Criteria

1. THE Golden_CI_Template SHALL provide a reusable GitHub Actions workflow that performs SBOM generation, vulnerability scanning, signing with attestation, and publishing to Container_Registry.
2. WHEN a Service_Team references the Golden_CI_Template, THE Golden_CI_Template SHALL execute the supply chain steps in the strict sequential order build, generate, scan, sign, publish, starting each step only after the immediately preceding step has completed successfully.
3. THE Golden_CI_Template SHALL accept service-specific inputs and SHALL require both the image name and the target Container_Registry repository as mandatory parameters.
4. IF a required input is missing or empty, THEN THE Golden_CI_Template SHALL reject the workflow before any supply chain step runs and return a non-success status identifying the missing input.
5. IF any supply chain step fails to complete successfully, THEN THE Golden_CI_Template SHALL halt the workflow, skip all subsequent steps including publish, and return a non-success status identifying the failed step.
6. IF the vulnerability scan reports one or more findings of Critical or High severity, THEN THE Golden_CI_Template SHALL fail the workflow and block the signing and publishing steps.
7. WHEN the Golden_CI_Template is updated by the Platform_Team, THE Golden_CI_Template SHALL publish the update under a new referenceable version identifier and SHALL preserve all prior version identifiers so that Service_Teams pinned to a prior version continue to reference it unchanged.

### Requirement 10: Continuous Monitoring via Dependency-Track

**User Story:** As a Platform_Team engineer, I want every SBOM published to a central Dependency-Track instance, so that I can continuously monitor for new CVEs and identify all affected services and owning teams when a vulnerability is disclosed.

#### Acceptance Criteria

1. WHEN an image is published by CI_Pipeline, THE CI_Pipeline SHALL upload the image's CycloneDX SBOM to Monitoring_Service and complete the upload within 60 seconds under normal operating conditions.
2. WHEN an SBOM is uploaded, THE Monitoring_Service SHALL associate the SBOM with a unique project identifier that maps to exactly one owning Service_Team and one service.
3. IF an uploaded SBOM has no project identifier that maps to an owning Service_Team and service, THEN THE Monitoring_Service SHALL store the SBOM under an unassigned project designation and record a mapping failure that indicates the missing association without discarding the SBOM.
4. WHEN Monitoring_Service receives vulnerability data identifying a newly disclosed vulnerability that affects a component recorded in a stored SBOM, THE Monitoring_Service SHALL identify, within 15 minutes of receiving the vulnerability data, each service and owning Service_Team whose stored SBOM contains the affected component.
5. IF an SBOM upload to Monitoring_Service fails after 3 retry attempts, THEN THE CI_Pipeline SHALL record the upload failure with the affected image identifier and allow the image publish to complete.

### Requirement 11: Terraform-Managed Platform

**User Story:** As a Platform_Team engineer, I want the platform provisioned and configured through Terraform, so that EKS, ECR, signing keys, IAM, and the supporting controllers are reproducible and version-controlled.

#### Acceptance Criteria

1. WHEN the Platform_Team applies the Terraform configuration, THE Platform_Infrastructure SHALL provision the EKS cluster, the Container_Registry, the Signing_Key_Service signing key, and the IAM/IRSA roles required by the Supply_Chain_Gate.
2. WHEN the Platform_Team applies the Terraform configuration, THE Platform_Infrastructure SHALL install the Admission_Controller and the Monitoring_Service into the EKS cluster through the Terraform Helm and Kubernetes providers.
3. THE Platform_Infrastructure SHALL define the Admission_Policy and its operating state exclusively as Terraform-managed configuration, such that any change to the policy or its operating state occurs only through a Terraform apply.
4. THE Platform_Infrastructure SHALL exclude per-service CI logic from Terraform ownership, such that the Golden_CI_Template remains pipeline configuration and is not created or modified by Terraform.
5. WHEN Platform_Infrastructure provisions an IRSA role for a workload, THE Platform_Infrastructure SHALL scope the role's permissions to only the specific actions and resources that workload requires, granting no broader (for example, wildcard) action or resource permissions.
6. IF Platform_Infrastructure cannot determine the minimal permission set for an IRSA role, THEN THE Platform_Infrastructure SHALL halt provisioning of that role, surface an error indicating the minimal permission set could not be determined, and SHALL NOT create the role with broader permissions.
7. WHEN the Terraform configuration is re-applied with no changes to its version-controlled inputs, THE Platform_Infrastructure SHALL report zero resource changes (no create, update, or destroy actions).
8. IF any resource in criterion 1 or criterion 2 fails to provision, THEN THE Platform_Infrastructure SHALL halt the apply, surface an error identifying the failed resource, and leave the already-provisioned resources and the Terraform state in a consistent condition that supports a subsequent retry.

### Requirement 12: Future Enhancements (Documented, Out of Scope for v1)

**User Story:** As a Platform_Team engineer, I want keyless signing and Amazon Inspector scanning documented as planned enhancements, so that the v1 design accommodates them without committing to them now.

#### Acceptance Criteria

1. THE Supply_Chain_Gate SHALL document keyless OIDC/Sigstore signing as a planned enhancement that would supersede the v1 KMS-backed signing performed by Image_Signer and Signing_Key_Service.
2. THE Supply_Chain_Gate SHALL document Amazon Inspector continuous CVE scanning of images stored in Container_Registry as a planned second layer of vulnerability detection that operates in addition to the CI-time Vulnerability_Scanner.
3. THE Supply_Chain_Gate SHALL define Trusted_CI_Identity as the signature identity criteria referenced by Admission_Policy, such that the v1 KMS key reference can be replaced by keyless signing identity criteria without altering the admission verification steps performed by Admission_Controller.
4. THE Supply_Chain_Gate SHALL record that keyless OIDC/Sigstore signing and Amazon Inspector continuous CVE scanning are out of scope for v1 and that the v1 system implements neither enhancement.
