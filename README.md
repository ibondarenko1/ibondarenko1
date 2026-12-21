<p align="center">
  <a href="https://ibondarenko.com/"><img src="assets/profile/header-v1.png" width="100%" alt="Ievgen Bondarenko, Independent Security Researcher. Industrial systems, AI infrastructure, and open source."></a>
</p>

I investigate authorization, isolation, and input-handling flaws in software. My work combines source and protocol analysis with reproducible tests, upstream patches, and verification of vendor fixes.

<!-- PROFILE_EVIDENCE:START -->
<p align="center">
  <a href="RESEARCH.md#published-cves"><img src="assets/profile/metric-cves.svg" width="260" alt="18 published CVEs"></a>
  <a href="RESEARCH.md#merged-pull-requests"><img src="assets/profile/metric-prs.svg" width="260" alt="36 merged pull requests"></a>
  <a href="RESEARCH.md#cisa-ics-advisories"><img src="assets/profile/metric-cisa.svg" width="260" alt="3 published CISA ICS advisories"></a>
</p>

<p align="center"><a href="RESEARCH.md#automatic-updates">Updated 2026-12-20</a></p>
<!-- PROFILE_EVIDENCE:END -->

<p align="center">
  <a href="https://ibondarenko.com">Website</a> · <a href="https://ibondarenko.com/resume/">Resume</a> · <a href="https://www.linkedin.com/in/ievgen-bondarenko-b13098241/">LinkedIn</a> · <a href="mailto:hi@ibondarenko.com">Contact</a>
</p>

## Published research

### Industrial software and devices

| Product | Work and outcome |
| --- | --- |
| [Teltonika Networks RutOS](https://www.teltonika-networks.com/support/security-centre?report=CVE-2026-79702) | [CVE-2026-79702](https://www.cve.org/CVERecord?id=CVE-2026-79702): Site Manager exposed wireless interface secrets to lower-privilege users. Fix included in [RutOS 7.27](https://wiki.teltonika-networks.com/view/RUTX50_Firmware_Downloads). |
| [WAGO controllers](https://certvde.com/en/advisories/VDE-2026-096/) | Root-level command injection in routing configuration and missing authorization for PROFIBUS settings. Vendor fixes published. |
| [Phoenix Contact PLCnext Engineer](https://www.certvde.com/en/advisories/VDE-2026-121/) | GSDX signature-verification failure, plugin signature bypass, and extraction path traversal. Fixed in 2026.6. |
| [Moxa AIG-302](https://www.cisa.gov/news-events/ics-advisories/icsa-26-293-03) | Missing authorization on the secrets API and shared root CA private-key material. Remediation documented in a CISA ICS advisory. |
| [Lantronix G520](https://www.cisa.gov/news-events/ics-advisories/icsa-26-272-01) | Update-metadata XSS and update-package signature-verification flaws. Vendor remediation documented by CISA. |
| [OPC UA .NET Standard Stack](https://github.com/OPCFoundation/OPC-SecurityAdvisories/blob/latest/csaf/2026/011/README.md) | Cross-session file access in the optional Machinery ResultTransfer component. Fixed in 2.0.2. |

### AI infrastructure and distributed systems

| Product | Work and outcome |
| --- | --- |
| MLflow | SSRF through [webhook delivery](https://github.com/advisories/GHSA-7gwp-5pfp-969j) and [artifact locations / model version sources](https://github.com/mlflow/mlflow/security/advisories/GHSA-mr9f-g8qf-4w4j). Both findings publicly disclosed. |
| [LiteLLM](https://github.com/BerriAI/litellm/security/advisories/GHSA-28j3-9x3h-556f) | Unauthenticated exposure of MCP server metadata and internal target URLs. Fixed in 1.89.0. |
| [Eclipse Ankaios](https://www.cve.org/CVERecord?id=CVE-2026-84173) | Workloads could access or modify cluster state outside their authorized subtree. Validated the maintainer's fix. |
| [vLLM](https://github.com/advisories/GHSA-4hhp-h66f-j5j7) | Multimodal media retrieval bypass allowed SSRF and local-file access. Contributed the [MediaConnector fix](https://github.com/vllm-project/vllm/pull/43117). |
| [LMDeploy](https://github.com/advisories/GHSA-9xq9-36w5-q796) | Unsafe remote-code trust during model initialization. Published advisory credits the research. |

**Research note:** [Google Genkit provider configuration](https://ibondarenko.com/research/google-genkit-provider-boundary/) - my account of a security report recognized by the Google Cloud Vulnerability Reward Program.

## Open-source engineering

- **gVisor:** Fixed a [shared-memory ThreadID race](https://github.com/gvisor/gvisor/pull/12927), tightened [TCP reset validation](https://github.com/gvisor/gvisor/pull/13165), and bounded [filesystem protocol responses](https://github.com/gvisor/gvisor/pull/13243).
- **Swift Package Manager:** [Rejected extracted archives](https://github.com/swiftlang/swift-package-manager/pull/10001) with symlinks that escape the destination directory.
- **Tink:** Used [Tink Cross-Port Fuzz](https://github.com/ibondarenko1/tink-cross-port-fuzz) to confirm that Tink's Python parser accepted duplicate JSON keys that its Go, Java, and C++ parsers rejected. Google's Patch Rewards Program recognized the [fix](https://github.com/tink-crypto/tink-py/pull/76).
- **Google Bumble:** Added [protocol-input validation](https://github.com/google/bumble/pull/912), [SDP recursion bounds](https://github.com/google/bumble/pull/914), and [truncated-PDU handling](https://github.com/google/bumble/pull/918) to prevent crashes.
- **InterUSS DSS:** [Enforced request-level authorization scopes](https://github.com/interuss/dss/pull/1788) for subscription notifications.
- **Microsoft Sentinel:** Contributed a [KQL hunting query](https://github.com/Azure/Azure-Sentinel/pull/14340) for raw IP addresses used as URL domains.
- **Firecrawl:** Made [FoundationDB initialization idempotent](https://github.com/firecrawl/firecrawl/pull/4274) for self-hosted deployments.

## Projects

- **[Security Anomaly ML](https://github.com/ibondarenko1/security-anomaly-ml):** Network-flow anomaly detection with a versioned incident format, CLI, Docker image, and reproducible tests. Research and evaluation release.
- **[Microsoft Sentinel Detection Engineering](https://github.com/ibondarenko1/azure-sentinel-detection-engineering):** MITRE ATT&CK-mapped KQL detections with controlled validation and PR-gated deployment.
- **[LLM Serving Security](https://github.com/ibondarenko1/llm-serving-security):** Reference material for vulnerability classes and hardening across model-serving stacks.

## Background

Windows and Linux security, cloud and identity assessments, and remediation planning against ISO 27001, NIST, and SOC 2 controls.

**Tools:** Python, Go, PowerShell, Linux, Docker, GitHub Actions, Semgrep, CodeQL, Joern.  
**Certifications:** AWS Certified Security - Specialty (2026–2029) · Microsoft Certified: Security Operations Analyst Associate (SC-200) · CompTIA Security+

Roseville, California · Open to remote vulnerability research and security engineering roles.
