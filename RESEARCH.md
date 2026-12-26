# Research record

Public advisories, researcher credits, and merged contributions. Roles follow the linked source.

[Back to profile](README.md)

<!-- CVE_LIST:START -->
## Published CVEs

Published CVEs with public researcher credit. Listed roles follow the source advisory.

- [CVE-2026-109812](https://www.moxa.com/en/support/product-support/security-advisory/mpsa-262560-cve-2026-109812,-cve-2026-109813-vulnerabilities-in-industrial-computing-products) · **Moxa AIG-302**: Missing authorization on the secrets API.
- [CVE-2026-109813](https://www.moxa.com/en/support/product-support/security-advisory/mpsa-262560-cve-2026-109812,-cve-2026-109813-vulnerabilities-in-industrial-computing-products) · **Moxa AIG-302**: Shared hard-coded root CA private key.
- [CVE-2026-110021](https://www.certvde.com/en/advisories/VDE-2026-121/) · **Phoenix Contact PLCnext Engineer**: Missing cryptographic verification of XML SignatureValue in signed GSDX device-description packages.
- [CVE-2026-110022](https://www.certvde.com/en/advisories/VDE-2026-121/) · **Phoenix Contact PLCnext Engineer**: Plugin signature-validation bypass allowing an unsigned replacement DLL to be loaded.
- [CVE-2026-110935](https://www.certvde.com/en/advisories/VDE-2026-121/) · **Phoenix Contact PLCnext Engineer**: Path traversal during plugin extraction allowing writes outside the plugin repository.
- [CVE-2026-118628](https://github.com/mlflow/mlflow/security/advisories/GHSA-mr9f-g8qf-4w4j) · **MLflow**: SSRF through client-supplied artifact locations and model version sources. Credit: reporter.
- [CVE-2026-127222](https://github.com/sgl-project/sglang/security/advisories/GHSA-g9rw-rvrw-h747) · **SGLang**: `/load_lora_adapter_from_tensors` does not require the admin API key (CVE-2026-127222) Credit: reporter.
- [CVE-2026-147683](https://www.cve.org/CVERecord?id=CVE-2026-147683) · **LiteLLM**: Unauthenticated public MCP hub exposed registered server metadata and internal target URLs. Fixed in 1.89.0. Credit: reporter.
- [CVE-2026-15976](https://github.com/sgl-project/sglang/security/advisories/GHSA-f4vj-wx52-xw47) · **SGLang**: Unsafe `torch.load` fallback for legacy .tar checkpoints allows code execution (CVE-2026-15976) Credit: reporter.
- [CVE-2026-46517](https://github.com/advisories/GHSA-9xq9-36w5-q796) · **LMDeploy**: Unsafe remote-code trust during model initialization.
- [CVE-2026-64849](https://github.com/advisories/GHSA-7gwp-5pfp-969j) · **MLflow**: Unauthenticated webhook SSRF via redirects and DNS rebinding.
- [CVE-2026-73560](https://github.com/advisories/GHSA-4hhp-h66f-j5j7) · **vLLM**: Multimodal media retrieval bypass enabling SSRF and local-file access.
- [CVE-2026-79702](https://www.teltonika-networks.com/support/security-centre?report=CVE-2026-79702) · **Teltonika Networks RutOS**: Site Manager exposed wireless interface secrets to lower-privilege users. Fix included in RutOS 7.27. Credit: acknowledged.
- [CVE-2026-80466](https://certvde.com/en/advisories/VDE-2026-096/) · **WAGO Controllers and Touch Panels**: Stored command injection in WBM routing configuration, executed by a privileged helper.
- [CVE-2026-84173](https://www.cve.org/CVERecord?id=CVE-2026-84173) · **Eclipse Ankaios**: Authorization bypass in Control Interface workload rules.
- [CVE-2026-84409](https://www.cisa.gov/news-events/ics-advisories/icsa-26-272-01) · **Lantronix G520**: Cross-site scripting through update metadata.
- [CVE-2026-88850](https://certvde.com/en/advisories/VDE-2026-096/) · **WAGO Controllers and Touch Panels**: Missing authorization allows authenticated users to modify root-owned PROFIBUS configuration.
- [CVE-2026-91191](https://www.cisa.gov/news-events/ics-advisories/icsa-26-272-01) · **Lantronix G520**: Improper cryptographic signature verification of update packages.
<!-- CVE_LIST:END -->

<!-- ADVISORY_LIST:START -->
## Published vendor advisories

Public advisories acknowledging my research.

- [GCVE-105-2026-011](https://github.com/OPCFoundation/OPC-SecurityAdvisories/blob/latest/csaf/2026/011/README.md) · **OPC UA .NET Standard Stack**: A sessionless Call can read a Machinery result file handle that belongs to another session. Published 2026-11-13.
- [GHSA-28j3-9x3h-556f](https://github.com/BerriAI/litellm/security/advisories/GHSA-28j3-9x3h-556f) · **LiteLLM**: Unauthenticated public MCP hub exposed registered server metadata and internal target URLs. Fixed in 1.89.0. Published 2026-11-23. Associated CVE: CVE-2026-147683.
- [GHSA-2hx5-m3v3-pw7j](https://github.com/ogx-ai/ogx/security/advisories/GHSA-2hx5-m3v3-pw7j) · **ogx-client**: Missing OAuth state validation and unvalidated authorization URL in the client SDK's MCP OAuth helper Published 2026-11-27.
- [GHSA-3gr4-w387-f3cw](https://github.com/ogx-ai/ogx/security/advisories/GHSA-3gr4-w387-f3cw) · **ogx**: Server-side request forgery (SSRF) in multiple server-side URL-fetch paths Published 2026-11-27.
- [GHSA-5vjm-845q-jq84](https://github.com/mz-automation/libiec61850/security/advisories/GHSA-5vjm-845q-jq84) · **mz-automation/libiec61850**: MMS server: alternate array range access write authorization bypass Published 2026-10-21.
- [GHSA-757c-7hjp-vhrw](https://github.com/ogx-ai/ogx/security/advisories/GHSA-757c-7hjp-vhrw) · **ogx**: SQL injection via unvalidated metadata filter key in the sqlite_vec vector store provider Published 2026-11-27.
- [GHSA-cpx9-crmp-wxv5](https://github.com/vllm-project/vllm/security/advisories/GHSA-cpx9-crmp-wxv5) · **vllm**: Rust frontend unlimited multimodal default permits request-controlled pre-inference OOM Published 2026-12-11.
- [GHSA-j3hp-qm6f-4p4x](https://github.com/ogx-ai/ogx/security/advisories/GHSA-j3hp-qm6f-4p4x) · **ogx**: JWT algorithm confusion in the OAuth2 authentication provider (algorithm read from unverified token header) Published 2026-11-27.
- [GHSA-m3mw-mwm8-g846](https://github.com/bacnet-stack/bacnet-stack/security/advisories/GHSA-m3mw-mwm8-g846) · **bacnet-stack**: BACnet confirmed response source is not bound to the pending TSM transaction Published 2026-11-04.
- [GHSA-m88c-hff9-6gw3](https://github.com/clidey/whodb/security/advisories/GHSA-m88c-hff9-6gw3) · **github.com/clidey/whodb**: MCP server read-only / safe mode can be bypassed to perform arbitrary writes (data-modifying CTE and EXPLAIN ANALYZE) Published 2026-09-25.
- [GHSA-vfxx-jpg9-gqcp](https://github.com/tier4/nebula/security/advisories/GHSA-vfxx-jpg9-gqcp) · **tier4/nebula**: Out-of-bounds read in Continental ARS548 object-list decoder caused by inconsistent UDP payload/PDU length validation Published 2026-11-11.
- [GHSA-vx4x-38rc-27w8](https://github.com/eProsima/Fast-DDS/security/advisories/GHSA-vx4x-38rc-27w8) · **eProsima Fast DDS**: RFC2253 subject collision allows an unlisted participant to inherit another identity's DDS permissions Published 2026-11-30.
- [GHSA-w7q8-pwxq-6gvh](https://github.com/OpenEMS/openems/security/advisories/GHSA-w7q8-pwxq-6gvh) · **io.openems.backend.edge.manager**: Unauthenticated peer connections in OpenEMS Backend Edge.Manager disclose all Edge API keys and accept edge-attributed state changes Published 2026-12-03.
<!-- ADVISORY_LIST:END -->

<!-- CISA_LIST:START -->
## CISA ICS advisories

Researcher credit in 3 published CISA ICS advisories.

| Product | Advisory | Published |
| --- | --- | --- |
| Lantronix G520 Series Cellular Gateway | [ICSA-26-272-01](https://www.cisa.gov/news-events/ics-advisories/icsa-26-272-01) | 2026-09-29 |
| Moxa AIG-302 ThingsPro Edge | [ICSA-26-293-03](https://www.cisa.gov/news-events/ics-advisories/icsa-26-293-03) | 2026-10-20 |
| WAGO OS Linux | [ICSA-26-335-01](https://www.cisa.gov/news-events/ics-advisories/icsa-26-335-01) | 2026-12-01 |
<!-- CISA_LIST:END -->

<!-- PR_LIST:START -->
## Merged pull requests

49 merged pull requests authored by ibondarenko1 outside personal repositories. Includes code, tests, documentation, detection queries, resource entries, and workflow experiments. Company workflow experiments are labelled below.

[Source query](https://github.com/search?q=is%3Apr+author%3Aibondarenko1+is%3Amerged+-user%3Aibondarenko1+is%3Apublic&type=pullrequests). Verified 2026-12-26.

| Pull request | Contribution | Merged |
| --- | --- | --- |
| [apache/wicket#2239](https://github.com/apache/wicket/pull/2239) | Save cookies as HttpOnly by default with CookieUtils | 2026-12-25 |
| [apache/wicket#2263](https://github.com/apache/wicket/pull/2263) | Protect the session cookie and the development server of the quickstart | 2026-12-25 |
| [c-ares/c-ares#1590](https://github.com/c-ares/c-ares/pull/1590) | build: link the shared library with full RELRO on Linux | 2026-12-25 |
| [c-ares/c-ares#1588](https://github.com/c-ares/c-ares/pull/1588) | ares\_process: end every query in ares\_finish\_query() | 2026-12-25 |
| [c-ares/c-ares#1584](https://github.com/c-ares/c-ares/pull/1584) | ares\_mem: tell the compiler the size of allocations | 2026-12-25 |
| [c-ares/c-ares#1585](https://github.com/c-ares/c-ares/pull/1585) | build: use \_FORTIFY\_SOURCE in optimized builds on Linux | 2026-12-25 |
| [grpc/grpc-java#13261](https://github.com/grpc/grpc-java/pull/13261) | xds: Treat the end of a HeaderMatcher range\_match as exclusive | 2026-12-24 |
| [opencart/opencart#15948](https://github.com/opencart/opencart/pull/15948) | \[4.1.x.x\] Add a Content Security Policy with nonces to the storefront | 2026-12-24 |
| [opencart/opencart#15947](https://github.com/opencart/opencart/pull/15947) | \[4.2.x.x\] Add a Content Security Policy with nonces to the storefront | 2026-12-24 |
| [c-ares/c-ares#1571](https://github.com/c-ares/c-ares/pull/1571) | build: enable CET and arm64 branch protection on Linux | 2026-12-24 |
| [c-ares/c-ares#1569](https://github.com/c-ares/c-ares/pull/1569) | ares\_addrinfo2hostent: build the hostent lists with ares\_array | 2026-12-24 |
| [c-ares/c-ares#1568](https://github.com/c-ares/c-ares/pull/1568) | build: zero uninitialized local variables on Linux | 2026-12-23 |
| [docker/buildx#4265](https://github.com/docker/buildx/pull/4265) | bake: apply push and load after resolving output overrides | 2026-12-22 |
| [google/bumble#1044](https://github.com/google/bumble/pull/1044) | fix(a2dp): preserve unsupported standard codec data | 2026-12-10 |
| [triton-inference-server/server#8788](https://github.com/triton-inference-server/server/pull/8788) | fix(openai-frontend): use hmac.compare\_digest for restriction header value | 2026-12-09 |
| [triton-inference-server/server#9095](https://github.com/triton-inference-server/server/pull/9095) | test: Run OpenAI middleware checks without a Triton backend | 2026-12-08 |
| [google/or-tools#5682](https://github.com/google/or-tools/pull/5682) | Accept NumPy arrays for CP-SAT reservoir times | 2026-12-03 |
| [triton-inference-server/server#9094](https://github.com/triton-inference-server/server/pull/9094) | docs: Correct OpenAI endpoint restriction examples | 2026-12-03 |
| [google/bumble#1043](https://github.com/google/bumble/pull/1043) | Decode advertising TX power as a signed octet | 2026-12-01 |
| [google/bumble#1046](https://github.com/google/bumble/pull/1046) | Decode long advertising intervals as integers | 2026-12-01 |
| [google/osv-scanner#3342](https://github.com/google/osv-scanner/pull/3342) | fix: keep distinct Git commits in report aggregation | 2026-12-01 |
| [ipspace/netlab#4221](https://github.com/ipspace/netlab/pull/4221) | Fix allocation policy precedence for named prefixes | 2026-11-29 |
| [ipspace/netlab#4222](https://github.com/ipspace/netlab/pull/4222) | Serialize netlab inspect results as valid JSON | 2026-11-29 |
| [ipspace/netlab#4231](https://github.com/ipspace/netlab/pull/4231) | Fix report command exit status for missing templates | 2026-11-29 |
| [interuss/dss#1788](https://github.com/interuss/dss/pull/1788) | Enforce request-level scopes for SCD subscription notifications | 2026-10-20 |
| [gvisor/gvisor#13161](https://github.com/gvisor/gvisor/pull/13161) | nftables: validate csumOffset bounds in payloadSet evaluate | 2026-09-26 |
| [gvisor/gvisor#13215](https://github.com/gvisor/gvisor/pull/13215) | cgroupfs: drop registry entries on filesystem release | 2026-09-25 |
| [ElNiak/awesome-ai-cybersecurity#18](https://github.com/ElNiak/awesome-ai-cybersecurity/pull/18) | Add Security Anomaly ML | 2026-08-21 |
| [firecrawl/firecrawl#4274](https://github.com/firecrawl/firecrawl/pull/4274) | fix(self-host): make FoundationDB init idempotent | 2026-08-08 |
| [summitrange-security-lab/actions-workflow-fork-boundary-lab#1](https://github.com/summitrange-security-lab/actions-workflow-fork-boundary-lab/pull/1) | Add harmless fork workflow boundary canary (company workflow experiment) | 2026-07-23 |
| [summitrange-security-lab/actions-workflow-fork-boundary-lab#2](https://github.com/summitrange-security-lab/actions-workflow-fork-boundary-lab/pull/2) | Same-repository workflow boundary control (company workflow experiment) | 2026-07-23 |
| [vllm-project/vllm#43117](https://github.com/vllm-project/vllm/pull/43117) | fix(processor): route MiMo-V2-Omni media fetch through MediaConnector | 2026-07-11 |
| [gvisor/gvisor#13214](https://github.com/gvisor/gvisor/pull/13214) | tcpip/ipv6: use isEnabled() in disableLocked() to match ipv4 sibling | 2026-06-30 |
| [gvisor/gvisor#13243](https://github.com/gvisor/gvisor/pull/13243) | lisafs: bound Walk and WalkStat response payloads to maxMessageSize | 2026-06-23 |
| [gvisor/gvisor#13164](https://github.com/gvisor/gvisor/pull/13164) | tcp: mark ISN and timestamp-offset secrets nosave for checkpoint | 2026-06-05 |
| [microsoft/TypeScript#63516](https://github.com/microsoft/TypeScript/pull/63516) | Update toFixed/toExponential/toPrecision digit range in docs to match the spec | 2026-06-04 |
| [Azure/Azure-Sentinel#14340](https://github.com/Azure/Azure-Sentinel/pull/14340) | Add Raw IP Address Used as URL Domain hunting query | 2026-05-26 |
| [gvisor/gvisor#13165](https://github.com/gvisor/gvisor/pull/13165) | tcp: strict RFC 5961 RST sequence validation (contributes to #1132) | 2026-05-20 |
| [gvisor/gvisor#13181](https://github.com/gvisor/gvisor/pull/13181) | stack: document conntrack seed regen requirement on iptables S/R | 2026-05-19 |
| [gvisor/gvisor#13153](https://github.com/gvisor/gvisor/pull/13153) | lisafs: reject FRemoveXattr on deleted files | 2026-05-13 |
| [swiftlang/swift-package-manager#10001](https://github.com/swiftlang/swift-package-manager/pull/10001) | registry: reject extracted archives with escaping symlinks | 2026-05-11 |
| [tink-crypto/tink-py#76](https://github.com/tink-crypto/tink-py/pull/76) | fix(jwt): reject JWK Sets with duplicate JSON keys | 2026-05-11 |
| [gvisor/gvisor#13015](https://github.com/gvisor/gvisor/pull/13015) | systrap: hold sysmsgThreadsMu around map read in switchToApp | 2026-05-05 |
| [google/osv-scanner#2748](https://github.com/google/osv-scanner/pull/2748) | fix: correct misleading docstrings in scalibrextract extractors | 2026-04-28 |
| [google/bumble#918](https://github.com/google/bumble/pull/918) | avdtp: bound message assembler to drop truncated PDUs (DoS prevention) | 2026-04-27 |
| [google/bumble#914](https://github.com/google/bumble/pull/914) | sdp: bound DataElement parse recursion to prevent RecursionError DoS | 2026-04-26 |
| [google/bumble#912](https://github.com/google/bumble/pull/912) | fix: add input validation to prevent remote crash from empty/malforme… | 2026-04-20 |
| [gvisor/gvisor#12925](https://github.com/gvisor/gvisor/pull/12925) | tun: add empty data check before AsSlice()\[0\] in TUN Write() | 2026-04-15 |
| [gvisor/gvisor#12927](https://github.com/gvisor/gvisor/pull/12927) | systrap: fix TOCTOU on ThreadID in NotifyInterrupt | 2026-04-13 |
<!-- PR_LIST:END -->

<!-- UPDATE_STATUS:START -->
## Automatic updates

Counts refresh daily from public sources. CVEs require a published record and researcher credit. Merged PRs are checked against their public repository and merge timestamp. CISA advisories require explicit researcher acknowledgment.

| Source | Last successful check (UTC) | Latest attempt |
| --- | --- | --- |
| Public merged pull requests | 2026-12-26T13:23:46Z | Successful |
| CISA ICS advisories | 2026-12-26T13:23:46Z | Successful |
| CVE List credits and publication state | 2026-12-26T13:23:46Z | Successful |
| Repository advisories and OPC Foundation | 2026-12-26T13:23:46Z | Successful |
| Global GitHub advisories | 2026-12-26T13:23:46Z | Successful |
| Teltonika Security Centre | 2026-12-26T13:23:46Z | Successful |

[Workflow runs](https://github.com/ibondarenko1/ibondarenko1/actions/workflows/update-readme.yml) · [Source registry](data/profile_badges.json). Source failures retain the last verified data and make the workflow fail visibly.

CVE List and global GitHub discovery resume from their last successful checkpoint with an overlap. CISA and Teltonika scan their complete public catalogs. The existing reviewed registry provides the baseline. Publication delays and missing public credits can delay new entries. Product summaries are editorial.
<!-- UPDATE_STATUS:END -->
