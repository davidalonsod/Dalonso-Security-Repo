# Complete GitHub production detection library

This folder contains the **full 41 analytic rules and 18 hunting queries**, not just the smaller demos elsewhere in this repository.

The pack helps a SOC investigate GitHub account compromise, CI/CD trust changes, credential abuse and movement between **Microsoft Entra ID, GitHub, Azure, AWS and GCP**. It combines source-specific detections with explicitly mapped identities, federation subjects and cloud session evidence.

> **Public-release gate:** this working folder also contains incident PDF exports outside the code-file allowlist. Do not publish the entire folder as-is. Exclude those reports pending classification-owner review and approved sanitization. A matching code hash is not a confidentiality clearance for additional files.

| Folder | Contents |
|---|---|
| [analytics](analytics/) | 41 disabled scheduled-rule definitions |
| [hunting](hunting/) | 18 production hunting queries |
| [functions](functions/) | Shared source/identity/federation helpers, already embedded in dependent queries |
| [templates](templates/) | Six header-only watchlist templates; no identity or credential values |
| [discovery](discovery/) | Six saved readiness queries; do not run without authorization |
| [deployment](deployment/) | Full ARM: 41 rules + 18 saved hunts; separate hunting-only ARM |
| [review](review/) | Rule catalog, source contracts, protections and limitations |
| [validation](validation/) | Offline KQL analysis and library checks |

## Capabilities and attack paths

| Capability | What the pack detects or investigates | Main rules and hunts |
|---|---|---|
| Entra ID -> GitHub | Risky successful authentication or authentication-method changes followed by sensitive activity or private-repository collection by the explicitly mapped GitHub user. | CC01, CC02; H01, H15 |
| GitHub -> Entra ID / Azure | Use of an inventoried, unapproved GitHub federated credential before Azure privileged changes; GitHub activity followed by risky Entra authentication and application-credential persistence. | CC04, CC10; H04, H15 |
| GitHub -> AWS | Accepted GitHub OIDC subjects outside the approved role inventory, followed by use of the exact issued temporary access-key ID. | CC05; H03, H06 |
| GitHub -> GCP | An accepted subject outside the approved GitHub provider inventory, followed by exact-principal service-account impersonation; delegated secret access is investigated separately. | CC06; H05 |
| Azure / AWS / GCP -> GitHub | Reads of known GitHub credential assets in cloud secret stores, followed by sensitive activity from the configured GitHub credential owner and the same IP. | CC07-CC09; H17 |
| Token theft and developer compromise | Concurrent hashed-token use, GitHub-origin download execution, remote-management installation context and existing stealer alerts followed by GitHub activity. | CC03, CC11-CC13; H02, H13, H14 |
| CI/CD protection drift | Branch/ruleset changes, scanning disablement, push-protection bypass, fork approval changes, environment protection changes and self-hosted runner registration. | GP03-GP06, GP11, GP12, GP15, GP26; H07, H08, H10, H12 |
| Identity and application persistence | SAML/recovery changes, token auto-approval, deploy keys, application trust, Actions secret changes and enterprise administrator changes. | GP08-GP10, GP13, GP14, GP17, GP18, GP27, GP28 |
| Collection, exfiltration leads and impact | Token grant followed by bulk private clones, bulk archive downloads, unapproved webhooks, transfers, audit exports and disruptive governance changes. | GP16, GP19-GP25; H09, H11, H16 |
| Defense evasion and evidence loss | Audit-stream changes, source-IP disclosure disablement and network-boundary changes that can reduce monitoring or change access. | GP01, GP02, GP07 |

These are **behavioral detections and investigation hypotheses**, not actor-identification signatures. Matching IP addresses alone do not establish identity, token reuse or attribution.

### Secret manipulation, access and extraction: the distinction

- **GP17** detects Actions secret **creation and update**. It does not include a dedicated production secret-removal predicate.
- **CC07-CC09** correlate reads of explicitly inventoried GitHub credential assets in cloud secret stores with later GitHub activity. They do not reveal secret values or prove that the returned credential was used.
- **CC05** can link an AWS federation session to later secret/parameter access or privilege changes. **H05** investigates GCP delegated secret access.
- **H08** uses prepared-job secret-name metadata as investigation context; it is not proof of theft.
- GitHub audit metadata does not expose stored Actions secret values. Endpoint file events used here are not generic file-read telemetry. Additional evidence is needed to establish actual secret extraction or external exfiltration.

## Analytic rules: 41 scheduled detection definitions

Analytic rules are intended to evaluate connected telemetry on a schedule and produce alerts when their conditions match. The saved definitions are **disabled by default**. Their incident configuration can create/group incidents, but does not guarantee that separate rules or cloud branches become one attack graph: native Sentinel/Defender correlation and available entity evidence determine that behavior.

### Cross-cloud, token and endpoint sequences

| ID | Analytic rule | Description |
|---|---|---|
| [CC01](analytics/CC01-risky-entra-sign-in-followed-by-mapped-github-sensitive-activity.json) | Risky Entra sign-in -> GitHub activity | Successful medium/high-risk sign-in followed within 60 minutes by sensitive GitHub activity, using tenant/user/actor mapping and the same IP. |
| [CC02](analytics/CC02-entra-authentication-method-reset-followed-by-private-repository-collection.json) | Authentication reset -> private-repository collection | Maps the reset's target user, then requires more than five distinct known-private repository clones within 30 minutes. |
| [CC03](analytics/CC03-concurrent-github-token-use-from-different-ips-with-sensitive-follow-through.json) | Concurrent token use with sensitive follow-through | The same nonempty token hash and actor appear at different IPs within ten minutes; the later action must be sensitive. |
| [CC04](analytics/CC04-unapproved-github-entra-federation-binding-used-before-azure-privileged-change.json) | Unapproved GitHub/Entra federation -> Azure change | Uses an inventoried unapproved FIC, service-principal sign-in and matching Azure privileged operation; repository attribution comes from inventory. |
| [CC05](analytics/CC05-unapproved-github-aws-oidc-subject-followed-by-credential-use.json) | Unapproved GitHub/AWS federation -> session use | Compares the accepted opaque subject with approved role bindings and links subsequent API activity through the issued temporary access-key ID. |
| [CC06](analytics/CC06-unapproved-github-gcp-federation-subject-followed-by-impersonation.json) | Unapproved GitHub/GCP federation -> impersonation | Requires an inventoried GitHub provider and exact mapped-principal linkage from STS exchange to service-account credential generation. |
| [CC07](analytics/CC07-aws-hosted-github-credential-read-followed-by-github-activity.json) | AWS secret asset read -> GitHub activity | A known GitHub credential asset is read in AWS before its configured GitHub owner performs sensitive activity from the same IP. |
| [CC08](analytics/CC08-gcp-hosted-github-credential-read-followed-by-github-activity.json) | GCP secret asset read -> GitHub activity | Correlates a successful Secret Manager read with the inventoried GitHub credential owner and same-IP sensitive activity. |
| [CC09](analytics/CC09-azure-hosted-github-credential-read-followed-by-github-activity.json) | Azure secret asset read -> GitHub activity | Correlates a successful Key Vault secret read with the inventoried GitHub credential owner and same-IP sensitive activity. |
| [CC10](analytics/CC10-github-activity-followed-by-risky-entra-sign-in-and-application-persistence.json) | GitHub -> risky Entra sign-in -> persistence | Requires ordered GitHub activity, a mapped risky successful sign-in, and subsequent application/service-principal credential changes. |
| [CC11](analytics/CC11-github-network-retrieval-context-followed-by-meshagent-installation.json) | GitHub retrieval context -> MeshAgent install | Links retrieval and installation through device, parent PID and creation time; authorized remote management must be excluded by investigation. |
| [CC12](analytics/CC12-github-origin-file-execution-followed-by-credential-oriented-child-command.json) | GitHub download -> execution -> credential command | Uses exact file SHA1/device linkage, then a direct child process with credential-oriented command-line references. |
| [CC13](analytics/CC13-credential-stealer-alert-followed-by-mapped-github-sensitive-activity.json) | Stealer alert -> GitHub follow-through | Enriches an existing stealer alert with explicit account evidence and mapped subsequent sensitive GitHub activity. |

### GitHub control, persistence, collection and impact gaps

| ID | Analytic rule | Description |
|---|---|---|
| [GP01](analytics/GP01-github-audit-stream-deleted-or-changed.json) | Audit stream deleted or changed | Detects audit-stream modification/deletion; an update alone does not establish that logging was disabled. |
| [GP02](analytics/GP02-github-source-ip-disclosure-disabled.json) | Source-IP disclosure disabled | Identifies a change that degrades IP-based investigation and cross-cloud correlation. |
| [GP03](analytics/GP03-github-branch-or-ruleset-protection-removed-bypassed-or-changed.json) | Branch/ruleset protection drift | Detects removal, policy override or ruleset update; inspect enforcement and bypass-list deltas to establish weakening. |
| [GP04](analytics/GP04-github-enterprise-permits-member-branch-protection-changes.json) | Members allowed to change branch protection | Identifies enterprise policy allowing members to change protected-branch settings. |
| [GP05](analytics/GP05-github-dependency-or-secret-security-scanning-disabled.json) | Security scanning disabled | Covers dependency alerts/updates, secret scanning and push-protection disablement rather than generic vulnerability findings. |
| [GP06](analytics/GP06-github-push-protection-bypass.json) | Push-protection bypass | Flags a bypass for justification review and possible credential rotation; does not establish later credential use. |
| [GP07](analytics/GP07-github-ip-boundary-disabled-or-allow-list-entry-removed.json) | IP boundary changed | Covers allow-list disablement or entry removal; entry removal can tighten access, so inspect the actual change. |
| [GP08](analytics/GP08-github-saml-disabled-or-provider-settings-changed.json) | SAML disabled or reconfigured | Surfaces identity-provider changes for comparison with authorized federation maintenance and Entra-side evidence. |
| [GP09](analytics/GP09-github-sso-recovery-codes-managed-or-used.json) | SSO recovery codes managed or used | Detects generation, download or use of recovery codes and prompts break-glass authorization review. |
| [GP10](analytics/GP10-github-fine-grained-token-auto-approval-enabled.json) | Token auto-approval enabled | Identifies policy allowing fine-grained token requests to be approved automatically. |
| [GP11](analytics/GP11-github-fork-pull-request-approval-policy-changed.json) | Fork workflow approval changed | Detects approval-policy changes; raw values are needed to determine whether protections were reduced. |
| [GP12](analytics/GP12-github-deployment-protection-removed-or-changed.json) | Deployment protection changed | Detects environment protection changes for production/reviewer configuration review. |
| [GP13](analytics/GP13-github-repository-deploy-key-created-or-changed.json) | Deploy key created or changed | Requires repository scope so personal-account key activity is not misrepresented as a deploy-key event. |
| [GP14](analytics/GP14-github-application-trust-established.json) | Application trust established | Covers GitHub App installation, OAuth application creation and organization access approval; review permissions and repository scope. |
| [GP15](analytics/GP15-github-self-hosted-runner-registered.json) | Self-hosted runner registered | Surfaces persistent or just-in-time runner registration for ownership, isolation and job-access review. |
| [GP16](analytics/GP16-github-webhook-directed-to-an-unapproved-host.json) | Webhook sent to an unapproved host | Compares an observable exact destination host with scoped approved hosts; missing/redacted destinations are handled by H09. |
| [GP17](analytics/GP17-github-actions-secret-created-or-updated.json) | Actions secret created or updated | Flags deployment credential/configuration changes without collecting or claiming visibility of secret values. |
| [GP18](analytics/GP18-github-enterprise-owner-added-or-invited.json) | Enterprise owner added or invited | Surfaces enterprise-wide administrator privilege establishment; basic organization membership rules are not duplicated. |
| [GP19](analytics/GP19-github-member-repository-deletion-or-transfer-policy-enabled.json) | Member deletion/transfer policy enabled | Detects policy allowing members to delete or transfer repositories. |
| [GP20](analytics/GP20-github-token-grant-followed-by-bulk-private-repository-cloning.json) | Token grant -> bulk private clones | Maps the token grant's target user and requires more than five distinct private repositories cloned within 30 minutes. |
| [GP21](analytics/GP21-github-bulk-repository-archive-downloads.json) | Bulk archive downloads | Requires more than five distinct repositories downloaded in an anchored rolling hour, including clock-hour boundaries. |
| [GP22](analytics/GP22-github-repository-or-organization-transfer-out.json) | Repository/organization transfer out | Surfaces ownership-transfer initiation/completion for destination and authorization review. |
| [GP23](analytics/GP23-github-repository-archived.json) | Repository archived | Identifies an archival change that can disrupt delivery; authorized lifecycle maintenance is a benign explanation. |
| [GP24](analytics/GP24-github-enterprise-deletion-or-organization-detachment.json) | Enterprise deletion or organization detachment | Detects disruptive changes that can remove centralized protections and governance. |
| [GP25](analytics/GP25-github-audit-data-export-by-a-non-approved-actor.json) | Audit export by an unapproved actor | Compares scoped export actors with the approved inventory; an empty inventory approves nobody. |
| [GP26](analytics/GP26-package-tooling-writes-a-suspicious-github-workflow-filename.json) | Package tooling writes a workflow filename lead | Requires a package-tool parent and selected filename patterns; inspect content/provenance rather than treating names as malware attribution. |
| [GP27](analytics/GP27-github-enterprise-mfa-requirement-disabled.json) | Enterprise MFA requirement disabled | Enterprise-only delta; the existing Sentinel organization-MFA detection is intentionally not repeated. |
| [GP28](analytics/GP28-github-organization-blocked-user-unblocked.json) | Blocked organization user unblocked | Unblock-only delta; the existing blocked-user rule is intentionally not repeated. |

## Hunting queries: 18 analyst-driven investigations

Hunting queries are saved investigations, **not additional scheduled alert rules**. Their outputs provide timelines, evidence and leads; a row is not automatically an incident or a confirmed compromise. Review source requirements before running. Some are deliberately lower-confidence than scheduled rules.

| ID | Hunting query | Description |
|---|---|---|
| [H01](hunting/H01-mapped-entra-and-github-identity-timeline.kql) | Entra/GitHub identity timeline | Builds an ordered timeline from explicit scoped identity mappings; does not infer an attack direction by itself. |
| [H02](hunting/H02-github-token-and-api-client-evidence.kql) | Token and API-client evidence | Reviews hashes, access type, IPs, user agents and sensitive actions; missing token hashes remain an evidence gap. |
| [H03](hunting/H03-observed-aws-github-oidc-subjects-including-immutable-and-custom-subjects.kql) | AWS GitHub OIDC subjects | Inventories observed opaque subjects and role/account bindings, including custom and immutable subject formats. |
| [H04](hunting/H04-entra-application-credential-change-against-github-federation-inventory.kql) | Entra credential changes against federation inventory | Finds matching service-principal credential changes without confusing application object IDs, client IDs and SP object IDs. |
| [H05](hunting/H05-gcp-github-federation-delegation-and-secret-access-evidence.kql) | GCP federation, delegation and secret access | Links inventoried GitHub providers to exact delegation-principal evidence on later Secret Manager access, including cross-project access. |
| [H06](hunting/H06-aws-github-oidc-temporary-session-downstream-actions.kql) | AWS downstream temporary-session activity | Pivots from the exact STS response access-key ID into subsequent API calls; role chaining requires another identity edge. |
| [H07](hunting/H07-new-self-hosted-runner-and-prepared-job-evidence.kql) | New runner -> prepared job | Correlates registration with jobs through runner ID and organization, not runner name alone. |
| [H08](hunting/H08-workflow-job-secret-exposure-enrichment.kql) | Workflow secret exposure context | Reviews prepared jobs with populated secret-name metadata; does not expose values or prove theft. |
| [H09](hunting/H09-webhook-destination-visibility-and-configuration-evidence.kql) | Webhook destination visibility | Includes missing, redacted and unparseable destination evidence that the unapproved-host analytic cannot assess. |
| [H10](hunting/H10-protection-change-followed-by-package-publication.kql) | Protection change -> package publication | Adds downstream publication context to a protection-drift investigation without creating a duplicate scheduled control-change rule. |
| [H11](hunting/H11-security-finding-or-dismissal-followed-by-collection-or-publication.kql) | Finding/dismissal -> collection or publication | Correlates repository/time context with later clones or package publication; does not prove the same commit/credential was used. |
| [H12](hunting/H12-developer-endpoint-workflow-file-modifications.kql) | Endpoint workflow-file writes | Shows workflow-file modification provenance and initiating processes; file contents are not available in this telemetry. |
| [H13](hunting/H13-credential-oriented-developer-process-commands.kql) | Credential-oriented process commands | Finds developer/package command-line leads referencing credential material; a reference is not proof a file was read. |
| [H14](hunting/H14-github-origin-downloads-executed-on-developer-endpoints.kql) | GitHub-origin download execution | Links origin and execution by exact SHA1/device; legitimate downloads and missing-origin/hash coverage require review. |
| [H15](hunting/H15-github-sensitive-activity-followed-by-entra-risk-evidence.kql) | GitHub -> risky Entra sign-in | Requires mapped identity, tenant, same IP and ordered timing, without requiring CC10's final persistence step. |
| [H16](hunting/H16-private-repository-clone-collection-without-a-preceding-token-grant.kql) | Bulk private clones without a token grant | Finds more than five distinct private repositories in a rolling hour, even when no preceding grant is observed. |
| [H17](hunting/H17-unmapped-secret-read-followed-by-github-activity-from-the-same-ip.kql) | Unmapped secret read -> same-IP GitHub activity | Deliberately low-confidence IP-only lead; shared NAT, proxies and runners can collide. Not suitable as a scheduled identity assertion. |
| [H18](hunting/H18-governance-change-followed-by-inventoried-github-aws-federation.kql) | Governance change -> GitHub/AWS federation | Adds accepted, inventoried federation evidence to governance changes using exact account/role/subject and repository/time context. |

For severity, full conditions and detailed limitations, see the [complete rule and hunting catalog](review/RULE-CATALOG.md).

## Data sources and enrichment requirements

| Source family | Tables / inventories | Why it is needed |
|---|---|---|
| Native GitHub audit | `GitHubAuditLogsV3_CL` | Main adapter for repository, enterprise, actor, IP, token, runner and workflow-job evidence. Event population depends on actual collection scope and entitlement. |
| Entra identity | `SigninLogs`, `AuditLogs`, `AADServicePrincipalSignInLogs` | User risk/reset evidence, application persistence and workload authentication. |
| Azure | `AzureActivity`, `AZKVAuditLogs` | Privileged management changes and resource-specific Key Vault secret reads. |
| AWS | `AWSCloudTrail` | STS federation responses, issued access-key IDs and subsequent cloud API activity. |
| GCP | `GCPAuditLogs` | Scoped STS, IAM Credentials, delegation and Secret Manager audit evidence. |
| Defender XDR | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `AlertInfo`, `AlertEvidence` | Developer endpoint provenance, process ancestry and upstream credential-stealer alert evidence. |

The six CSV inventories are intentionally **header-only**:

| Inventory | Purpose |
|---|---|
| [GitHub_IdentityMap](templates/GitHub_IdentityMap.csv) | Scoped GitHub actor IDs -> Entra user and directory tenant IDs. |
| [GitHub_OIDCTrust](templates/GitHub_OIDCTrust.csv) | Exact issuer/subject/cloud-principal/FIC bindings, approval and expiry. Subjects are case-sensitive opaque strings. |
| [GitHub_SecretAssets](templates/GitHub_SecretAssets.csv) | Metadata identifying known GitHub credential assets and credential owners; never store the secret values here. |
| [GitHub_ApprovedWebhookHosts](templates/GitHub_ApprovedWebhookHosts.csv) | Approved exact destination hosts per organization/enterprise scope. |
| [GitHub_ApprovedExportActors](templates/GitHub_ApprovedExportActors.csv) | Approved actors for scoped audit exports. |
| [GitHub_XDRTenants](templates/GitHub_XDRTenants.csv) | Explicit Log Analytics workspace -> Entra directory tenant mapping for XDR account evidence. |

Missing tables, empty/expired mappings or absent event fields are **readiness gaps**, not evidence that an environment is safe. Do not substitute account-name similarity or a Log Analytics workspace ID for a verified directory identity.

## Publishing is not deployment

All 41 analytic definitions in this folder are disabled by default. Actual deployed workspace state must be checked separately. Publishing the files does **not** make all 41 operational in Sentinel. A private personal repository export does not supply organization/enterprise GitHub audit streaming, cloud workload logs or reviewed identity/federation watchlists.

The full ARM requires the real source tables/watchlists described in the [telemetry guide](review/TELEMETRY-AND-TUNING.md). Do not create empty fake production tables or suppress schema errors to force deployment.

- [Full ARM: 41 analytics + 18 saved hunts](deployment/azuredeploy.json)
- [Hunting-only ARM: 18 saved queries, no execution](deployment/azuredeploy.hunting.json)
- [Rule/hunt catalog](review/RULE-CATALOG.md)
- [Protection and response](review/PROTECTION-AND-RESPONSE.md)

Hunting queries appear in **Sentinel -> Threat management -> Hunting -> Queries**, not Analytics / Active rules. Saving hunts does not execute them or satisfy their source prerequisites. Avoid **Run all** or automatic favorites until the required sources and permissions are reviewed.

The library is designed to complement common Sentinel GitHub content rather than duplicate basic repository lifecycle, membership, organization MFA or standalone TI detections. Compare against the actual installed/custom rule inventory before activation; this is not a tenant-wide non-overlap guarantee.

The separate synthetic incident demos validate their own scenario correlations and native incident behavior. They do not establish that every production rule in this folder was exercised against live native telemetry or that ARTEX was run.

