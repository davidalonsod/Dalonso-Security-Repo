# Google Cloud Platform (GCP) Security Operations, UEBA & Multicloud Detection Pack for Microsoft Sentinel

AWS to GCP to Entra ID: Catching a Cross-Cloud Attack in Microsoft Defender  https://youtu.be/gut33n_RQ20

## 1. Architecture & Multicloud Threat Coverage

This pack delivers end-to-end **Google Cloud Platform (GCP)** threat detection, proactive hunting, behavioral/UEBA analytics, interactive geolocation mapping, and cross-cloud correlation across **GCP**, **Microsoft Entra ID**, **Azure Resource Manager (`AzureActivity`)**, and **Microsoft Defender XDR**—engineered to complement out-of-the-box Microsoft Sentinel Content Hub solutions without overlap.

### Core Attack Paths & Threat Scenarios Covered

| Attack Domain | End-to-End Kill Chain | Pack Coverage |
|---|---|---|
| **Entra Service Principal -> GCP Workload Identity Federation -> Secret Manager** | Entra service-principal sign-in (`AppId`, `ServicePrincipalId`, `ClientCredentialType`, `FederatedCredentialId`, `ServicePrincipalCredentialKeyId`, `ResourceIdentity` audience) -> GCP STS `ExchangeToken` (`principalSubject`, `mapped_principal`, WIF pool/provider) -> `GenerateAccessToken` SA impersonation -> Secret Manager discovery (`ListSecrets`, `GetSecret`, `ListSecretVersions`) & `AccessSecretVersion` -> downstream IAM or data exfiltration | **`G09`**, **`G05`**, **`H02`**, **`H07`**, **`H17`** |
| **Machine-Speed Compromised Workload Identity Bursts** | Rapid hand-off (seconds to minutes) where a compromised service principal or service account executes high-velocity reconnaissance (`>= 100` calls across multiple APIs) or `>= 15` destructive / credential-collection calls (`listKeys`, `AccessSecretVersion`, `Delete*`) within 30–35 minutes | **`G10`**, **`H09`** |
| **Cloud Identity Abuse & Token Replay** *(Midnight Blizzard, Peach Sandstorm, Storm-0219, Octo Tempest)* | Risky or legacy-auth Entra sign-in, stolen long-lived OAuth tokens, or session cookies replayed into GCP Secret Manager, IAM, or Compute control-plane operations | **`G01`**, **`H01`**, **`Workbook Tab 5.4`** |
| **Supply-Chain & Developer Endpoint Credential Theft** *(LiteLLM `.pth` Python hooks, npm Miasma / AsyncAPI / TeamPCP / Shai-Hulud 2.0, Malicious VSX SSH backdoor)* | Endpoint package preinstall/import hook or rogue IDE extension harvests `application_default_credentials.json`, `credentials.db`, `access_tokens.db`, or `google_compute_engine` SSH keys -> external IP API replay | **`G02`**, **`H05`**, **`P0-03`** |
| **Google Apps Script Phishing & Malvertising** | User clicks evasive `script.google.com/macros/s/` or `script.googleusercontent.com` lure (`UrlClickEvents` / `DeviceNetworkEvents`) -> Entra OAuth consent (`AuditLogs`) or GCP secret/IAM abuse | **`G03`**, **`H06`** |
| **RCE on Cloud-Hosted AI & Web Platforms** *(Langflow `CVE-2026-0768`, rapid CVE-to-XMRig deployment)* | Unauthenticated RCE against Cloud Run, GKE, or HTTP(S) Load Balancers -> Metadata Server SA token theft -> Vertex AI (`aiplatform.googleapis.com`), Secret Manager, or rapid Stratum/XMRig cryptomining deployment | **`G04`**, **`P1-04`**, **`P1-05`**, **`H08`**, **`H19`** |
| **Dormant Service Account / Key Awakening & Cross-Project Impersonation** | Dormant service account or static key silent for 14+ days suddenly active from an external IP / offensive client (`gcploit`, scripting UAs), or cross-project `GenerateAccessToken` lateral movement | **`P0-02`**, **`P0-09`**, **`H07`** |
| **Data Exfiltration & VPC Service Controls Perimeter Violations** | BigQuery table extracts, external-table copies, Google Drive exports, Cloud SQL exports, GCS HMAC keys / Storage Transfer jobs, and `VpcServiceControlAuditMetadata` perimeter denials | **`P0-07a`**, **`P0-07b`**, **`P2-01`**, **`H10`**, **`H17`** |
| **Ransomware, Backup Sabotage & Recovery Denial** | Cloud SQL backup deletion or PITR disablement, Backup & DR / GKE Backup vault deletion, Cloud KMS `DestroyCryptoKeyVersion` crypto-lockout, and Cloud Logging sink/exclusion or Azure diagnostic tampering | **`G08`**, **`P0-05`**, **`P0-10`**, **`H18`** |

---

## 2. Required Data Connectors, Telemetry Stages & Cost / Burst-Limit Guidance

> ### ⚠️ Important Telemetry Volume, Cost & Ingestion Burst-Limit Warning
> **Enabling the telemetry needed for this investigation can materially increase log volume and cost:** Google Cloud documentation warns that **Data Access audit logs are disabled by default** for most services and can generate very high log volume, and cloud ingestion guidance warns that **unfiltered Data Access log ingestion can encounter burst and throughput limits**.
>
> **Recommended Production Scoping Strategy:**
> 1. **Do NOT enable `DATA_READ` / `DATA_WRITE` globally across all GCP services** in high-throughput production organizations without scoping.
> 2. Enable Data Access audit logs **selectively** on the specific services required for identity, federation, and crown-jewel data monitoring:
>    - **Stage 2 (Federation):** `sts.googleapis.com` (`DATA_READ` / `ADMIN_READ` for `ExchangeToken`)
>    - **Stage 3 (SA Impersonation):** `iamcredentials.googleapis.com` & `iam.googleapis.com` (`DATA_READ` / `DATA_WRITE` for `GenerateAccessToken`, `GenerateIdToken`, `SignJwt`, `SignBlob`)
>    - **Stage 4 (Secret Discovery & Read):** `secretmanager.googleapis.com` & `cloudkms.googleapis.com` (`ADMIN_READ` + `DATA_READ` for `ListSecrets`, `GetSecret`, `AccessSecretVersion`, `Decrypt`)
>    - **Stage 5 (Crown-Jewel Data & AI):** `bigquery.googleapis.com`, `storage.googleapis.com` (scoped to sensitive buckets or exempted for high-volume CDN/ETL service accounts), `sqladmin.googleapis.com`, and `aiplatform.googleapis.com`.
> 3. **Apply Cloud Logging Sink Inclusion & Exclusion Filters** on the Pub/Sub export sink feeding Microsoft Sentinel (for example, excluding known high-volume read-only health-check/CDN service accounts) and use the included **5-minute Log Analytics Summary Rules (`S01`–`S04`)** to compress high-volume DNS, WAF, VPC Flow, and data-access queries.

### 2.1 End-to-End Minimum Telemetry Matrix (Entra-to-GCP Chain)

| Kill-Chain Stage | Minimum Telemetry Source | High-Value Fields & Events Monitored |
|---|---|---|
| **1. Entra Service-Principal Authentication** | `AADServicePrincipalSignInLogs` + `AuditLogs` | `AppId`, `ServicePrincipalId`, `ClientCredentialType`, `FederatedCredentialId`, `ServicePrincipalCredentialKeyId`, `ServicePrincipalCredentialThumbprint`, `ResourceIdentity`, `IPAddress`, `ResultType`, `UserAgent`, app-role assignment configuration |
| **2. Entra -> GCP Federation** | `GCPAuditLogs` / `GCPIAM` (`sts.googleapis.com` Data Access) | `ExchangeToken`, `AuthenticationInfo.principalSubject`, `Metadata.mapped_principal` / `MetadataMappedPrincipal`, workload identity pool & provider `GCPResourceName` |
| **3. GCP Service-Account Impersonation** | `GCPAuditLogs` / `GCPIAM` (`iamcredentials.googleapis.com` Data Access) | `GenerateAccessToken`, `GenerateIdToken`, `SignJwt`, `SignBlob`, external `principalSubject`, `serviceAccountDelegationInfo`, target service-account email/unique ID |
| **4. Secret Discovery & Payload Read** | `GCPAuditLogs` (`secretmanager.googleapis.com` Data Access) | `ListSecrets`, `GetSecret`, `ListSecretVersions`, `GetSecretVersion`, `AccessSecretVersion` |
| **5. Data Collection & Exfiltration** | `GCPAuditLogs`, `GCPCloudSQL`, `GoogleCloudSCC` | BigQuery `extract` / external-table copy / Google Drive export, Cloud SQL `export` & pgAudit `COPY`, GCS `hmacKeys.create` & Storage Transfer jobs, `VpcServiceControlAuditMetadata` perimeter violations |
| **6. Persistence, Privilege Escalation & Recovery Denial** | `GCPAuditLogs`, `GKEAudit`, `AzureActivity` | `roles/iam.serviceAccountTokenCreator` & external IAM grants, `CreateServiceAccountKey`, GKE `certificatesigningrequests`, Cloud SQL/GKE backup deletion, KMS `DestroyCryptoKeyVersion`, Cloud Logging sink/exclusion tampering |

### 2.2 Microsoft Sentinel Connectors Used

- **Google Cloud Platform (Content Hub CCF & Pub/Sub Connectors):** `GCPAuditLogs`, `GCPIAM`, `GoogleCloudSCC`, `GCPVPCFlow`, `GCPDNS`, `GCPLoadBalancerLogs_CL`, `GCPCDN`, `GKEAudit`, `GCPCloudRun`, `GCPCloudSQL`, `GCPIDS`
- **Microsoft Entra ID & Azure Resource Manager:** `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`, `AzureActivity`
- **Microsoft Defender XDR:** `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceInfo`, `UrlClickEvents`, `AlertInfo`, `AlertEvidence`
- **Microsoft Sentinel Platform & UEBA:** `SecurityAlert`, `SecurityIncident`, `SentinelHealth`, `ThreatIntelIndicators`, `BehaviorAnalytics`, `Anomalies`, `SentinelBehaviorInfo`, `SentinelBehaviorEntities`, `IdentityInfo`

---

## 3. GCP Audit Logs UEBA, `New! Behaviors layer` (103 Behaviors), ML Anomalies & Defender for Cloud (CSPM)

### 3.1 Microsoft Sentinel UEBA & `New! Behaviors layer` for `GCP Audit Logs`
Microsoft Sentinel supports **`GCP Audit Logs`** in **both** UEBA experiences:
1. **Classic UEBA (`Defender Portal -> Sentinel -> UEBA -> GCP Audit Logs` -> `BehaviorAnalytics`):** Enriches **20 Google Cloud APIs** (`iam`, `iamcredentials`, `cloudresourcemanager`, `compute`, `storage`, `container`, `k8s.io`, `cloudsql`, `bigquery`, `bigquerydatatransfer`, `bigquerydatapolicy`, `cloudfunctions`, `appengine`, `dns`, `apigee`, `firestore`, `dataproc`, `osconfig`, `cloudkms`, `secretmanager`) when valid `PrincipalEmail` (`user@domain.com`) and `MethodName` values are present, scoring deviations with `InvestigationPriority` (`0–10`), `FirstTimeUserConnectedFromCountry`, `ActionUncommonlyPerformedAmongPeers`, and `UsersInsights.BlastRadius`.
2. **UEBA `New! Behaviors layer` (`Defender Portal -> Sentinel -> UEBA -> New! Behaviors layer -> Enable + GCP Audit Logs` -> `SentinelBehaviorInfo` & `SentinelBehaviorEntities`):** Generates **103 official built-in behaviors** across Admin Activity, Data Access, and Access Transparency logs — covering **Network/DNS/Perimeter** (`BehaviorBulkNetworkDeletion`, `BehaviorConfigConnectorBurst`, `BehaviorVpcSubnetworkProvisioning`, `BehaviorHighFrequencyDnsDeletion`, `BehaviorKubernetesCloudTeardown`), **WIF/IAM/Service Accounts** (`BehaviorWorkloadIdentityEnumeration`, `BehaviorCloudFederationEnumeration`, `BehaviorServiceAccountKeyEnumeration`, `BehaviorGcpKeyDeletionEvasion`, `BehaviorRapidIamModification`), **Secret Manager/KMS/Backup** (`BehaviorSecretEnumeration`, `BehaviorRapidSecretDestruction`, `BehaviorExternalKmsAccess`, `BehaviorCoordinatedCloudVeleroDeletion`, `BehaviorCloudDataExportSetup`), and **GKE/Cloud Run/Vertex AI/MLflow** (`BehaviorAnonymousMlflowRunCreation`, `BehaviorVertexAIDeletion`, `BehaviorCloudRunJobBurst`, `BehaviorPublicAccessK8sToken`) — with `Insights` explainability (`FirstSeen`, `HighVolumeAnomaly`, `UncommonValue`, `ThreatIntel`) and raw-log `SupportingEvidence` drill-down.
3. **6 Built-In Sentinel ML UEBA `Anomalies` for GCP (`Anomalies` table):**
   - *UEBA Anomalous Login in GCP Audit Logs* (`login.googleapis.com`, `T1078`)
   - *UEBA Anomalous Privileged Action in GCP Audit Logs* (`T1098`, `T1078`)
   - *UEBA Anomalous Secret or KMS Key Access in GCP Audit Logs* (`T1555`, `T1552` — covers administrative operations; Rules **`G01`**, **`G09`**, and **`P0-04`** complement it by covering `AccessSecretVersion` data-plane secret reads)
   - *UEBA Anomalous Resource Deployment in GCP Audit Logs* (`T1610`, `T1578`)
   - *UEBA Anomalous Activity in GCP Audit Logs* (`T1087`, `T1069`)
   - *UEBA Anomalous Infrastructure Usage in GCP Audit Logs* (`T1580`, `T1496`)

### 3.2 Microsoft Defender for Cloud (CSPM) Posture & Attack Paths (`Live ARG` + `Sentinel-Correlated GCP CSPM Showcase`)
Both workbooks include a dedicated **`🛡️ Defender for Cloud (CSPM) Posture, Vulns, Secrets & Attack Paths`** tab scoped to **`☁️ Subscriptions`** and **`🗂️ Log Analytics Workspaces (LAW)`**, filterable via **`DfcEnvironment`** (`*`, `gcp`, `azure`, or `aws`) and **`DfcPostureMode`** (`Hybrid` [default], `GcpDemoOnly`, or `LiveARGOnly`):
- **`DFC.1` Cloud Secure Score & CSPM KPIs (`Live ARG`):** Summary KPI tiles across `microsoft.security/securescores`, `assessments`, `subassessments`, and `attackpaths`.
- **`DFC.2` Multicloud Connectors & Defender Plans (`Live ARG`):** `microsoft.security/securityconnectors` (onboarded GCP Projects/Organizations, AWS Accounts, and DevOps connectors) plus active Standard `microsoft.security/pricings`.
- **`DFC.3` & `DFC.G1` Cloud Misconfigurations (`assessments` + `GoogleCloudSCC`):** Contextual `Critical`/`High`/`Medium`/`Low` posture recommendations, `ExposedAsset` (Cloud Run, WIF Pool Providers, GKE, BigQuery, Cloud KMS CMEK, Cloud SQL, VPC IAP firewalls, Logging Sinks), `AssetRiskFactors`, `AssetAttackPaths`, `RecommendationOwner`, and live `GoogleCloudSCC` runtime correlation.
- **`DFC.4` & `DFC.G2` Cloud, VM & Container Vulnerabilities (`subassessments` + `GCPCloudRun`/`GCPAuditLogs`):** Unhealthy VM, Cloud Run (`CVE-2026-0768`), GKE (`CVE-2025-1974`, `CVE-2024-21626`), and Artifact Registry CVEs ranked by Severity and CVSS v3 score with `ExploitAvailable`, `Patchable`, and runtime exploitation indicators.
- **`DFC.5` & `DFC.G3` Exposed Secrets, SA JSON Keys, Entra SP Secrets & SSH Keys:** Surfaces plaintext GCP Service Account JSON keys, cross-cloud Microsoft Entra ID client secrets in GCP Secret Manager, exposed VM SSH private keys, and storage SAS/HMAC tokens correlated with `AccessSecretVersion` & `CreateServiceAccountKey` logs.
- **`DFC.6` & `DFC.G4` Exploitable GCP & Multicloud Attack Paths (`attackpaths` V2 + Live Sentinel Correlation):** Externally reachable multi-step attack graphs (`AWS -> GCP WIF -> Secret Manager -> Entra ID`, `Internet -> Cloud Run CVE-2026-0768 -> Vertex AI`, `GKE Pod Escape -> KMS & Cloud SQL Sabotage`, `Leaked SA Key -> BigQuery PII Exfil`), detailing `RiskLevel`, `EntryPoint`, `LateralMovementChain`, `CrownJewelTarget`, `AttackStory`, `MITRE`, live Sentinel runtime activity, and Break-the-Path remediation.

> **Azure RBAC Requirement for Defender CSPM & Multi-LAW Panels:** Viewers need **`Reader`** + **`Security Reader`** across the selected Azure subscriptions (including subscriptions hosting `microsoft.security/securityconnectors` for GCP Projects/Organizations) and **`Microsoft Sentinel Reader`** on selected Log Analytics Workspaces.

---

## 4. Workbooks Guide (Multi-Subscription LAW Filtering, Geo, UEBA 103 Behaviors & Defender CSPM)

- **Multi-Subscription -> Multi-Workspace (`LAW`) Discovery & Cross-Workspace Correlation:** Both workbooks expose a tenant-wide **`☁️ Subscriptions`** multi-select picker (`value::all` via Azure Resource Graph) feeding a multi-select **`🗂️ Log Analytics Workspaces (LAW)`** picker (`{Subscriptions}`). Selecting multiple workspaces runs cross-workspace KQL correlation automatically (`crossComponentResources: ['{Workspace}']`), while a hidden single-select **`PrimaryWorkspace`** helper resolves an unquoted workspace ID so `ARMEndpoint/1.0` (`GETARRAY`) rule and table inventories succeed cleanly.
- **GCP-Only Rule Inventory Filtering:** Installed Analytic Rule inventory panels in both workbooks are **strictly filtered to Google Cloud Platform rules** (`Merge/1.0` + regex classification on `query` and `displayName` — excluding unrelated AWS, SAP, or M365 rules).
- **Primary SecOps Workbook ([`workbook/GCP-Security-Operations.workbook.json`](workbook/GCP-Security-Operations.workbook.json) — `12` Tabs):**
  `🎯 1. Overview` · `🩺 2. Data Health` · `🔐 3. Identity & IAM` · `🛡️ 4. Security Command Center` · `🌐 5. Network, IDS & Geo` · `🔎 6. Cloud DNS` · `🧱 7. Cloud Armor & CDN` · `📦 8. GKE, Cloud Run & AI` · `🗄️ 9. GCS, BigQuery & SQL` · `⚙️ 10. Coverage & Multicloud` · `🧠 11. UEBA & Behaviors (103)` · `🛡️ 12. DFC Posture & Attack Paths`.
- **Cross-Cloud Investigation Workbook ([`workbook/GCP-CrossCloud-Investigation.workbook.json`](workbook/GCP-CrossCloud-Investigation.workbook.json) — `11` Tabs):**
  `🎯 1. Executive & Coverage` · `🛡️ 2. GCP Detection Inventory` · `🚨 3. GCP Alerts & Incidents` · `🔐 4. Identity & WIF Bridge` · `🌍 5. Geolocation & Threat IPs` · `🔗 6. Multicloud Actor Timeline` · `💻 7. Endpoint, Supply-Chain & Phishing` · `🗄️ 8. Secrets, BigQuery & Vertex AI` · `🧪 9. Pack Rule Candidate Preview` · `🧠 10. GCP UEBA & Behaviors (103)` · `🛡️ 11. DFC Posture & Attack Paths`.

---

## 5. Repository Structure (`C:\Users\dalonso\GCP`)

- `analytics/` — **30 Scheduled Analytic Rules** (`G01`–`G10` Multicloud + `P0-01`–`P2-01` GCP SecOps)
- `analytics-kql/` — **30 Standalone KQL Queries** synced 1:1 with `analytics/*.yaml`
- `hunting/` — **19 Hunting Queries** (`H01`–`H19`, implementing all 7 essential workload-identity, token-exchange, secret-harvest, VPC-SC, cryptomining, and recovery-denial hunts)
- `discovery/` — **9 Schema, Connector & UEBA Discovery Queries** (`D01`–`D09`)
- `functions/` — **6 Reusable Workspace KQL Functions** (`fn_GCP_*`)
- `summary-rules/` — **4 High-Volume 5-Minute Summary Rules** (`S01`–`S04`)
- `templates/` — **12 Watchlist CSV Templates** (`GCP_EntraIdentityMap.csv`, `GCP_ProjectCoverage.csv`, etc.)
- `workbook/` — **2 Rich Color-Coded Sentinel Workbooks** (`GCP-Security-Operations.workbook.json` [12 tabs] & `GCP-CrossCloud-Investigation.workbook.json` [11 tabs]) with multi-subscription **`☁️ Subscriptions`** -> multi-workspace **`🗂️ Log Analytics Workspaces (LAW)`** discovery & cross-workspace querying, KPI tiles, `LatLong` Geolocation World Maps, GCP-only ARM rule filtering, UEBA + 103 `New! Behaviors layer` explorer, and **Defender for Cloud (CSPM) Azure Resource Graph Posture & Attack Paths** tabs
- `deployment/` — **One-Click ARM Deployment Pack** (`azuredeploy.json`, `createUiDefinition.json`, `azuredeploy.parameters.json`, `build-arm-template.cjs`) with **18 clean boolean/string parameters** (`87` conditional resources, including all 5 custom `_CL` tables: `GCPLoadBalancerLogs_CL` + 4 summary tables)

