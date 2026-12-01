# AWS Security Operations & Cross-Cloud Detection Pack for Microsoft Sentinel (v2.0.0)

**Review-only deliverable. Nothing was deployed, scheduled, imported into Azure, or queried against tenant data.**

This pack delivers an end-to-end **AWS + Microsoft Entra ID + Microsoft Defender XDR + Microsoft Defender for Cloud (CSPM)** detection, hunting, UEBA/Behaviors, posture, and security-operations visibility architecture for **Microsoft Sentinel**, engineered to avoid overlapping native Sentinel Content Hub rules and workbooks.

Connecting AWS to Microsoft Sentinel Is Only Step One: Close the Detection Gap  https://youtu.be/ztdQqf7Kx2g

## 1. What Is Included

| Artifact Folder | Count | Purpose |
|---|---|---|
| [`deployment/`](deployment/) | **ARM + Portal UI** | **[`azuredeploy.json`](deployment/azuredeploy.json)** (`79` conditional resources, **`18` clean boolean/string parameters**), **[`createUiDefinition.json`](deployment/createUiDefinition.json)** (3-step Azure Portal wizard), **[`azuredeploy.parameters.json`](deployment/azuredeploy.parameters.json)**, and [`build-arm-template.cjs`](deployment/build-arm-template.cjs) |
| [`analytics/`](analytics/) & [`analytics-kql/`](analytics-kql/) | **26 YAML + 26 KQL** | **20 AWS SecOps Gap Rules (`P0-01` – `P2-01b`)** + **6 Cross-Cloud AWS <-> Entra ID / Microsoft Defender XDR Rules (`A01` – `A06`)** |
| [`hunting/`](hunting/) | **15 KQL** | **8 Cross-Cloud Incident Hunts (`H01` – `H08`)** + **7 AWS SecOps & UEBA Hunts (`H09` – `H15`)** |
| [`discovery/`](discovery/) | **9 KQL** | Mandatory Step-1 schema, dynamic JSON key, data-event, UEBA/Behaviors, and table-freshness validation queries (`D01` – `D09`) |
| [`functions/`](functions/) | **6 KQL** | Reusable workspace KQL functions for actor, sensitive-target, GuardDuty, EKS audit, CloudFront, and source-availability normalization |
| [`summary-rules/`](summary-rules/) | **4 KQL** | 5-minute Sentinel Summary Rules (`S01` – `S04`) decoupling high-volume S3, Route 53, AWS WAF, and VPC Flow logs from raw scans |
| [`templates/`](templates/) | **12 CSV** | Header-only Sentinel Watchlist templates for zero-hardcoded-exclusion tuning and cross-cloud identity/asset bridges |
| [`workbook/`](workbook/) | **2 Workbooks** | **[12-Tab AWS Security Operations, Geo, UEBA & Defender CSPM Workbook](workbook/AWS-Security-Operations.workbook.json)** (`39` LAW KQL visuals + **`6` Azure Resource Graph DFC CSPM visuals** + multi-subscription LAW picker + KPI tiles + world map + AWS-only ARM rule filter) + **[11-Tab Cross-Cloud, Geolocation, UEBA & Defender CSPM Investigation Workbook](workbook/AWS-CrossCloud-Investigation.workbook.json)** (`33` LAW KQL visuals + **`6` Azure Resource Graph DFC CSPM visuals** + multi-subscription LAW picker + 2 world maps) |
| [`GAP-ANALYSIS-AND-PRODUCTION-ARCHITECTURE.md`](GAP-ANALYSIS-AND-PRODUCTION-ARCHITECTURE.md) | **Runbook** | Full `P0-1`..`P2-1` native-overlap audit, rule-platform guidance, test/replay runbook, and rollback criteria |
| [`THREAT-AND-OVERLAP.md`](THREAT-AND-OVERLAP.md) | **Assessment** | Threat-intelligence traceability (ARTEX, RMM/ScreenConnect, Python startup hooks) and native Sentinel comparison |

---

## 2. What We Need: Required Microsoft Sentinel Solutions, Data Connectors & Tables

All analytics and multi-table joins in this pack target **Microsoft Sentinel / Azure Monitor Log Analytics (`Analytics` table plan)**. Note that `Basic` or `Auxiliary` table plans cannot participate directly in multi-table scheduled analytic joins unless paired with the 5-minute Summary Rules (`S01`–`S04`) writing into `Analytics` summary tables.

### 2.1 AWS Data Connectors (Microsoft Sentinel Content Hub)

| Content Hub Solution | Data Connector (`connectorId`) | Ingestion Mechanism | Destination Table(s) | Recommended Table Plan | Required For |
|---|---|---|---|---|---|
| **Amazon Web Services** | **Amazon Web Services S3** (`AWSS3`) | AWS S3 + OIDC IAM Role + SQS queue notifications | `AWSCloudTrail` | **Analytics** | `P0-01`–`P0-05`, `P0-06b`, `P0-07a/b`, `P0-08`, `P1-04b`, `P2-01b`, `A01`–`A06`, `H01`–`H09`, `S01`, Workbooks |
| **Amazon Web Services** | **Amazon Web Services S3** (`AWSS3`) | AWS S3 + OIDC IAM Role + SQS queue notifications | `AWSGuardDuty` | **Analytics** | `P0-06a/b`, `P0-07b`, `P0-08`, `P1-04b`, `P2-01b`, `H10`, Workbooks |
| **Amazon Web Services** | **Amazon Web Services S3** (`AWSS3`) | AWS S3 + OIDC IAM Role + SQS queue notifications | `AWSVPCFlow` | **Analytics** *(or Auxiliary/Basic if running `S04` -> `AWS_VPCFlow_5m_CL`)* | `P0-06b`, `P0-07b`, `P0-08`, `P1-01b`, `P1-03a/b`, `P2-01b`, `H13`, `S04`, Workbooks |
| **Amazon Web Services** | **Amazon Web Services S3** (`AWSS3`) | CloudWatch Logs exported/streamed to S3 + SQS | `AWSCloudWatch` *(or custom EKS DCR `*_CL`)* | **Analytics** | `P1-04a/b` (EKS Kubernetes audit JSON), `H14`, `D07`, Workbook Tab 8 |
| **Amazon Web Services** | **AWS WAF via CCF** (`AwsS3WafCcpDefinition`) | Codeless Connector Framework (S3 `aws-waf-logs-*` + SQS + OIDC) | `AWSWAF` | **Analytics** *(or Auxiliary/Basic with `S03` -> `AWS_WAF_5m_CL`)* | `P0-08`, `P1-02`, `H12`, `S03`, Workbook Tab 7 |
| **Amazon Web Services Route 53** | **AWS S3 DNS Route 53 via CCF** (`AWSRoute53ResolverCCPDefinition`) | Codeless Connector Framework (S3 + SQS + OIDC) | `AWSRoute53Resolver` | **Analytics** *(or Auxiliary/Basic with `S02` -> `AWS_Route53_5m_CL`)* | `P0-08`, `P1-01a/b`, `H11`, `S02`, Workbook Tab 6 |
| **Amazon Web Services NetworkFirewall** | **AWS Network Firewall via CCF** (`AwsNetworkFirewallCcpDefinition`) | Codeless Connector Framework (S3 + SQS + OIDC) | `AWSNetworkFirewallAlert` *(optional `AWSNetworkFirewallFlow`)* | **Analytics** | `P0-08`, `P2-01a/b`, `D08`, Workbook Tab 5 |
| **AWS Security Hub** *(Optional — native posture only)* | **AWS Security Hub Findings via CCF** | Codeless Connector Framework | `AWSSecurityHubFindings` | **Analytics** | Keep native Content Hub posture rules only (intentionally not duplicated here) |
| **Custom S3 / CCF DCR** *(Optional Edge)* | Custom S3 CCF or Log Ingestion DCR | CloudFront S3 standard/JSON logs -> DCR | `AWSCloudFront_AccessLog_CL` | **Analytics** | `P1-05`, `D08`, `fn_AWS_CloudFrontNormalized`, Workbook Tab 7 |

### 2.2 Microsoft Identity, XDR, Threat Intelligence & Platform Connectors

| Microsoft Solution / Capability | Connector / Setting (`connectorId`) | Destination Table(s) | Required For |
|---|---|---|---|
| **Microsoft Entra ID** | **Microsoft Entra ID** (`AzureActiveDirectory` Diagnostic Settings) | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs` | `A01`, `A05`, `A06`, `H01`, `H02`, `H04`, and Cross-Cloud Workbook Pivots |
| **Microsoft Defender XDR** | **Microsoft Defender XDR** (`MicrosoftThreatProtection` with raw Advanced Hunting event streaming enabled) | `AlertInfo`, `AlertEvidence`, `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents` | `A02`, `A03`, `A04`, `H03`, `H07`, `H08`, and Workbook Endpoint/XDR Pivots |
| **Threat Intelligence** | **Microsoft Defender Threat Intelligence / TAXII / Upload Indicators API** (`ThreatIntelligence`) | `ThreatIntelIndicators` | `P1-01b` (Route 53 TI correlation), `P1-03b` (VPC Flow TI correlation), Workbook Tab 6 |
| **Sentinel Health Diagnostics** | **Sentinel Settings -> Auditing and health monitoring** | `SentinelHealth` | `P0-08` (connector failure vs. AWS lag) & Workbook Tab 2 (`Data Health`) |
| **Sentinel Core Alerting** | Built-in Microsoft Sentinel tables | `SecurityAlert`, `SecurityIncident` | Workbook Tabs 1, 3, and 10 (alert firing audit, TP/BP/FP fidelity, MTTA/MTTR) |
| **Sentinel Classic UEBA** | **Defender / Sentinel -> UEBA -> Connect data sources -> `AWS Cloud Trail` & `AWS Guard Duty`** | `BehaviorAnalytics`, `Anomalies` | `H15`, `D09`, Cross-Cloud Workbook Tab 10, SecOps Workbook Tab 11 |
| **Sentinel UEBA `New! Behaviors layer`** | **Defender Portal -> Sentinel -> UEBA -> New! Behaviors layer -> Enable + `AWS Cloud Trail`** | `SentinelBehaviorInfo`, `SentinelBehaviorEntities` *(and `BehaviorInfo` / `BehaviorEntities` in Unified Hunting)* | `H15`, `D09`, Cross-Cloud Workbook Tab 10, SecOps Workbook Tab 11 |
| **Microsoft Defender for Cloud (CSPM)** | **Defender for Cloud -> Environment settings -> Add environment -> Amazon Web Services** (`Defender CSPM`, Servers, Containers, Agentless scanning) | Azure Resource Graph (`securityresources` & `resources`: `securescores`, `securityconnectors`, `pricings`, `assessments`, `governanceassignments`, `subassessments`, `attackpaths`) | Cross-Cloud Workbook Tab 11 & SecOps Workbook Tab 12 (`DFC.1` – `DFC.6`) |

### 2.3 Microsoft Sentinel AWS UEBA, Behaviors Layer (Network & Cloud) & Anomalies Use Cases

Microsoft Sentinel provides **three distinct behavioral layers** for AWS that complement our 26 deterministic Analytic Rules:

| Capability & Portal Configuration | Destination Tables | AWS Data Sources & High-Value Security Use Cases |
|---|---|---|
| **1. UEBA `New! Behaviors layer` — AWS CloudTrail Network Layer (`49` Network Patterns)**<br>*(Defender Portal -> Settings -> Microsoft Sentinel -> UEBA -> New! Behaviors layer -> Enable Behaviors layer -> select `AWS Cloud Trail`)*<br>*Permissions to enable:* Entra ID **Security Administrator** or **Global Administrator** + **Microsoft Sentinel Contributor** (onboarded to Defender portal; 1 workspace per tenant; standard Log Analytics ingestion rates apply). | `SentinelBehaviorInfo` & `SentinelBehaviorEntities` in Sentinel workspace *(or `BehaviorInfo` & `BehaviorEntities` filtered by `ServiceSource == "Microsoft Sentinel"` in Defender Advanced Hunting)* | Translates noisy EC2/VPC control-plane sequences into plain-language *"who did what to whom"* stories mapped to MITRE ATT&CK:<br>• **Logging & Visibility Defense Evasion:** Repeated VPC Flow Logs deletion (`BehaviorRepeatedFlowLogsDeletion`), Traffic Mirroring session errors/enumeration (`BehaviorMirrorSessionErrorEnumeration`), rapid Network Insights path deletion (`BehaviorRapidNetworkInsightsDeletion`).<br>• **Firewall & Perimeter Exposure:** Rapid Security Group ingress/egress edits (`BehaviorRapidRuleChange`), EC2 remote-administration port exposure (`BehaviorRemoteAccessExposure`), Network ACL bursts (`BehaviorEc2AclTerraformBurst`).<br>• **Routing, Gateways & Lateral Movement:** Internet/Customer/Virtual Private Gateway creation & attachment (`BehaviorGatewayAttach`, `BehaviorVpcGatewayAttachment`), Transit Gateway route table manipulation (`BehaviorTransitGatewayRouteManipulation`), bulk subnet route-table reassignment (`BehaviorBulkRouteTableReassignment`), default route-table deletion (`BehaviorVPCDefaultRouteTableDeletion`), VPC Peering acceptance + remote DNS resolution (`BehaviorVPCPeeringDNSResolution`), cross-account ENI attachment (`BehaviorCrossAccountInterfaceAttach`), and VPC Endpoint permission modifications (`BehaviorVpcEndpointPermissionChange`). |
| **2. UEBA `New! Behaviors layer` — Multi-Service AWS CloudTrail (`184` Total Patterns) + Anomalies-on-Behaviors** | `SentinelBehaviorInfo` (`Insights` & `AdditionalFields["ueba.enrichments"]`) | Covers **EC2/VPC, IAM, S3, EKS, and Secrets Manager** (e.g., mass Secrets Manager retrieval/cross-region replication, non-MFA privilege escalation, role trust + permission chains, S3 object-lock/retention abuse, EKS access-entry probes) and automatically adds **`Insights.Explainability`** badges (`FirstSeen` action/country/ISP/`AmazonResource`, `HighVolumeAnomaly`, `UncommonValue`, `ThreatIntel` C2/Botnet/Honeypot match) plus `IPLocation` and `ISP` enrichments. |
| **3. Classic Sentinel UEBA — `AWS Cloud Trail` & `AWS Guard Duty`**<br>*(Sentinel -> UEBA -> Connect data sources -> check `AWS Cloud Trail` and `AWS Guard Duty`)* | `BehaviorAnalytics` | • **`AWS Cloud Trail`:** Analyzes `ConsoleLogin` (`signin.amazonaws.com` with valid `UserIdentityPrincipalid`) to score **`InvestigationPriority` (`0–10`)**, flag first-time countries/ISPs/devices (`ActivityInsights`), compare actions against user peer groups, and surface identity `BlastRadius` (`UsersInsights`).<br>• **`AWS Guard Duty`:** Analyzes identity-associated GuardDuty findings (`ActivityType`, `AccountId`, `ResourceDetails.accessKeyDetails.principalId`) against historical & peer baselines to elevate emerging account takeovers. |
| **4. UEBA & 21-Day ML `Anomalies` Related to AWS**<br>*(Sentinel -> Analytics -> Anomalies — `Production` & `Flighting`)* | `Anomalies` | **8 Built-in AWS Anomaly Detections:**<br>1. `UEBA Anomalous Logon in AwsCloudTrail` (`InitialAccess` / `T1078`)<br>2. `UEBA Anomalous Federated or SAML Identity Activity in AwsCloudTrail` (`InitialAccess`, `Persistence` / `T1078`, `T1550`)<br>3. `UEBA Anomalous STS AssumeRole Behavior in AwsCloudTrail` (`PrivilegeEscalation`, `DefenseEvasion` / `T1548`, `T1078`)<br>4. `UEBA Anomalous IAM Privilege Modification in AwsCloudTrail` (`PrivilegeEscalation`, `Persistence` / `T1136`, `T1098`)<br>5. `UEBA Anomalous Secret or KMS Key Access in AwsCloudTrail` (`CredentialAccess`, `Collection` / `T1555`)<br>6. `UEBA Anomalous GuardDuty Finding Activity in AWS (Preview)` (`InitialAccess`, `CredentialAccess`, `Discovery`, `Exfiltration` / `T1078.004`, `T1110`, `T1087.004`, `T1567.002`)<br>7. `Suspicious volume of AWS API calls from Non-AWS source IP address` (21-day ML baseline / `T1078`)<br>8. `Suspicious volume of AWS write API calls from a user account` (21-day ML baseline / `T1078`) |

### 2.4 Microsoft Defender for Cloud (CSPM) Posture, Vulnerabilities, Secrets & Attack Paths (Azure Resource Graph)

Both workbooks include a dedicated **`🛡️ Defender for Cloud (CSPM) Posture, Vulns, Secrets & Attack Paths`** tab querying **Azure Resource Graph (`securityresources` & `resources`)** live across all selected **`☁️ Subscriptions`** (filterable via **`DfcEnvironment`**: `*`, `aws`, or `azure`):

| Visual | Azure Resource Graph Source | Posture & Toxic-Combination Visibility |
|---|---|---|
| **`DFC.1` Cloud Secure Score & CSPM KPIs** | `microsoft.security/securescores`, `assessments`, `subassessments`, `attackpaths` | Summary KPI tiles for average Cloud Secure Score %, Critical/High misconfigurations, unhealthy AWS posture recommendations, exploitable Attack Paths, unhealthy vulnerability CVEs, and exposed secrets. |
| **`DFC.2` Multicloud Security Connectors & Plans** | `microsoft.security/securityconnectors` + `microsoft.security/pricings` | Audits onboarded **AWS Accounts / Organizations** (`hierarchyIdentifier`, `offerings`) and active Standard **Defender CSPM / Workload Plans** across all selected Azure subscriptions. |
| **`DFC.3` Cloud Misconfigurations, Risk Factors & Owners** | `microsoft.security/assessments` + `governanceassignments` | Unhealthy recommendations ranked by **Asset Attack Paths** and contextual **Risk Level** (`Critical`/`High`/`Medium`/`Low`), showing **Exposed Asset** (`AwsResourceId` / Azure resource), **Asset Risk Factors**, **Recommendation Owner** (`Unassigned` vs. assigned), and remediation due dates. |
| **`DFC.4` Cloud, EC2/VM & Container Vulnerabilities** | `microsoft.security/assessments/subassessments` | Unhealthy CVE findings across EC2/Azure VMs, EKS/AKS containers, and ECR/ACR registries with **CVSS v3**, **Exploit Available**, **Patchable** status, and remediation steps. |
| **`DFC.5` Exposed Secrets, Storage SAS & SSH Keys** | `assessments` + `subassessments` (Agentless secret scanning) | Surfaces plaintext credentials, **insecure Azure Storage SAS tokens**, **exposed SSH private keys** on EC2/Azure VMs, and CloudFormation/ARM deployment secrets. |
| **`DFC.6` Defender CSPM Exploitable Attack Paths** | `microsoft.security/attackpaths` | Graph-validated externally reachable multi-step attack paths (`Internet-exposed EC2/VM -> IAM role escalation -> S3/RDS/Key Vault sensitive data`) with **Potential Impact**, **Risk Categories**, graph entities, and **Break-the-Path remediation**. |

> **Azure RBAC Requirement for Defender CSPM Panels:** Viewers need **`Reader`** + **`Security Reader`** across the selected Azure subscriptions (including subscriptions hosting `microsoft.security/securityconnectors` for AWS Accounts/Organizations) and **`Microsoft Sentinel Reader`** on selected Log Analytics Workspaces.

---

## 3. AWS-Side Logging & IAM Prerequisites Checklist

Before enabling connectors or rules, verify the following in your AWS Organization / target accounts:

1. **OIDC Federation & Least-Privilege IAM Role for Sentinel:**
   - Configure the Microsoft Sentinel OpenID Connect (OIDC) web identity provider and dedicated IAM role per collector/log archive account granting `s3:GetObject`, `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes`, and `kms:Decrypt` on the log archive KMS keys.
2. **S3 Event Notifications -> Dedicated SQS Queues:**
   - Route each S3 prefix (`CloudTrail`, `GuardDuty`, `VPCFlowLogs`, `Route53Resolver`, `WAF`, `NetworkFirewall`) to its own SQS queue with Dead-Letter Queue (DLQ) monitoring so backlogs do not stall CloudTrail or GuardDuty polling.
3. **CloudTrail Configuration (`AWSCloudTrail`):**
   - Enable an **Organization-wide Multi-Region Trail** with **Management Events (`Read` + `Write`)**, **Log File Validation**, and **SSE-KMS**.
   - Enable **CloudTrail Advanced Event Selectors (Data Events)**:
     - `AWS::S3::Object` (`GetObject`, `CopyObject`, `PutObject`, `DeleteObject`) at minimum on crown-jewel buckets listed in `AWS_SensitiveBuckets` (required for `P0-07a` read bursts, `S01`, and `H08`).
     - `AWS::Bedrock::AgentAlias` / Bedrock Runtime `InvokeModel*` / `Converse*` data events if hunting AI model abuse (`H05`).
4. **GuardDuty Configuration (`AWSGuardDuty`):**
   - Enable delegated GuardDuty Organization Administrator export to S3 (5–15 minute update frequency) with **S3 Protection**, **EKS Audit & Runtime Monitoring**, **ECS Runtime Monitoring**, **Malware Protection**, and **RDS Protection** enabled.
5. **VPC Flow Logs v5 Format (`AWSVPCFlow`):**
   - Configure custom v5 fields including `vpc-id`, `subnet-id`, `instance-id`, `interface-id`, `pkt-srcaddr`, `pkt-dstaddr`, `pkt-src-aws-service`, `pkt-dst-aws-service`, `flow-direction`, `sublocation-type`, and `tcp-flags` (validated by `D04`).
6. **Route 53, WAF, EKS & Network Firewall:**
   - Associate **Route 53 Resolver Query Logging** (and DNS Firewall rule groups where used) with all target VPCs.
   - Configure **AWS WAFv2** WebACL full logging to S3 (`aws-waf-logs-*`) without stripping `Host` or `User-Agent` headers.
   - Enable **EKS Control Plane Logging** (`audit` + `authenticator`) and export `/aws/eks/<cluster>/cluster` from CloudWatch Logs to S3 (via Firehose + Lambda decompression or S3 export) into `AWSCloudWatch` or a custom DCR table.
   - Enable **AWS Network Firewall** `ALERT` logs to S3 and map `FirewallName -> AWSAccountId / VpcId` in `AWS_CriticalAssets` (because `AWSNetworkFirewallAlert` omits `AccountId` and `VpcId` columns natively).

---

## 4. Complete Analytic Rules Catalog (`26` Rules)

All new AWS SecOps YAML files (`P0-*`, `P1-*`, `P2-*`) intentionally carry `id: REPLACE_WITH_RULE_GUID` placeholders so deployment pipelines assign clean workspace/repository GUIDs without colliding with existing templates, and every rule has a 1:1 standalone query in [`analytics-kql/`](analytics-kql/).

### 4.1 AWS Security Operations Gap Rules (`P0-01` – `P2-01b`)

| Rule File | Gap | Type | Source Table(s) | Freq / Period | Watchlist(s) Used | Non-Overlapping Value |
|---|---|---|---|---|---|---|
| [`P0-01-root-breakglass-activity.yaml`](analytics/P0-01-root-breakglass-activity.yaml) | `P0-1` | Single-Source | `AWSCloudTrail` | `15m` / `1h` | `AWS_BreakGlassWindows` | Runtime `Root` login/API detection excluding AWS internal `AwsServiceEvent`; escalates to `Critical` without MFA or on key/policy edits |
| [`P0-02-iam-credential-persistence.yaml`](analytics/P0-02-iam-credential-persistence.yaml) | `P0-2` | Single-Source | `AWSCloudTrail` | `15m` / `2h` | `AWS_ApprovedAutomationPrincipals` | `CreateLoginProfile`, `UpdateLoginProfile`, virtual MFA, SSH/signing keys, and cross-principal `CreateAccessKey` with privilege-change context |
| [`P0-03-iam-privesc-trust-passrole-inline.yaml`](analytics/P0-03-iam-privesc-trust-passrole-inline.yaml) | `P0-3` | Single-Source | `AWSCloudTrail` | `15m` / `1h` | `AWS_ApprovedAutomationPrincipals`, `AWS_SensitiveRolesAndPolicies` | Covers `UpdateAssumeRolePolicy` external/wildcard backdoors, `CreatePolicyVersion` (`setAsDefault=true`), inline `Put*Policy`, admin groups, and sensitive `PassRole` |
| [`P0-04-sts-assumerole-chain.yaml`](analytics/P0-04-sts-assumerole-chain.yaml) | `P0-4` | Single-Source | `AWSCloudTrail` | `15m` / `2h` | `AWS_ApprovedAutomationPrincipals`, `AWS_SensitiveRolesAndPolicies` | Autonomous Hop-1 issued-key -> Hop-2 `AssumeRole` chaining across AWS accounts, IP changes, or sensitive target roles |
| [`P0-05-cloudtrail-selector-delivery-evasion.yaml`](analytics/P0-05-cloudtrail-selector-delivery-evasion.yaml) | `P0-5` | Single-Source | `AWSCloudTrail` | `15m` / `1h` | `AWS_ProtectedLoggingAssets` | Complements native `StopLogging`/`DeleteTrail` by catching `PutEventSelectors` downgrades, CloudTrail Lake stops, and logging S3/KMS tampering |
| [`P0-06a-guardduty-high-dedup-baseline.yaml`](analytics/P0-06a-guardduty-high-dedup-baseline.yaml) | `P0-6` | Single-Source | `AWSGuardDuty` | `5m` / `30m` | `AWS_CriticalAssets` | Deduplicates by `Id` + `TimeGenerated`, filters `archived != true` and `Severity >= 7`, and groups repeat exports into one incident |
| [`P0-06b-guardduty-multitable-correlated.yaml`](analytics/P0-06b-guardduty-multitable-correlated.yaml) | `P0-6` | Correlated | `AWSGuardDuty`, `AWSCloudTrail`, `AWSVPCFlow` | `15m` / `2h` | `AWS_EntraIdentityMap` | Enriches High/Critical findings with mutating CloudTrail calls, instance VPC bytes, and verified Entra UPN/ObjectId |
| [`P0-07a-s3-publicblock-and-anomalous-read-baseline.yaml`](analytics/P0-07a-s3-publicblock-and-anomalous-read-baseline.yaml) | `P0-7` | Single-Source | `AWSCloudTrail` *(or `S01`)* | `15m` / `1h` | `AWS_SensitiveBuckets` | `DeletePublicAccessBlock` / `PutBucketPublicAccessBlock` weakening, cross-account policies, and authenticated `GetObject`/`CopyObject` bursts |
| [`P0-07b-s3-exfil-guardduty-vpc-correlated.yaml`](analytics/P0-07b-s3-exfil-guardduty-vpc-correlated.yaml) | `P0-7` | Correlated | `AWSGuardDuty`, `AWSCloudTrail`, `AWSVPCFlow` | `15m` / `2h` | — | Correlates GuardDuty S3 exfiltration/policy findings with preceding S3 permission edits and VPC outbound byte volume |
| [`P0-08-aws-telemetry-blindspot-and-health.yaml`](analytics/P0-08-aws-telemetry-blindspot-and-health.yaml) | `P0-8` | Operational | `SentinelHealth` + 6 AWS tables | `30m` / `7d` | `AWS_SourceSlaConfig` | Separates Sentinel connector polling failures from upstream AWS delivery delay, zero-volume silence, and >=75% volume drops |
| [`P1-01a-route53-dns-tunneling-dga-baseline.yaml`](analytics/P1-01a-route53-dns-tunneling-dga-baseline.yaml) | `P1-1` | Single-Source | `AWSRoute53Resolver` | `15m` / `1h` | `AWS_TrustedDomainsAndScanners` | Minimum-sample subdomain fan-out + long/encoded label tunneling heuristic and high-`NXDOMAIN` DGA detection |
| [`P1-01b-route53-dns-ti-vpc-guardduty-correlated.yaml`](analytics/P1-01b-route53-dns-ti-vpc-guardduty-correlated.yaml) | `P1-1` | Correlated | `AWSRoute53Resolver`, `ThreatIntelIndicators`, `AWSVPCFlow` | `15m` / `14d` | — | Matches DNS queries to active TI domains and checks whether resolved Answer IPs connected in `AWSVPCFlow` |
| [`P1-02-waf-campaign-and-block-to-allow-bypass.yaml`](analytics/P1-02-waf-campaign-and-block-to-allow-bypass.yaml) | `P1-2` | Single-Source | `AWSWAF` | `15m` / `1h` | `AWS_TrustedDomainsAndScanners` | Detects `ClientIp`/`Ja3Fingerprint` repeated exploit `BLOCK` -> `ALLOW` (HTTP 2xx/3xx) bypass candidates and distributed multi-IP sprays |
| [`P1-03a-vpcflow-scan-and-unusual-egress-baseline.yaml`](analytics/P1-03a-vpcflow-scan-and-unusual-egress-baseline.yaml) | `P1-3` | Single-Source | `AWSVPCFlow` | `15m` / `1h` | `AWS_NetworkInfraAllowlist` | Internal horizontal/vertical `REJECT` scan bursts and >=100 MB rare-port non-AWS internet egress |
| [`P1-03b-vpcflow-ti-and-beacon-correlated.yaml`](analytics/P1-03b-vpcflow-ti-and-beacon-correlated.yaml) | `P1-3` | Correlated | `AWSVPCFlow`, `ThreatIntelIndicators` | `30m` / `14d` | `AWS_NetworkInfraAllowlist` | Outbound connections to active TI IPs and low-jitter periodic egress beaconing (`ActiveBins >= 16`, `CV <= 0.20`) |
| [`P1-04a-eks-audit-privesc-baseline.yaml`](analytics/P1-04a-eks-audit-privesc-baseline.yaml) | `P1-4` | Single-Source | `AWSCloudWatch` *(EKS JSON)* | `15m` / `1h` | `AWS_ApprovedAutomationPrincipals` | `pods/exec`, `attach`, `portforward`, privileged/`hostPath` pods, `cluster-admin` bindings, bulk secret reads, anonymous/webhook tampering |
| [`P1-04b-eks-audit-guardduty-cloudtrail-correlated.yaml`](analytics/P1-04b-eks-audit-guardduty-cloudtrail-correlated.yaml) | `P1-4` | Correlated | `AWSCloudWatch`, `AWSGuardDuty`, `AWSCloudTrail` | `15m` / `2h` | — | Joins high-risk Kubernetes audit actions with GuardDuty EKS runtime findings or CloudTrail EKS access-entry edits |
| [`P1-05-cloudfront-origin-and-credential-abuse.yaml`](analytics/P1-05-cloudfront-origin-and-credential-abuse.yaml) | `P1-5` | Single-Source | `AWSCloudFront_AccessLog_CL` | `15m` / `1h` | `AWS_TrustedDomainsAndScanners` | Resilient `column_ifexists()` detection for signed-URL/cookie multi-IP replay, high-error URI enumeration, and offensive UAs |
| [`P2-01a-network-firewall-alert-baseline.yaml`](analytics/P2-01a-network-firewall-alert-baseline.yaml) | `P2-1` | Single-Source | `AWSNetworkFirewallAlert` | `15m` / `1h` | `AWS_TrustedDomainsAndScanners`, `AWS_CriticalAssets` | Prioritizes Severity 1–2 Suricata signatures and `pass`/`allowed` threat verdicts mapped via `FirewallName` |
| [`P2-01b-network-firewall-vpc-guardduty-iam-correlated.yaml`](analytics/P2-01b-network-firewall-vpc-guardduty-iam-correlated.yaml) | `P2-1` | Correlated | `AWSNetworkFirewallAlert`, `AWSVPCFlow`, `AWSGuardDuty`, `AWSCloudTrail` | `15m` / `2h` | `AWS_CriticalAssets` | Resolves internal firewall alert IPs via `AWSVPCFlow` to exact `AccountId`/`VpcId`/`InstanceId` and correlates GuardDuty + IAM/EC2 edits |

### 4.2 Cross-Cloud AWS <-> Entra ID & Microsoft Defender XDR Rules (`A01` – `A06`)

| ID | Correlation | Required Connectors / Tables | Watchlist Bridge | Important Limit |
|---|---|---|---|---|
| [`A01`](analytics/A01-risky-identity-log-to-secrets.yaml) | High-risk Entra sign-in -> CloudWatch secret search -> AWS secret retrieval | `AWSCloudTrail`, `SigninLogs`, `AADNonInteractiveUserSignInLogs` | `AWS_EntraIdentityMap` | Narrow, high-confidence sequence; does not match log searches without secret reads (see `H05`) |
| [`A02`](analytics/A02-screenconnect-to-aws-secrets.yaml) | ScreenConnect ancestry -> AWS CLI -> same-process AWS connection -> secret API | `AWSCloudTrail`, `DeviceProcessEvents`, `DeviceNetworkEvents` | `AWS_EntraIdentityMap` | Requires a human `AccountObjectId` on the CLI process; `SYSTEM`-only sessions are outside scope |
| [`A03`](analytics/A03-python-startup-to-aws-secrets.yaml) | Python `cook.pth`/`cook.py` write -> EC2 metadata contact -> EC2-issued-key secret read | `AWSCloudTrail`, `DeviceFileEvents`, `DeviceNetworkEvents` | `AWS_AssetIdentityMap` | Requires recent artifact write (`4h`); metadata TCP connection alone does not prove credential theft |
| [`A04`](analytics/A04-webworker-metadata-to-aws-secrets.yaml) | PHP descendant -> same-process EC2 metadata contact -> EC2-issued-key secret read | `AWSCloudTrail`, `DeviceProcessEvents`, `DeviceNetworkEvents` | `AWS_AssetIdentityMap` | Generic web-workload hypothesis, not a CVE signature; in-process SSRF without child process is outside scope |
| [`A05`](analytics/A05-workload-new-source-aws-secrets.yaml) | New Entra service-principal sign-in IP (vs. 7d baseline) -> mapped AWS workload reads secrets | `AWSCloudTrail`, `AADServicePrincipalSignInLogs` | `AWS_EntraIdentityMap` | Requires prior 7d baseline sign-ins; shared NAT/egress changes remain possible |
| [`A06`](analytics/A06-aws-secrets-to-entra-app-credentials.yaml) | AWS secret retrieval -> verified same actor modifies Entra app/service-principal credentials | `AWSCloudTrail`, `AuditLogs` | `AWS_EntraIdentityMap` | Temporal + verified actor correlation; inspect `modifiedProperties` to confirm key/secret addition |

---

## 5. Discovery, Reusable Functions, Summary Rules & Hunting Catalogs

### 5.1 Step-1 Schema & Connector Discovery Queries ([`discovery/`](discovery/))
Run these **read-only** queries before enabling corresponding rules or summary jobs:
- [`D01-workspace-aws-table-inventory.kql`](discovery/D01-workspace-aws-table-inventory.kql) — Discovers populated AWS tables, p50/p95 ingestion lag, account/region breadth, and 7-day billable GB.
- [`D02-awscloudtrail-schema-and-dataevents-check.kql`](discovery/D02-awscloudtrail-schema-and-dataevents-check.kql) — Validates `AWSCloudTrail` schema, JSON keys, and S3/Bedrock data-event (`ManagementEvent == false`) presence.
- [`D03-awsguardduty-schema-check.kql`](discovery/D03-awsguardduty-schema-check.kql) — Checks GuardDuty duplicate ratio, severity scale, and `archived` flags.
- [`D04-awsvpcflow-schema-check.kql`](discovery/D04-awsvpcflow-schema-check.kql) — Verifies VPC Flow v2 vs. v3–v5 field population (`VpcId`, `FlowDirection`, `PktDstAddr`, `PktDstAwsService`, `TcpFlags`).
- [`D05-awsroute53resolver-schema-check.kql`](discovery/D05-awsroute53resolver-schema-check.kql) — Validates `SrcIds.instance`, `Answers`, and DNS Firewall fields.
- [`D06-awswaf-schema-check.kql`](discovery/D06-awswaf-schema-check.kql) — Inspects `Headers` casing, `Ja3Fingerprint`, and `NonTerminatingMatchingRules`.
- [`D07-eks-audit-discovery.kql`](discovery/D07-eks-audit-discovery.kql) — Confirms EKS `audit.k8s.io/v1` JSON structure inside `AWSCloudWatch` (or custom `*_CL`).
- [`D08-cloudfront-and-netfw-discovery.kql`](discovery/D08-cloudfront-and-netfw-discovery.kql) — Validates `AWSNetworkFirewallAlert` verdicts and custom `AWSCloudFront_AccessLog_CL` columns.
- [`D09-aws-ueba-behaviors-and-anomalies-check.kql`](discovery/D09-aws-ueba-behaviors-and-anomalies-check.kql) — Audits Classic UEBA (`BehaviorAnalytics`), `New! Behaviors layer` (`SentinelBehaviorInfo` / `SentinelBehaviorEntities`), and AWS ML `Anomalies` readiness.

### 5.2 Reusable Workspace Functions ([`functions/`](functions/)) & 5-Minute Summary Rules ([`summary-rules/`](summary-rules/))
- **Functions:** [`fn_AWS_ActorNormalized.kql`](functions/fn_AWS_ActorNormalized.kql), [`fn_AWS_SensitiveTargetEval.kql`](functions/fn_AWS_SensitiveTargetEval.kql), [`fn_AWS_GuardDutyNormalized.kql`](functions/fn_AWS_GuardDutyNormalized.kql), [`fn_AWS_EKSAuditNormalized.kql`](functions/fn_AWS_EKSAuditNormalized.kql), [`fn_AWS_CloudFrontNormalized.kql`](functions/fn_AWS_CloudFrontNormalized.kql), [`fn_AWS_SourceAvailabilityContract.kql`](functions/fn_AWS_SourceAvailabilityContract.kql).
- **Summary Rules (5m bins -> custom `Analytics` tables):**
  - [`S01-s3-data-access-5m-summary.kql`](summary-rules/S01-s3-data-access-5m-summary.kql) -> `AWS_S3DataAccess_5m_CL`
  - [`S02-route53-dns-5m-summary.kql`](summary-rules/S02-route53-dns-5m-summary.kql) -> `AWS_Route53_5m_CL`
  - [`S03-waf-traffic-5m-summary.kql`](summary-rules/S03-waf-traffic-5m-summary.kql) -> `AWS_WAF_5m_CL`
  - [`S04-vpcflow-5m-summary.kql`](summary-rules/S04-vpcflow-5m-summary.kql) -> `AWS_VPCFlow_5m_CL`

### 5.3 Hunting Queries ([`hunting/`](hunting/))
- **Cross-Cloud Incident Pivots (`H01`–`H08`):** [`H01`](hunting/H01-aws-to-entra-actor-timeline.kql) (AWS key -> Entra user/workload/audit timeline), [`H02`](hunting/H02-service-principal-lifecycle.kql) (service-principal/app credential & role lifecycle), [`H03`](hunting/H03-aws-to-xdr-alert-evidence.kql) (AWS -> Defender XDR `AlertEvidence` + portal links), [`H04`](hunting/H04-ip-only-crosscloud-candidates.kql) (explicitly low-confidence IP-only Entra candidates), [`H05`](hunting/H05-log-secret-ai-service-chain.kql) (CloudWatch secret/keyword searches + optional Secrets Manager / Bedrock follow-up), [`H06`](hunting/H06-sts-issued-key-lineage.kql) (2-hop STS issued-key lineage), [`H07`](hunting/H07-aws-secrets-to-endpoint-egress.kql) (EC2-origin secrets -> MDE outbound network candidates), [`H08`](hunting/H08-xdr-identity-to-authenticated-s3-reads.kql) (XDR impacted user -> >=50 distinct S3 objects in 15m).
- **AWS SecOps & UEBA Domain Hunts (`H09`–`H15`):** [`H09`](hunting/H09-cloudtrail-rare-mutating-api-and-error-spikes.kql) (14d rare mutating APIs & `AccessDenied` bursts), [`H10`](hunting/H10-guardduty-repeat-actor-and-aging-audit.kql) (deduplicated GuardDuty repeat actors & unarchived aging), [`H11`](hunting/H11-route53-rare-domains-and-periodic-dns.kql) (7d rare parent domains & periodic DNS), [`H12`](hunting/H12-waf-rule-efficacy-and-countmode-bypass-hunt.kql) (WAF Count-mode drift & allowed 5xx outliers), [`H13`](hunting/H13-vpcflow-rare-port-and-asymmetric-egress-hunt.kql) (new external ports & high-byte egress), [`H14`](hunting/H14-eks-interactive-vs-controller-audit-hunt.kql) (EKS human/service-account vs. controller audit), [`H15`](hunting/H15-aws-ueba-behaviors-and-anomalies.kql) (AWS CloudTrail & GuardDuty UEBA, 49 Network-Layer / 184 Total `SentinelBehaviorInfo` patterns, and 8 ML `Anomalies`).

---

## 6. Required Sentinel Watchlists (`12` CSV Header Templates in [`templates/`](templates/))

Templates contain **column headers only** (never store secret keys, session tokens, or SAML assertions in watchlists):

| Watchlist Alias (`_GetWatchlist(...)`) | Template File | Primary Key / Binding | Consumed By |
|---|---|---|---|
| `AWS_EntraIdentityMap` | [`AWS_EntraIdentityMap.csv`](templates/AWS_EntraIdentityMap.csv) | `AwsAccessKeyId` + `AwsPrincipalArn` + `AWSAccountId` -> `EntraTenantId` + `EntraObjectId` (`User` or `ServicePrincipal` + `AppClientId`) | `A01`, `A02`, `A05`, `A06`, `P0-06b`, `H01`, `H03`, `H08`, Workbooks |
| `AWS_AssetIdentityMap` | [`AWS_AssetIdentityMap.csv`](templates/AWS_AssetIdentityMap.csv) | `AWSAccountId` + `AwsPrincipalArn` + `AwsAccessKeyId` -> MDE `DeviceId` + `AwsInstanceId` + `XdrTenantId` | `A03`, `A04`, `H03`, `H07`, Workbooks |
| `AWS_AccountCoverage` | [`AWS_AccountCoverage.csv`](templates/AWS_AccountCoverage.csv) | `AWSAccountId` -> expected regions JSON & CloudTrail/S3/Bedrock logging flags | Workbook Data Health & Readiness |
| `AWS_BreakGlassWindows` | [`AWS_BreakGlassWindows.csv`](templates/AWS_BreakGlassWindows.csv) | `AWSAccountId` + `ChangeTicketId` + `AllowedSourceCidr` + `ValidFromUtc..ValidToUtc` | `P0-01` |
| `AWS_ApprovedAutomationPrincipals` | [`AWS_ApprovedAutomationPrincipals.csv`](templates/AWS_ApprovedAutomationPrincipals.csv) | `AWSAccountId` + `PrincipalArnPattern` + `ValidFromUtc..ValidToUtc` | `P0-02`, `P0-03`, `P0-04`, `P1-04a` |
| `AWS_SensitiveRolesAndPolicies` | [`AWS_SensitiveRolesAndPolicies.csv`](templates/AWS_SensitiveRolesAndPolicies.csv) | `AWSAccountId` + `ResourceArnPattern` + `AdminEquivalent` + `Criticality` | `P0-03`, `P0-04`, `fn_AWS_SensitiveTargetEval` |
| `AWS_ProtectedLoggingAssets` | [`AWS_ProtectedLoggingAssets.csv`](templates/AWS_ProtectedLoggingAssets.csv) | `AWSAccountId` + `AssetIdentifier` (S3 bucket / KMS key / trail) | `P0-05` |
| `AWS_CriticalAssets` | [`AWS_CriticalAssets.csv`](templates/AWS_CriticalAssets.csv) | `AWSAccountId` + `ResourceIdOrName` + `Environment` + `Workload` + `Organization` + `Criticality` | `P0-06a`, `P2-01a/b`,SecOps Workbook |
| `AWS_SensitiveBuckets` | [`AWS_SensitiveBuckets.csv`](templates/AWS_SensitiveBuckets.csv) | `AWSAccountId` + `BucketName` + `DataClassification` + `ExpectedReaderArnsJson` + `MaxObjectsPer15m` | `P0-07a`, SecOps Workbook Tab 9 |
| `AWS_SourceSlaConfig` | [`AWS_SourceSlaConfig.csv`](templates/AWS_SourceSlaConfig.csv) | `SourceTable` + `ConnectorNamePattern` + `ExpectedFreshnessMinutes` + `ZeroVolumeAlertMinutes` | `P0-08`, `fn_AWS_SourceAvailabilityContract`, SecOps Workbook |
| `AWS_TrustedDomainsAndScanners` | [`AWS_TrustedDomainsAndScanners.csv`](templates/AWS_TrustedDomainsAndScanners.csv) | `PatternType` (`ParentDomain` / `SourceIp` / `SuricataSid`) + `IndicatorValue` | `P1-01a`, `P1-02`, `P1-05`, `P2-01a` |
| `AWS_NetworkInfraAllowlist` | [`AWS_NetworkInfraAllowlist.csv`](templates/AWS_NetworkInfraAllowlist.csv) | `AWSAccountId` + `VpcId` + `InterfaceId` / `IpOrCidr` (NAT Gateways, ALBs, scanners) | `P1-03a`, `P1-03b` |

### Critical Identity & Asset Mapping Invariants
- **Keep AWS Account Columns Separate:** `UserIdentityAccountId` is the calling identity's account; `RecipientAccountId` is the event/resource-receiving account.
- **Keep Entra Identifiers Separate:** `AADTenantId` (Entra tenant) != `TenantId` (Log Analytics workspace ID); Service-Principal `ObjectId` != Application `ObjectId` != Client `AppId`; MDE `DeviceId` != Entra `AadDeviceId`.
- **No Shared SSO App Attribution:** Never map an AWS federation enterprise application's `ServicePrincipalId` to all human users who sign in through it. Duplicate approved watchlist rows for the same key/ARN/account are rejected (`MappingRows == 1`).

---

## 7. Workbooks Guide (Multi-Subscription LAW Picker, Geo, UEBA & Defender CSPM)

Both workbooks include a **Main-Page Capabilities & Requirements** reference (covering every tab, required/optional Sentinel data connectors, **AWS UEBA / Behaviors Layer / Anomalies setup**, **Defender for Cloud CSPM / Azure Resource Graph posture**, Log Analytics tables, Watchlists, and Azure RBAC roles), **Section Overviews** on every tab, and explicit **`What you see`** descriptions above every individual chart and table.

- **Multi-Subscription -> Multi-Workspace (`LAW`) Discovery & Cross-Workspace Correlation:** Both workbooks expose a tenant-wide **`☁️ Subscriptions`** multi-select picker (`value::all` via Azure Resource Graph) feeding a multi-select **`🗂️ Log Analytics Workspaces (LAW)`** picker (`{Subscriptions}`), enabling cross-workspace KQL execution across multiple Sentinel workspaces at once while automatically resolving a single unquoted **`PrimaryWorkspace`** ID so `ARMEndpoint/1.0` (`GETARRAY`) rule and table inventories succeed cleanly.
- **AWS-Only Rule Inventory Filtering:** Installed Analytic Rule inventory panels in **both** workbooks are **strictly filtered to AWS-related rules** (`Merge/1.0` + regex classification on `query` and `displayName` — excluding unrelated SAP, IoT, or M365 rules).

1. **[12-Tab AWS Security Operations, UEBA, Defender CSPM & Cross-Cloud Control Plane Workbook](workbook/AWS-Security-Operations.workbook.json)** *(Primary SecOps & Executive Dashboard — `39` Log Analytics KQL visuals + **`6` Azure Resource Graph DFC CSPM visuals** + KPI summary tiles + interactive `greenRed` world geolocation map + colored grid bar/icon formatters + AWS-only ARM rule filter; visual catalog in [`workbook/secops-visual-catalog.json`](workbook/secops-visual-catalog.json))*
   - **Tabs:** `🎯 1. Overview` · `🩺 2. Data Health` · `🔐 3. Identity & Control Plane` · `🛡️ 4. GuardDuty` · `🌐 5. Network & Geo` · `🔎 6. DNS` · `🧱 7. Web & Edge` · `📦 8. Containers` · `🪣 9. S3 & Data` · `⚙️ 10. Coverage & Operations` · `🧠 11. UEBA & Behaviors` · **`🛡️ 12. DFC Posture & Attack Paths`**.
   - **Built-in Controls:** Defaults to `ExecutionMode = Review` (zero data queries executed until switched to `Run`); multi-select `Subscriptions` & `Workspace` (`LAW`); `ViewMode` (`Analyst` vs. `Executive`); global filters (`TimeRange`, `Organization`, `AwsAccount`, `AwsRegion`, `Environment`, `Workload`, `Severity`, `SourceTable`, `DfcEnvironment`); `SummaryMode` (`PreferSummary` vs. `RawOnly`); colored `🟢 HEALTHY / 🟠 DELAYED / 🔴 CONNECTOR_ERROR / 🟡 NOT_CONNECTED` badges; interactive world geolocation map + top threat IPs; dedicated **AWS CloudTrail UEBA Network-Layer** + **GuardDuty UEBA** + **ML Anomalies** tab; **Defender for Cloud CSPM Posture, CVEs, Exposed Secrets & Attack Paths** tab; and 1-click `SelectedPrincipal` / `SelectedIp` drill-throughs into Entra ID and Microsoft Defender XDR.
2. **[11-Tab AWS Cross-Cloud Detection, Geolocation, UEBA, Defender CSPM & Investigation Workbook](workbook/AWS-CrossCloud-Investigation.workbook.json)** *(Cross-Cloud Readiness, Geolocation, UEBA, CSPM Posture & Incident Forensics — `33` Log Analytics KQL panels + **`6` Azure Resource Graph DFC CSPM panels** + KPI summary tiles + 2 interactive `greenRed` world geolocation maps + colored status badges & progress bars + AWS-only ARM rule filter; queries in [`workbook/queries/`](workbook/queries/))*
   - **Tabs:** `📡 1. Telemetry & Mapping` · `🛡️ 2. AWS Detection Inventory` · `🚨 3. Alerts & Incidents` · `🔑 4. AWS Cross-Cloud Scope` · **`🌍 5. Geolocation & Source IPs`** · `🪪 6. Entra ID Pivots` · `💻 7. Defender XDR & Endpoints` · `🎯 8. Threat-Chain Hunts` · `🧪 9. Rule Evidence Preview` · `🧠 10. AWS UEBA & Behaviors` · **`🛡️ 11. DFC Posture & Attack Paths`**.
   - **Built-in Controls:** Supports multi-subscription `Subscriptions` -> multi-workspace `Workspace` (`LAW`) selection, out-of-the-box Browse Mode (`AwsAccount = *`, `DfcEnvironment = *`, and blank seed filters), and targeted incident pivoting by `AwsAccount`, `AccessKeyId`, `XdrTenantId`, `ServicePrincipalObjectId`, and `ApplicationObjectId`.

---

## 8. Simplified ARM Template Deployment ([`deployment/`](deployment/))

Nothing has been deployed automatically. When ready to deploy into an approved Microsoft Sentinel workspace, use the streamlined ARM artifacts in [`deployment/`](deployment/):

- **[`deployment/azuredeploy.json`](deployment/azuredeploy.json):** Master idempotent ARM template (`79` conditionally deployed resources controlled by **`18` clean section-level parameters** — simple `true`/`false` implement-or-skip toggles without item-selection JSON arrays or 26 individual per-rule dropdowns).
- **[`deployment/createUiDefinition.json`](deployment/createUiDefinition.json):** Clean 3-step Azure Portal wizard (`Workspace & Tenant` -> `Pack Components` -> `Workbooks`).
- **[`deployment/azuredeploy.parameters.json`](deployment/azuredeploy.parameters.json):** Ready-to-edit CLI / PowerShell parameter file with safe review defaults.

### 8.1 Clean Section-Level Deployment Parameters

| Component Group | Toggle Parameter(s) | Default Behavior | ARM Resource Type (`apiVersion`) |
|---|---|---|---|
| **Sentinel Watchlists (`12`)** | `deployWatchlists` (`bool`) | `true` (all `12` deployed with safe `Verified=false` / `Enabled=false` header-preserving seed rows; `false` skips all) | `Microsoft.OperationalInsights/workspaces/providers/Watchlists` (`2024-09-01`) |
| **Custom `_CL` Tables (`5`)** | `deployCustomTables` (`bool`) | `true` (creates `AWS_S3DataAccess_5m_CL`, `AWS_Route53_5m_CL`, `AWS_WAF_5m_CL`, `AWS_VPCFlow_5m_CL`, `AWSCloudFront_AccessLog_CL`; `false` skips all) | `Microsoft.OperationalInsights/workspaces/tables` (`2022-10-01`) |
| **KQL Functions (`6`)** | `deployFunctions` (`bool`) | `true` (all `6` deployed as callable `fn_AWS_*` workspace functions; `false` skips all) | `Microsoft.OperationalInsights/workspaces/savedSearches` (`2022-10-01`) |
| **Summary Rules (`4`)** | `deploySummaryRules` (`bool`) + `summaryBinSizeMinutes` (`20`, `30`, `60`) | `false` (enable after verifying source AWS tables exist) | `Microsoft.OperationalInsights/workspaces/summaryLogs` (`2025-07-01`) |
| **Hunting Queries (`15`)** | `deployHuntingQueries` (`bool`) | `true` (all `15` — `H01`..`H15` including AWS UEBA/Behaviors/Anomalies hunt — installed into **Sentinel -> Hunting -> Queries**; `false` skips all) | `Microsoft.OperationalInsights/workspaces/savedSearches` (`2022-10-01`) |
| **Discovery Queries (`9`)** | `deployDiscoveryQueries` (`bool`) | `true` (all `9` — `D01`..`D09` including UEBA/Behaviors check — installed under Saved Searches category `AWS Schema Discovery`; `false` skips all) | `Microsoft.OperationalInsights/workspaces/savedSearches` (`2022-10-01`) |
| **Analytic Rules (`26`)** | `deployAnalyticRules` (`bool`) + `enableAnalyticRules` (`bool`) | `deployAnalyticRules = true`, `enableAnalyticRules = false` (deploys all `26` rules safely **Disabled**; set `enableAnalyticRules = true` to deploy **Enabled**, or `deployAnalyticRules = false` to skip) | `Microsoft.OperationalInsights/workspaces/providers/alertRules` (`2023-02-01`) |
| **Workbooks (`2`)** | `deployWorkbooks` + `deploySecOpsWorkbook` + `deployCrossCloudWorkbook` + display-name strings | `true` (pre-bound to target Sentinel workspace; open in safe `Review` mode by default) | `Microsoft.Insights/workbooks` (`2023-06-01`) |

> **Built-In Missing-Table & Empty-Watchlist ARM Resilience:** Every deployed Analytic Rule, Hunting Query, and KQL Function in `azuredeploy.json` wraps referenced tables and `_GetWatchlist(...)` calls with typed 0-row `datatable` `union isfuzzy=true` shims and `column_ifexists(...)` projections. This allows all 26 Analytic Rules to pass Sentinel's deployment-time KQL validation in a single pass even before every optional AWS, Entra ID, or Defender XDR connector is onboarded.

### 8.2 Deployment Options (Run Only After Review & Approval)

**Option A — Azure Portal Custom Template + Interactive Wizard (`createUiDefinition.json`):**
1. Open Azure Portal -> **Deploy a custom template** -> **Build your own template in the editor** -> **Load file** -> select [`deployment/azuredeploy.json`](deployment/azuredeploy.json) -> **Save** (or preview the 3-step wizard UI in the **Create UI Definition Sandbox** by loading [`deployment/createUiDefinition.json`](deployment/createUiDefinition.json)).
2. Select your Resource Group and Sentinel `workspaceName`, set simple `true`/`false` toggles for Watchlists, Custom Tables, Functions, Summary Rules, Hunting Queries, Discovery Queries, Workbooks, and Analytic Rules (`deployAnalyticRules` + `enableAnalyticRules`), and review before submitting.

**Option B — Azure CLI (`what-if` Preview First, Then Deploy):**
```powershell
# 1. Edit deployment/azuredeploy.parameters.json (set workspaceName and boolean toggles)
# 2. Preview changes safely with ARM what-if (no changes applied):
az deployment group what-if `
  --resource-group <YOUR_SENTINEL_RG> `
  --template-file .\deployment\azuredeploy.json `
  --parameters `@.\deployment\azuredeploy.parameters.json

# 3. Execute deployment when approved:
az deployment group create `
  --resource-group <YOUR_SENTINEL_RG> `
  --template-file .\deployment\azuredeploy.json `
  --parameters `@.\deployment\azuredeploy.parameters.json
```

**Option C — Azure PowerShell (`-WhatIf` Preview First):**
```powershell
New-AzResourceGroupDeployment `
  -ResourceGroupName "<YOUR_SENTINEL_RG>" `
  -TemplateFile ".\deployment\azuredeploy.json" `
  -TemplateParameterFile ".\deployment\azuredeploy.parameters.json" `
  -WhatIf
```

---

## 9. Recommended Rollout Sequence & Offline Verification

1. **Step 1 — Deploy Pack in Safe Disabled/Review State:** Deploy [`deployment/azuredeploy.json`](deployment/azuredeploy.json) with default settings (`deployAnalyticRules = true`, `enableAnalyticRules = false`, `deploySummaryRules = false`), then run [`discovery/D01`–`D09`](discovery/) in Log Analytics during an approved onboarding window.
2. **Step 2 — Populate Watchlists:** Replace/augment the `Verified=false` placeholder rows in the 12 Sentinel Watchlists ([`templates/`](templates/)) with verified account, asset, identity-bridge, and SLA records.
3. **Step 3 — Summary Rules:** Enable [`summary-rules/S01`–`S04`](summary-rules/) (`deploySummaryRules: true`) for connected high-volume S3, Route 53, WAF, and VPC Flow tables.
4. **Step 4 — Enable Validated Analytic Rules:** Validate detections using **Cross-Cloud Workbook Tab 9 (`Rule Evidence Preview`)** and synthetic `datatable` replays ([`validation/review-test-cases.csv`](validation/review-test-cases.csv)), enable validated rules in Sentinel (or redeploy with `enableAnalyticRules: true`), and monitor fidelity/MTTR in **SecOps Workbook Tab 10 (`Coverage & Operations`)** alongside **Tab 11 (`UEBA & Behaviors`)** and **Tab 12 (`DFC Posture & Attack Paths`)**.

### Reproducing Offline Static Validation Locally (Zero Live Queries or Deployments)

```powershell
npm install --prefix .\validation --ignore-scripts --no-audit --no-fund
node .\workbook\build.cjs
node .\workbook\build-secops-workbook.cjs
node .\deployment\build-arm-template.cjs
node .\validation\check.cjs
node .\validation\check-workbook.cjs
node .\validation\check-secops-workbook.cjs
node .\validation\check-arm-template.cjs
```

Validation reports are stored in [`evidence/offline-validation.json`](evidence/offline-validation.json), [`evidence/secops-workbook-offline-validation.json`](evidence/secops-workbook-offline-validation.json), and [`evidence/arm-offline-validation.json`](evidence/arm-offline-validation.json). The workbook JSON schema is from [Microsoft Application Insights Workbooks](https://github.com/microsoft/Application-Insights-Workbooks) ([MIT License](validation/workbook-schema-LICENSE.txt)).

