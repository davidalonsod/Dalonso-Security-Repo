const fs = require('node:fs');
const path = require('node:path');
const YAML = require('../validation/node_modules/yaml');
const {
  defaultGridFormatters,
  defaultTileSettings,
  buildWorldMapSettings,
  buildSubscriptionAndLawParameters,
  gcpOnlyAlertRulesArmItems,
  gcpUebaSectionOverviewMarkdown,
  buildGcpUebaReadinessKql,
  buildGcpUebaNetworkLayerKql,
  buildGcpUebaClassicPriorityKql,
  buildGcpUebaAnomaliesKql,
  buildGcpUebaAllBehaviorsExplorerKql,
  dfcPostureSectionOverviewMarkdown,
  buildDfcPostureArgPanels,
  buildGcpGeoAttackOriginsMapKql,
  buildGcpGeoTopThreatIpsTableKql
} = require('./ueba-and-arm-helpers.cjs');

const root = path.resolve(__dirname, '..');
const analyticsDir = path.join(root, 'analytics');
const secopsQueriesDir = path.join(__dirname, 'secops-queries');
fs.mkdirSync(secopsQueriesDir, { recursive: true });

const allRules = fs.readdirSync(analyticsDir).filter(f => f.endsWith('.yaml')).sort()
  .map(file => ({ file, ...YAML.parse(fs.readFileSync(path.join(analyticsDir, file), 'utf8')) }));

let seq = 0;
const runGate = { parameterName: 'ExecutionMode', comparison: 'isEqualTo', value: 'Run' };

const commonHeader = [
  'let Start = {TimeRange:start};',
  'let End = {TimeRange:end};',
  'let ProjectFilter = trim(" ", base64_decode_tostring("{GcpProject:base64}"));',
  'let RegionFilter = trim(" ", base64_decode_tostring("{GcpLocation:base64}"));',
  'let SeverityFilter = trim(" ", base64_decode_tostring("{Severity:base64}"));',
  'let SourceFilter = trim(" ", base64_decode_tostring("{SourceTable:base64}"));',
  'let SelectedPrincipalFilter = trim(" ", base64_decode_tostring("{SelectedPrincipal:base64}"));',
  'let SelectedIpFilter = trim(" ", base64_decode_tostring("{SelectedIp:base64}"));'
].join('\n');

const identityMapSetup = `let IdentityMap = union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('GCP_EntraIdentityMap'))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| project GcpPrincipalEmail=tolower(tostring(column_ifexists("GcpPrincipalEmail", ""))),
    EntraObjectId=tostring(column_ifexists("EntraObjectId", "")),
    EntraUPN=tostring(column_ifexists("EntraUPN", "")),
    AzureSubscriptionId=tostring(column_ifexists("AzureSubscriptionId", ""));`;

const secopsQueries = [];
let guideSeq = 0;

const md = (name, markdown, vis = null) => ({
  type: 1,
  content: { json: markdown },
  ...(vis || {}),
  name
});

const kqlPanel = ({
  tab,
  name,
  title,
  whatYouSee,
  viz = 'table',
  size = 0,
  tileSettings = null,
  mapSettings = null,
  question,
  drillThrough,
  emptyStateContract,
  mode = 'All',
  exportField = null,
  kql
}) => {
  const fullKql = `${commonHeader}\n${kql.trim()}\n| take 5000`;
  const fileName = `${String(secopsQueries.length + 1).padStart(2, '0')}-${tab}-${name}.kql`;
  fs.writeFileSync(path.join(secopsQueriesDir, fileName), `${fullKql}\n`);
  secopsQueries.push({ fileName, tab, name, title });

  const visProps = mode !== 'All'
    ? {
        conditionalVisibilities: [
          runGate,
          { parameterName: 'ViewMode', comparison: 'isEqualTo', value: mode }
        ]
      }
    : { conditionalVisibility: runGate };

  const item = {
    type: 3,
    content: {
      version: 'KqlItem/1.0',
      title,
      query: fullKql,
      queryType: 0,
      resourceType: 'microsoft.operationalinsights/workspaces',
      crossComponentResources: ['{Workspace}'],
      visualization: viz,
      size,
      noDataMessage: emptyStateContract,
      gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
      ...(tileSettings ? { tileSettings } : {}),
      ...(mapSettings ? { mapSettings } : {}),
      showExportToExcel: true
    },
    ...visProps,
    name: `${tab}-${name}`
  };

  if (exportField) {
    item.content.exportFieldName = exportField.column;
    item.content.exportParameterName = exportField.parameter;
    item.content.exportDefaultValue = '*';
  }
  const guideMd = `#### ${title}\n> **What you see:** ${whatYouSee}\n> **Security question:** ${question} · **Pivot / Action:** ${drillThrough}`;
  return [md(`guide-${++guideSeq}-${tab}-${name}`, guideMd, visProps), item];
};

const armTablesPanel = ({ tab, name, title, whatYouSee }) => ([
  md(`guide-${++guideSeq}-${tab}-${name}`, `#### ${title}\n> **What you see:** ${whatYouSee}`, { conditionalVisibility: runGate }),
  {
    type: 3,
    content: {
      version: 'KqlItem/1.0',
      title,
      queryType: 12,
      query: JSON.stringify({
        version: 'ARMEndpoint/1.0',
        method: 'GETARRAY',
        path: '{PrimaryWorkspace}/tables',
        headers: [],
        urlParams: [{ key: 'api-version', value: '2022-10-01' }],
        batchDisabled: false,
        transformers: [{
          type: 'jsonpath',
          settings: {
            tablePath: '$[*]',
            columns: [
              { columnid: 'TableName', path: '$.name' },
              { columnid: 'Plan', path: '$.properties.plan' },
              { columnid: 'AnalyticsRetentionDays', path: '$.properties.retentionInDays' },
              { columnid: 'TotalRetentionDays', path: '$.properties.totalRetentionInDays' }
            ]
          }
        }]
      }),
      size: 0,
      visualization: 'table',
      noDataMessage: 'No Log Analytics tables returned or caller lacks Reader permission.',
      gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
      showExportToExcel: true
    },
    conditionalVisibility: runGate,
    name: `${tab}-${name}`
  }
]);

const param = (name, label, value, extra = {}) => ({
  id: `d4e8c130-8cfc-4c28-99ac-${String(++seq).padStart(12, '0')}`,
  version: 'KqlParameterItem/1.0',
  name,
  label,
  type: 1,
  value,
  ...extra
});

const dropdown = (name, label, value, choices, isGlobal = false, description = '') => param(name, label, value, {
  type: 2,
  isRequired: true,
  isGlobal,
  ...(description ? { description } : {}),
  jsonData: JSON.stringify(choices.map(([v, l]) => ({ value: v, label: l, selected: v === value }))),
  typeSettings: { additionalResourceOptions: [], showDefault: false }
});

const tabDefs = [
  ['Overview', '🎯 1. Overview'],
  ['DataHealth', '🩺 2. Data Health'],
  ['IdentityControlPlane', '🔐 3. Identity & IAM'],
  ['SCC', '🛡️ 4. Security Command Center'],
  ['Network', '🌐 5. Network, IDS & Geo'],
  ['DNS', '🔎 6. Cloud DNS'],
  ['WebEdge', '🧱 7. Cloud Armor & CDN'],
  ['ContainersServerless', '📦 8. GKE, Cloud Run & AI'],
  ['DataSql', '🗄️ 9. GCS, BigQuery & SQL'],
  ['CoverageOperations', '⚙️ 10. Coverage & Multicloud'],
  ['UebaBehaviors', '🧠 11. UEBA & Behaviors (103)'],
  ['DfcPosture', '🛡️ 12. DFC Posture & Attack Paths']
];

const tabGroup = (tabKey, title, overviewMd, items) => ({
  type: 12,
  content: {
    version: 'NotebookGroup/1.0',
    groupType: 'editable',
    title,
    items: [md(`overview-${tabKey}`, overviewMd), ...items]
  },
  conditionalVisibility: { parameterName: 'selectedTab', comparison: 'isEqualTo', value: tabKey },
  name: `group-${tabKey}`
});

const packRuleNamesLiteral = JSON.stringify(allRules.map(r => r.name));

const secopsMainHeader = [
  '# 🛡️ Google Cloud Platform (GCP) Security Operations, UEBA, Defender CSPM & Multicloud Workbook',
  '',
  '**Purpose:** Unified 12-domain Google Cloud Platform SOC, **UEBA / `New! Behaviors layer` (103 GCP Behaviors) / ML Anomalies**, **Microsoft Defender for Cloud (CSPM) Posture & Attack Paths (Azure Resource Graph)**, Geolocation, and Cross-Cloud (**GCP <-> Microsoft Entra ID <-> AzureActivity <-> Microsoft Defender XDR**) command plane.',
  '',
  '> 💡 **Quick Start:** **Execution mode** defaults to **Review** (zero live queries executed on open). Filter by **☁️ Subscriptions** to discover all **🗂️ Log Analytics Workspaces (LAW)** across your subscriptions (supports single or multi-workspace selection), and switch **Execution mode** to **Run**.',
  '',
  '---',
  '',
  '### 📋 Workbook Capabilities (12 Operational Domains)',
  '',
  '| Tab | Domain | What You See & Investigate |',
  '|---|---|---|',
  '| **🎯 1. Overview** | Executive KPIs & Availability Contract | KPI posture tiles, explicit 11-table GCP availability contract (`HEALTHY` / `DELAYED` / `NOT_CONNECTED`), incident + SCC trend, and top risky GCP principals/projects. |',
  '| **🩺 2. Data Health** | Connector SLA, Freshness & Volume | Per-project freshness, P95 ingestion lag, billable MB/GB, `SentinelHealth` CCF/PubSub errors, and live ARM table-plan (`Analytics` vs `Basic`/`Auxiliary`) audit. |',
  '| **🔐 3. Identity & IAM** | Org/Folder Grants, SA Impersonation & WIF | Super-admin/external `SetIamPolicy` grants, keyless Service Account `GenerateAccessToken` chains, Compute SSH/startup-script persistence, and Entra identity bridge. |',
  '| **🛡️ 4. Security Command Center** | Deduplicated Runtime Threat Triage | `GoogleCloudSCC` deduplicated by `FindingName`, `THREAT` vs `MISCONFIGURATION` breakdown, Attack Exposure score ranking, and `GCPAuditLogs` correlation. |',
  '| **🌐 5. Network, IDS & Geo** | Interactive World Map, VPC Flow & Cloud IDS | `greenRed` world bubble map of external threat origins, Threat IP risk table, `GCPVPCFlow` scan & rare-geo egress, and `GCPIDS` CVE intrusion alerts. |',
  '| **🔎 6. Cloud DNS** | Tunneling, DGA & Threat Intel | `GCPDNS` NXDOMAIN/query-type trends, high-entropy/long-label DNS tunneling suspects, and `ThreatIntelIndicators` domain matches joined to `GCPVPCFlow`. |',
  '| **🧱 7. Cloud Armor & CDN** | WAF Campaigns & Bypass Candidates | `GCPLoadBalancerLogs_CL` + `GCPCDN` Cloud Armor `DENY` vs `ACCEPT` trends, `PreviewSecurityPolicy` gaps, and deny-to-200-OK bypass candidates. |',
  '| **📦 8. GKE, Cloud Run & AI** | Containers, Serverless & Vertex AI / Langflow | `GKEAudit` `pods/exec`, privileged pods & `cluster-admin` bindings, `GCPCloudRun` public invoker / external image swaps, and Langflow / Vertex AI (`aiplatform.googleapis.com`) abuse. |',
  '| **🗄️ 9. GCS, BigQuery & SQL** | Data Exfiltration & pgAudit | GCS HMAC keys & sensitive bucket sweeps, BigQuery extract/export jobs & external dataset ACLs, and `GCPCloudSQL` `0.0.0.0/0` exposure + pgAudit privilege/COPY queries. |',
  '| **⚙️ 10. Coverage & Multicloud** | GCP-Only Rule Inventory & Entra/Azure/XDR Pivot | Live ARM rule inventory filtered **strictly to GCP rules**, incident MTTA/MTTR fidelity, firing audit across all **30 pack rules**, and one-click Entra + `AzureActivity` + Defender XDR pivot. |',
  '| **🧠 11. UEBA & Behaviors (103)** | `GCP Audit Logs` UEBA, `New! Behaviors layer` (103) & 6 ML Anomalies | Audits UEBA + `New! Behaviors layer` onboarding, inspects **GCP Network-Layer behaviors** (`SentinelBehaviorInfo` + `GCPAuditLogs` fallback), ranks `BehaviorAnalytics` priority, surfaces all **6 GCP ML `Anomalies`**, and explores all **103 official `GCP Audit Logs` Behaviors** with `SentinelBehaviorEntities` & `SupportingEvidence`. |',
  '| **🛡️ 12. DFC Posture & Attack Paths** | Microsoft Defender for Cloud / CSPM via Azure Resource Graph | Live `securityresources` ARG posture across selected **Subscriptions**: Cloud Secure Score, Multicloud Connectors, **Misconfigurations** (Risk Factors + Asset Attack Paths + Owner), **Vulnerabilities** (CVEs + CVSS + Exploitability), **Exposed Secrets** (SAS tokens, SSH keys, plaintext credentials), and **Exploitable Attack Paths** (`microsoft.security/attackpaths`). |',
  '',
  '---',
  '',
  '### 🧩 Requirements, Telemetry Cost & Ingestion Burst Warning',
  '',
  '> ⚠️ **Log Volume, Cost & Burst-Limit Notice:** Enabling the telemetry needed for deep workload-identity, token-exchange, and secret/data-access investigation can **materially increase log volume and cost**. Google Cloud documentation warns that **Data Access audit logs are disabled by default** for most services and can be high-volume, and unfiltered Data Access log ingestion can encounter **burst and throughput limits**. Enable Data Access logs selectively (`sts.googleapis.com`, `iam.googleapis.com`, `iamcredentials.googleapis.com`, `secretmanager.googleapis.com`, `cloudkms.googleapis.com`, `storage.googleapis.com`, `bigquery.googleapis.com`, `sqladmin.googleapis.com`) and apply Cloud Logging sink inclusion/exclusion filters before routing to Pub/Sub and Microsoft Sentinel.',
  '',
  '| Layer | Tables / Artifacts | Notes |',
  '|---|---|---|',
  '| **GCP Connectors (Pub/Sub & CCF)** | `GCPAuditLogs`, `GCPIAM`, `GoogleCloudSCC`, `GCPVPCFlow`, `GCPDNS`, `GCPLoadBalancerLogs_CL`, `GCPCDN`, `GKEAudit`, `GCPCloudRun`, `GCPCloudSQL`, `GCPIDS` | Missing tables **never break** panels: every panel is anchored with typed `union isfuzzy=true` empty schemas. |',
  '| **Microsoft Sentinel UEBA & Anomalies** | `BehaviorAnalytics` (`EventSource == "GCP Audit Logs"`), `Anomalies`, `SentinelBehaviorInfo`, `SentinelBehaviorEntities` | Enable **`GCP Audit Logs`** under *Sentinel -> UEBA* and enable the 6 built-in GCP UEBA Anomaly templates. |',
  '| **Multicloud & Defender XDR Tables** | `SigninLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`, `AzureActivity`, `AlertInfo`, `AlertEvidence`, `UrlClickEvents`, `DeviceProcessEvents`, `DeviceFileEvents` | Powers cross-cloud correlation across Entra ID, Azure ARM, and Defender for Endpoint/Office 365. |',
  '| **Watchlists (12 Optional CSVs)** | `GCP_EntraIdentityMap`, `GCP_AssetIdentityMap`, `GCP_ProjectCoverage`, `GCP_SourceSlaConfig`, `GCP_CriticalAssets`, `GCP_SensitiveAssets`, etc. | Empty or undeployed watchlists are safely handled via `column_ifexists(...)`. |'
].join('\n');

// Tab 1: Overview
const tab1Items = [
  ...kqlPanel({
    tab: 'Overview',
    name: 'critical-posture-tiles',
    title: '1.1 Executive GCP & Cross-Cloud Security Posture KPIs',
    whatYouSee: 'Six color-coded KPI tiles summarizing active High/Critical SCC threats, open GCP incidents, denied GCP API calls, Secret Manager payload reads, external source countries, and GCP UEBA/Anomaly signals.',
    viz: 'tiles',
    size: 4,
    tileSettings: defaultTileSettings,
    question: 'Are there active critical threats, unauthorized API probes, or anomalous behavioral signals right now?',
    drillThrough: 'Switch to the corresponding domain tab (SCC, Identity, Network/Geo, or UEBA) when any tile is non-zero.',
    emptyStateContract: 'Zero events in selected TimeRange.',
    kql: `
let SccHigh = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime, Findings:dynamic)[]),
  (GoogleCloudSCC | where TimeGenerated between (Start .. End) | project TimeGenerated, Findings=todynamic(Findings))
| extend FName = tostring(Findings.name), State = tostring(Findings.state), Sev = toupper(tostring(Findings.severity))
| where isnotempty(FName) | summarize arg_max(TimeGenerated, *) by FName
| where State == "ACTIVE" and Sev in ("CRITICAL", "HIGH") | count);
let OpenInc = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime, IncidentName:string, Status:string, Title:string)[]),
  (SecurityIncident | where TimeGenerated between (Start .. End) | project TimeGenerated, IncidentName, Status, Title)
| summarize arg_max(TimeGenerated, *) by IncidentName
| where Status != "Closed" and Title has_any ("GCP", "Google Cloud", "GKE", "BigQuery", "Cloud Armor", "Cloud Run") | count);
let Audit = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, RequestMetadata:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, RequestMetadata=todynamic(RequestMetadata), Status=todynamic(Status))
| where ProjectFilter in ("", "*") or ProjectId == ProjectFilter;
let DeniedCalls = toscalar(Audit | where tostring(Status.code) !in ("", "0", "OK", "200") | count);
let SecretReads = toscalar(Audit | where ServiceName == "secretmanager.googleapis.com" and MethodName has "AccessSecretVersion" | count);
let ExtCountries = toscalar(Audit | extend Ip = tostring(RequestMetadata.callerIp)
| where isnotempty(Ip) and isnotnull(parse_ipv4(Ip)) and not(ipv4_is_private(Ip))
| extend C = tostring(geo_info_from_ip_address(Ip).country) | where isnotempty(C) | summarize dcount(C));
let UebaHits = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime)[]),
  (BehaviorAnalytics | where TimeGenerated between (Start .. End) and (EventSource =~ "GCP Audit Logs" or NativeTableName =~ "GCPAuditLogs") and InvestigationPriority > 0 | project TimeGenerated),
  (Anomalies | where TimeGenerated between (Start .. End) and AnomalyTemplateName has "GCP" | project TimeGenerated)
| count);
print
  M1 = "🔴 Active High/Crit SCC", V1 = SccHigh,
  M2 = "🚨 Open GCP Incidents", V2 = OpenInc,
  M3 = "❌ Denied GCP API Calls", V3 = DeniedCalls,
  M4 = "🔑 Secret Manager Reads", V4 = SecretReads,
  M5 = "🌍 External Geo Countries", V5 = ExtCountries,
  M6 = "🧠 GCP UEBA & Anomalies", V6 = UebaHits
| project Metric = pack_array(M1, M2, M3, M4, M5, M6), Value = pack_array(V1, V2, V3, V4, V5, V6)
| mv-expand Metric to typeof(string), Value to typeof(long)`
  }),
  ...kqlPanel({
    tab: 'Overview',
    name: 'source-availability-strip',
    title: '1.2 GCP & Multicloud Source Availability Contract',
    whatYouSee: 'Explicit per-connector health status (🟢 HEALTHY, 🟠 DELAYED, 🔴 NOT_CONNECTED_OR_NO_DATA), event counts, distinct GCP projects, freshness in minutes, and billed MB.',
    question: 'Which GCP connectors are actively streaming into Microsoft Sentinel vs blind or delayed?',
    drillThrough: 'Filter SourceTable parameter or jump to Tab 2 (Data Health) to inspect SentinelHealth errors.',
    emptyStateContract: 'Availability contract catalog always renders all 11 GCP tables.',
    kql: `
let Expected = datatable(Order:int, SourceTable:string, Domain:string, SlaMin:real)[
  1, "GCPAuditLogs", "Control & Data Audit", 30.0,
  2, "GCPIAM", "IAM CCF", 60.0,
  3, "GoogleCloudSCC", "Security Command Center", 120.0,
  4, "GCPVPCFlow", "VPC Network Flows", 30.0,
  5, "GCPDNS", "Cloud DNS", 30.0,
  6, "GCPLoadBalancerLogs_CL", "Cloud Armor & LB", 60.0,
  7, "GCPCDN", "Cloud CDN", 60.0,
  8, "GKEAudit", "GKE Kubernetes Audit", 60.0,
  9, "GCPCloudRun", "Cloud Run Serverless", 60.0,
  10, "GCPCloudSQL", "Cloud SQL & pgAudit", 60.0,
  11, "GCPIDS", "Cloud IDS", 120.0
];
let Obs = union isfuzzy=true
  (datatable(SourceTable:string, TimeGenerated:datetime, Project:string, Billed:real)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project SourceTable="GCPAuditLogs", TimeGenerated, Project=ProjectId, Billed=todouble(_BilledSize)),
  (GCPIAM | where TimeGenerated between (Start .. End) | project SourceTable="GCPIAM", TimeGenerated, Project=ResourceLabelsProjectId, Billed=todouble(_BilledSize)),
  (GoogleCloudSCC | where TimeGenerated between (Start .. End) | project SourceTable="GoogleCloudSCC", TimeGenerated, Project="Org", Billed=todouble(_BilledSize)),
  (GCPVPCFlow | where TimeGenerated between (Start .. End) | project SourceTable="GCPVPCFlow", TimeGenerated, Project=ProjectId, Billed=todouble(_BilledSize)),
  (GCPDNS | where TimeGenerated between (Start .. End) | project SourceTable="GCPDNS", TimeGenerated, Project=VmProjectId, Billed=todouble(_BilledSize)),
  (GCPLoadBalancerLogs_CL | where TimeGenerated between (Start .. End) | project SourceTable="GCPLoadBalancerLogs_CL", TimeGenerated, Project=ProjectId, Billed=0.0),
  (GCPCDN | where TimeGenerated between (Start .. End) | project SourceTable="GCPCDN", TimeGenerated, Project=ResourceLabelsProjectID, Billed=todouble(_BilledSize)),
  (GKEAudit | where TimeGenerated between (Start .. End) | project SourceTable="GKEAudit", TimeGenerated, Project="GKE", Billed=todouble(_BilledSize)),
  (GCPCloudRun | where TimeGenerated between (Start .. End) | project SourceTable="GCPCloudRun", TimeGenerated, Project=ResourceLabelsProjectId, Billed=todouble(_BilledSize)),
  (GCPCloudSQL | where TimeGenerated between (Start .. End) | project SourceTable="GCPCloudSQL", TimeGenerated, Project=ResourceLabelsProjectId, Billed=todouble(_BilledSize)),
  (GCPIDS | where TimeGenerated between (Start .. End) | project SourceTable="GCPIDS", TimeGenerated, Project=ResourceLabelsProjectId, Billed=todouble(_BilledSize))
| summarize EventsInWindow=count(), DistinctProjects=dcount(Project), LastEventUtc=max(TimeGenerated), BillableGB=round(sum(Billed)/1073741824.0, 3) by SourceTable;
Expected
| where SourceFilter in ("", "*") or SourceTable == SourceFilter
| join kind=leftouter Obs on SourceTable
| extend EventsInWindow=coalesce(EventsInWindow, long(0)), DistinctProjects=coalesce(DistinctProjects, long(0)), BillableGB=coalesce(BillableGB, 0.0),
    FreshnessMin=iff(isnull(LastEventUtc), -1.0, round(datetime_diff('second', now(), LastEventUtc)/60.0, 1))
| extend StatusBadge = case(
    EventsInWindow == 0, "🔴 NOT_CONNECTED_OR_NO_DATA",
    FreshnessMin > SlaMin, "🟠 DELAYED_PAST_SLA",
    "🟢 HEALTHY")
| order by Order asc
| project SourceTable, Domain, StatusBadge, EventsInWindow, DistinctProjects, LastEventUtc, FreshnessMin, SlaMin, BillableGB`
  }),
  ...kqlPanel({
    tab: 'Overview',
    name: 'top-risky-principals-and-projects',
    title: '1.3 Top Risk-Weighted GCP Principals & Projects',
    whatYouSee: 'Ranks GCP human users, Workload Identity Federation principals, and Service Accounts by weighted risk score across IAM mutations, Secret Manager reads, token minting, and denied recon calls. Click a row to populate SelectedPrincipal.',
    exportField: { column: 'PrincipalEmail', parameter: 'SelectedPrincipal' },
    question: 'Which GCP identity exhibits the highest concentration of sensitive or denied control-plane activity?',
    drillThrough: 'Click any PrincipalEmail row to filter Identity, Data, and Cross-Cloud tabs to that actor.',
    emptyStateContract: 'No GCPAuditLogs events in selected TimeRange/ProjectFilter.',
    kql: `
union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), Status=todynamic(Status))
| where ProjectFilter in ("", "*") or ProjectId == ProjectFilter
| extend Actor = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    CallerIp = tostring(RequestMetadata.callerIp),
    IsDenied = tostring(Status.code) !in ("", "0", "OK", "200"),
    IsIamMut = MethodName has_any ("SetIamPolicy", "CreateServiceAccountKey", "GenerateAccessToken"),
    IsSecret = ServiceName == "secretmanager.googleapis.com" and MethodName has "AccessSecretVersion"
| where isnotempty(Actor)
| summarize Events=count(), DeniedCalls=countif(IsDenied), IamOrTokenCalls=countif(IsIamMut), SecretReads=countif(IsSecret),
    DistinctProjects=dcount(ProjectId), DistinctIps=dcount(CallerIp), SampleIps=make_set(CallerIp, 5)
    by PrincipalEmail=Actor
| extend RiskScore = (IamOrTokenCalls * 10) + (SecretReads * 8) + (DeniedCalls * 3) + iff(DistinctIps >= 3, 15, 0)
| where RiskScore > 0
| order by RiskScore desc, Events desc`
  })
];

// Tab 2: Data Health
const tab2Items = [
  ...kqlPanel({
    tab: 'DataHealth',
    name: 'sentinelhealth-gcp-connector-errors',
    title: '2.1 SentinelHealth GCP Pub/Sub & CCF Connector Errors',
    whatYouSee: 'DataConnector failures, warnings, and partial-success messages in SentinelHealth for Google Cloud Pub/Sub and Codeless Connector Framework (CCF) pollers.',
    question: 'Is a missing GCP table caused by an authentication/subscription failure in Sentinel or upstream GCP silence?',
    drillThrough: 'Inspect Reason and SentinelResourceName to remediate GCP WIF/Service Account or Pub/Sub permissions.',
    emptyStateContract: '🟢 Zero GCP DataConnector errors recorded in SentinelHealth during the selected window.',
    kql: `
union isfuzzy=true
  (datatable(TimeGenerated:datetime, SentinelResourceType:string, SentinelResourceName:string, SentinelResourceKind:string, Status:string, Reason:string, Description:string)[]),
  (SentinelHealth | where TimeGenerated between (Start .. End) | project TimeGenerated, SentinelResourceType, SentinelResourceName, SentinelResourceKind, Status, Reason, Description)
| where SentinelResourceType == "DataConnector"
| where SentinelResourceName has_any ("GCP", "Google") or SentinelResourceKind has_any ("GCP", "Google")
| summarize Events=count(), Failures=countif(Status == "Failure"), LastSeenUtc=max(TimeGenerated), Reasons=make_set(Reason, 6)
    by SentinelResourceName, Status
| order by Failures desc, LastSeenUtc desc`
  }),
  ...kqlPanel({
    tab: 'DataHealth',
    name: 'hourly-ingestion-volume-trend',
    title: '2.2 Hourly GCP Telemetry Ingestion Trend by Table',
    whatYouSee: 'Hourly event volume timechart across all onboarded GCP tables to spot sudden logging sink drops or noisy runaway services.',
    viz: 'timechart',
    question: 'Did any GCP log stream suddenly drop to zero or spike abnormally?',
    drillThrough: 'Correlate sharp drops with Tab 3 logging sink / exclusion changes (Rule P0-05).',
    emptyStateContract: 'No GCP table events in the selected TimeRange.',
    kql: `
union isfuzzy=true
  (datatable(TimeGenerated:datetime, Source:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPAuditLogs"),
  (GCPIAM | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPIAM"),
  (GoogleCloudSCC | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GoogleCloudSCC"),
  (GCPVPCFlow | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPVPCFlow"),
  (GCPDNS | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPDNS"),
  (GCPLoadBalancerLogs_CL | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPLoadBalancerLogs_CL"),
  (GKEAudit | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GKEAudit"),
  (GCPCloudRun | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPCloudRun"),
  (GCPCloudSQL | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPCloudSQL"),
  (GCPIDS | where TimeGenerated between (Start .. End) | project TimeGenerated, Source="GCPIDS")
| summarize Events=count() by bin(TimeGenerated, 1h), Source
| order by TimeGenerated asc`
  }),
  ...armTablesPanel({
    tab: 'DataHealth',
    name: 'arm-workspace-table-plans',
    title: '2.3 Live Workspace Table Plans & Retention (ARM)',
    whatYouSee: 'Live read-only ARM inventory of workspace tables showing Analytics vs Basic/Auxiliary plan and retention days (Scheduled Analytic Rules require Analytics plan).'
  })
];

// Tab 3: Identity & IAM Control Plane
const tab3Items = [
  ...kqlPanel({
    tab: 'IdentityControlPlane',
    name: 'iam-policy-and-superadmin-mutations',
    title: '3.1 Organization, Folder & Project SetIamPolicy Grants & Persistence',
    whatYouSee: 'All GCP SetIamPolicy bindings, service account key creations, and Compute SSH/startup-script metadata modifications enriched with verified Microsoft Entra identity mappings.',
    question: 'Who granted privileged roles, created static SA keys, or injected VM SSH metadata?',
    drillThrough: 'Cross-check unmapped actors in Tab 10 or hunt their Entra timeline with H01.',
    emptyStateContract: 'No IAM policy, SA key, or Compute SSH metadata mutations in the selected window.',
    kql: `${identityMapSetup}
union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, GCPResourceName:string, ServiceData:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), GCPResourceName, ServiceData=todynamic(ServiceData), Status=todynamic(Status))
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
| where MethodName has_any ("SetIamPolicy", "CreateServiceAccountKey", "CreateWorkloadIdentityPoolProvider", "setCommonInstanceMetadata", "setMetadata", "DeleteSink", "CreateExclusion")
| extend GcpPrincipalEmail = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    CallerIp = tostring(RequestMetadata.callerIp),
    CallerUa = tostring(RequestMetadata.callerSuppliedUserAgent),
    Deltas = tostring(ServiceData.policyDelta.bindingDeltas)
| where (SelectedPrincipalFilter in ("", "*") or GcpPrincipalEmail contains tolower(SelectedPrincipalFilter))
    and (SelectedIpFilter in ("", "*") or CallerIp == SelectedIpFilter)
| join kind=leftouter IdentityMap on GcpPrincipalEmail
| summarize Events=count(), LastSeenUtc=max(TimeGenerated), Targets=make_set(GCPResourceName, 6), SampleDeltas=take_any(Deltas)
    by ProjectId, ServiceName, MethodName, GcpPrincipalEmail, EntraUPN=coalesce(EntraUPN, "Unmapped"), CallerIp, CallerUa
| order by LastSeenUtc desc`
  }),
  ...kqlPanel({
    tab: 'IdentityControlPlane',
    name: 'sa-impersonation-and-wif-chains',
    title: '3.2 Service Account Impersonation (GenerateAccessToken) & Workload Identity Federation',
    whatYouSee: 'Keyless Service Account token/JWT minting and Workload/Workforce Identity Federation exchanges across GCPAuditLogs and GCPIAM.',
    question: 'Are service accounts being impersonated across multiple hops or from unexpected external WIF runners?',
    drillThrough: 'Inspect DelegationChain and PrincipalSubject to validate GitHub Actions / Entra OIDC claims.',
    emptyStateContract: 'No Service Account impersonation or WIF token exchanges observed.',
    kql: `
let AuditTokens = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, GCPResourceName:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), GCPResourceName)
| where ServiceName in ("iamcredentials.googleapis.com", "sts.googleapis.com") or isnotempty(tostring(AuthenticationInfo.serviceAccountDelegationInfo))
| extend Actor = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    Subject = tostring(AuthenticationInfo.principalSubject),
    Delegation = tostring(AuthenticationInfo.serviceAccountDelegationInfo),
    CallerIp = tostring(RequestMetadata.callerIp)
| project TimeGenerated, Source="GCPAuditLogs", ProjectId, Actor, Subject, TargetSa=GCPResourceName, MethodName, CallerIp, Delegation;
let CcfIam = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ResourceLabelsProjectId:string, AuthInfoPrincipalEmail:string, AuthInfoPrincipalSubject:string, GCPResourceName:string, MethodName:string, RequestMetadataCallerIp:string, MetadataIdentityDelegationChain:string)[]),
  (GCPIAM | where TimeGenerated between (Start .. End) | project TimeGenerated, ResourceLabelsProjectId, AuthInfoPrincipalEmail, AuthInfoPrincipalSubject, GCPResourceName, MethodName, RequestMetadataCallerIp, MetadataIdentityDelegationChain)
| where MethodName has_any ("GenerateAccessToken", "GenerateIdToken", "SignJwt", "SignBlob")
| project TimeGenerated, Source="GCPIAM", ProjectId=ResourceLabelsProjectId, Actor=tolower(AuthInfoPrincipalEmail), Subject=AuthInfoPrincipalSubject, TargetSa=GCPResourceName, MethodName, CallerIp=RequestMetadataCallerIp, Delegation=MetadataIdentityDelegationChain;
union AuditTokens, CcfIam
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
    and (SelectedPrincipalFilter in ("", "*") or Actor contains tolower(SelectedPrincipalFilter))
| summarize Events=count(), LastSeenUtc=max(TimeGenerated), Methods=make_set(MethodName, 6), CallerIps=make_set(CallerIp, 6)
    by Source, ProjectId, Actor, Subject, TargetSa
| order by Events desc`
  })
];

// Tab 4: Security Command Center
const tab4Items = [
  ...kqlPanel({
    tab: 'SCC',
    name: 'scc-dedup-active-findings',
    title: '4.1 Deduplicated Active GoogleCloudSCC Findings by Severity, Class & Attack Exposure',
    whatYouSee: 'Latest state per unique FindingName in GoogleCloudSCC filtered to ACTIVE unmuted findings, ranked by Attack Exposure score and severity.',
    question: 'Which active Security Command Center threats and high-exposure vulnerabilities require immediate triage?',
    drillThrough: 'Click PrincipalEmail or inspect ResourceName in Tabs 3, 5, and 8.',
    emptyStateContract: 'No active unmuted GoogleCloudSCC findings in the selected window.',
    kql: `
union isfuzzy=true
  (datatable(TimeGenerated:datetime, Findings:dynamic)[]),
  (GoogleCloudSCC | where TimeGenerated between (Start .. End) | project TimeGenerated, Findings=todynamic(Findings))
| extend F = parse_json(Findings)
| extend FindingName = tostring(F.name)
| where isnotempty(FindingName)
| summarize arg_max(TimeGenerated, *) by FindingName
| extend State = tostring(F.state), Mute = tostring(F.mute),
    SccSeverity = toupper(tostring(F.severity)),
    FindingClass = coalesce(tostring(F.findingClass), "THREAT"),
    Category = tostring(F.category),
    ResourceName = tostring(F.resourceName),
    ProjectId = coalesce(extract(@"projects/([^/]+)", 1, tostring(F.resourceName)), "Org"),
    PrincipalEmail = tolower(coalesce(tostring(F.access.principalEmail), "")),
    CallerIp = coalesce(tostring(F.access.callerIp), tostring(F.connections[0].sourceIp), ""),
    ExposureScore = coalesce(todouble(F.attackExposure.score), 0.0)
| where State == "ACTIVE" and Mute != "MUTED"
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
    and (SeverityFilter in ("", "*") or SccSeverity =~ SeverityFilter)
| project TimeGenerated, SccSeverity, FindingClass, Category, ExposureScore, ProjectId, ResourceName, PrincipalEmail, CallerIp, FindingName
| order by ExposureScore desc, TimeGenerated desc`
  })
];

// Tab 5: Network, Cloud IDS & Geolocation
const tab5Items = [
  ...kqlPanel({
    tab: 'Network',
    name: 'geo-attack-origins-world-map',
    title: '5.1 🌍 Interactive Geolocation Map — External GCP Threat, Denied API & Cloud IDS Origins',
    whatYouSee: 'World heatmap bubble map plotting external public IPv4 origins of denied GCP API calls, Secret Manager/IAM mutations, active SCC findings, and Cloud IDS alerts (green = lower score, red = critical multi-target concentration).',
    viz: 'map',
    size: 0,
    mapSettings: buildWorldMapSettings({ sizeCol: 'SuspiciousEvents', colorCol: 'ThreatScore', labelCol: 'City' }),
    question: 'Which geographic regions and cities are generating suspicious or unauthorized traffic against GCP?',
    drillThrough: 'Inspect the companion IP table below (5.2) to pivot on specific SourceIp addresses.',
    emptyStateContract: 'No external public IPv4 threat or denied events observed in the selected window.',
    kql: buildGcpGeoAttackOriginsMapKql('', 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  }),
  ...kqlPanel({
    tab: 'Network',
    name: 'geo-top-threat-source-ips',
    title: '5.2 Top External Threat Source IPs Enriched with Geolocation, Entra & AzureActivity',
    whatYouSee: 'Ranks external public IPs calling GCP APIs by composite ThreatScore, showing Country/City, denied calls, Secret/IAM calls, whether the principal is verified in GCP_EntraIdentityMap, and whether the same IP also appeared in Entra SigninLogs or AzureActivity.',
    exportField: { column: 'SourceIp', parameter: 'SelectedIp' },
    question: 'Is an external IP attacking both GCP and Microsoft Entra / Azure ARM simultaneously?',
    drillThrough: 'Click any SourceIp row to populate SelectedIp across all tabs.',
    emptyStateContract: 'No external public CallerIp records observed in GCPAuditLogs.',
    kql: buildGcpGeoTopThreatIpsTableKql('', identityMapSetup, 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  }),
  ...kqlPanel({
    tab: 'Network',
    name: 'vpcflow-scans-egress-and-cloudids',
    title: '5.3 GCPVPCFlow High-Egress Workloads (GKE / Compute VM) & GCPIDS Intrusion Alerts',
    whatYouSee: 'Combines high-megabyte external egress flows from GCPVPCFlow (with GKE Cluster/Pod and Compute VM attribution) and GCPIDS network intrusion detections.',
    question: 'Which GKE pods or Compute VMs are transferring large volumes externally or triggering Cloud IDS signatures?',
    drillThrough: 'Correlate workload names with Tab 8 (GKE & Cloud Run).',
    emptyStateContract: 'No high-volume GCPVPCFlow external egress or GCPIDS alerts in the selected window.',
    kql: `
let VpcHigh = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, SrcIp:string, DestIp:string, DestPort:string, BytesSent:string, SrcGkeClusterName:string, SrcGkePodNamespace:string, SrcGkePodName:string, SrcInstanceVmName:string, DestLocationCountry:string, DestLocationAsn:string, DestGoogleServiceType:string)[]),
  (GCPVPCFlow | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, SrcIp, DestIp, DestPort, BytesSent, SrcGkeClusterName, SrcGkePodNamespace, SrcGkePodName, SrcInstanceVmName, DestLocationCountry, DestLocationAsn, DestGoogleServiceType)
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
    and (SelectedIpFilter in ("", "*") or SrcIp == SelectedIpFilter or DestIp == SelectedIpFilter)
| where isnotempty(DestIp) and isnotnull(parse_ipv4(DestIp)) and not(ipv4_is_private(DestIp)) and isempty(DestGoogleServiceType)
| extend Workload = coalesce(iff(isnotempty(SrcGkeClusterName), strcat("GKE:", SrcGkeClusterName, "/", SrcGkePodNamespace, "/", SrcGkePodName), ""), SrcInstanceVmName, SrcIp)
| summarize Events=count(), TotalMB=round(sum(todouble(coalesce(tolong(BytesSent), long(0))))/1048576.0, 2), LastSeenUtc=max(TimeGenerated)
    by SignalSource="GCPVPCFlow_ExternalEgress", ProjectId, Workload, SrcIp, DestIp, DestPort, Detail=strcat(DestLocationCountry, " / ASN:", DestLocationAsn)
| where TotalMB >= 5.0;
let IdsAlerts = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ResourceLabelsProjectId:string, AlertSeverity:string, JsonPayloadName:string, CVEs:string, SourceIPAddress:string, DestinationIPAddress:string, DestinationPort:string, Network:string)[]),
  (GCPIDS | where TimeGenerated between (Start .. End) | project TimeGenerated, ResourceLabelsProjectId, AlertSeverity, JsonPayloadName, CVEs, SourceIPAddress, DestinationIPAddress, DestinationPort, Network)
| where (ProjectFilter in ("", "*") or ResourceLabelsProjectId == ProjectFilter)
| summarize Events=count(), TotalMB=0.0, LastSeenUtc=max(TimeGenerated)
    by SignalSource=strcat("GCPIDS_", toupper(AlertSeverity)), ProjectId=ResourceLabelsProjectId, Workload=Network, SrcIp=SourceIPAddress, DestIp=DestinationIPAddress, DestPort=DestinationPort, Detail=strcat(JsonPayloadName, " CVEs:", CVEs);
union VpcHigh, IdsAlerts
| order by SignalSource asc, TotalMB desc`
  })
];

// Tab 6: Cloud DNS
const tab6Items = [
  ...kqlPanel({
    tab: 'DNS',
    name: 'gcpdns-tunneling-and-ti-suspects',
    title: '6.1 Cloud DNS High-Entropy Subdomain Tunneling, NXDOMAIN & Threat-Intel Domain Matches',
    whatYouSee: 'Aggregates GCPDNS queries by ParentDomain and VM/SourceIP, highlighting long encoded labels (>= 30 chars), TXT/NULL tunneling volume, NXDOMAIN bursts, and active ThreatIntelIndicators matches.',
    question: 'Are any Compute VMs or GKE nodes beaconing or exfiltrating data over Cloud DNS?',
    drillThrough: 'Pivot SourceIP into Tab 5 (GCPVPCFlow) to verify outbound C2 connections to resolved Rdata IPs.',
    emptyStateContract: 'No anomalous GCPDNS tunneling, NXDOMAIN bursts, or TI matches in the selected window.',
    kql: `
let TiDomains = union isfuzzy=true
  (datatable(ObservableValue:string, Confidence:int, IsActive:bool)[]),
  (ThreatIntelIndicators | where TimeGenerated > ago(14d) | where IsActive == true and Confidence >= 60 and ObservableKey has "domain" | project ObservableValue, Confidence, IsActive)
| summarize MaxTiConf=max(Confidence) by ParentDomain=tolower(trim_end(@"\\.", ObservableValue));
union isfuzzy=true
  (datatable(TimeGenerated:datetime, VmProjectId:string, SourceIP:string, VmInstanceName:string, QueryName:string, QueryType:string, ResponseCode:string)[]),
  (GCPDNS | where TimeGenerated between (Start .. End) | project TimeGenerated, VmProjectId, SourceIP, VmInstanceName, QueryName, QueryType, ResponseCode)
| where isnotempty(QueryName) and (ProjectFilter in ("", "*") or VmProjectId == ProjectFilter)
| extend Clean = trim_end(@"\\.", tolower(QueryName))
| extend Parts = split(Clean, ".")
| extend Cnt = array_length(Parts)
| where Cnt >= 2
| extend ParentDomain = strcat(tostring(Parts[Cnt-2]), ".", tostring(Parts[Cnt-1])),
    LeftLen = strlen(tostring(Parts[0]))
| summarize TotalQueries=count(), DistinctSubdomains=dcount(Clean), NxDomains=countif(ResponseCode =~ "NXDOMAIN"),
    TxtNullQueries=countif(QueryType in~ ("TXT", "NULL")), MaxLabelLen=max(LeftLen), SampleQueries=make_set(Clean, 5)
    by ProjectId=VmProjectId, SourceIP, VmInstanceName, ParentDomain
| join kind=leftouter TiDomains on ParentDomain
| where isnotnull(MaxTiConf) or MaxLabelLen >= 28 or DistinctSubdomains >= 20 or NxDomains >= 15
| extend Signal = iff(isnotnull(MaxTiConf), strcat("🔴 TI_DOMAIN_MATCH (Conf:", tostring(MaxTiConf), ")"), "🟠 DNS_TUNNEL_OR_DGA_CANDIDATE")
| order by isnotnull(MaxTiConf) desc, DistinctSubdomains desc, TotalQueries desc`
  })
];

// Tab 7: Cloud Armor & CDN
const tab7Items = [
  ...kqlPanel({
    tab: 'WebEdge',
    name: 'cloud-armor-waf-and-cdn-anomalies',
    title: '7.1 Cloud Armor Load Balancer & Cloud CDN Enforcement, Preview Hits & Bypass Candidates',
    whatYouSee: 'Combines GCPLoadBalancerLogs_CL and GCPCDN traffic by ClientIp and BackendService, highlighting clients that triggered Cloud Armor DENY/THROTTLE blocks alongside HTTP 200-399 ACCEPT responses (potential WAF bypass).',
    question: 'Did any external attacker IP trigger Cloud Armor WAF blocks and subsequently achieve 2xx allowed responses?',
    drillThrough: 'Click ClientIp or cross-check backend service Cloud Run / GKE logs in Tab 8.',
    emptyStateContract: 'No GCPLoadBalancerLogs_CL or GCPCDN security policy events in the selected window.',
    kql: `
let Lb = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, BackendServiceName:string, RemoteIp:string, RequestUrl:string, RequestStatus:string, UserAgent:string, EnforcedSecurityPolicy:dynamic, PreviewSecurityPolicy:dynamic)[]),
  (GCPLoadBalancerLogs_CL | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, BackendServiceName, RemoteIp, RequestUrl, RequestStatus, UserAgent, EnforcedSecurityPolicy=todynamic(EnforcedSecurityPolicy), PreviewSecurityPolicy=todynamic(PreviewSecurityPolicy))
| extend Outcome = toupper(coalesce(tostring(EnforcedSecurityPolicy.outcome), "ACCEPT")),
    PreviewOut = toupper(coalesce(tostring(PreviewSecurityPolicy.outcome), "NONE")),
    Policy = coalesce(tostring(EnforcedSecurityPolicy.name), "NoPolicy"),
    StatusInt = toint(RequestStatus)
| project TimeGenerated, Source="GCPLoadBalancerLogs_CL", ProjectId, Backend=BackendServiceName, ClientIp=RemoteIp, Policy, Outcome, PreviewOut, StatusInt, RequestUrl, UserAgent;
let Cdn = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ResourceLabelsProjectID:string, ResourceLabelsBackendServiceName:string, HttpRequestRemoteIP:string, HttpRequestRequestUrl:string, HttpRequestStatus:string, HttpRequestUserAgent:string, EnforcedEdgeSecurityPolicyName:string, EnforcedEdgeSecurityPolicyOutcome:string)[]),
  (GCPCDN | where TimeGenerated between (Start .. End) | project TimeGenerated, ResourceLabelsProjectID, ResourceLabelsBackendServiceName, HttpRequestRemoteIP, HttpRequestRequestUrl, HttpRequestStatus, HttpRequestUserAgent, EnforcedEdgeSecurityPolicyName, EnforcedEdgeSecurityPolicyOutcome)
| project TimeGenerated, Source="GCPCDN", ProjectId=ResourceLabelsProjectID, Backend=ResourceLabelsBackendServiceName, ClientIp=HttpRequestRemoteIP, Policy=EnforcedEdgeSecurityPolicyName, Outcome=toupper(coalesce(EnforcedEdgeSecurityPolicyOutcome, "ACCEPT")), PreviewOut="NONE", StatusInt=toint(HttpRequestStatus), RequestUrl=HttpRequestRequestUrl, UserAgent=HttpRequestUserAgent;
union Lb, Cdn
| where isnotempty(ClientIp) and (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
| summarize TotalRequests=count(), DeniedReqs=countif(Outcome in ("DENY", "THROTTLE")),
    PreviewWouldDeny=countif(PreviewOut in ("DENY", "THROTTLE")),
    Allowed2xx3xx=countif(Outcome in ("ACCEPT", "ALLOW") and StatusInt between (200 .. 399)),
    Error4xx5xx=countif(StatusInt >= 400), SampleUrls=make_set(RequestUrl, 6), SampleUas=make_set(UserAgent, 4)
    by Source, ProjectId, Backend, Policy, ClientIp
| extend Assessment = case(
    DeniedReqs >= 5 and Allowed2xx3xx >= 1, "🔴 BYPASS_CANDIDATE (Blocked + Allowed 2xx/3xx)",
    PreviewWouldDeny > 0, "🟠 PREVIEW_ONLY_WAF_HIT (Not Enforced)",
    DeniedReqs > 0, "🟡 BLOCKED_SCANNER",
    "🟢 Normal Edge Traffic")
| order by DeniedReqs desc, TotalRequests desc`
  })
];

// Tab 8: GKE, Cloud Run & Vertex AI
const tab8Items = [
  ...kqlPanel({
    tab: 'ContainersServerless',
    name: 'gke-cloudrun-and-vertex-ai-risks',
    title: '8.1 GKE Kubernetes Risk Events, Cloud Run Revisions & Vertex AI / Langflow Activity',
    whatYouSee: 'Unified container, serverless, and AI workload risk view across GKEAudit (exec/privileged pods/cluster-admin), GCPCloudRun (service updates & Langflow RCE paths), and GCPAuditLogs Vertex AI (aiplatform.googleapis.com) calls.',
    question: 'Are containers, Cloud Run services, or Vertex AI models experiencing interactive exec, untrusted image deploys, or RCE exploitation?',
    drillThrough: 'Inspect Actor and CallerIp in Tab 3 and Tab 5.',
    emptyStateContract: 'No GKEAudit, GCPCloudRun, or Vertex AI risk events in the selected window.',
    kql: `
let Gke = union isfuzzy=true
  (datatable(TimeGenerated:datetime, logName:string, Labels:dynamic, ProtoPayload:dynamic, JsonPayload:dynamic)[]),
  (GKEAudit | where TimeGenerated between (Start .. End) | project TimeGenerated, logName, Labels=todynamic(Labels), ProtoPayload=todynamic(ProtoPayload), JsonPayload=todynamic(JsonPayload))
| extend ProjectId = coalesce(tostring(Labels["project_id"]), extract(@"projects/([^/]+)/", 1, logName), ""),
    Workload = coalesce(tostring(Labels["cluster_name"]), "GKE"),
    Method = tolower(coalesce(tostring(ProtoPayload.methodName), tostring(JsonPayload.verb), "")),
    Res = tolower(coalesce(tostring(ProtoPayload.resourceName), tostring(JsonPayload.objectRef.resource), "")),
    Actor = tolower(coalesce(tostring(ProtoPayload.authenticationInfo.principalEmail), tostring(JsonPayload.user.username), "")),
    CallerIp = coalesce(tostring(ProtoPayload.requestMetadata.callerIp), tostring(JsonPayload.sourceIPs[0]), ""),
    Req = coalesce(tostring(ProtoPayload.request), tostring(JsonPayload.requestObject), "")
| where not(Actor startswith "system:" and Actor != "system:anonymous")
| where Method has_any ("exec", "portforward", "create", "patch") and (Res has_any ("pods", "secrets", "clusterrolebindings") or Req has "privileged")
| project TimeGenerated, Surface="GKEAudit", ProjectId, Workload, Actor, CallerIp, Operation=Method, Detail=Res;
let Run = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ResourceLabelsProjectId:string, ResourceLabelsServiceName:string, PayloadAuthInfoPrincipalEmail:string, PayloadrequestMetadataCallerIp:string, PayloadMethodName:string, PayloadRequestImageUri:string, HttpRequest:dynamic)[]),
  (GCPCloudRun | where TimeGenerated between (Start .. End) | project TimeGenerated, ResourceLabelsProjectId, ResourceLabelsServiceName, PayloadAuthInfoPrincipalEmail, PayloadrequestMetadataCallerIp, PayloadMethodName, PayloadRequestImageUri, HttpRequest=todynamic(HttpRequest))
| extend ReqUrl = tostring(HttpRequest.requestUrl)
| where isnotempty(PayloadMethodName) or ReqUrl matches regex @"(?i)(/api/v1/validate/code|/api/v1/custom_component|/gradio_api/)"
| project TimeGenerated, Surface="GCPCloudRun", ProjectId=ResourceLabelsProjectId, Workload=ResourceLabelsServiceName, Actor=tolower(PayloadAuthInfoPrincipalEmail), CallerIp=coalesce(PayloadrequestMetadataCallerIp, tostring(HttpRequest.remoteIp)), Operation=coalesce(PayloadMethodName, "HTTP_Exploit_Probe"), Detail=coalesce(PayloadRequestImageUri, ReqUrl);
let Vertex = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, GCPResourceName:string, RequestMetadata:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | where ServiceName == "aiplatform.googleapis.com" | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, GCPResourceName, RequestMetadata=todynamic(RequestMetadata))
| project TimeGenerated, Surface="VertexAI_Audit", ProjectId, Workload="aiplatform.googleapis.com", Actor=tolower(PrincipalEmail), CallerIp=tostring(RequestMetadata.callerIp), Operation=MethodName, Detail=GCPResourceName;
union Gke, Run, Vertex
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
| summarize Events=count(), LastSeenUtc=max(TimeGenerated), Details=make_set(Detail, 6)
    by Surface, ProjectId, Workload, Actor, CallerIp, Operation
| order by LastSeenUtc desc`
  })
];

// Tab 9: GCS, BigQuery & Cloud SQL
const tab9Items = [
  ...kqlPanel({
    tab: 'DataSql',
    name: 'gcs-bigquery-and-cloudsql-exfil-monitor',
    title: '9.1 Cloud Storage, BigQuery, Secret Manager & Cloud SQL Data-Plane Risk Monitor',
    whatYouSee: 'Monitors Secret Manager payload reads, GCS HMAC key / transfer job / object sweeps, BigQuery extract jobs & external dataset shares, and GCPCloudSQL public network / pgAudit COPY / failed-auth events.',
    question: 'Are crown-jewel secrets, buckets, analytical datasets, or relational databases being exported or exposed?',
    drillThrough: 'Cross-reference Actor against GCP_SensitiveAssets expected readers.',
    emptyStateContract: 'No sensitive GCS, BigQuery, Secret Manager, or Cloud SQL risk events in the selected window.',
    kql: `
let AuditData = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, GCPResourceName:string, Request:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), GCPResourceName, Request=todynamic(Request))
| where ServiceName in ("secretmanager.googleapis.com", "storage.googleapis.com", "storagetransfer.googleapis.com", "bigquery.googleapis.com")
| where MethodName has_any ("AccessSecretVersion", "hmacKeys.create", "transferJobs.create", "storage.objects.get", "InsertJob", "TableDataService.List", "SetIamPolicy")
| extend Actor = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    CallerIp = tostring(RequestMetadata.callerIp)
| summarize Events=count(), DistinctResources=dcount(GCPResourceName), LastSeenUtc=max(TimeGenerated), SampleTargets=make_set(GCPResourceName, 6)
    by Plane=ServiceName, ProjectId, MethodName, Actor, CallerIp;
let SqlData = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ResourceLabelsProjectId:string, GCPResourceName:string, AuthInfoPrincipalEmail:string, RequestUser:string, RequestMetadataCallerIP:string, MethodName:string, RequestCommand:string)[]),
  (GCPCloudSQL | where TimeGenerated between (Start .. End) | project TimeGenerated, ResourceLabelsProjectId, GCPResourceName, AuthInfoPrincipalEmail, RequestUser, RequestMetadataCallerIP, MethodName, RequestCommand)
| where isnotempty(RequestCommand) or isnotempty(MethodName)
| summarize Events=count(), DistinctResources=dcount(GCPResourceName), LastSeenUtc=max(TimeGenerated), SampleTargets=make_set(GCPResourceName, 6)
    by Plane="GCPCloudSQL", ProjectId=ResourceLabelsProjectId, MethodName=coalesce(RequestCommand, MethodName), Actor=tolower(coalesce(AuthInfoPrincipalEmail, RequestUser)), CallerIp=RequestMetadataCallerIP;
union AuditData, SqlData
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
    and (SelectedPrincipalFilter in ("", "*") or Actor contains tolower(SelectedPrincipalFilter))
| order by DistinctResources desc, Events desc`
  })
];

// Tab 10: Coverage, Operations & Multicloud Pivot
const tab10RuleGuide = md(
  `guide-${++guideSeq}-CoverageOperations-installed-gcp-rules`,
  '#### 10.1 Installed GCP Sentinel Analytic Rule Definitions (Filtered Strictly to GCP)\n> **What you see:** Live ARM inventory of installed Scheduled/NRT Analytic Rules filtered **strictly to Google Cloud Platform rules** (matching `GCPAuditLogs`, `GCPIAM`, `GoogleCloudSCC`, `GCPVPCFlow`, `GCPDNS`, `GCPLoadBalancerLogs_CL`, `GCPCDN`, `GKEAudit`, `GCPCloudRun`, `GCPCloudSQL`, `GCPIDS`, or `GCP`/`Google Cloud` titles—excluding unrelated AWS/SAP/M365 rules).',
  { conditionalVisibility: runGate }
);

const tab10Items = [
  ...gcpOnlyAlertRulesArmItems({
    prefix: 'secops-tab10',
    guideItem: tab10RuleGuide,
    title: '10.1 Installed GCP Sentinel Analytic Rule Definitions (ARM Live)',
    runGate
  }),
  ...kqlPanel({
    tab: 'CoverageOperations',
    name: 'pack-catalog-firing-and-mttr-audit',
    title: '10.2 Pack Rule Firing Audit (All 30 GCP & Cross-Cloud Rules) & Incident Outcomes',
    whatYouSee: 'Maps all 30 authored pack rules against live SecurityAlert firings in the workspace so detection engineers immediately see which rules have fired, alert counts, and latest trigger timestamps.',
    question: 'Which of the 30 GCP & Cross-Cloud pack rules have fired in the selected window?',
    drillThrough: 'Investigate firing rules in Microsoft Sentinel Incidents or tune noisy rules via the 12 GCP Watchlists.',
    emptyStateContract: 'Always renders all 30 pack rules with 0 or more observed alerts.',
    kql: `
let PackCatalog = datatable(RuleName:string)[
  ${allRules.map(r => JSON.stringify(r.name)).join(',\n  ')}
];
let Fired = union isfuzzy=true
  (datatable(TimeGenerated:datetime, SystemAlertId:string, AlertName:string, AlertSeverity:string)[]),
  (SecurityAlert | where TimeGenerated between (Start .. End) | project TimeGenerated, SystemAlertId, AlertName, AlertSeverity)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| summarize AlertsFired=count(), LastFiredUtc=max(TimeGenerated), Severities=make_set(AlertSeverity, 4) by RuleName=AlertName;
PackCatalog
| join kind=leftouter Fired on RuleName
| extend AlertsFired = coalesce(AlertsFired, long(0)),
    FiringStatus = iff(coalesce(AlertsFired, long(0)) > 0, "🔴 FIRED_IN_WINDOW", "🟢 QUIET_IN_WINDOW")
| order by AlertsFired desc, RuleName asc`
  }),
  ...kqlPanel({
    tab: 'CoverageOperations',
    name: 'multicloud-entra-azureactivity-xdr-pivot',
    title: '10.3 One-Step Multicloud Pivot: GCP Principal / IP -> Entra ID, AzureActivity & Defender XDR',
    whatYouSee: 'Correlates active GCP principals and external CallerIps directly against Microsoft Entra SigninLogs, AzureActivity ARM operations, and Microsoft Defender XDR AlertEvidence.',
    question: 'Did a principal or external IP observed in GCP also sign into Entra ID, modify Azure ARM resources, or trigger Defender XDR alerts?',
    drillThrough: 'Use Hunting Queries H01–H09 for full raw forensic timelines.',
    emptyStateContract: 'No overlapping GCP + Entra / AzureActivity / XDR actor or IP activity in the selected window.',
    kql: `
let GcpActors = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, MethodName:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), MethodName)
| extend Actor = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    CallerIp = tostring(RequestMetadata.callerIp)
| where isnotempty(Actor) and (SelectedPrincipalFilter in ("", "*") or Actor contains tolower(SelectedPrincipalFilter))
| summarize GcpEvents=count(), GcpProjects=make_set(ProjectId, 6), GcpIps=make_set(CallerIp, 6), GcpMethods=make_set(MethodName, 6) by Actor;
let EntraAndAz = union isfuzzy=true
  (datatable(Actor:string, Plane:string, Detail:string)[]),
  (SigninLogs | where TimeGenerated between (Start .. End) | project Actor=tolower(UserPrincipalName), Plane="EntraSignin", Detail=AppDisplayName),
  (AzureActivity | where TimeGenerated between (Start .. End) | project Actor=tolower(Caller), Plane="AzureActivity", Detail=OperationNameValue),
  (AlertEvidence | where Timestamp between (Start .. End) | where isnotempty(AccountUpn) | project Actor=tolower(AccountUpn), Plane="DefenderXDR", Detail=Title)
| where isnotempty(Actor)
| summarize MsEvents=count(), MsPlanes=make_set(Plane, 4), MsDetails=make_set(Detail, 8) by Actor;
GcpActors
| join kind=inner EntraAndAz on Actor
| order by MsEvents desc, GcpEvents desc`
  })
];

// Tab 11: GCP UEBA, Network Layer Behaviors & ML Anomalies
const tab11Items = [
  ...kqlPanel({
    tab: 'UebaBehaviors',
    name: 'ueba-layer-readiness',
    title: '11.1 GCP UEBA, Behaviors Layer & ML Anomalies Readiness Matrix',
    whatYouSee: 'Audits whether Classic UEBA (BehaviorAnalytics for GCP Audit Logs), the 6 built-in GCP ML Anomaly templates (Anomalies), and SentinelBehaviorInfo are actively producing behavioral records.',
    question: 'Are Microsoft Sentinel UEBA and ML Anomaly engines active and receiving GCPAuditLogs?',
    drillThrough: 'If NO_ROWS_IN_WINDOW, enable GCP Audit Logs under Sentinel -> UEBA and verify PrincipalEmail + MethodName population via D09.',
    emptyStateContract: 'Always renders all 4 expected UEBA/Behavior/Anomaly layers.',
    kql: buildGcpUebaReadinessKql('')
  }),
  ...kqlPanel({
    tab: 'UebaBehaviors',
    name: 'ueba-gcp-network-layer',
    title: '11.2 GCP Audit Logs UEBA Network-Layer Behaviors (VPC, Firewall, Routes, Peering, Cloud Armor & DNS)',
    whatYouSee: 'Surfaces SentinelBehaviorInfo network behaviors for GCP alongside a live GCPAuditLogs network control-plane fallback covering VPC firewall rules, Cloud Armor policies, routes, peering, VPN tunnels, packet mirroring, and Cloud DNS.',
    question: 'Were any anomalous or high-risk GCP network perimeter, routing, or packet-mirroring changes performed?',
    drillThrough: 'Correlate firewall/route changes with GCPVPCFlow egress in Tab 5.',
    emptyStateContract: 'No GCP UEBA network behaviors or compute/DNS network control-plane changes in the selected window.',
    kql: buildGcpUebaNetworkLayerKql('', 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  }),
  ...kqlPanel({
    tab: 'UebaBehaviors',
    name: 'ueba-classic-priority',
    title: '11.3 Classic UEBA Priority Queue for GCP Audit Logs (BehaviorAnalytics InvestigationPriority)',
    whatYouSee: 'Ranks GCP Audit Logs behavioral deviations across all 20 supported Google APIs by InvestigationPriority (0–10), highlighting first-time country connections, peer-group anomalies, and user BlastRadius.',
    question: 'Which GCP users triggered high InvestigationPriority scores due to first-time country/ISP/API behavior?',
    drillThrough: 'Click Actor to filter Identity and Multicloud Pivot tabs.',
    emptyStateContract: 'No BehaviorAnalytics records for GCP Audit Logs in the selected window.',
    kql: buildGcpUebaClassicPriorityKql('')
  }),
  ...kqlPanel({
    tab: 'UebaBehaviors',
    name: 'ueba-gcp-ml-anomalies',
    title: '11.4 Built-In Sentinel ML UEBA Anomalies Detected for GCP (All 6 GCP Anomaly Templates)',
    whatYouSee: 'Displays triggered anomalies from the Anomalies table across all 6 official GCP templates (Anomalous Login, Privileged Action, Secret/KMS Admin, Resource Deployment, Failed IAM Activity, and Infrastructure Usage).',
    question: 'Did Sentinel machine-learning baselines flag anomalous login, privilege, secret/KMS, or resource deployment spikes in GCP?',
    drillThrough: 'Remember: native ML excludes Secret Manager AccessSecretVersion data reads—pair with Rule P0-04 & G01!',
    emptyStateContract: 'No GCP ML Anomalies triggered in the Anomalies table during the selected window.',
    kql: buildGcpUebaAnomaliesKql('')
  }),
  ...kqlPanel({
    tab: 'UebaBehaviors',
    name: 'ueba-all-103-gcp-behaviors-explorer',
    title: '11.5 All 103 Official GCP Audit Logs Behaviors Explorer (SentinelBehaviorInfo + Entities + SupportingEvidence)',
    whatYouSee: 'Joins SentinelBehaviorInfo with SentinelBehaviorEntities across all 103 built-in GCP Audit Logs behaviors (WIF/IAM, Network/DNS, Secret Manager/KMS, Storage/BigQuery/Backup, GKE/Cloud Run/Vertex AI/MLflow), highlighting FirstSeen/HighVolume/UncommonValue/ThreatIntel explainability badges and raw-log SupportingEvidence.',
    question: 'Which aggregated or sequenced GCP behaviors and involved cloud entities occurred in the workspace?',
    drillThrough: 'Use SupportingEvidence and BehaviorId to pivot directly into the underlying GCPAuditLogs events.',
    emptyStateContract: 'No SentinelBehaviorInfo records for GCP Audit Logs in the selected window (enable New! Behaviors layer -> GCP Audit Logs).',
    kql: buildGcpUebaAllBehaviorsExplorerKql('')
  })
];

// Tab 12: Microsoft Defender for Cloud (CSPM) Posture, Vulns, Secrets & Attack Paths via Azure Resource Graph
const tab12Items = buildDfcPostureArgPanels({ prefix: 'SecOpsDfc', mdFn: md, runGate });

const workbook = {
  version: 'Notebook/1.0',
  $schema: 'https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json',
  defaultResourceIds: [],
  fallbackResourceIds: [],
  items: [
    md('header', secopsMainHeader),
    {
      type: 9,
      content: {
        version: 'KqlParameterItem/1.0',
        style: 'above',
        parameters: [
          dropdown('ExecutionMode', 'Execution mode', 'Review', [
            ['Review', 'Review only (zero queries executed)'],
            ['Run', 'Run active tab queries']
          ], false, 'Defaults to Review so opening the workbook executes zero queries until switched to Run.'),
          dropdown('ViewMode', 'View mode', 'Analyst', [
            ['Analyst', 'Analyst mode (drill-down + forensics)'],
            ['Executive', 'Executive mode (posture, SLA & coverage)']
          ], true),
          ...buildSubscriptionAndLawParameters(() => `d4e8c130-8cfc-4c28-99ac-${String(++seq).padStart(12, '0')}`),
          param('TimeRange', 'Time range', { durationMs: 86400000 }, {
            type: 4,
            isRequired: true,
            isGlobal: true,
            typeSettings: {
              allowCustom: true,
              selectableValues: [
                { durationMs: 3600000 }, { durationMs: 14400000 }, { durationMs: 86400000 },
                { durationMs: 259200000 }, { durationMs: 604800000 }, { durationMs: 1209600000 }, { durationMs: 2592000000 }
              ]
            }
          }),
          param('GcpProject', 'GCP Project ID (* = all)', '*', { isGlobal: true }),
          param('GcpLocation', 'GCP Region/Zone (* = all)', '*', { isGlobal: true }),
          dropdown('Severity', 'Minimum severity', '*', [
            ['*', 'All severities'], ['CRITICAL', 'CRITICAL'], ['HIGH', 'HIGH'], ['MEDIUM', 'MEDIUM'], ['LOW', 'LOW']
          ], true),
          dropdown('SourceTable', 'Source focus', '*', [
            ['*', 'All GCP sources'], ['GCPAuditLogs', 'GCPAuditLogs'], ['GCPIAM', 'GCPIAM'],
            ['GoogleCloudSCC', 'GoogleCloudSCC'], ['GCPVPCFlow', 'GCPVPCFlow'], ['GCPDNS', 'GCPDNS'],
            ['GCPLoadBalancerLogs_CL', 'GCPLoadBalancerLogs_CL'], ['GCPCDN', 'GCPCDN'],
            ['GKEAudit', 'GKEAudit'], ['GCPCloudRun', 'GCPCloudRun'], ['GCPCloudSQL', 'GCPCloudSQL'], ['GCPIDS', 'GCPIDS']
          ], true),
          param('SelectedPrincipal', 'Drill-through Principal (* = any)', '*', { isGlobal: true }),
          param('SelectedIp', 'Drill-through IP (* = any)', '*', { isGlobal: true }),
          dropdown('DfcEnvironment', 'DFC Cloud Environment', '*', [
            ['*', 'All Multicloud (GCP + Azure + AWS)'],
            ['gcp', 'GCP Only'],
            ['azure', 'Azure Only'],
            ['aws', 'AWS Only']
          ], true, 'Filters Tab 12 Defender for Cloud (Azure Resource Graph & GCP CSPM Showcase) posture, vulnerabilities, exposed secrets, and attack paths.'),
          dropdown('DfcPostureMode', 'DFC Posture Source', 'Hybrid', [
            ['Hybrid', 'Live ARG + GCP CSPM & Attack Paths Demo Showcase'],
            ['GcpDemoOnly', 'GCP CSPM & Attack Paths Demo Only (No Live GCP Connector Required)'],
            ['LiveARGOnly', 'Live Azure Resource Graph Only (Production)']
          ], true, 'Controls whether Tab 12 displays Live Azure Resource Graph, the Sentinel-correlated GCP CSPM & Attack Paths Demo Showcase, or both.'),
          param('_InternalHiddenHelper', 'Internal helper', 'Hidden', { isHiddenWhenLocked: true }),
          param('selectedTab', 'Active tab', 'Overview', { isHiddenWhenLocked: true, isGlobal: true })
        ]
      },
      name: 'global-parameters'
    },
    {
      type: 11,
      content: {
        version: 'LinkItem/1.0',
        style: 'tabs',
        links: tabDefs.map(([val, label]) => ({
          id: `tab-link-${val}`,
          cellValue: 'selectedTab',
          linkTarget: 'parameter',
          linkLabel: label,
          subTarget: val,
          style: 'link'
        }))
      },
      name: 'navigation-tabs'
    },
    tabGroup('Overview', '🎯 1. Executive & SOC Overview', '### 🎯 Section Overview: What You See in Executive & SOC Overview\nHigh-level GCP security posture KPIs, explicit 11-connector availability status, and risk-weighted GCP identities.', tab1Items),
    tabGroup('DataHealth', '🩺 2. Data Health & Connector SLA', '### 🩺 Section Overview: What You See in Data Health\nMonitors `SentinelHealth` CCF/PubSub errors, hourly ingestion anomalies, and workspace table plans.', tab2Items),
    tabGroup('IdentityControlPlane', '🔐 3. Identity & IAM Control Plane', '### 🔐 Section Overview: What You See in Identity & IAM\nTracks Org/Folder/Project `SetIamPolicy` bindings, static SA keys, Compute SSH metadata, keyless SA impersonation, and WIF exchanges.', tab3Items),
    tabGroup('SCC', '🛡️ 4. Security Command Center', '### 🛡️ Section Overview: What You See in Security Command Center\nDeduplicates `GoogleCloudSCC` findings by `FindingName` and ranks active threats by Attack Exposure score.', tab4Items),
    tabGroup('Network', '🌐 5. Network, Cloud IDS & Geolocation', '### 🌐 Section Overview: What You See in Network, Cloud IDS & Geolocation\nInteractive world map of external GCP threat origins, cross-cloud Threat IP scoring, `GCPVPCFlow` egress, and `GCPIDS` alerts.', tab5Items),
    tabGroup('DNS', '🔎 6. Cloud DNS Security', '### 🔎 Section Overview: What You See in Cloud DNS\nDetects `GCPDNS` long-label tunneling, TXT/NULL channels, NXDOMAIN DGA spikes, and Threat Intel domain hits.', tab6Items),
    tabGroup('WebEdge', '🧱 7. Cloud Armor WAF & Cloud CDN', '### 🧱 Section Overview: What You See in Cloud Armor & CDN\nAnalyzes `GCPLoadBalancerLogs_CL` and `GCPCDN` enforcement, preview-only rule matches, and deny-to-accept bypasses.', tab7Items),
    tabGroup('ContainersServerless', '📦 8. GKE, Cloud Run & Vertex AI', '### 📦 Section Overview: What You See in GKE, Cloud Run & AI\nMonitors `GKEAudit` pod exec/privileged workloads, `GCPCloudRun` image swaps & Langflow RCE probes, and `aiplatform.googleapis.com` Vertex AI calls.', tab8Items),
    tabGroup('DataSql', '🗄️ 9. Cloud Storage, BigQuery & Cloud SQL', '### 🗄️ Section Overview: What You See in Data & Databases\nTracks Secret Manager reads, GCS HMAC/object sweeps, BigQuery extract jobs, and `GCPCloudSQL` pgAudit / exposure events.', tab9Items),
    tabGroup('CoverageOperations', '⚙️ 10. Detection Coverage & Multicloud Pivot', '### ⚙️ Section Overview: What You See in Coverage & Multicloud\nLive GCP-only ARM Analytic Rule inventory, firing audit across all **30 pack rules**, and one-step pivot into Microsoft Entra ID, `AzureActivity`, and Defender XDR.', tab10Items),
    tabGroup('UebaBehaviors', '🧠 11. GCP UEBA, New! Behaviors Layer (103) & ML Anomalies', gcpUebaSectionOverviewMarkdown, tab11Items),
    tabGroup('DfcPosture', '🛡️ 12. Defender for Cloud (CSPM) Posture, Vulns, Secrets & Attack Paths', dfcPostureSectionOverviewMarkdown, tab12Items)
  ]
};

const outPath = path.join(__dirname, 'GCP-Security-Operations.workbook.json');
fs.writeFileSync(outPath, JSON.stringify(workbook, null, 2) + '\n');
console.log(`Built 12-tab GCP Security Operations workbook with ${secopsQueries.length} KQL panels + 6 ARG DFC panels + 2 ARM/Merge panels.`);
