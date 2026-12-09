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
  buildGcpGeoActivityMapKql,
  buildGcpGeoAttackOriginsMapKql,
  buildGcpGeoTopThreatIpsTableKql,
  buildGcpGeoMultiCountryPrincipalsKql
} = require('./ueba-and-arm-helpers.cjs');

const root = path.resolve(__dirname, '..');
const queriesDir = path.join(__dirname, 'queries');
fs.mkdirSync(queriesDir, { recursive: true });

const allRules = fs.readdirSync(path.join(root, 'analytics')).filter(f => f.endsWith('.yaml')).sort()
  .map(file => ({ file, ...YAML.parse(fs.readFileSync(path.join(root, 'analytics', file), 'utf8')) }));
const crossCloudRules = allRules.filter(r => r.file.startsWith('G0'));

let seq = 0;
let guideSeq = 0;
const savedQueries = [];
const runGate = { parameterName: 'ExecutionMode', comparison: 'isEqualTo', value: 'Run' };

const commonSetup = [
  'let Start = {TimeRange:start};',
  'let End = {TimeRange:end};',
  'let ProjectFilter = trim(" ", base64_decode_tostring("{GcpProject:base64}"));',
  'let SeedPrincipal = tolower(trim(" ", base64_decode_tostring("{PrincipalEmail:base64}")));',
  'let SeedIp = trim(" ", base64_decode_tostring("{CallerIp:base64}"));'
].join('\n');

const identityMapSetup = `let IdentityMap = union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('GCP_EntraIdentityMap'))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| project GcpPrincipalEmail=tolower(tostring(column_ifexists("GcpPrincipalEmail", ""))),
    EntraTenantId=tolower(tostring(column_ifexists("EntraTenantId", ""))),
    EntraObjectId=tolower(tostring(column_ifexists("EntraObjectId", ""))),
    EntraUPN=tolower(tostring(column_ifexists("EntraUPN", ""))),
    AzureSubscriptionId=tostring(column_ifexists("AzureSubscriptionId", ""));`;

const md = (name, json, vis = null) => ({
  type: 1,
  content: { json },
  ...(vis || {}),
  name
});

const kqlItem = ({ name, title, whatYouSee, viz = 'table', size = 0, tileSettings = null, mapSettings = null, kql }) => {
  const fullKql = `${commonSetup}\n${kql.trim()}\n| take 5000`;
  const idx = String(savedQueries.length + 1).padStart(2, '0');
  fs.writeFileSync(path.join(queriesDir, `${idx}-${name}.kql`), `${fullKql}\n`);
  savedQueries.push(name);

  return [
    md(`guide-${++guideSeq}-${name}`, `#### ${title}\n> **What you see:** ${whatYouSee}`, { conditionalVisibility: runGate }),
    {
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
        noDataMessage: 'No matching events in the selected TimeRange and seed filters.',
        gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
        ...(tileSettings ? { tileSettings } : {}),
        ...(mapSettings ? { mapSettings } : {}),
        showExportToExcel: true
      },
      conditionalVisibility: runGate,
      name
    }
  ];
};

const param = (name, label, value, extra = {}) => ({
  id: `e5f9d240-9dfd-4d39-89bd-${String(++seq).padStart(12, '0')}`,
  version: 'KqlParameterItem/1.0',
  name,
  label,
  type: 1,
  value,
  ...extra
});

const dropdown = (name, label, value, choices) => param(name, label, value, {
  type: 2,
  isRequired: true,
  jsonData: JSON.stringify(choices.map(([v, l]) => ({ value: v, label: l, selected: v === value }))),
  typeSettings: { additionalResourceOptions: [], showDefault: false }
});

const tabDefs = [
  ['Coverage', '📊 1. Coverage & KPIs'],
  ['Alerts', '🚨 2. GCP Rules & Incidents'],
  ['IdentityBridge', '🪪 3. Identity & WIF Bridge'],
  ['ScopeBlast', '💥 4. Project & Secret Scope'],
  ['GeoMap', '🌍 5. Geolocation & Source IPs'],
  ['UnifiedTimeline', '⏱️ 6. GCP-Entra-Azure Timeline'],
  ['DefenderXdr', '💻 7. Defender XDR & Supply Chain'],
  ['DataAiImpact', '🤖 8. Secrets, BigQuery & AI'],
  ['RuleDryRun', '🧪 9. Cross-Cloud Rule Dry-Run'],
  ['UebaAnomalies', '🧠 10. GCP UEBA & Behaviors (103)'],
  ['DfcPosture', '🛡️ 11. DFC Posture & Attack Paths']
];

const tabGroup = (key, title, overviewMd, items) => ({
  type: 12,
  content: {
    version: 'NotebookGroup/1.0',
    groupType: 'editable',
    title,
    items: [md(`overview-${key}`, overviewMd), ...items]
  },
  conditionalVisibility: { parameterName: 'selectedTab', comparison: 'isEqualTo', value: key },
  name: `group-${key}`
});

const mainHeader = [
  '# 🔎 GCP Cross-Cloud Incident Investigation, Geolocation, UEBA & Defender CSPM Workbook',
  '',
  '**Purpose:** Interactive 11-tab incident-response workbook for investigating **Google Cloud Platform** compromises and pivoting seamlessly into **Microsoft Entra ID** (`SigninLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`), **Azure ARM** (`AzureActivity`), **Microsoft Defender XDR** (`DeviceProcessEvents`, `DeviceFileEvents`, `UrlClickEvents`, `AlertEvidence`), **Sentinel UEBA / `New! Behaviors layer` (103 GCP Behaviors)**, and **Microsoft Defender for Cloud (CSPM) Azure Resource Graph Attack Paths & Posture**.',
  '',
  '---',
  '',
  '### 📋 Workbook Capabilities (11 Investigation Tabs)',
  '',
  '| Tab | Focus | Key Investigation Capability |',
  '|---|---|---|',
  '| **📊 1. Coverage & KPIs** | Executive KPIs & Watchlist Readiness | 6 KPI tiles + `GCP_ProjectCoverage` & `GCP_EntraIdentityMap` verification audit. |',
  '| **🚨 2. GCP Rules & Incidents** | GCP-Only Rule Inventory & Alerts | Live ARM rule inventory filtered **strictly to GCP**, plus `SecurityAlert` & `SecurityIncident` triage. |',
  '| **🪪 3. Identity & WIF Bridge** | Principal, SA & WIF Mapping | Maps `PrincipalEmail` & WIF `principalSubject` to Entra ObjectIds, Service Principals, and Azure Subscriptions. |',
  '| **💥 4. Project & Secret Scope** | Cross-Project Blast Radius | Enumerates every GCP project, service, and resource touched by the seed principal or IP. |',
  '| **🌍 5. Geolocation & Source IPs** | Dual World Maps & Multi-Country Replay | **2 interactive `greenRed` world maps** (All External Activity + Attack/Denied Origins), Threat IP table, and Multi-Country Token/SA Replay detector. |',
  '| **⏱️ 6. GCP-Entra-Azure Timeline** | Tri-Cloud Chronological Reconstruction | Single unified timeline across `GCPAuditLogs`, Entra `SigninLogs`/`AuditLogs`, and `AzureActivity` ARM mutations! |',
  '| **💻 7. Defender XDR & Supply Chain** | Endpoint, PyPI/npm/VSX & Apps Script Phish | Investigates LiteLLM `.pth`, npm Miasma/TeamPCP `gcloud` ADC theft, VSX backdoors, and Google Apps Script phishing clicks. |',
  '| **🤖 8. Secrets, BigQuery & AI** | Post-Exploit Crown-Jewel Impact | Audits Secret Manager `AccessSecretVersion`, Langflow/Cloud Run RCE, Vertex AI LLM-jacking, and BigQuery/GCS exfiltration. |',
  '| **🧪 9. Cross-Cloud Rule Dry-Run** | Live Dry-Run of Rules `G01`–`G10` | Evaluates candidate matches across all 10 cross-cloud detection patterns (`G01`–`G10`, including Entra SP -> GCP STS `ExchangeToken` -> `GenerateAccessToken` -> Secret Manager) before or alongside rule deployment. |',
  '| **🧠 10. GCP UEBA & Behaviors (103)** | `GCP Audit Logs` UEBA, `New! Behaviors layer` (103) & 6 ML Anomalies | Inspects `BehaviorAnalytics`, `SentinelBehaviorInfo` network & all **103 official GCP behaviors** (`SentinelBehaviorEntities` + `SupportingEvidence`), and all **6 built-in GCP ML `Anomalies`**. |',
  '| **🛡️ 11. DFC Posture & Attack Paths** | Defender for Cloud / CSPM via Azure Resource Graph | Queries `securityresources` across selected **Subscriptions** for Cloud Secure Score, Multicloud Connectors, **Misconfigurations** (Risk Factors + Attack Paths + Owner), **Vulnerabilities** (CVEs + CVSS + Exploitability), **Exposed Secrets** (SAS tokens, SSH keys, plaintext credentials), and **Exploitable Attack Paths** (`microsoft.security/attackpaths`). |',
  '',
  '---',
  '',
  '### 🧩 Requirements & Prerequisites',
  '- **⚠️ Telemetry Volume, Cost & Burst-Limit Notice:** Enabling the telemetry needed for this investigation can **materially increase log volume and cost**: Data Access audit logs are **disabled by default** for most Google Cloud services and can be high-volume, and unfiltered Data Access ingestion can encounter **burst limits**. Scope Data Access audit logs to target security services (`sts`, `iam`, `iamcredentials`, `secretmanager`, `cloudkms`, `storage`, `bigquery`, `sqladmin`) and filter at the Cloud Logging sink before Pub/Sub export.\n- **Multi-Subscription & Multi-LAW Scope:** Filter by **`☁️ Subscriptions`** to discover and multi-select **`🗂️ Log Analytics Workspaces (LAW)`** across subscriptions (for example, correlating a Sentinel GCP LAW in Subscription A with an Entra / `AzureActivity` LAW in Subscription B).\n- **Default Safe Mode:** Opens in **`Review`** mode (zero queries executed until switched to **`Run`**).\n- **Resilient Queries:** Missing optional connectors or empty watchlists never break panels (`union isfuzzy=true` + `column_ifexists(...)`).\n- **Seed Filters:** Leave `PrincipalEmail` and `CallerIp` as `*` for workspace-wide discovery, or paste a compromised email / service account / IP to scope all 10 tabs.'
].join('\n');

const tab1 = [
  ...kqlItem({
    name: 'executive-kpi-tiles',
    title: '1.1 Cross-Cloud Investigation KPI Summary Tiles',
    whatYouSee: 'Six summary tiles showing High/Critical GCP alerts, denied GCP API calls, unmapped active GCP principals, cross-cloud AzureActivity+GCP overlap actors, external geo countries, and GCP UEBA/Anomaly hits.',
    viz: 'tiles',
    size: 4,
    tileSettings: defaultTileSettings,
    kql: `${identityMapSetup}
let Audit = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), Status=todynamic(Status))
| where ProjectFilter in ("", "*") or ProjectId == ProjectFilter;
let HighAlerts = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime, SystemAlertId:string, AlertName:string, AlertSeverity:string)[]),
  (SecurityAlert | where TimeGenerated between (Start .. End) | project TimeGenerated, SystemAlertId, AlertName, AlertSeverity)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| where AlertName has_any ("GCP", "Google Cloud") and AlertSeverity in ("High", "Critical") | count);
let DeniedCalls = toscalar(Audit | where tostring(Status.code) !in ("", "0", "OK", "200") | count);
let ActiveActors = Audit | extend GcpPrincipalEmail=tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")) | where isnotempty(GcpPrincipalEmail) | distinct GcpPrincipalEmail;
let UnmappedActors = toscalar(ActiveActors | join kind=leftanti IdentityMap on GcpPrincipalEmail | count);
let AzCallers = union isfuzzy=true (datatable(Caller:string)[]), (AzureActivity | where TimeGenerated between (Start .. End) | project Caller=tolower(Caller)) | where isnotempty(Caller) | distinct GcpPrincipalEmail=Caller;
let DualCloudActors = toscalar(ActiveActors | join kind=inner AzCallers on GcpPrincipalEmail | count);
let ExtCountries = toscalar(Audit | extend Ip=tostring(RequestMetadata.callerIp) | where isnotempty(Ip) and isnotnull(parse_ipv4(Ip)) and not(ipv4_is_private(Ip)) | extend C=tostring(geo_info_from_ip_address(Ip).country) | where isnotempty(C) | summarize dcount(C));
let UebaSignals = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime)[]),
  (BehaviorAnalytics | where TimeGenerated between (Start .. End) and (EventSource =~ "GCP Audit Logs" or NativeTableName =~ "GCPAuditLogs") and InvestigationPriority > 0 | project TimeGenerated),
  (Anomalies | where TimeGenerated between (Start .. End) and AnomalyTemplateName has "GCP" | project TimeGenerated) | count);
print
  M1="🔴 High/Crit GCP Alerts", V1=HighAlerts,
  M2="❌ Denied GCP API Calls", V2=DeniedCalls,
  M3="🟠 Unmapped GCP Principals", V3=UnmappedActors,
  M4="🔄 Dual GCP+Azure Actors", V4=DualCloudActors,
  M5="🌍 External Countries", V5=ExtCountries,
  M6="🧠 GCP UEBA & Anomalies", V6=UebaSignals
| project Metric=pack_array(M1,M2,M3,M4,M5,M6), Value=pack_array(V1,V2,V3,V4,V5,V6)
| mv-expand Metric to typeof(string), Value to typeof(long)`
  }),
  ...kqlItem({
    name: 'project-and-watchlist-coverage',
    title: '1.2 GCP Project Coverage & Watchlist Mapping Audit',
    whatYouSee: 'Compares active GCP ProjectIds observed in GCPAuditLogs against expected projects in GCP_ProjectCoverage to highlight unmonitored or shadow GCP projects.',
    kql: `
let ExpectedProj = union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('GCP_ProjectCoverage'))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| project GCPProjectId=tostring(column_ifexists("GCPProjectId", "")), Env=tostring(column_ifexists("Environment", "")), Owner=tostring(column_ifexists("OwnerTeam", ""));
let ObservedProj = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, PrincipalEmail:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, PrincipalEmail)
| where isnotempty(ProjectId)
| summarize Events=count(), DistinctPrincipals=dcount(PrincipalEmail), LastSeenUtc=max(TimeGenerated) by GCPProjectId=ProjectId;
ObservedProj
| join kind=fullouter ExpectedProj on GCPProjectId
| extend ProjectId = coalesce(GCPProjectId, GCPProjectId1),
    CoverageState = case(isempty(GCPProjectId1), "🟠 UNDOCUMENTED_ACTIVE_PROJECT", isempty(GCPProjectId), "🔴 SILENT_EXPECTED_PROJECT", "🟢 VERIFIED_ACTIVE")
| project ProjectId, CoverageState, Events=coalesce(Events, long(0)), DistinctPrincipals=coalesce(DistinctPrincipals, long(0)), LastSeenUtc, Env=coalesce(Env, "Unmapped"), Owner=coalesce(Owner, "Unmapped")
| order by Events desc`
  })
];

const tab2RuleGuide = md(
  `guide-${++guideSeq}-crosscloud-installed-gcp-rules`,
  '#### 2.1 Installed GCP Sentinel Analytic Rule Definitions (Filtered Strictly to GCP)\n> **What you see:** Live ARM inventory of installed Sentinel Analytic Rules filtered strictly to Google Cloud Platform rules.',
  { conditionalVisibility: runGate }
);

const tab2 = [
  ...gcpOnlyAlertRulesArmItems({
    prefix: 'crosscloud-tab2',
    guideItem: tab2RuleGuide,
    title: '2.1 Installed GCP Sentinel Analytic Rule Definitions (ARM Live)',
    runGate
  }),
  ...kqlItem({
    name: 'gcp-alerts-and-incidents',
    title: '2.2 Triggered GCP & Cross-Cloud Security Alerts',
    whatYouSee: 'Deduplicated SecurityAlert records referencing GCP tables, principals, or rule names.',
    kql: `
union isfuzzy=true
  (datatable(TimeGenerated:datetime, SystemAlertId:string, AlertName:string, AlertSeverity:string, ProductName:string, Status:string, Entities:string, ExtendedProperties:string)[]),
  (SecurityAlert | where TimeGenerated between (Start .. End) | project TimeGenerated, SystemAlertId, AlertName, AlertSeverity, ProductName, Status, Entities, ExtendedProperties)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| where AlertName has_any ("GCP", "Google Cloud", "GKE", "BigQuery", "Cloud Armor", "Cloud Run")
    or tostring(ExtendedProperties) has_any ("GCPAuditLogs", "GoogleCloudSCC", "GCPIAM", "GKEAudit")
| project TimeGenerated, AlertSeverity, AlertName, Status, ProductName, SystemAlertId, Entities
| order by TimeGenerated desc`
  })
];

const tab3 = [
  ...kqlItem({
    name: 'session-identity-bridge',
    title: '3.1 GCP Principal, Service Account & WIF Subject <-> Microsoft Entra Identity Bridge',
    whatYouSee: 'Links observed GCP callers (human emails, service accounts, WIF subjects) to verified Microsoft Entra ObjectIds, UPNs, and Azure Subscriptions in GCP_EntraIdentityMap.',
    kql: `${identityMapSetup}
union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, MethodName:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), MethodName)
| extend GcpPrincipalEmail = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    WifSubject = tostring(AuthenticationInfo.principalSubject),
    CallerIp = tostring(RequestMetadata.callerIp)
| where isnotempty(GcpPrincipalEmail)
    and (SeedPrincipal in ("", "*") or GcpPrincipalEmail contains SeedPrincipal)
    and (SeedIp in ("", "*") or CallerIp == SeedIp)
| summarize Events=count(), Projects=make_set(ProjectId, 6), CallerIps=make_set(CallerIp, 6), SampleMethods=make_set(MethodName, 6), WifSubject=take_any(WifSubject)
    by GcpPrincipalEmail
| join kind=leftouter IdentityMap on GcpPrincipalEmail
| extend BridgeStatus = iff(isnotempty(EntraObjectId), "🟢 Verified Entra Bridge", "🟠 Unmapped GCP Identity")
| project BridgeStatus, GcpPrincipalEmail, EntraUPN=coalesce(EntraUPN, ""), EntraObjectId=coalesce(EntraObjectId, ""), AzureSubscriptionId=coalesce(AzureSubscriptionId, ""), WifSubject, Events, Projects, CallerIps, SampleMethods
| order by Events desc`
  })
];

const tab4 = [
  ...kqlItem({
    name: 'cross-project-blast-radius',
    title: '4.1 Cross-Project & Sensitive API Blast Radius for Seed Principal / IP',
    whatYouSee: 'Summarizes every GCP Project, ServiceName, MethodName, and denied vs succeeded call count for the selected PrincipalEmail / CallerIp.',
    kql: `
union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, GCPResourceName:string, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), GCPResourceName, Status=todynamic(Status))
| extend Actor = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    CallerIp = tostring(RequestMetadata.callerIp),
    IsErr = tostring(Status.code) !in ("", "0", "OK", "200")
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
    and (SeedPrincipal in ("", "*") or Actor contains SeedPrincipal)
    and (SeedIp in ("", "*") or CallerIp == SeedIp)
| summarize Events=count(), DeniedCalls=countif(IsErr), DistinctResources=dcount(GCPResourceName), SampleResources=make_set(GCPResourceName, 6), LastSeenUtc=max(TimeGenerated)
    by ProjectId, ServiceName, MethodName, Actor, CallerIp
| order by DeniedCalls desc, Events desc`
  })
];

const tab5 = [
  ...kqlItem({
    name: 'geo-gcp-activity-map',
    title: '5.1 🌍 World Map — All External GCP API Caller Locations',
    whatYouSee: 'Interactive LatLong world bubble map of all external public CallerIp addresses observed in GCPAuditLogs, colored by denied-call ratio.',
    viz: 'map',
    mapSettings: buildWorldMapSettings({ sizeCol: 'TotalEvents', colorCol: 'RiskRate', labelCol: 'City' }),
    kql: buildGcpGeoActivityMapKql('', 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  }),
  ...kqlItem({
    name: 'geo-attack-origins-map',
    title: '5.2 🌍 World Map — High-Risk GCP Threat, Secret/IAM & Cloud IDS Origins',
    whatYouSee: 'Interactive world heatmap focusing specifically on denied probes, Secret Manager reads, IAM mutations, active SCC findings, and Cloud IDS alerts.',
    viz: 'map',
    mapSettings: buildWorldMapSettings({ sizeCol: 'SuspiciousEvents', colorCol: 'ThreatScore', labelCol: 'City' }),
    kql: buildGcpGeoAttackOriginsMapKql('', 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  }),
  ...kqlItem({
    name: 'geo-top-threat-ips',
    title: '5.3 Top External Threat Source IPs Across GCP, Entra ID & AzureActivity',
    whatYouSee: 'Ranks external public IPs by composite ThreatScore and highlights IPs active simultaneously in GCP and Microsoft Entra / Azure ARM.',
    kql: buildGcpGeoTopThreatIpsTableKql('', identityMapSetup, 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  }),
  ...kqlItem({
    name: 'geo-multicountry-principals',
    title: '5.4 Impossible-Travel / Multi-Country GCP Principals & Service Accounts',
    whatYouSee: 'Detects human principals or service accounts authenticating from >= 2 distinct countries within the selected window (strong indicator of stolen OAuth/SA token replay).',
    kql: buildGcpGeoMultiCountryPrincipalsKql('', identityMapSetup, 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  })
];

const tab6 = [
  ...kqlItem({
    name: 'unified-gcp-entra-azureactivity-timeline',
    title: '6.1 Unified Chronological Timeline: GCPAuditLogs + Entra SigninLogs/AuditLogs + AzureActivity',
    whatYouSee: 'Single time-ordered forensic timeline reconstructing an actor or IP across Google Cloud, Microsoft Entra ID, and Azure Resource Manager.',
    kql: `
let GcpLeg = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, GCPResourceName:string, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), GCPResourceName, Status=todynamic(Status))
| extend Actor=tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")), Ip=tostring(RequestMetadata.callerIp)
| project EventTime=TimeGenerated, Plane="🔵 GCP_AuditLogs", Scope=ProjectId, Actor, Ip, Action=strcat(ServiceName, ":", MethodName), Target=GCPResourceName, Result=iff(tostring(Status.code) in ("","0","OK","200"), "Success", tostring(Status.code));
let EntraLeg = union isfuzzy=true
  (datatable(TimeGenerated:datetime, UserPrincipalName:string, IPAddress:string, AppDisplayName:string, ResultType:string)[]),
  (SigninLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType)
| project EventTime=TimeGenerated, Plane="🟣 Entra_SigninLogs", Scope="EntraTenant", Actor=tolower(UserPrincipalName), Ip=IPAddress, Action=strcat("SignIn:", AppDisplayName), Target=AppDisplayName, Result=iff(ResultType=="0", "Success", ResultType);
let AzLeg = union isfuzzy=true
  (datatable(TimeGenerated:datetime, SubscriptionId:string, Caller:string, CallerIpAddress:string, OperationNameValue:string, _ResourceId:string, ActivityStatusValue:string)[]),
  (AzureActivity | where TimeGenerated between (Start .. End) | project TimeGenerated, SubscriptionId, Caller, CallerIpAddress, OperationNameValue, _ResourceId, ActivityStatusValue)
| project EventTime=TimeGenerated, Plane="🟢 Azure_ARM_Activity", Scope=SubscriptionId, Actor=tolower(Caller), Ip=CallerIpAddress, Action=OperationNameValue, Target=_ResourceId, Result=ActivityStatusValue;
union GcpLeg, EntraLeg, AzLeg
| where isnotempty(Actor)
    and (SeedPrincipal in ("", "*") or Actor contains SeedPrincipal)
    and (SeedIp in ("", "*") or Ip == SeedIp)
| order by EventTime desc`
  })
];

const tab7 = [
  ...kqlItem({
    name: 'defender-xdr-supplychain-and-phishing-pivot',
    title: '7.1 Defender XDR Endpoint Supply-Chain (.pth / npm / VSX gcloud Theft) & Google Apps Script Phishing Pivot',
    whatYouSee: 'Surfaces Defender for Endpoint file/process touches on gcloud ADC credentials or Python .pth hooks, Safe Links clicks on script.google.com, and XDR AlertEvidence for the investigated user.',
    kql: `
let MdeCreds = union isfuzzy=true
  (datatable(Timestamp:datetime, DeviceName:string, InitiatingProcessAccountUpn:string, InitiatingProcessFileName:string, FileName:string, FolderPath:string)[]),
  (DeviceFileEvents | where Timestamp between (Start .. End) | project Timestamp, DeviceName, InitiatingProcessAccountUpn, InitiatingProcessFileName, FileName, FolderPath)
| where FileName in~ ("application_default_credentials.json", "credentials.db", "access_tokens.db", "google_compute_engine", "sitecustomize.py") or FileName endswith ".pth"
| project EventTime=Timestamp, Signal="🔴 MDE_GcloudOrPthFileTouch", Actor=tolower(InitiatingProcessAccountUpn), DeviceOrSource=DeviceName, Detail=strcat(InitiatingProcessFileName, " -> ", FolderPath, "/", FileName);
let AppsScript = union isfuzzy=true
  (datatable(TimeGenerated:datetime, AccountUpn:string, IPAddress:string, Url:string, ActionType:string)[]),
  (UrlClickEvents | where TimeGenerated between (Start .. End) | project TimeGenerated, AccountUpn, IPAddress, Url, ActionType)
| where Url has_any ("script.google.com", "script.googleusercontent.com")
| project EventTime=TimeGenerated, Signal="🟠 SafeLinks_GoogleAppsScriptClick", Actor=tolower(AccountUpn), DeviceOrSource=IPAddress, Detail=strcat(ActionType, ": ", Url);
let XdrAlerts = union isfuzzy=true
  (datatable(Timestamp:datetime, AccountUpn:string, DeviceName:string, Title:string, Severity:string)[]),
  (AlertEvidence | where Timestamp between (Start .. End) | project Timestamp, AccountUpn, DeviceName, Title, Severity)
| where isnotempty(AccountUpn)
| project EventTime=Timestamp, Signal=strcat("🚨 XDR_Alert_", Severity), Actor=tolower(AccountUpn), DeviceOrSource=DeviceName, Detail=Title;
union MdeCreds, AppsScript, XdrAlerts
| where SeedPrincipal in ("", "*") or Actor contains SeedPrincipal
| order by EventTime desc`
  })
];

const tab8 = [
  ...kqlItem({
    name: 'secrets-bigquery-and-vertex-ai-impact',
    title: '8.1 Post-Compromise Impact: Secret Manager, BigQuery Exports, GCS & Vertex AI / Langflow',
    whatYouSee: 'Lists concrete post-exploitation actions on crown-jewel data and AI services (AccessSecretVersion, BigQuery InsertJob/TableDataService.List, GCS object reads/HMAC keys, and Vertex AI calls).',
    kql: `
union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, GCPResourceName:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), GCPResourceName)
| where ServiceName in ("secretmanager.googleapis.com", "bigquery.googleapis.com", "storage.googleapis.com", "aiplatform.googleapis.com", "cloudkms.googleapis.com")
| extend Actor = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    CallerIp = tostring(RequestMetadata.callerIp)
| where (ProjectFilter in ("", "*") or ProjectId == ProjectFilter)
    and (SeedPrincipal in ("", "*") or Actor contains SeedPrincipal)
    and (SeedIp in ("", "*") or CallerIp == SeedIp)
| summarize Events=count(), DistinctTargets=dcount(GCPResourceName), SampleTargets=make_set(GCPResourceName, 8), LastSeenUtc=max(TimeGenerated)
    by ProjectId, ServiceName, MethodName, Actor, CallerIp
| order by DistinctTargets desc, Events desc`
  })
];

const tab9 = [
  ...kqlItem({
    name: 'crosscloud-rules-candidate-summary',
    title: '9.1 Cross-Cloud Detection Patterns (G01–G10) Candidate Signal Matrix',
    whatYouSee: 'Summarizes live signal counts across the 10 cross-cloud detection families (including G09 Entra SP -> GCP STS ExchangeToken -> GenerateAccessToken -> Secret Manager and G10 Machine-Speed Workload Burst).',
    kql: `
let GcpEvents = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ServiceName:string, MethodName:string, PrincipalEmail:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ServiceName, MethodName, PrincipalEmail);
let G01_SecretsAndTokens = toscalar(GcpEvents | where MethodName has_any ("AccessSecretVersion", "GenerateAccessToken") | count);
let G02_EndpointHooks = toscalar(union isfuzzy=true (datatable(FileName:string)[]), (DeviceFileEvents | where Timestamp between (Start .. End) | project FileName) | where FileName in~ ("application_default_credentials.json", "credentials.db", "sitecustomize.py") or FileName endswith ".pth" | count);
let G03_AppsScriptClicks = toscalar(union isfuzzy=true (datatable(Url:string)[]), (UrlClickEvents | where TimeGenerated between (Start .. End) | project Url) | where Url has_any ("script.google.com", "script.googleusercontent.com") | count);
let G04_LangflowProbes = toscalar(union isfuzzy=true (datatable(RequestUrl:string)[]), (GCPLoadBalancerLogs_CL | where TimeGenerated between (Start .. End) | project RequestUrl) | where RequestUrl matches regex @"(?i)(/api/v1/validate/code|/api/v1/custom_component|/gradio_api/)" | count);
let G07_AzurePrivOps = toscalar(union isfuzzy=true (datatable(OperationNameValue:string)[]), (AzureActivity | where TimeGenerated between (Start .. End) | project OperationNameValue) | where OperationNameValue has_any ("roleAssignments/write", "elevateAccess/action", "runCommand/action") | count);
let G08_LogSinkTamper = toscalar(GcpEvents | where ServiceName == "logging.googleapis.com" and MethodName has_any ("DeleteSink", "UpdateSink", "CreateExclusion", "UpdateExclusion") | count);
let G09_StsExchangeAndMint = toscalar(GcpEvents | where ServiceName in ("sts.googleapis.com", "iamcredentials.googleapis.com") and MethodName has_any ("ExchangeToken", "GenerateAccessToken") | count);
let G10_DestructiveOrKmsDestroy = toscalar(GcpEvents | where MethodName has_any ("DestroyCryptoKeyVersion", "DeleteBackup", "backupRuns.delete") | count);
union
  (print RuleCode="G01", PatternDescription="Risky Entra Sign-In -> GCP Secret Manager / SA Token Minting", CandidateSignals=tolong(G01_SecretsAndTokens)),
  (print RuleCode="G02", PatternDescription="PyPI/npm/VSX Endpoint gcloud & .pth Credential Theft Signals", CandidateSignals=tolong(G02_EndpointHooks)),
  (print RuleCode="G03", PatternDescription="Google Apps Script Evasive Phishing Click Signals", CandidateSignals=tolong(G03_AppsScriptClicks)),
  (print RuleCode="G04", PatternDescription="Langflow CVE-2026-0768 / AI Platform Ingress Exploit Probes", CandidateSignals=tolong(G04_LangflowProbes)),
  (print RuleCode="G07", PatternDescription="AzureActivity Privileged ARM Operations Eligible for GCP Correlation", CandidateSignals=tolong(G07_AzurePrivOps)),
  (print RuleCode="G08", PatternDescription="GCP Cloud Logging Sink / Exclusion Tampering Events", CandidateSignals=tolong(G08_LogSinkTamper)),
  (print RuleCode="G09", PatternDescription="Entra SP -> GCP STS ExchangeToken -> GenerateAccessToken -> Secret Manager", CandidateSignals=tolong(G09_StsExchangeAndMint)),
  (print RuleCode="G10", PatternDescription="Machine-Speed Workload Burst & Backup/KMS Recovery-Denial Signals", CandidateSignals=tolong(G10_DestructiveOrKmsDestroy))
| order by CandidateSignals desc`
  })
];

const tab10 = [
  ...kqlItem({
    name: 'ueba-layer-readiness',
    title: '10.1 GCP UEBA, Behaviors Layer & ML Anomalies Readiness',
    whatYouSee: 'Verifies active GCP behavioral data across BehaviorAnalytics, Anomalies, SentinelBehaviorInfo, and SentinelBehaviorEntities.',
    kql: buildGcpUebaReadinessKql('')
  }),
  ...kqlItem({
    name: 'ueba-gcp-network-layer',
    title: '10.2 GCP Audit Logs UEBA Network Layer & Live Network Control-Plane Fallback',
    whatYouSee: 'Displays GCP network behaviors from SentinelBehaviorInfo plus live GCPAuditLogs VPC firewall, Cloud Armor, route, peering, and DNS mutations.',
    kql: buildGcpUebaNetworkLayerKql('', 'ProjectFilter in ("", "*") or ProjectId == ProjectFilter')
  }),
  ...kqlItem({
    name: 'ueba-classic-priority',
    title: '10.3 Classic UEBA Priority Queue (BehaviorAnalytics for GCP Audit Logs)',
    whatYouSee: 'Ranks GCP Audit Logs behavioral anomalies by InvestigationPriority (0–10) with first-time country and peer insights.',
    kql: buildGcpUebaClassicPriorityKql('')
  }),
  ...kqlItem({
    name: 'ueba-gcp-anomalies-detected',
    title: '10.4 Triggered GCP ML UEBA Anomalies (All 6 Built-In GCP Templates)',
    whatYouSee: 'Shows triggered ML anomalies in the Anomalies table for GCP logins, privileged IAM actions, Secret/KMS admin, resource deployment spikes, and infrastructure usage.',
    kql: buildGcpUebaAnomaliesKql('')
  }),
  ...kqlItem({
    name: 'ueba-all-103-gcp-behaviors-explorer',
    title: '10.5 All 103 Official GCP Audit Logs Behaviors Explorer (SentinelBehaviorInfo + Entities + SupportingEvidence)',
    whatYouSee: 'Explores all 103 official GCP Audit Logs behaviors from the New! Behaviors layer joined with SentinelBehaviorEntities, including FirstSeen/HighVolume/UncommonValue/ThreatIntel explainability badges and raw-log SupportingEvidence.',
    kql: buildGcpUebaAllBehaviorsExplorerKql('')
  })
];

const tab11 = buildDfcPostureArgPanels({ prefix: 'CrossCloudDfc', mdFn: md, runGate });

const workbook = {
  version: 'Notebook/1.0',
  $schema: 'https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json',
  defaultResourceIds: [],
  fallbackResourceIds: [],
  items: [
    md('header', mainHeader),
    {
      type: 9,
      content: {
        version: 'KqlParameterItem/1.0',
        style: 'above',
        parameters: [
          dropdown('ExecutionMode', 'Execution mode', 'Review', [
            ['Review', 'Review only (zero queries executed)'],
            ['Run', 'Run investigation queries']
          ]),
          ...buildSubscriptionAndLawParameters(() => `e5f9d240-9dfd-4d39-89bd-${String(++seq).padStart(12, '0')}`),
          param('TimeRange', 'Time range', { durationMs: 604800000 }, {
            type: 4,
            isRequired: true,
            isGlobal: true,
            typeSettings: {
              allowCustom: true,
              selectableValues: [
                { durationMs: 3600000 }, { durationMs: 86400000 }, { durationMs: 259200000 },
                { durationMs: 604800000 }, { durationMs: 1209600000 }, { durationMs: 2592000000 }
              ]
            }
          }),
          param('GcpProject', 'GCP Project ID (* = all)', '*'),
          param('PrincipalEmail', 'Seed Principal / SA Email (* = all)', '*'),
          param('CallerIp', 'Seed Caller IP (* = all)', '*'),
          dropdown('DfcEnvironment', 'DFC Cloud Environment', '*', [
            ['*', 'All Multicloud (GCP + Azure + AWS)'],
            ['gcp', 'GCP Only'],
            ['azure', 'Azure Only'],
            ['aws', 'AWS Only']
          ]),
          dropdown('DfcPostureMode', 'DFC Posture Source', 'Hybrid', [
            ['Hybrid', 'Live ARG + GCP CSPM & Attack Paths Demo Showcase'],
            ['GcpDemoOnly', 'GCP CSPM & Attack Paths Demo Only (No Live GCP Connector Required)'],
            ['LiveARGOnly', 'Live Azure Resource Graph Only (Production)']
          ]),
          param('_InternalHiddenHelper', 'Internal helper', 'Hidden', { isHiddenWhenLocked: true }),
          param('selectedTab', 'Active tab', 'Coverage', { isHiddenWhenLocked: true })
        ]
      },
      name: 'investigation-parameters'
    },
    {
      type: 11,
      content: {
        version: 'LinkItem/1.0',
        style: 'tabs',
        links: tabDefs.map(([val, label]) => ({
          id: `inv-tab-${val}`,
          cellValue: 'selectedTab',
          linkTarget: 'parameter',
          linkLabel: label,
          subTarget: val,
          style: 'link'
        }))
      },
      name: 'investigation-tabs'
    },
    tabGroup('Coverage', '📊 1. Coverage & Executive KPIs', '### 📊 Section Overview: What You See in Coverage & KPIs\nExecutive KPI tiles and active GCP project vs Watchlist coverage verification.', tab1),
    tabGroup('Alerts', '🚨 2. GCP Analytic Rules & Incidents', '### 🚨 Section Overview: What You See in GCP Rules & Incidents\nLive GCP-only ARM Analytic Rule inventory and triggered GCP `SecurityAlert` triage.', tab2),
    tabGroup('IdentityBridge', '🪪 3. Identity, Service Account & WIF Bridge', '### 🪪 Section Overview: What You See in Identity & WIF Bridge\nBridges GCP principals and WIF subjects to verified Microsoft Entra identities and Azure subscriptions.', tab3),
    tabGroup('ScopeBlast', '💥 4. Cross-Project & Sensitive API Scope', '### 💥 Section Overview: What You See in Project & Secret Scope\nQuantifies every project, service, and method touched by the investigated identity or IP.', tab4),
    tabGroup('GeoMap', '🌍 5. Geolocation Maps & External Source IPs', '### 🌍 Section Overview: What You See in Geolocation & Source IPs\nDual interactive `LatLong` world maps, cross-cloud Threat IP scoring, and multi-country token replay detection.', tab5),
    tabGroup('UnifiedTimeline', '⏱️ 6. GCP <-> Entra ID <-> AzureActivity Timeline', '### ⏱️ Section Overview: What You See in Unified Timeline\nChronological tri-cloud reconstruction across Google Cloud, Microsoft Entra ID, and Azure ARM.', tab6),
    tabGroup('DefenderXdr', '💻 7. Defender XDR, Supply-Chain & Phishing Pivot', '### 💻 Section Overview: What You See in Defender XDR Pivot\nCorrelates LiteLLM `.pth`, npm Miasma/TeamPCP `gcloud` credential access, VSX backdoors, and Google Apps Script phishing clicks.', tab7),
    tabGroup('DataAiImpact', '🤖 8. Secret Manager, BigQuery, GCS & Vertex AI Impact', '### 🤖 Section Overview: What You See in Crown-Jewel & AI Impact\nAudits post-exploitation access to Secret Manager, BigQuery, Cloud Storage, and Vertex AI.', tab8),
    tabGroup('RuleDryRun', '🧪 9. Cross-Cloud Rules (G01–G10) Candidate Dry-Run', '### 🧪 Section Overview: What You See in Cross-Cloud Rule Dry-Run\nEvaluates workspace signal volume across the 10 cross-cloud detection families.', tab9),
    tabGroup('UebaAnomalies', '🧠 10. GCP UEBA, New! Behaviors Layer (103) & ML Anomalies', gcpUebaSectionOverviewMarkdown, tab10),
    tabGroup('DfcPosture', '🛡️ 11. Defender for Cloud (CSPM) Posture, Vulns, Secrets & Attack Paths', dfcPostureSectionOverviewMarkdown, tab11)
  ]
};

const outPath = path.join(__dirname, 'GCP-CrossCloud-Investigation.workbook.json');
fs.writeFileSync(outPath, JSON.stringify(workbook, null, 2) + '\n');
console.log(`Built 11-tab GCP Cross-Cloud Investigation workbook with ${savedQueries.length} KQL panels + 6 ARG DFC panels + 1 ARM/Merge rule inventory.`);
