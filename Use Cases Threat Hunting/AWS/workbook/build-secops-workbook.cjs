const fs = require('node:fs');
const path = require('node:path');
const YAML = require('../validation/node_modules/yaml');
const {
  defaultGridFormatters,
  defaultTileSettings,
  buildWorldMapSettings,
  awsOnlyAlertRulesArmItems,
  uebaSectionOverviewMarkdown,
  buildUebaReadinessKql,
  buildUebaNetworkLayerKql,
  buildUebaClassicPriorityKql,
  buildUebaAwsAnomaliesKql,
  buildUebaAllBehaviorsExplorerKql,
  buildSecOpsKpiTilesKql,
  buildGeoAttackOriginsMapKql,
  buildGeoTopThreatIpsTableKql
} = require('./ueba-and-arm-helpers.cjs');

const root = path.resolve(__dirname, '..');

// 1. Export standalone KQL files 1:1 from every YAML rule in analytics/ -> analytics-kql/
const analyticsDir = path.join(root, 'analytics');
const analyticsKqlDir = path.join(root, 'analytics-kql');
fs.mkdirSync(analyticsKqlDir, { recursive: true });
const allRules = [];
for (const file of fs.readdirSync(analyticsDir).filter(f => f.endsWith('.yaml')).sort()) {
  const parsed = YAML.parse(fs.readFileSync(path.join(analyticsDir, file), 'utf8'));
  allRules.push({ file, ...parsed });
  const kqlOut = [
    `// Standalone KQL for Analytic Rule: ${parsed.name}`,
    `// Rule File: analytics/${file} | Rule ID: ${parsed.id} | Severity: ${parsed.severity}`,
    `// Schedule: ${parsed.queryFrequency} / Lookback: ${parsed.queryPeriod} | REVIEW ONLY - Do not deploy/schedule without approval.`,
    parsed.query.trim(),
    ''
  ].join('\n');
  fs.writeFileSync(path.join(analyticsKqlDir, file.replace(/\.yaml$/, '.kql')), kqlOut);
}

// 2. Build the 10-Tab AWS Security Operations Workbook (Prompt 8.10 + Dashboard Engineering Principles)
let seq = 0;
const nextId = prefix => `${prefix}-${String(++seq).padStart(4, '0')}`;
const runGate = { parameterName: 'ExecutionMode', comparison: 'isEqualTo', value: 'Run' };
const analystGate = {
  parameterName: 'ExecutionMode',
  comparison: 'isEqualTo',
  value: 'Run'
};

const commonHeader = [
  'let Start = {TimeRange:start};',
  'let End = {TimeRange:end};',
  'let OrgFilter = base64_decode_tostring("{Organization:base64}");',
  'let AccountFilter = base64_decode_tostring("{AwsAccount:base64}");',
  'let RegionFilter = base64_decode_tostring("{AwsRegion:base64}");',
  'let EnvFilter = base64_decode_tostring("{Environment:base64}");',
  'let WorkloadFilter = base64_decode_tostring("{Workload:base64}");',
  'let SeverityFilter = base64_decode_tostring("{Severity:base64}");',
  'let SourceFilter = base64_decode_tostring("{SourceTable:base64}");',
  'let SummaryPref = base64_decode_tostring("{SummaryMode:base64}");',
  'let SelectedPrincipalFilter = base64_decode_tostring("{SelectedPrincipal:base64}");',
  'let SelectedIpFilter = base64_decode_tostring("{SelectedIp:base64}");'
].join('\n');

const secopsQueries = [];
const visualCatalog = [];

const md = (name, markdown, vis = null) => ({
  type: 1,
  content: { json: markdown },
  ...(vis || {}),
  name
});

let guideSeq = 0;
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
  const desc = whatYouSee || question;
  secopsQueries.push({ fileName, tab, name, title, whatYouSee: desc, viz, question, drillThrough, emptyStateContract, mode, kql: fullKql });
  visualCatalog.push({ tab, name, title, whatYouSee: desc, visualization: viz, mode, question, drillThrough, emptyStateContract, queryFile: `workbook/secops-queries/${fileName}` });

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
  const guideMd = `#### ${title}\n> **What you see:** ${desc}\n> **Security question:** ${question} · **Pivot / Action:** ${drillThrough}`;
  return [md(`guide-${++guideSeq}-${tab}-${name}`, guideMd, visProps), item];
};

const armPanel = ({ tab, name, title, whatYouSee, suffix, apiVersion, columns, question, emptyStateContract }) => {
  const desc = whatYouSee || question;
  const drillThrough = 'Use the grid filter box above the table to filter Name or Query by AWS to audit live enabled rules and table plans.';
  visualCatalog.push({
    tab, name, title, whatYouSee: desc, visualization: 'table (ARM GETARRAY)', mode: 'All',
    question, drillThrough,
    emptyStateContract, queryFile: 'ARM REST GETARRAY'
  });
  const guideMd = `#### ${title}\n> **What you see:** ${desc}\n> **Security question:** ${question} · **How to use:** ${drillThrough}`;
  return [
    md(`guide-${++guideSeq}-${tab}-${name}`, guideMd, { conditionalVisibility: runGate }),
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title,
        queryType: 12,
        query: JSON.stringify({
          version: 'ARMEndpoint/1.0',
          method: 'GETARRAY',
          path: `{Workspace}${suffix}`,
          headers: [],
          urlParams: [{ key: 'api-version', value: apiVersion }],
          batchDisabled: false,
          transformers: [{
            type: 'jsonpath',
            settings: {
              tablePath: '$[*]',
              columns: columns.map(([columnid, jsonPath]) => ({ columnid, path: jsonPath }))
            }
          }]
        }),
        size: 0,
        visualization: 'table',
        noDataMessage: emptyStateContract,
        gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
        showExportToExcel: true
      },
      conditionalVisibility: runGate,
      name: `${tab}-${name}`
    }
  ];
};

const param = (name, label, value, extra = {}) => ({
  id: `c3d7b020-7bfb-4b17-899b-${String(++seq).padStart(12, '0')}`,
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
  ['IdentityControlPlane', '🔐 3. Identity & Control Plane'],
  ['GuardDuty', '🛡️ 4. GuardDuty'],
  ['Network', '🌐 5. Network & Geo'],
  ['DNS', '🔎 6. DNS'],
  ['WebEdge', '🧱 7. Web & Edge'],
  ['Containers', '📦 8. Containers'],
  ['S3Data', '🪣 9. S3 & Data'],
  ['CoverageOperations', '⚙️ 10. Coverage & Operations'],
  ['UebaBehaviors', '🧠 11. UEBA & Behaviors']
];

const tabGroup = (tabKey, title, items) => ({
  type: 12,
  content: { version: 'NotebookGroup/1.0', groupType: 'editable', title, items },
  conditionalVisibility: { parameterName: 'selectedTab', comparison: 'isEqualTo', value: tabKey },
  name: `group-${tabKey}`
});

const availabilityContractCte = `
let ExpectedCatalog = datatable(SourceTable:string, DefaultFreshnessMin:real, DefaultZeroVolMin:real)[
    "AWSCloudTrail", 30.0, 180.0,
    "AWSGuardDuty", 60.0, 720.0,
    "AWSVPCFlow", 30.0, 120.0,
    "AWSRoute53Resolver", 30.0, 120.0,
    "AWSWAF", 30.0, 180.0,
    "AWSNetworkFirewallAlert", 60.0, 720.0,
    "AWSCloudWatch", 60.0, 360.0
];
let SlaOverrides = union isfuzzy=true
    (datatable(SearchKey:string)[]),
    (_GetWatchlist('AWS_SourceSlaConfig'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| where tolower(tostring(column_ifexists("Enabled", ""))) == "true"
| summarize OverrideFreshness=min(todouble(column_ifexists("ExpectedFreshnessMinutes", ""))),
    OverrideZeroVol=min(todouble(column_ifexists("ZeroVolumeAlertMinutes", "")))
    by SourceTable=tostring(column_ifexists("SourceTable", ""));
let ObservedUnion = union isfuzzy=true
    (datatable(SourceTable:string, TimeGenerated:datetime, Received:datetime, Account:string, Region:string, Billed:real)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
        | where AccountFilter == "*" or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter
        | where RegionFilter == "*" or AWSRegion == RegionFilter
        | project SourceTable="AWSCloudTrail", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), Account=RecipientAccountId, Region=AWSRegion, Billed=todouble(_BilledSize)),
    (AWSGuardDuty | where TimeGenerated between (Start .. End)
        | where AccountFilter == "*" or AccountId == AccountFilter
        | where RegionFilter == "*" or Region == RegionFilter
        | project SourceTable="AWSGuardDuty", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), Account=AccountId, Region, Billed=todouble(_BilledSize)),
    (AWSVPCFlow | where TimeGenerated between (Start .. End)
        | where AccountFilter == "*" or AccountId == AccountFilter
        | where RegionFilter == "*" or Region == RegionFilter
        | project SourceTable="AWSVPCFlow", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), Account=AccountId, Region, Billed=todouble(_BilledSize)),
    (AWSRoute53Resolver | where TimeGenerated between (Start .. End)
        | where AccountFilter == "*" or AccountId == AccountFilter
        | where RegionFilter == "*" or Region == RegionFilter
        | project SourceTable="AWSRoute53Resolver", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), Account=AccountId, Region, Billed=todouble(_BilledSize)),
    (AWSWAF | where TimeGenerated between (Start .. End)
        | project SourceTable="AWSWAF", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), Account=WebAclId, Region=HttpSourceName, Billed=todouble(_BilledSize)),
    (AWSNetworkFirewallAlert | where TimeGenerated between (Start .. End)
        | project SourceTable="AWSNetworkFirewallAlert", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), Account=FirewallName, Region=AvailabilityZone, Billed=todouble(_BilledSize)),
    (AWSCloudWatch | where TimeGenerated between (Start .. End)
        | project SourceTable="AWSCloudWatch", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), Account="CloudWatchStream", Region="*", Billed=todouble(_BilledSize))
| summarize EventsInWindow=count(), DistinctAccounts=dcount(Account), DistinctRegions=dcount(Region),
    LastEventUtc=max(TimeGenerated), LastReceivedUtc=max(Received),
    P50LagMin=round(max_of(0.0, percentile(datetime_diff('second', Received, TimeGenerated), 50)) / 60.0, 1),
    P95LagMin=round(max_of(0.0, percentile(datetime_diff('second', Received, TimeGenerated), 95)) / 60.0, 1),
    BillableGB=round(sum(Billed) / 1073741824.0, 3)
    by SourceTable;
let HealthErrs = union isfuzzy=true
    (datatable(TimeGenerated:datetime, SentinelResourceType:string, Status:string, SentinelResourceKind:string, SentinelResourceName:string, Reason:string)[]),
    (SentinelHealth
     | where TimeGenerated between (Start .. End)
     | project TimeGenerated, SentinelResourceType, Status, SentinelResourceKind, SentinelResourceName, Reason)
| where SentinelResourceType == "DataConnector" and Status in ("Failure", "Warning", "Partial Success")
| where SentinelResourceKind has_any ("AmazonWebServices", "AWS") or SentinelResourceName has_any ("AWS", "Amazon")
| summarize AwsConnectorErrors=count(), ErrorReasons=make_set(Reason, 5);`;

const packRuleNamesJson = JSON.stringify(allRules.map(r => r.name));

const secopsMainHeader = [
  '# 🛡️ AWS Security Operations, UEBA & Cross-Cloud Control Plane Workbook',
  '',
  '**Purpose:** Unified 11-domain AWS Security Operations Center (SOC), **UEBA / Behaviors / Anomalies**, & Detection Engineering workbook providing telemetry health verification, IAM/control-plane monitoring, deduplicated GuardDuty triage, VPC/Firewall/DNS/WAF/EKS/S3 analytics, **AWS CloudTrail UEBA Network-Layer & GuardDuty UEBA behavioral intelligence**, SOC MTTA/MTTR fidelity metrics, and one-click cross-cloud pivots into **Microsoft Entra ID** and **Microsoft Defender XDR**.',
  '',
  '> 💡 **Quick Start:** **Execution mode** defaults to **Review** (zero live queries executed on open). Select your **Sentinel workspace**, switch **Execution mode** to **Run**, and toggle **View mode** between **Analyst** (interactive drill-through & raw logs) and **Executive** (SLA health, incident ownership, and MTTA/MTTR). Clicking a principal or IP row in summary tables automatically populates `SelectedPrincipal` or `SelectedIp` across tabs!',
  '',
  '---',
  '',
  '### 📋 Workbook Capabilities (11 Operational Domains)',
  '',
  '| Tab | Domain | What You See & Investigate |',
  '|---|---|---|',
  '| **1. Overview** | Executive & SOC Command Summary | Explicit 7-source availability contract (`HEALTHY` / `DELAYED` / `CONNECTOR_ERROR` / `NOT_CONNECTED_OR_NO_DATA`), hourly incident + High/Critical GuardDuty trend, top risk-scored AWS identities/resources, and unassigned incident ownership (`Executive` view). |',
  '| **2. Data Health** | Connector SLA, Freshness & Volume | Per-account freshness, receive lag (`p50`/`p95`), daily billable GB, `SentinelHealth` S3/SQS/OIDC connector errors, hourly volume drop anomalies, and live ARM table-plan (`Analytics` vs. `Basic`/`Auxiliary`) audit. |',
  '| **3. Identity & Control Plane** | Root, PrivEsc & STS Chains | Root/break-glass calls and non-MFA mutating APIs, IAM privilege escalation & persistence changes, cross-account `AssumeRole` chains enriched with `AWS_EntraIdentityMap`, and `AccessDenied` recon drill-through. |',
  '| **4. GuardDuty** | Deduplicated Finding Triage | `AWSGuardDuty` deduplicated by finding `Id` (`arg_max`), active vs. archived severity distribution, aging/repeat triage queue, and IAM-linked findings joined to concrete `AWSCloudTrail` mutations. |',
  '| **5. Network** | VPC Flow & Network Firewall | Summary-backed (`AWS_VPCFlow_5m_CL` with automatic `AWSVPCFlow` fallback) accept/reject trends, internal port/host scan & rare-port high-MB egress suspects, `AWSNetworkFirewallAlert` Suricata verdicts, and 5-tuple IP drill-down. |',
  '| **6. DNS** | Route 53 Resolver Analytics | Summary-backed (`AWS_Route53_5m_CL` + `AWSRoute53Resolver` fallback) NXDOMAIN/DNS Firewall/long-label trends, subdomain fan-out tunneling & DGA suspects, and active `ThreatIntelIndicators` domain matches. |',
  '| **7. Web & Edge** | AWS WAF & CloudFront | WAF blocked vs. allowed-with-count-match trends, block-to-allow (`2xx`/`3xx`) bypass candidates by `ClientIp` & `Ja3Fingerprint`, and optional `AWSCloudFront_AccessLog_CL` signed-URL/4xx-5xx/offensive-UA anomalies. |',
  '| **8. Containers** | Amazon EKS Audit & Runtime | Kubernetes `audit.k8s.io` events normalized from `AWSCloudWatch` (`pods/exec`, privileged/hostPath pods, `clusterrolebindings`, secret reads, anonymous calls) plus GuardDuty EKS/ECS findings & EKS control-plane changes. |',
  '| **9. S3 & Data** | Exposure & Data Exfiltration | S3 public-access-block/policy/ACL/replication changes joined to `AWS_SensitiveBuckets` classification, plus summary-backed (`AWS_S3DataAccess_5m_CL` + `AWSCloudTrail` fallback) bulk/cross-account `GetObject` reads. |',
  '| **10. Coverage & Operations** | AWS-Only Rule Inventory & XDR Pivot | Live ARM inventory filtered **strictly to AWS-related analytic rules** (excluding unrelated SAP/IoT/M365 rules), AWS incident TP/BP/FP fidelity + MTTA/MTTR metrics, firing audit across all **26 pack rules**, and one-step cross-cloud pivot into Entra & Defender XDR. |',
  '| **11. UEBA, Behaviors & Anomalies** | CloudTrail Network Layer, GuardDuty UEBA & ML Anomalies | Audits UEBA & `New! Behaviors layer` onboarding, inspects **AWS CloudTrail UEBA Network-Layer behaviors** (49 VPC/SG/NACL/IGW/TGW/Peering/Endpoint/FlowLog patterns + live `AWSCloudTrail` fallback), ranks **Classic UEBA (`BehaviorAnalytics`)** for `AWS Cloud Trail` & `AWS Guard Duty`, surfaces **8 AWS UEBA/ML `Anomalies`**, and explores `SentinelBehaviorInfo` `Insights.Explainability` (`FirstSeen`, `HighVolumeAnomaly`, `UncommonValue`, `ThreatIntel`). |',
  '',
  '---',
  '',
  '### 🧩 Requirements & Prerequisites',
  '',
  '| Requirement Layer | Tables / Artifacts | Notes |',
  '|---|---|---|',
  '| **Primary AWS Tables (Amazon Web Services S3 / CCF)** | `AWSCloudTrail` (Mgmt + optional S3 Data Events), `AWSGuardDuty`, `AWSVPCFlow`, `AWSRoute53Resolver`, `AWSWAF`, `AWSNetworkFirewallAlert`, `AWSCloudWatch` (EKS `/aws/eks/*/cluster` audit JSON) | Missing tables **never break** panels: disconnected sources automatically display `NOT_CONNECTED_OR_NO_DATA` in Tab 1 & Tab 2 and clean empty-state messages in domain tabs. |',
  '| **Microsoft Sentinel UEBA & `New! Behaviors layer`** | `BehaviorAnalytics`, `Anomalies`, `SentinelBehaviorInfo`, `SentinelBehaviorEntities` *(or `BehaviorInfo` / `BehaviorEntities`)* | • **Classic UEBA:** Enable **`AWS Cloud Trail`** (`ConsoleLogin`) and **`AWS Guard Duty`** (identity findings) under *Sentinel -> UEBA*.<br>• **`New! Behaviors layer`:** Enable **`AWS Cloud Trail`** under *Sentinel -> UEBA -> New! Behaviors layer* (`184` behaviors across EC2/VPC Network, IAM, S3, EKS, Secrets Manager; requires Entra **Security Admin / Global Admin** + **Sentinel Contributor**). |',
  '| **Optional Custom & Summary Tables** | `AWSCloudFront_AccessLog_CL` (CloudFront S3 logs); 5-minute summary tables `AWS_S3DataAccess_5m_CL`, `AWS_Route53_5m_CL`, `AWS_WAF_5m_CL`, `AWS_VPCFlow_5m_CL` | Summary tables reduce query cost on high-volume VPC/DNS/WAF/S3 logs; panels automatically fall back to raw tables when summary tables are empty or undeployed. |',
  '| **Sentinel, Threat Intel & Cross-Cloud Tables** | `SecurityAlert`, `SecurityIncident`, `SentinelHealth`, `ThreatIntelIndicators`, `SigninLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`, `AlertEvidence` | Used by Tabs 1, 2, 6 (TI), and 10 (Incident MTTA/MTTR & Entra/XDR Pivot). |',
  '| **Sentinel Watchlists (Optional Enrichment)** | `AWS_AccountCoverage`, `AWS_SourceSlaConfig`, `AWS_CriticalAssets`, `AWS_EntraIdentityMap`, `AWS_SensitiveBuckets`, `AWS_ApprovedAutomationPrincipals`, `AWS_TrustedDomainsAndScanners` | Empty or undeployed watchlists are handled safely via `column_ifexists(...)` without errors. |',
  '| **Azure RBAC Permissions** | **Microsoft Sentinel Reader** (or **Log Analytics Reader** + ARM read on `/tables` and `/alertRules`) | Required for KQL queries and read-only `GETARRAY` ARM inventory panels in Tabs 2 & 10. |'
].join('\n');

const workbook = {
  version: 'Notebook/1.0',
  '$schema': 'https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json',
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
          ], false, 'Keep on Review to read capabilities/requirements without running queries; switch to Run to query the workspace.'),
          dropdown('ViewMode', 'View mode', 'Analyst', [
            ['Analyst', 'Analyst mode (drill-down + raw forensics)'],
            ['Executive', 'Executive mode (risk, SLA, coverage & ownership)']
          ], true, 'Switch between interactive SOC Analyst drill-through panels and Executive risk/SLA/MTTR summary panels.'),
          param('Workspace', 'Sentinel workspace', 'value::1', {
            type: 5,
            isRequired: true,
            description: 'Target Microsoft Sentinel Log Analytics workspace.',
            typeSettings: {
              resourceTypeFilter: { 'microsoft.operationalinsights/workspaces': true },
              additionalResourceOptions: ['value::1'],
              showDefault: false
            },
            defaultValue: 'value::1'
          }),
          param('TimeRange', 'Time range', { durationMs: 86400000 }, {
            type: 4,
            isRequired: true,
            isGlobal: true,
            description: 'Global time range applied to all workbook panels.',
            typeSettings: {
              allowCustom: true,
              selectableValues: [
                { durationMs: 3600000 }, { durationMs: 14400000 }, { durationMs: 86400000 },
                { durationMs: 259200000 }, { durationMs: 604800000 }, { durationMs: 1209600000 }, { durationMs: 2592000000 }
              ]
            }
          }),
          param('Organization', 'Organization (* = all)', '*', { isGlobal: true, description: 'Filter by Organization tag in AWS_CriticalAssets (* = all).' }),
          param('AwsAccount', 'AWS Account ID (* = all)', '*', { isGlobal: true, description: 'Filter by 12-digit AWS Account ID (* = all accounts).' }),
          param('AwsRegion', 'AWS Region (* = all)', '*', { isGlobal: true, description: 'Filter by AWS Region such as us-east-1 or eu-west-1 (* = all regions).' }),
          dropdown('Environment', 'Environment', '*', [
            ['*', 'All environments'], ['Prod', 'Prod'], ['NonProd', 'NonProd'], ['SharedServices', 'SharedServices']
          ], true, 'Filter assets matched in AWS_CriticalAssets by Environment (* = all).'),
          param('Workload', 'Workload tag (* = all)', '*', { isGlobal: true, description: 'Filter assets matched in AWS_CriticalAssets by Workload (* = all).' }),
          dropdown('Severity', 'Minimum severity', '*', [
            ['*', 'All severities'], ['Critical', 'Critical'], ['High', 'High'], ['Medium', 'Medium'], ['Low', 'Low']
          ], true, 'Filter incidents and GuardDuty findings by severity band (* = all).'),
          dropdown('SourceTable', 'Source focus', '*', [
            ['*', 'All AWS sources'], ['AWSCloudTrail', 'AWSCloudTrail'], ['AWSGuardDuty', 'AWSGuardDuty'],
            ['AWSVPCFlow', 'AWSVPCFlow'], ['AWSRoute53Resolver', 'AWSRoute53Resolver'],
            ['AWSWAF', 'AWSWAF'], ['AWSNetworkFirewallAlert', 'AWSNetworkFirewallAlert'], ['AWSCloudWatch', 'AWSCloudWatch (EKS)']
          ], true, 'Filter Overview and Data Health availability tables to a specific AWS source (* = all).'),
          dropdown('SummaryMode', 'High-volume source mode', 'PreferSummary', [
            ['PreferSummary', 'Prefer 5m summary tables (with raw fallback)'],
            ['RawOnly', 'Query raw tables directly']
          ], false, 'Use 5-minute summary tables (AWS_*_5m_CL) when available with automatic fallback to raw tables.'),
          param('SelectedPrincipal', 'Drill-through Principal / ARN (* = any)', '*', { isGlobal: true, description: 'Populated automatically when clicking an identity row, or enter an IAM ARN/AccessKeyId/UPN.' }),
          param('SelectedIp', 'Drill-through IP (* = any)', '*', { isGlobal: true, description: 'Populated automatically when clicking an IP row, or enter an IPv4 address.' }),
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
          id: `tab-${val}`,
          cellValue: 'selectedTab',
          linkTarget: 'parameter',
          linkLabel: label,
          subTarget: val,
          style: 'link'
        }))
      },
      name: 'navigation-tabs'
    },

    // TAB 1: OVERVIEW
    tabGroup('Overview', 'Tab 1 — Executive & SOC Security Operations Command Summary', [
      md('overview-banner', '### 📊 Section Overview: What You See in Overview\nThis command page combines **telemetry availability**, **active threat trends**, and **entity risk prioritization** in one view:\n- **Panel 1.1:** Explicit health contract for all 7 AWS log sources (`HEALTHY`, `DELAYED`, `STALE_BLIND_SPOT`, `CONNECTOR_ERROR`, `NOT_CONNECTED_OR_NO_DATA`) so missing data is never mistaken for zero threats.\n- **Panel 1.2:** Hourly bar chart tracking AWS Sentinel Incidents alongside deduplicated High/Critical GuardDuty findings.\n- **Panel 1.3:** Weighted risk leaderboard combining IAM root/privilege mutations, active GuardDuty findings, and `AWS_CriticalAssets` tags — click any row to set `SelectedPrincipal` across all tabs.\n- **Panel 1.4 (`Executive` mode):** Open AWS incident aging and owner accountability.'),
      {
        type: 11,
        content: {
          version: 'LinkItem/1.0',
          style: 'bullets',
          links: [
            { id: 'jump-health', cellValue: 'selectedTab', linkTarget: 'parameter', linkLabel: 'Inspect Data Health & Blind Spots ->', subTarget: 'DataHealth', style: 'primary' },
            { id: 'jump-iam', cellValue: 'selectedTab', linkTarget: 'parameter', linkLabel: 'Inspect Identity & Root Activity ->', subTarget: 'IdentityControlPlane', style: 'link' },
            { id: 'jump-gd', cellValue: 'selectedTab', linkTarget: 'parameter', linkLabel: 'Inspect GuardDuty Queue ->', subTarget: 'GuardDuty', style: 'link' },
            { id: 'jump-ueba', cellValue: 'selectedTab', linkTarget: 'parameter', linkLabel: 'Inspect AWS UEBA, Network Behaviors & Anomalies ->', subTarget: 'UebaBehaviors', style: 'link' },
            { id: 'jump-cov', cellValue: 'selectedTab', linkTarget: 'parameter', linkLabel: 'Inspect Detection Coverage & MTTR ->', subTarget: 'CoverageOperations', style: 'link' }
          ]
        },
        name: 'overview-drill-links'
      },
      ...kqlPanel({
        tab: 'Overview',
        name: 'critical-posture-tiles',
        title: '🚨 1.0 Critical AWS SecOps Posture Summary',
        whatYouSee: 'Real-time KPI summary tiles counting active High/Critical GuardDuty findings, open AWS Sentinel incidents, Root or non-MFA control-plane mutations, `AccessDenied` API errors, external source countries, and UEBA/Anomaly detections.',
        viz: 'tiles',
        size: 4,
        tileSettings: defaultTileSettings,
        question: 'What are the headline AWS security posture indicators requiring immediate attention?',
        drillThrough: 'Use the domain jump links above to inspect each tile category in detail.',
        emptyStateContract: 'Summary tiles always render 6 posture indicators.',
        kql: buildSecOpsKpiTilesKql()
      }),
      ...kqlPanel({
        tab: 'Overview',
        name: 'source-availability-strip',
        title: '📡 1.1 AWS Source Availability Contract & Connected Account/Region Footprint',
        whatYouSee: 'Always displays all 7 core AWS log tables with colored live status (`🟢 HEALTHY`, `🟠 DELAYED`, `🔴 STALE_BLIND_SPOT`, `🔴 CONNECTOR_ERROR`, or `🟡 NOT_CONNECTED_OR_NO_DATA`), connected account/region counts, event freshness bars, receive lag, billable GB, and `SentinelHealth` error counts.',
        viz: 'table',
        question: 'Which AWS telemetry sources are healthy, delayed, experiencing connector errors, or completely disconnected right now?',
        drillThrough: 'Switch to Tab 2 (Data Health) for per-account SLA lag and SentinelHealth error reasons.',
        emptyStateContract: 'Unexpected empty state: ExpectedCatalog always emits 7 rows even when zero AWS tables exist.',
        kql: `${availabilityContractCte}
ExpectedCatalog
| where SourceFilter == "*" or SourceTable == SourceFilter
| join kind=leftouter SlaOverrides on SourceTable
| join kind=leftouter ObservedUnion on SourceTable
| extend Dummy = 1
| join kind=leftouter (HealthErrs | extend Dummy = 1) on Dummy
| extend TargetFreshnessMin = coalesce(OverrideFreshness, DefaultFreshnessMin),
    TargetZeroVolMin = coalesce(OverrideZeroVol, DefaultZeroVolMin),
    FreshnessMin = iff(isnull(LastEventUtc), 999999.0, round(datetime_diff('second', now(), LastEventUtc) / 60.0, 1))
| extend SourceStatus = case(
    coalesce(EventsInWindow, 0) == 0 and coalesce(AwsConnectorErrors, 0) > 0, "🔴 CONNECTOR_ERROR",
    coalesce(EventsInWindow, 0) == 0, "🟡 NOT_CONNECTED_OR_NO_DATA",
    FreshnessMin > TargetZeroVolMin, "🔴 STALE_BLIND_SPOT",
    FreshnessMin > TargetFreshnessMin or coalesce(P95LagMin, 0.0) > TargetFreshnessMin, "🟠 DELAYED",
    "🟢 HEALTHY")
| project SourceTable, SourceStatus, EventsInWindow=coalesce(EventsInWindow, 0),
    DistinctAccounts=coalesce(DistinctAccounts, 0), DistinctRegions=coalesce(DistinctRegions, 0),
    FreshnessMin=iff(FreshnessMin == 999999.0, -1.0, FreshnessMin), TargetFreshnessMin,
    P95LagMin=coalesce(P95LagMin, 0.0), BillableGB=coalesce(BillableGB, 0.0),
    AwsConnectorErrors=coalesce(AwsConnectorErrors, 0)
| order by SourceTable asc`
      }),
      ...kqlPanel({
        tab: 'Overview',
        name: 'incident-and-finding-trend',
        title: '1.2 AWS Security Incidents & High/Critical Findings Hourly Trend',
        whatYouSee: 'Stacked hourly bar chart comparing newly created AWS-related `SecurityIncident` counts (by severity) against deduplicated active High/Critical (`Severity >= 7`) `AWSGuardDuty` findings.',
        viz: 'barchart',
        question: 'Is active AWS threat activity escalating across incidents and deduplicated High/Critical GuardDuty findings?',
        drillThrough: 'Navigate to Tab 4 (GuardDuty) or Tab 10 (Coverage & Operations) to triage open incidents.',
        emptyStateContract: 'No AWS-linked Sentinel incidents or High/Critical GuardDuty findings in the selected window (verify Tab 2 Data Health first).',
        kql: `let IncTrend = union isfuzzy=true
    (datatable(TimeGenerated:datetime, IncidentName:string, Title:string, Severity:string, CreatedTime:datetime)[]),
    (SecurityIncident | where TimeGenerated between (Start .. End) | project TimeGenerated, IncidentName, Title, Severity, CreatedTime)
| summarize arg_max(TimeGenerated, *) by IncidentName
| where Title has_any ("AWS", "GuardDuty", "CloudTrail", "Route 53", "VPC", "S3", "EKS")
| where SeverityFilter == "*" or Severity =~ SeverityFilter
| summarize Count=count() by TimeBucket=bin(CreatedTime, 1h), Signal=strcat("Incident:", Severity);
let GdTrend = union isfuzzy=true
    (datatable(TimeGenerated:datetime, Id:string, AccountId:string, Region:string, ServiceDetails:dynamic, Severity:real)[]),
    (AWSGuardDuty | where TimeGenerated between (Start .. End) | project TimeGenerated, Id, AccountId, Region, ServiceDetails=todynamic(ServiceDetails), Severity=todouble(Severity))
| where AccountFilter == "*" or AccountId == AccountFilter
| where RegionFilter == "*" or Region == RegionFilter
| summarize arg_max(TimeGenerated, *) by Id
| where tobool(ServiceDetails.archived) != true and Severity >= 7.0
| summarize Count=count() by TimeBucket=bin(TimeGenerated, 1h), Signal="GuardDuty:HighOrCritical";
union IncTrend, GdTrend
| order by TimeBucket asc`
      }),
      ...kqlPanel({
        tab: 'Overview',
        name: 'top-risky-identities-and-resources',
        title: '1.3 Top Risky AWS Identities & Critical Resources (Click Any Row to Set SelectedPrincipal)',
        whatYouSee: 'Ranked AWS IAM principals, EC2 instances, and S3 buckets scored by root usage, high-risk IAM/logging mutations, and active GuardDuty findings (`Severity >= 4`), enriched with `AWS_CriticalAssets` criticality/environment/workload tags.',
        viz: 'table',
        question: 'Which IAM principals or AWS resources combine high-severity findings, privilege/persistence mutations, and critical asset tags?',
        drillThrough: 'Clicking a row exports EntityKey into SelectedPrincipal across Identity, GuardDuty, S3, and Coverage cross-cloud tabs.',
        emptyStateContract: 'No high-risk identity or resource signals matched current filters; verify AWS_CriticalAssets watchlist and source health.',
        exportField: { column: 'EntityKey', parameter: 'SelectedPrincipal' },
        kql: `let AssetContext = union isfuzzy=true
    (datatable(SearchKey:string)[]),
    (_GetWatchlist('AWS_CriticalAssets'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| extend AssetAccount=tostring(column_ifexists("AWSAccountId", "")),
    AssetKey=tolower(tostring(column_ifexists("ResourceIdOrName", ""))),
    Environment=tostring(column_ifexists("Environment", "")),
    Workload=tostring(column_ifexists("Workload", "")),
    Criticality=tostring(column_ifexists("Criticality", "")),
    Organization=tostring(column_ifexists("Organization", ""))
| where (EnvFilter == "*" or Environment =~ EnvFilter) and (WorkloadFilter == "*" or Workload =~ WorkloadFilter) and (OrgFilter == "*" or Organization =~ OrgFilter)
| project AssetAccount, AssetKey, Environment, Workload, Criticality;
let IamSignals = union isfuzzy=true
    (datatable(TimeGenerated:datetime, RecipientAccountId:string, AWSRegion:string, ErrorCode:string, UserIdentityType:string, EventName:string, UserIdentityArn:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End) | project TimeGenerated, RecipientAccountId, AWSRegion, ErrorCode, UserIdentityType, EventName, UserIdentityArn)
| where AccountFilter == "*" or RecipientAccountId == AccountFilter
| where RegionFilter == "*" or AWSRegion == RegionFilter
| where isempty(ErrorCode) and (UserIdentityType =~ "Root" or EventName in ("UpdateAssumeRolePolicy", "PutRolePolicy", "PutUserPolicy", "CreateAccessKey", "CreateLoginProfile", "PutEventSelectors", "StopLogging"))
| project AWSAccountId=RecipientAccountId, AWSRegion, EntityKey=coalesce(iff(isnotempty(UserIdentityArn), UserIdentityArn, ""), "root"), SignalCategory="ControlPlaneHighRisk", Weight=todouble(iff(UserIdentityType =~ "Root", 30, 15));
let GdSignals = union isfuzzy=true
    (datatable(TimeGenerated:datetime, Id:string, AccountId:string, Region:string, ActivityType:string, Severity:real, ServiceDetails:dynamic, ResourceDetails:dynamic)[]),
    (AWSGuardDuty | where TimeGenerated between (Start .. End) | project TimeGenerated, Id, AccountId, Region, ActivityType, Severity=todouble(Severity), ServiceDetails=todynamic(ServiceDetails), ResourceDetails=todynamic(ResourceDetails))
| where AccountFilter == "*" or AccountId == AccountFilter
| where RegionFilter == "*" or Region == RegionFilter
| summarize arg_max(TimeGenerated, *) by Id
| where tobool(ServiceDetails.archived) != true and Severity >= 4.0
| extend EntityKey = coalesce(
    iff(isnotempty(tostring(ResourceDetails.accessKeyDetails.userName)), tostring(ResourceDetails.accessKeyDetails.userName), ""),
    iff(isnotempty(tostring(ResourceDetails.instanceDetails.instanceId)), tostring(ResourceDetails.instanceDetails.instanceId), ""),
    iff(isnotempty(tostring(ResourceDetails.s3BucketDetails[0].name)), tostring(ResourceDetails.s3BucketDetails[0].name), ""),
    Id)
| project AWSAccountId=AccountId, AWSRegion=Region, EntityKey, SignalCategory=strcat("GuardDuty:", ActivityType), Weight=Severity * 5.0;
union IamSignals, GdSignals
| extend LookupKey = tolower(EntityKey)
| join kind=leftouter AssetContext on $left.AWSAccountId == $right.AssetAccount and $left.LookupKey == $right.AssetKey
| where (EnvFilter == "*" or isnotempty(Environment)) and (WorkloadFilter == "*" or isnotempty(Workload))
| summarize RiskScore=round(sum(Weight), 1), SignalCount=count(), DistinctSignals=make_set(SignalCategory, 10)
    by EntityKey, AWSAccountId, AWSRegion, Criticality=coalesce(iff(isnotempty(Criticality), Criticality, ""), "Unclassified"),
       Environment=coalesce(iff(isnotempty(Environment), Environment, ""), "Unclassified"),
       Workload=coalesce(iff(isnotempty(Workload), Workload, ""), "Unclassified")
| order by RiskScore desc`
      }),
      ...kqlPanel({
        tab: 'Overview',
        name: 'executive-action-ownership',
        title: '1.4 Executive Risk, Incident Aging & Action Ownership Summary (Executive View)',
        whatYouSee: 'Visible when `View mode = Executive`. Groups open (`Status != Closed`) AWS-related Sentinel incidents by severity, status, and assigned owner, highlighting `UNASSIGNED_ACTION_REQUIRED` queues and maximum age in hours.',
        viz: 'table',
        mode: 'Executive',
        question: 'Which business/security teams own open high-severity AWS incidents requiring leadership attention?',
        drillThrough: 'Review OwnerAssigned/Status and navigate to Tab 10 (Coverage & Operations) for MTTR and rule fidelity.',
        emptyStateContract: 'No open AWS-related Sentinel incidents in the selected window.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, IncidentName:string, Status:string, Title:string, Severity:string, Owner:dynamic, CreatedTime:datetime)[]),
    (SecurityIncident | where TimeGenerated between (Start .. End) | project TimeGenerated, IncidentName, Status, Title, Severity, Owner=todynamic(Owner), CreatedTime)
| summarize arg_max(TimeGenerated, *) by IncidentName
| where Status != "Closed" and Title has_any ("AWS", "GuardDuty", "CloudTrail", "S3", "VPC", "Route 53", "EKS")
| extend OwnerAssigned = iff(isempty(tostring(Owner.assignedTo)), "🔴 UNASSIGNED_ACTION_REQUIRED", strcat("🟢 ", tostring(Owner.assignedTo))),
    AgeHours = round(datetime_diff('minute', now(), CreatedTime) / 60.0, 1)
| summarize OpenIncidents=count(), MaxAgeHours=max(AgeHours), SampleTitles=make_set(Title, 5)
    by Severity, Status, OwnerAssigned
| order by MaxAgeHours desc`
      })
    ]),

    // TAB 2: DATA HEALTH
    tabGroup('DataHealth', 'Tab 2 — Telemetry Trust, Freshness, Daily GB, Connector Errors & Table Plans', [
      md('datahealth-banner', '### 🩺 Section Overview: What You See in Data Health\nA zero-alert dashboard on a broken or delayed S3/SQS/CCF pipeline is a **blind spot**, not a clean environment. This section shows:\n- **Panel 2.1:** Per-account event volume, freshness, `p50`/`p95` receive lag, billable GB, and missing-account comparison against `AWS_AccountCoverage`.\n- **Panel 2.2:** `SentinelHealth` data-connector failures/warnings (OIDC assume-role, KMS decrypt, SQS queue errors).\n- **Panel 2.3:** Hourly event-volume stability across all AWS tables to catch sudden logging cliffs or SQS backlog flushes.\n- **Panel 2.4:** Live ARM workspace table-plan verification (`Analytics` vs. `Basic`/`Auxiliary`).'),
      ...kqlPanel({
        tab: 'DataHealth',
        name: 'per-account-source-freshness-and-gb',
        title: '2.1 Per-Account Last Event, Receive Lag (p50/p95), Billable GB & Health State',
        whatYouSee: 'One row per `(AWSAccountId, SourceTable)` joined full-outer against `AWS_AccountCoverage`, showing `HealthState` (`HEALTHY`, `UPSTREAM_OR_QUEUE_LAG`, `STALE_SOURCE`, `MISSING_EXPECTED_TELEMETRY`), event count, freshness minutes, and billable GB.',
        viz: 'table',
        question: 'Are all expected AWS accounts and log tables delivering within SLA, and what is the billable volume?',
        drillThrough: 'Cross-check accounts marked MISSING_EXPECTED_TELEMETRY against AWS_AccountCoverage watchlist and Panel 2.2.',
        emptyStateContract: 'No AWS events or AWS_AccountCoverage rows matched the selected account/region filters.',
        kql: `let ExpectedAccounts = union isfuzzy=true
    (datatable(SearchKey:string)[]),
    (_GetWatchlist('AWS_AccountCoverage'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| project ExpectedAccount=tostring(column_ifexists("AWSAccountId", "")),
    CloudTrailExpected=tostring(column_ifexists("CloudTrailExpected", "")),
    S3DataEventsExpected=tostring(column_ifexists("S3DataEventsExpected", ""))
| where isnotempty(ExpectedAccount);
let PerAccountSource = union isfuzzy=true
    (datatable(SourceTable:string, TimeGenerated:datetime, Received:datetime, AWSAccountId:string, AWSRegion:string, Billed:real)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End) | project SourceTable="AWSCloudTrail", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), AWSAccountId=RecipientAccountId, AWSRegion, Billed=todouble(_BilledSize)),
    (AWSGuardDuty | where TimeGenerated between (Start .. End) | project SourceTable="AWSGuardDuty", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), AWSAccountId=AccountId, AWSRegion=Region, Billed=todouble(_BilledSize)),
    (AWSVPCFlow | where TimeGenerated between (Start .. End) | project SourceTable="AWSVPCFlow", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), AWSAccountId=AccountId, AWSRegion=Region, Billed=todouble(_BilledSize)),
    (AWSRoute53Resolver | where TimeGenerated between (Start .. End) | project SourceTable="AWSRoute53Resolver", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), AWSAccountId=AccountId, AWSRegion=Region, Billed=todouble(_BilledSize)),
    (AWSWAF | where TimeGenerated between (Start .. End) | project SourceTable="AWSWAF", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), AWSAccountId=WebAclId, AWSRegion=HttpSourceName, Billed=todouble(_BilledSize)),
    (AWSNetworkFirewallAlert | where TimeGenerated between (Start .. End) | project SourceTable="AWSNetworkFirewallAlert", TimeGenerated, Received=todatetime(column_ifexists("_TimeReceived", TimeGenerated)), AWSAccountId=FirewallName, AWSRegion=AvailabilityZone, Billed=todouble(_BilledSize))
| where (AccountFilter == "*" or AWSAccountId == AccountFilter) and (RegionFilter == "*" or AWSRegion == RegionFilter) and (SourceFilter == "*" or SourceTable == SourceFilter)
| summarize Events=count(), RegionsSeen=dcount(AWSRegion), LastEventUtc=max(TimeGenerated), LastReceivedUtc=max(Received),
    MedianLagMin=round(max_of(0.0, percentile(datetime_diff('second', Received, TimeGenerated), 50)) / 60.0, 1),
    P95LagMin=round(max_of(0.0, percentile(datetime_diff('second', Received, TimeGenerated), 95)) / 60.0, 1),
    BillableGB=round(sum(Billed) / 1073741824.0, 4)
    by SourceTable, AWSAccountId;
ExpectedAccounts
| where AccountFilter == "*" or ExpectedAccount == AccountFilter
| join kind=fullouter PerAccountSource on $left.ExpectedAccount == $right.AWSAccountId
| extend EffectiveAccount = coalesce(iff(isnotempty(AWSAccountId), AWSAccountId, ""), ExpectedAccount)
| where isnotempty(EffectiveAccount)
| extend FreshnessMin = iff(isnull(LastEventUtc), -1.0, round(datetime_diff('second', now(), LastEventUtc) / 60.0, 1)),
    HealthState = case(
        isnull(LastEventUtc) and tolower(CloudTrailExpected) == "true", "🔴 MISSING_EXPECTED_TELEMETRY",
        isnull(LastEventUtc), "🟡 NO_DATA_IN_WINDOW",
        round(datetime_diff('second', now(), LastEventUtc) / 60.0, 1) > 120.0, "🔴 STALE_SOURCE",
        P95LagMin > 45.0, "🟠 UPSTREAM_OR_QUEUE_LAG",
        "🟢 HEALTHY")
| project EffectiveAccount, SourceTable=coalesce(iff(isnotempty(SourceTable), SourceTable, ""), "ExpectedInWatchlist"), HealthState,
    Events=coalesce(Events, 0), RegionsSeen=coalesce(RegionsSeen, 0), LastEventUtc, LastReceivedUtc,
    FreshnessMin, MedianLagMin, P95LagMin, BillableGB, CloudTrailExpected, S3DataEventsExpected
| order by HealthState asc, BillableGB desc`
      }),
      ...kqlPanel({
        tab: 'DataHealth',
        name: 'sentinelhealth-and-sqs-errors',
        title: '2.2 SentinelHealth AWS Data Connector Failures, Warnings & Polling Diagnostics',
        whatYouSee: 'Aggregated `SentinelHealth` records for AWS data connectors showing failure/warning status codes, error reasons, and sample descriptions.',
        viz: 'table',
        question: 'Is a data gap caused by Sentinel CCF/S3 polling failures (OIDC role, KMS permission, SQS queue) rather than quiet AWS accounts?',
        drillThrough: 'Inspect SentinelResourceName, Reasons, and SampleDescriptions to remediate IAM/SQS/KMS permissions.',
        emptyStateContract: 'Zero SentinelHealth AWS connector warnings or failures in the selected time range (verify SentinelHealth diagnostics are enabled).',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, SentinelResourceType:string, SentinelResourceKind:string, SentinelResourceName:string, OperationName:string, Status:string, Reason:string, Description:string)[]),
    (SentinelHealth | where TimeGenerated between (Start .. End) | project TimeGenerated, SentinelResourceType, SentinelResourceKind, SentinelResourceName, OperationName, Status, Reason, Description)
| where SentinelResourceType == "DataConnector"
| where SentinelResourceKind has_any ("AmazonWebServices", "AWS") or SentinelResourceName has_any ("AWS", "Amazon", "Route53", "WAF", "Firewall")
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Statuses=make_set(Status, 5), Reasons=make_set(Reason, 10), SampleDescriptions=make_set(Description, 5)
    by SentinelResourceName, SentinelResourceKind, OperationName
| order by LastSeen desc`
      }),
      ...kqlPanel({
        tab: 'DataHealth',
        name: 'hourly-volume-anomaly-trend',
        title: '2.3 Hourly Ingestion Volume Stability & Drop Detection by AWS Source',
        whatYouSee: 'Timechart plotting hourly event counts per AWS table (`AWSCloudTrail`, `AWSGuardDuty`, `AWSVPCFlow`, `AWSRoute53Resolver`, `AWSWAF`, `AWSNetworkFirewallAlert`) to visually spot sudden zero-volume cliffs or backlog spikes.',
        viz: 'timechart',
        question: 'Did any AWS log stream experience a sudden cliff, burst, or SQS backlog flush?',
        drillThrough: 'Correlate sudden CloudTrail drops with P0-05 logging-evasion alerts.',
        emptyStateContract: 'No AWS source events in the selected window.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, SourceTable:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End) | project TimeGenerated, SourceTable="AWSCloudTrail"),
    (AWSGuardDuty | where TimeGenerated between (Start .. End) | project TimeGenerated, SourceTable="AWSGuardDuty"),
    (AWSVPCFlow | where TimeGenerated between (Start .. End) | project TimeGenerated, SourceTable="AWSVPCFlow"),
    (AWSRoute53Resolver | where TimeGenerated between (Start .. End) | project TimeGenerated, SourceTable="AWSRoute53Resolver"),
    (AWSWAF | where TimeGenerated between (Start .. End) | project TimeGenerated, SourceTable="AWSWAF"),
    (AWSNetworkFirewallAlert | where TimeGenerated between (Start .. End) | project TimeGenerated, SourceTable="AWSNetworkFirewallAlert")
| where isnotempty(SourceTable) and (SourceFilter == "*" or SourceTable == SourceFilter)
| summarize Events=count() by bin(TimeGenerated, 1h), SourceTable
| order by TimeGenerated asc`
      }),
      ...armPanel({
        tab: 'DataHealth',
        name: 'workspace-table-plans',
        title: '2.4 Workspace Table Plans & Retention Tier Verification (Live ARM Inventory)',
        whatYouSee: 'Live Azure Resource Manager listing of workspace tables showing their ingestion plan (`Analytics`, `Basic`, or `Auxiliary`) and retention days.',
        suffix: '/tables',
        apiVersion: '2022-10-01',
        columns: [
          ['TableName', '$.name'],
          ['Plan', '$.properties.plan'],
          ['AnalyticsRetentionDays', '$.properties.retentionInDays'],
          ['TotalRetentionDays', '$.properties.totalRetentionInDays']
        ],
        question: 'Are tables used in scheduled multi-table joins configured on the Analytics plan rather than Basic/Auxiliary?',
        emptyStateContract: 'ARM table inventory returned no rows or caller lacks Reader permission on workspace.'
      })
    ]),

    // TAB 3: IDENTITY & CONTROL PLANE
    tabGroup('IdentityControlPlane', 'Tab 3 — AWS Identity, Root Activity, Escalation Vectors & AssumeRole Chains', [
      md('iam-banner', '### 🔐 Section Overview: What You See in Identity & Control Plane\nRoutine console login counts remain in the native *AWS User Activities* workbook; every visual here focuses on **compromise, privilege escalation, and persistence**:\n- **Panel 3.1:** Interactive/API `Root` usage plus mutating IAM/KMS/CloudTrail/Organizations calls performed **without MFA**.\n- **Panel 3.2:** IAM privilege-escalation and persistence APIs (`UpdateAssumeRolePolicy`, `Put*Policy`, `CreatePolicyVersion`, `CreateAccessKey`, `CreateLoginProfile`, `CreateVirtualMFADevice`).\n- **Panel 3.3:** Cross-account and chained STS `AssumeRole` lineage enriched with `AWS_EntraIdentityMap` human/workload ownership.\n- **Panel 3.4 (`Analyst` mode):** High-volume `AccessDenied` / `UnauthorizedOperation` enumeration spikes and raw parameter drill-down for `{SelectedPrincipal}` / `{SelectedIp}`.'),
      ...kqlPanel({
        tab: 'IdentityControlPlane',
        name: 'root-and-unauthenticated-mfa-actions',
        title: '3.1 Root / Break-Glass Activity & Non-MFA Mutating Control-Plane Actions (Click Row to Filter Principal)',
        whatYouSee: 'Lists any `Root` principal activity alongside human/IAM principals executing non-read-only mutations in IAM, STS, CloudTrail, KMS, or Organizations without MFA authentication.',
        viz: 'table',
        exportField: { column: 'ActorArn', parameter: 'SelectedPrincipal' },
        question: 'Did Root execute any interactive/API commands, or did a principal mutate IAM/logging without MFA?',
        drillThrough: 'Click a row to populate SelectedPrincipal, then review Panel 3.3 or Tab 10 Entra/XDR Pivot.',
        emptyStateContract: 'Zero Root runtime events or non-MFA IAM/logging mutations observed (verify AWSCloudTrail status in Tab 2).',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, RecipientAccountId:string, AWSRegion:string, UserIdentityInvokedBy:string, EventTypeName:string, SessionMfaAuthenticated:string, AdditionalEventData:string, UserIdentityArn:string, UserIdentityType:string, ReadOnly:bool, EventSource:string, EventName:string, SourceIpAddress:string, ErrorCode:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, RecipientAccountId, AWSRegion, UserIdentityInvokedBy, EventTypeName, SessionMfaAuthenticated=tostring(SessionMfaAuthenticated), AdditionalEventData, UserIdentityArn, UserIdentityType, ReadOnly, EventSource, EventName, SourceIpAddress, ErrorCode)
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter) and (RegionFilter == "*" or AWSRegion == RegionFilter)
| where isempty(UserIdentityInvokedBy) and EventTypeName != "AwsServiceEvent"
| extend MfaOk = (tolower(SessionMfaAuthenticated) == "true" or tostring(parse_json(AdditionalEventData).MFAUsed) =~ "Yes"),
    ActorArn = coalesce(iff(isnotempty(UserIdentityArn), UserIdentityArn, ""), "root")
| where UserIdentityType =~ "Root" or (MfaOk == false and ReadOnly == false and EventSource in ("iam.amazonaws.com", "sts.amazonaws.com", "cloudtrail.amazonaws.com", "kms.amazonaws.com", "organizations.amazonaws.com"))
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Events=count(),
    Operations=make_set(EventName, 20), SourceIps=make_set(SourceIpAddress, 10), Errors=make_set(ErrorCode, 5)
    by RecipientAccountId, AWSRegion, UserIdentityType, ActorArn, MfaOk
| order by UserIdentityType desc, Events desc`
      }),
      ...kqlPanel({
        tab: 'IdentityControlPlane',
        name: 'privesc-and-persistence-mutations',
        title: '3.2 IAM Privilege Escalation, Trust-Policy Backdoors & Credential Persistence Audit',
        whatYouSee: 'Successful `iam.amazonaws.com` API calls that grant new privileges (`Attach*Policy`, `Put*Policy`, `SetDefaultPolicyVersion`, `AddUserToGroup`, `UpdateAssumeRolePolicy`) or establish persistent credentials (`CreateAccessKey`, `CreateLoginProfile`, `CreateVirtualMFADevice`, `UploadSSHPublicKey`).',
        viz: 'table',
        exportField: { column: 'UserIdentityArn', parameter: 'SelectedPrincipal' },
        question: 'Which principals modified role trust policies, inline/managed policies, login profiles, MFA devices, or access keys?',
        drillThrough: 'Click a row to set SelectedPrincipal and inspect downstream AssumeRole or Entra/XDR activity.',
        emptyStateContract: 'No IAM privilege-escalation or credential-persistence API calls succeeded in the selected window.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, RecipientAccountId:string, AWSRegion:string, EventSource:string, ErrorCode:string, ErrorMessage:string, EventName:string, RequestParameters:string, SourceIpAddress:string, UserIdentityArn:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, RecipientAccountId, AWSRegion, EventSource, ErrorCode, ErrorMessage, EventName, RequestParameters, SourceIpAddress, UserIdentityArn)
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter) and (RegionFilter == "*" or AWSRegion == RegionFilter)
| where EventSource == "iam.amazonaws.com" and isempty(ErrorCode) and isempty(ErrorMessage)
| where EventName in ("UpdateAssumeRolePolicy", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "AttachRolePolicy", "AttachUserPolicy", "AddUserToGroup", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateVirtualMFADevice", "UploadSSHPublicKey")
| extend Req = parse_json(RequestParameters)
| extend TargetEntity = coalesce(
    iff(isnotempty(tostring(Req.roleName)), tostring(Req.roleName), ""),
    iff(isnotempty(tostring(Req.userName)), tostring(Req.userName), ""),
    iff(isnotempty(tostring(Req.groupName)), tostring(Req.groupName), ""),
    tostring(Req.policyArn))
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Changes=count(),
    Actions=make_set(EventName, 15), Targets=make_set(TargetEntity, 15), SourceIps=make_set(SourceIpAddress, 10)
    by RecipientAccountId, AWSRegion, UserIdentityArn
| order by Changes desc`
      }),
      ...kqlPanel({
        tab: 'IdentityControlPlane',
        name: 'assumerole-lineage-and-entra-bridge',
        title: '3.3 Cross-Account & Chained STS AssumeRole Lineage (Enriched with Verified Entra Identity Bridge)',
        whatYouSee: 'Maps `sts:AssumeRole` transitions from `CallerAccount` / `CallerArn` into `TargetAccount` / `TargetRoleArn`, showing newly minted `ASIA...` keys (`IssuedKeys`) and any verified `EntraUPN`/`EntraObjectId` from `AWS_EntraIdentityMap`.',
        viz: 'table',
        question: 'Which principals assumed roles across AWS accounts or chained temporary STS keys, and which map to verified Entra identities?',
        drillThrough: 'Use IssuedKeys in Cross-Cloud Workbook H06 or Tab 10 Cross-Cloud Pivot.',
        emptyStateContract: 'No STS AssumeRole events matched the selected filters.',
        kql: `let IdentityMap = union isfuzzy=true
    (datatable(SearchKey:string)[]),
    (_GetWatchlist('AWS_EntraIdentityMap'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| project AwsAccessKeyId=tostring(column_ifexists("AwsAccessKeyId", "")),
    AWSAccountId=tostring(column_ifexists("AWSAccountId", "")),
    EntraUPN=tostring(column_ifexists("EntraUPN", "")),
    EntraObjectId=tostring(column_ifexists("EntraObjectId", ""));
union isfuzzy=true
    (datatable(TimeGenerated:datetime, EventSource:string, EventName:string, ErrorCode:string, RecipientAccountId:string, UserIdentityAccountId:string, AWSRegion:string, UserIdentityArn:string, UserIdentityAccessKeyId:string, RequestParameters:string, ResponseElements:string, SourceIpAddress:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, EventSource, EventName, ErrorCode, RecipientAccountId, UserIdentityAccountId, AWSRegion, UserIdentityArn, UserIdentityAccessKeyId, RequestParameters, ResponseElements, SourceIpAddress)
| where EventSource == "sts.amazonaws.com" and EventName == "AssumeRole" and isempty(ErrorCode)
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter)
    and (RegionFilter == "*" or AWSRegion == RegionFilter)
    and (SelectedPrincipalFilter == "*" or UserIdentityArn has SelectedPrincipalFilter)
| extend Req = parse_json(RequestParameters), Resp = parse_json(ResponseElements)
| extend TargetRoleArn = tostring(Req.roleArn),
    IssuedKeyId = tostring(Resp.credentials.accessKeyId),
    CrossAccount = (UserIdentityAccountId != RecipientAccountId)
| join kind=leftouter IdentityMap on $left.UserIdentityAccountId == $right.AWSAccountId and $left.UserIdentityAccessKeyId == $right.AwsAccessKeyId
| extend ResolvedEntra = coalesce(iff(isnotempty(EntraUPN), EntraUPN, ""), iff(isnotempty(EntraObjectId), EntraObjectId, ""), "UNMAPPED")
| summarize FirstAssumed=min(TimeGenerated), LastAssumed=max(TimeGenerated), Assumptions=count(),
    IssuedKeys=make_set(IssuedKeyId, 10), SourceIps=make_set(SourceIpAddress, 10)
    by CallerAccount=UserIdentityAccountId, TargetAccount=RecipientAccountId, CrossAccount,
       CallerArn=UserIdentityArn, TargetRoleArn, EntraBridge=ResolvedEntra
| order by CrossAccount desc, Assumptions desc`
      }),
      ...kqlPanel({
        tab: 'IdentityControlPlane',
        name: 'analyst-error-principals-and-raw-trail',
        title: '3.4 Analyst Mode: AccessDenied Recon Spikes & Raw CloudTrail Drill-Through ({SelectedPrincipal} / {SelectedIp})',
        whatYouSee: 'Visible in `Analyst` mode. Lists principals generating ≥10 `AccessDenied`/`UnauthorizedOperation` errors (automated permission enumeration) OR all CloudTrail calls matching `{SelectedPrincipal}` / `{SelectedIp}`.',
        viz: 'table',
        mode: 'Analyst',
        question: 'Which principals are hitting AccessDenied walls (automated/AI recon), or what APIs did SelectedPrincipal/SelectedIp invoke?',
        drillThrough: 'Click a principal or IP in earlier panels (or type into SelectedPrincipal / SelectedIp above) to drill down.',
        emptyStateContract: 'No principals hit >=10 AccessDenied errors, and no events matched SelectedPrincipal/SelectedIp.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, RecipientAccountId:string, AWSRegion:string, UserIdentityArn:string, UserIdentityAccessKeyId:string, SourceIpAddress:string, UserAgent:string, EventName:string, ErrorCode:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, RecipientAccountId, AWSRegion, UserIdentityArn, UserIdentityAccessKeyId, SourceIpAddress, UserAgent, EventName, ErrorCode)
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter) and (RegionFilter == "*" or AWSRegion == RegionFilter)
| where (SelectedPrincipalFilter != "*" and UserIdentityArn has SelectedPrincipalFilter)
    or (SelectedIpFilter != "*" and SourceIpAddress == SelectedIpFilter)
    or isnotempty(ErrorCode)
| summarize Events=count(), DeniedCount=countif(isnotempty(ErrorCode)), DistinctApis=dcount(EventName),
    SampleEvents=make_set(EventName, 20), ErrorCodes=make_set(ErrorCode, 10), LastSeen=max(TimeGenerated)
    by RecipientAccountId, AWSRegion, UserIdentityArn, UserIdentityAccessKeyId, SourceIpAddress, UserAgent
| where SelectedPrincipalFilter != "*" or SelectedIpFilter != "*" or DeniedCount >= 10
| order by DeniedCount desc, LastSeen desc`
      })
    ]),

    // TAB 4: GUARDDUTY
    tabGroup('GuardDuty', 'Tab 4 — GuardDuty Deduplicated Triage, Aging, Repeat Actors & Identity Correlation', [
      md('gd-banner', '### 🛡️ Section Overview: What You See in GuardDuty\nEvery visual deduplicates `AWSGuardDuty` by finding `Id` (`arg_max(TimeGenerated, *) by Id`) so repeated S3/CloudWatch exports update occurrence state without inflating counts:\n- **Panel 4.1:** Unique active vs. archived findings grouped by threat purpose (`CredentialAccess`, `Exfiltration`, `PrivilegeEscalation`, `Execution`, etc.) and severity.\n- **Panel 4.2:** Active triage queue showing `AgeHours`, `RepeatOngoing` (`TimeGenerated > TimeCreated`), affected resource, `AccessKeyId`, and `RemoteIp` (click row to export `SelectedIp`).\n- **Panel 4.3 (`Analyst` mode):** Joins IAM-related GuardDuty findings directly to `AWSCloudTrail` to show which mutating APIs the flagged `AccessKeyId` actually executed.'),
      ...kqlPanel({
        tab: 'GuardDuty',
        name: 'dedup-findings-by-severity-and-archive',
        title: '4.1 Deduplicated GuardDuty Findings by Threat Purpose, Archive State & Severity Band',
        whatYouSee: 'Bar chart of unique GuardDuty `Id` counts broken down by MITRE-style `ThreatPurpose` prefix and `Active`/`Archived` severity band.',
        viz: 'barchart',
        question: 'How many unique active vs. archived GuardDuty findings exist across threat categories?',
        drillThrough: 'Focus triage on Active High/Medium findings in Panel 4.2 below.',
        emptyStateContract: 'No AWSGuardDuty findings in window (check Tab 2 Data Health to confirm AWSGuardDuty ingestion).',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, Id:string, AccountId:string, Region:string, ServiceDetails:dynamic, Severity:real, ActivityType:string)[]),
    (AWSGuardDuty | where TimeGenerated between (Start .. End)
     | project TimeGenerated, Id, AccountId, Region, ServiceDetails=todynamic(ServiceDetails), Severity=todouble(Severity), ActivityType)
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| summarize arg_max(TimeGenerated, *) by Id
| extend ArchiveState = iff(tobool(ServiceDetails.archived) == true, "Archived", "Active"),
    SeverityBand = case(Severity >= 7.0, "High", Severity >= 4.0, "Medium", "Low"),
    ThreatPurpose = tostring(split(ActivityType, ":")[0])
| where SeverityFilter == "*" or SeverityBand =~ SeverityFilter
| summarize UniqueFindings=count() by ThreatPurpose, strcat(ArchiveState, ":", SeverityBand)
| order by UniqueFindings desc`
      }),
      ...kqlPanel({
        tab: 'GuardDuty',
        name: 'active-aging-and-repeat-findings',
        title: '4.2 Active GuardDuty Triage Queue — Aging, Repeat Occurrences & Affected Resource (Click Row to Export IP)',
        whatYouSee: 'Unarchived GuardDuty findings sorted by `Severity`, `RepeatOngoing`, and `AgeHours`, extracting affected EC2/S3/EKS/IAM identifiers, `AccessKeyId`, and `RemoteIp`.',
        viz: 'table',
        exportField: { column: 'RemoteIp', parameter: 'SelectedIp' },
        question: 'Which unarchived GuardDuty findings are recurring (TimeGenerated > TimeCreated) or aging unaddressed?',
        drillThrough: 'Click a row to export RemoteIp into SelectedIp, then pivot to Tab 5 (Network) or Tab 10 (Cross-Cloud Pivot).',
        emptyStateContract: 'Zero unarchived GuardDuty findings matched current filters.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, TimeCreated:datetime, Id:string, AccountId:string, Region:string, ActivityType:string, Severity:real, ServiceDetails:dynamic, ResourceDetails:dynamic)[]),
    (AWSGuardDuty | where TimeGenerated between (Start .. End)
     | project TimeGenerated, TimeCreated, Id, AccountId, Region, ActivityType, Severity=todouble(Severity), ServiceDetails=todynamic(ServiceDetails), ResourceDetails=todynamic(ResourceDetails))
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| summarize arg_max(TimeGenerated, *) by Id
| where tobool(ServiceDetails.archived) != true
| extend SeverityBand = case(Severity >= 7.0, "High", Severity >= 4.0, "Medium", "Low")
| where SeverityFilter == "*" or SeverityBand =~ SeverityFilter
| extend AffectedResource = coalesce(
    iff(isnotempty(tostring(ResourceDetails.instanceDetails.instanceId)), tostring(ResourceDetails.instanceDetails.instanceId), ""),
    iff(isnotempty(tostring(ResourceDetails.s3BucketDetails[0].name)), tostring(ResourceDetails.s3BucketDetails[0].name), ""),
    iff(isnotempty(tostring(ResourceDetails.eksClusterDetails.name)), tostring(ResourceDetails.eksClusterDetails.name), ""),
    iff(isnotempty(tostring(ResourceDetails.accessKeyDetails.userName)), tostring(ResourceDetails.accessKeyDetails.userName), ""),
    "UnknownResource"),
    AccessKeyId = tostring(ResourceDetails.accessKeyDetails.accessKeyId),
    RemoteIp = coalesce(
        iff(isnotempty(tostring(ServiceDetails.action.awsApiCallAction.remoteIpDetails.ipAddressV4)), tostring(ServiceDetails.action.awsApiCallAction.remoteIpDetails.ipAddressV4), ""),
        tostring(ServiceDetails.action.networkConnectionAction.remoteIpDetails.ipAddressV4)),
    RepeatOngoing = (TimeGenerated > TimeCreated),
    AgeHours = round(datetime_diff('minute', now(), TimeCreated) / 60.0, 1)
| project LastUpdatedUtc=TimeGenerated, FirstCreatedUtc=TimeCreated, AgeHours, RepeatOngoing,
    Severity, SeverityBand, AccountId, Region, ActivityType, AffectedResource, AccessKeyId, RemoteIp, FindingId=Id
| order by Severity desc, RepeatOngoing desc, AgeHours desc`
      }),
      ...kqlPanel({
        tab: 'GuardDuty',
        name: 'identity-linked-guardduty-findings',
        title: '4.3 Analyst Mode: Identity-Linked GuardDuty Findings Enriched with CloudTrail Mutations',
        whatYouSee: 'Visible in `Analyst` mode. Takes every active GuardDuty finding carrying an `AccessKeyId` and joins `AWSCloudTrail` to reveal total API calls, non-read-only `MutatingApis`, and `SourceIps` used by that credential.',
        viz: 'table',
        mode: 'Analyst',
        question: 'What concrete CloudTrail API mutations did the GuardDuty-flagged AccessKeyId execute?',
        drillThrough: 'Copy AccessKeyId into Cross-Cloud Investigation Workbook (AccessKeyId parameter) to pivot into Entra ID and Defender XDR.',
        emptyStateContract: 'No IAM/AccessKey-linked GuardDuty findings observed in window.',
        kql: `let GdIam = union isfuzzy=true
    (datatable(TimeGenerated:datetime, Id:string, AccountId:string, Region:string, Severity:real, ActivityType:string, ServiceDetails:dynamic, ResourceDetails:dynamic)[]),
    (AWSGuardDuty | where TimeGenerated between (Start .. End)
     | project TimeGenerated, Id, AccountId, Region, Severity=todouble(Severity), ActivityType, ServiceDetails=todynamic(ServiceDetails), ResourceDetails=todynamic(ResourceDetails))
| where (AccountFilter == "*" or AccountId == AccountFilter)
| summarize arg_max(TimeGenerated, *) by Id
| where tobool(ServiceDetails.archived) != true
| extend AccessKeyId = tostring(ResourceDetails.accessKeyDetails.accessKeyId),
    UserName = tostring(ResourceDetails.accessKeyDetails.userName)
| where isnotempty(AccessKeyId)
| project FindingId=Id, AccountId, Region, Severity, ActivityType, UserName, AccessKeyId, FindingTime=TimeGenerated;
let TrailByKey = union isfuzzy=true
    (datatable(TimeGenerated:datetime, UserIdentityAccountId:string, UserIdentityAccessKeyId:string, EventName:string, ReadOnly:bool, SourceIpAddress:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, UserIdentityAccountId, UserIdentityAccessKeyId, EventName, ReadOnly, SourceIpAddress)
| summarize CtCalls=count(), MutatingApis=make_set_if(EventName, ReadOnly == false, 15), SourceIps=make_set(SourceIpAddress, 10)
    by AccountId=UserIdentityAccountId, AccessKeyId=UserIdentityAccessKeyId;
GdIam
| join kind=leftouter TrailByKey on AccountId, AccessKeyId
| order by Severity desc, CtCalls desc`
      })
    ]),

    // TAB 5: NETWORK & GEOLOCATION
    tabGroup('Network', '🌐 Tab 5 — AWS Geolocation Map, VPC Flow Trends, Scans, Rare Egress & Network Firewall', [
      md('network-banner', '### 🌐 Section Overview: What You See in Network & Geolocation\nCombines **external IP geolocation intelligence** with high-volume VPC & Network Firewall telemetry:\n- **Panel 5.0a (`🗺️ AWS Attack & High-Risk Origins World Map`):** Interactive `greenRed` world bubble map plotting external IPs behind `AccessDenied` bursts, `Root` / `GetSecretValue` calls, and `AWSGuardDuty` findings (`geo_info_from_ip_address`).\n- **Panel 5.0b (`🌐 Top External Threat Source IPs`):** Ranks external source IPs with colored `ThreatLevel` (`🔴 CRITICAL`, `🟠 HIGH`, `🟡 Medium`, `🟢 Low`), `LocationStatus`, `ThreatScore` progress bars, and click-to-export `SourceIp -> SelectedIp`.\n- **Panel 5.1:** 15-minute `ACCEPT` vs. `REJECT` flow volume backed by `AWS_VPCFlow_5m_CL` (`summary-rules/S04`) with automatic fallback to `AWSVPCFlow`.\n- **Panel 5.2:** Private VPC interfaces performing horizontal/vertical internal scans or ≥50 MB outbound transfers over non-standard external ports.\n- **Panel 5.3:** `AWSNetworkFirewallAlert` Suricata IPS/IDS alerts.\n- **Panel 5.4 (`Analyst` mode):** Raw 5-tuple `AWSVPCFlow` drill-down for `{SelectedIp}`.'),
      ...kqlPanel({
        tab: 'Network',
        name: 'geo-attack-origins-world-map',
        title: '🗺️ 5.0a AWS External High-Risk & GuardDuty Origins World Map',
        whatYouSee: 'Interactive world bubble map of external IPv4 addresses generating `AccessDenied` bursts, `Root` / `SecretsManager` / `IAM` mutations, or `AWSGuardDuty` remote-IP findings, colored `green -> red` by `ThreatScore` with city callouts.',
        viz: 'map',
        mapSettings: buildWorldMapSettings({ sizeCol: 'SuspiciousEvents', colorCol: 'ThreatScore', labelCol: 'City' }),
        question: 'Which cities and countries are originating suspicious or denied external AWS activity?',
        drillThrough: 'Review Panel 5.0b below and click any SourceIp row to populate SelectedIp across all tabs.',
        emptyStateContract: 'No high-risk, AccessDenied, or GuardDuty external source IPs observed in the selected window.',
        kql: buildGeoAttackOriginsMapKql('', 'AccountFilter == "*" or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter')
      }),
      ...kqlPanel({
        tab: 'Network',
        name: 'geo-top-threat-source-ips',
        title: '🌐 5.0b Top External Threat Source IPs — Geolocation, Trust Status & Entra Overlap (Click SourceIp)',
        whatYouSee: 'Ranks external IPv4 addresses calling AWS APIs by `ThreatScore`, showing colored `ThreatLevel` (`🔴 CRITICAL`, `🟠 HIGH`, `🟡 Medium`, `🟢 Low`), `LocationStatus`, `Country`, `City`, `DeniedCalls`, and Microsoft Entra sign-in overlap.',
        viz: 'table',
        exportField: { column: 'SourceIp', parameter: 'SelectedIp' },
        question: 'Which external IPs have the highest combined AWS mutation/recon score or unmapped multi-cloud presence?',
        drillThrough: 'Click a row to set SelectedIp and inspect Panel 5.4 raw VPC flows or Tab 10 Entra/XDR Pivot.',
        emptyStateContract: 'No external public IPv4 addresses observed in AWSCloudTrail during the selected window.',
        kql: buildGeoTopThreatIpsTableKql(
          '',
          `let IdentityMap = union isfuzzy=true (datatable(SearchKey:string)[]), (_GetWatchlist('AWS_EntraIdentityMap'))
| where isnotempty(tostring(column_ifexists("SearchKey", ""))) and tolower(tostring(column_ifexists("Verified", ""))) == "true"
| project AWSAccountId=tostring(column_ifexists("AWSAccountId", "")), AwsAccessKeyId=tostring(column_ifexists("AwsAccessKeyId", "")), AwsPrincipalArn=tostring(column_ifexists("AwsPrincipalArn", "")), EntraObjectId=tostring(column_ifexists("EntraObjectId", ""));`,
          'AccountFilter == "*" or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter'
        )
      }),
      ...kqlPanel({
        tab: 'Network',
        name: 'vpc-accept-reject-summary-trend',
        title: '5.1 VPC Flow Traffic Trend — Accepted vs. Rejected Flows (Summary-Table Backed)',
        whatYouSee: 'Timechart of 15-minute `ACCEPT` and `REJECT` flow counts across monitored VPCs, automatically reading `AWS_VPCFlow_5m_CL` when populated or falling back to raw `AWSVPCFlow`.',
        viz: 'timechart',
        question: 'Are rejected scan bursts or anomalous egress spikes occurring across monitored VPCs?',
        drillThrough: 'Inspect Panel 5.2 below and click a SourceIp row to drill into raw flows.',
        emptyStateContract: 'No AWS_VPCFlow_5m_CL or AWSVPCFlow events in window (check Tab 2 Data Health: AWSVPCFlow).',
        kql: `let SummaryRows = union isfuzzy=true
    (datatable(WindowStart:datetime, AccountId:string, Region:string, Action:string, FlowRecords:long)[]),
    (AWS_VPCFlow_5m_CL | where WindowStart between (Start .. End) | project WindowStart, AccountId, Region, Action, FlowRecords)
| where SummaryPref == "PreferSummary"
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| summarize Flows=sum(FlowRecords) by TimeBucket=bin(WindowStart, 15m), Action;
let HasSummary = toscalar(SummaryRows | summarize count() > 0);
let RawFallbackRows = union isfuzzy=true
    (datatable(TimeGenerated:datetime, AccountId:string, Region:string, Action:string)[]),
    (AWSVPCFlow | where TimeGenerated between (Start .. End) | project TimeGenerated, AccountId, Region, Action)
| where SummaryPref == "RawOnly" or not(HasSummary)
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| summarize Flows=count() by TimeBucket=bin(TimeGenerated, 15m), Action;
union SummaryRows, RawFallbackRows
| order by TimeBucket asc`
      }),
      ...kqlPanel({
        tab: 'Network',
        name: 'scans-and-rare-port-egress',
        title: '5.2 Internal Port/Host Scans & High-Byte Non-AWS Rare-Port Egress (Click Row to Export SourceIp)',
        whatYouSee: 'Private ENIs/instances hitting ≥30 rejected ports (vertical scan), ≥40 rejected hosts (horizontal scan), or ≥50 MB egress to public non-AWS destinations over uncommon ports (`DstPort < 32768`, excluding `80/443/53/123`).',
        viz: 'table',
        exportField: { column: 'SourceIp', parameter: 'SelectedIp' },
        question: 'Which internal ENIs/instances are scanning peers or transferring large volumes out over uncommon ports?',
        drillThrough: 'Click a row to set SelectedIp and inspect Panel 5.4 Raw Flow Drill-Through below.',
        emptyStateContract: 'No scan bursts or rare-port high-byte egress matched thresholds in window.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, LogStatus:string, AccountId:string, Region:string, VpcId:string, InterfaceId:string, InstanceId:string, PktSrcAddr:string, SrcAddr:string, PktDstAddr:string, DstAddr:string, Action:string, Bytes:long, DstPort:int, PktDstAwsService:string)[]),
    (AWSVPCFlow | where TimeGenerated between (Start .. End)
     | project TimeGenerated, LogStatus, AccountId, Region, VpcId, InterfaceId, InstanceId, PktSrcAddr, SrcAddr, PktDstAddr, DstAddr, Action, Bytes, DstPort, PktDstAwsService)
| where LogStatus == "OK"
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| extend SourceIp = iff(isnotempty(PktSrcAddr), PktSrcAddr, SrcAddr),
    DestIp = iff(isnotempty(PktDstAddr), PktDstAddr, DstAddr)
| where isnotnull(parse_ipv4(SourceIp)) and isnotnull(parse_ipv4(DestIp)) and ipv4_is_private(SourceIp)
| summarize Flows=count(), Rejects=countif(Action == "REJECT"), TotalMB=round(sum(todouble(Bytes)) / 1048576.0, 2),
    DistinctDstIps=dcount(DestIp), DistinctDstPorts=dcount(DstPort),
    RareExternalPorts=make_set_if(DstPort, ipv4_is_private(DestIp) == false and isempty(PktDstAwsService) and DstPort !in (80, 443, 53, 123) and DstPort < 32768, 10)
    by AccountId, Region, VpcId, InterfaceId, InstanceId, SourceIp
| where (DistinctDstPorts >= 30 and Rejects >= 20) or (DistinctDstIps >= 40 and Rejects >= 25) or (TotalMB >= 50.0 and array_length(RareExternalPorts) > 0)
| order by TotalMB desc, Rejects desc`
      }),
      ...kqlPanel({
        tab: 'Network',
        name: 'network-firewall-alerts',
        title: '5.3 AWS Network Firewall Suricata Alerts & Allowed Threat Verdicts (Click Row to Export SrcIp)',
        whatYouSee: 'Aggregated `AWSNetworkFirewallAlert` detections showing firewall name, AZ, Suricata signature/category, `VerdictAction` (`pass`/`alert` vs `drop`), TLS `SampleSnis`, and `SrcIp`/`DestIps`.',
        viz: 'table',
        exportField: { column: 'SrcIp', parameter: 'SelectedIp' },
        question: 'Which Network Firewall threat signatures fired, and were any high-risk connections passed instead of dropped?',
        drillThrough: 'Click SrcIp to inspect Panel 5.4 raw flows or Tab 10 Cross-Cloud Pivot.',
        emptyStateContract: 'No AWSNetworkFirewallAlert records in window (table is NOT_CONNECTED or zero alerts fired; verify Tab 2).',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, FirewallName:string, AvailabilityZone:string, VerdictAction:string, AlertAction:string, Severity:string, Category:string, SignatureId:string, Signature:string, SrcIp:string, DestIp:string, Sni:string)[]),
    (AWSNetworkFirewallAlert | where TimeGenerated between (Start .. End)
     | project TimeGenerated, FirewallName, AvailabilityZone, VerdictAction, AlertAction, Severity=tostring(Severity), Category, SignatureId=tostring(SignatureId), Signature, SrcIp, DestIp, Sni)
| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    SampleSnis=make_set(Sni, 10), DestIps=make_set(DestIp, 10)
    by FirewallName, AvailabilityZone, VerdictAction, AlertAction, Severity, Category, SignatureId, Signature, SrcIp
| order by VerdictAction asc, Hits desc`
      }),
      ...kqlPanel({
        tab: 'Network',
        name: 'analyst-raw-vpc-drilldown',
        title: '5.4 Analyst Mode: Raw AWSVPCFlow 5-Tuple Drill-Through for {SelectedIp}',
        whatYouSee: 'Visible in `Analyst` mode when `SelectedIp != *`. Displays raw `AWSVPCFlow` records (source/destination IP & port, protocol, TCP flags, bytes, packets, ENI, instance) involving `{SelectedIp}`.',
        viz: 'table',
        mode: 'Analyst',
        question: 'What exact 5-tuple flow records, TCP flags, and byte counts involve SelectedIp?',
        drillThrough: 'Click any IP in Network, GuardDuty, DNS, or WAF tables (or type into SelectedIp above) to populate SelectedIp.',
        emptyStateContract: 'Click an IP row in an upstream table (or enter an IPv4 in SelectedIp above) to inspect raw VPC flow records.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, AccountId:string, Region:string, VpcId:string, SubnetId:string, InterfaceId:string, InstanceId:string, FlowDirection:string, Action:string, SrcAddr:string, SrcPort:int, DstAddr:string, DstPort:int, Protocol:int, Bytes:long, Packets:long, TcpFlags:int, PktSrcAddr:string, PktDstAddr:string, PktDstAwsService:string)[]),
    (AWSVPCFlow | where SelectedIpFilter != "*" and TimeGenerated between (Start .. End)
     | project TimeGenerated, AccountId, Region, VpcId, SubnetId, InterfaceId, InstanceId, FlowDirection, Action, SrcAddr, SrcPort=toint(SrcPort), DstAddr, DstPort=toint(DstPort), Protocol=toint(Protocol), Bytes=tolong(Bytes), Packets=tolong(Packets), TcpFlags=toint(TcpFlags), PktSrcAddr, PktDstAddr, PktDstAwsService)
| where SelectedIpFilter != "*" and (SrcAddr == SelectedIpFilter or DstAddr == SelectedIpFilter or PktSrcAddr == SelectedIpFilter or PktDstAddr == SelectedIpFilter)
| project TimeGenerated, AccountId, Region, VpcId, SubnetId, InterfaceId, InstanceId, FlowDirection, Action, SrcAddr, SrcPort, DstAddr, DstPort, Protocol, Bytes, Packets, TcpFlags, PktDstAwsService
| order by TimeGenerated desc`
      })
    ]),

    // TAB 6: DNS
    tabGroup('DNS', 'Tab 6 — Route 53 Resolver DNS Tunneling, NXDOMAIN, Rare Domains & TI Matches', [
      md('dns-banner', '### 🔎 Section Overview: What You See in DNS\nRoute 53 Resolver analytics backed by `AWS_Route53_5m_CL` (`summary-rules/S02`) and `AWSRoute53Resolver`:\n- **Panel 6.1:** 15-minute trend of `NXDOMAIN` responses, DNS Firewall `BLOCK` actions, and encoded long-label (`>=32` char) queries.\n- **Panel 6.2:** Workloads exhibiting DNS tunneling (high unique-subdomain fan-out / long labels) or DGA (`NXDOMAIN >= 35`) behavior.\n- **Panel 6.3:** VPC DNS queries matching active domain IOCs in `ThreatIntelIndicators`.'),
      ...kqlPanel({
        tab: 'DNS',
        name: 'dns-rcode-and-firewall-trend',
        title: '6.1 Route 53 Resolver Query Health — NXDOMAIN, DNS Firewall Blocks & Long-Label Trend',
        whatYouSee: 'Timechart tracking 15-minute `NxDomains`, `FirewallBlocks`, and `LongLabelQueries` (`leftmost label >= 32 chars`), using `AWS_Route53_5m_CL` when available or `AWSRoute53Resolver` automatically.',
        viz: 'timechart',
        question: 'Are NXDOMAIN bursts (DGA) or DNS Firewall blocks spiking in any VPC?',
        drillThrough: 'Review Panel 6.2 below to identify the exact originating SrcAddr and InstanceId.',
        emptyStateContract: 'No AWS_Route53_5m_CL or AWSRoute53Resolver logs in window (verify AWSRoute53Resolver connector in Tab 2).',
        kql: `let SummaryDns = union isfuzzy=true
    (datatable(WindowStart:datetime, AccountId:string, Region:string, NxDomainCount:long, FirewallBlocks:long, LongLabelQueries:long)[]),
    (AWS_Route53_5m_CL | where WindowStart between (Start .. End) | project WindowStart, AccountId, Region, NxDomainCount, FirewallBlocks, LongLabelQueries)
| where SummaryPref == "PreferSummary"
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| summarize NxDomains=sum(NxDomainCount), FirewallBlocks=sum(FirewallBlocks), LongLabelQueries=sum(LongLabelQueries) by TimeBucket=bin(WindowStart, 15m);
let HasSummary = toscalar(SummaryDns | summarize count() > 0);
let RawDns = union isfuzzy=true
    (datatable(TimeGenerated:datetime, AccountId:string, Region:string, QueryName:string, Rcode:string, FirewallRuleAction:string)[]),
    (AWSRoute53Resolver | where TimeGenerated between (Start .. End) | project TimeGenerated, AccountId, Region, QueryName, Rcode, FirewallRuleAction)
| where SummaryPref == "RawOnly" or not(HasSummary)
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| extend LeftLen = strlen(tostring(split(trim_end('.', QueryName), ".")[0]))
| summarize NxDomains=countif(Rcode =~ "NXDOMAIN"), FirewallBlocks=countif(FirewallRuleAction =~ "BLOCK"), LongLabelQueries=countif(LeftLen >= 32) by TimeBucket=bin(TimeGenerated, 15m);
union SummaryDns, RawDns
| order by TimeBucket asc`
      }),
      ...kqlPanel({
        tab: 'DNS',
        name: 'dns-tunneling-and-nxdomain-suspects',
        title: '6.2 Suspected DNS Tunneling (Subdomain Fan-Out / Long Labels) & High-NXDOMAIN Workloads (Click SrcAddr)',
        whatYouSee: 'Non-AWS/non-internal parent domains queried ≥40 times with ≥25 distinct subdomains or average leftmost label length ≥22 chars, OR ≥35 `NXDOMAIN` responses from one workload.',
        viz: 'table',
        exportField: { column: 'SrcAddr', parameter: 'SelectedIp' },
        question: 'Which workload IPs/instances are generating high unique-subdomain fan-out under one parent domain or high NXDOMAIN ratios?',
        drillThrough: 'Click SrcAddr to pivot into Tab 5 (Network Raw Flows) and verify whether direct IP C2 also occurred.',
        emptyStateContract: 'No workloads exceeded minimum DNS tunneling or NXDOMAIN heuristic sample thresholds.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, AccountId:string, Region:string, VpcId:string, SrcAddr:string, SrcIds:dynamic, QueryName:string, Rcode:string, QueryType:string, FirewallRuleAction:string)[]),
    (AWSRoute53Resolver | where TimeGenerated between (Start .. End)
     | project TimeGenerated, AccountId, Region, VpcId, SrcAddr, SrcIds=todynamic(SrcIds), QueryName, Rcode, QueryType, FirewallRuleAction)
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| extend CleanQname = trim_end('.', tolower(QueryName))
| where isnotempty(CleanQname) and not(CleanQname endswith ".amazonaws.com") and not(CleanQname endswith ".internal")
| extend Labels = split(CleanQname, ".")
| where array_length(Labels) >= 2
| extend ParentDomain = strcat(tostring(Labels[-2]), ".", tostring(Labels[-1])),
    LeftLen = strlen(tostring(Labels[0])),
    InstanceId = tostring(SrcIds.instance)
| summarize TotalQueries=count(), DistinctSubdomains=dcount(CleanQname), AvgLeftLabelLen=round(avg(todouble(LeftLen)), 1),
    NxDomains=countif(Rcode =~ "NXDOMAIN"), TxtNullQueries=countif(QueryType in~ ("TXT", "NULL")),
    FirewallActions=make_set(FirewallRuleAction, 5)
    by AccountId, Region, VpcId, SrcAddr, InstanceId, ParentDomain
| where (TotalQueries >= 40 and (DistinctSubdomains >= 25 or AvgLeftLabelLen >= 22.0)) or NxDomains >= 35
| order by DistinctSubdomains desc, NxDomains desc`
      }),
      ...kqlPanel({
        tab: 'DNS',
        name: 'dns-threat-intel-matches',
        title: '6.3 Route 53 Queries Matching Active Threat Intelligence Domain Indicators',
        whatYouSee: 'Matches `AWSRoute53Resolver` queried parent domains against active, non-expired domain IOCs in `ThreatIntelIndicators`, showing `FirewallActions` (`BLOCK` vs unblocked) and DNS `SampleAnswers`.',
        viz: 'table',
        question: 'Did any AWS VPC resolve a domain matching active ThreatIntelIndicators, and did DNS Firewall block it?',
        drillThrough: 'Escalate unblocked TI domain resolutions (`FirewallRuleAction != BLOCK`) immediately.',
        emptyStateContract: 'Zero Route 53 queries matched active domain indicators in ThreatIntelIndicators.',
        kql: `let ActiveDomainTi = union isfuzzy=true
    (datatable(TimeGenerated:datetime, Id:string, IsActive:bool, IsDeleted:bool, Revoked:bool, ValidUntil:datetime, ObservableKey:string, ObservableValue:string, Confidence:int, Tags:string)[]),
    (ThreatIntelIndicators | where TimeGenerated > ago(14d)
     | project TimeGenerated, Id, IsActive, IsDeleted, Revoked, ValidUntil, ObservableKey, ObservableValue, Confidence=toint(Confidence), Tags=tostring(Tags))
| summarize arg_max(TimeGenerated, *) by Id
| where IsActive == true and IsDeleted != true and Revoked != true and ValidUntil > now()
| where ObservableKey has "domain" and isnotempty(ObservableValue)
| project TiDomain=tolower(trim_end('.', ObservableValue)), TiConfidence=Confidence, TiTags=Tags;
union isfuzzy=true
    (datatable(TimeGenerated:datetime, AccountId:string, Region:string, VpcId:string, SrcAddr:string, SrcIds:dynamic, QueryName:string, FirewallRuleAction:string, Answers:string)[]),
    (AWSRoute53Resolver | where TimeGenerated between (Start .. End)
     | project TimeGenerated, AccountId, Region, VpcId, SrcAddr, SrcIds=todynamic(SrcIds), QueryName, FirewallRuleAction, Answers=tostring(Answers))
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| extend CleanQname = trim_end('.', tolower(QueryName))
| extend Labels = split(CleanQname, ".")
| where array_length(Labels) >= 2
| extend ParentDomain = strcat(tostring(Labels[-2]), ".", tostring(Labels[-1])),
    InstanceId = tostring(SrcIds.instance)
| join kind=inner ActiveDomainTi on $left.ParentDomain == $right.TiDomain
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Queries=count(),
    FirewallActions=make_set(FirewallRuleAction, 5), SampleAnswers=make_set(Answers, 5)
    by AccountId, Region, VpcId, SrcAddr, InstanceId, ParentDomain, TiConfidence, TiTags
| order by TiConfidence desc, Queries desc`
      })
    ]),

    // TAB 7: WEB & EDGE
    tabGroup('WebEdge', 'Tab 7 — AWS WAF Attack Campaigns, Block-to-Allow Bypass Triage & CloudFront Edge', [
      md('waf-banner', '### 🧱 Section Overview: What You See in Web & Edge\nSeparates routine blocked Internet scanner noise from **potentially successful web exploitation**:\n- **Panel 7.1:** 15-minute bar chart comparing `BLOCKED` WAF requests against `ALLOW_WITH_COUNT_MODE_MATCH` requests.\n- **Panel 7.2:** Attacker `ClientIp` + `Ja3Fingerprint` pairs that triggered ≥10 WAF blocks AND also received `ALLOW` HTTP `2xx`/`3xx` responses or count-mode matches on the same host.\n- **Panel 7.3:** Optional `AWSCloudFront_AccessLog_CL` edge anomalies (high `4xx`/`5xx`, signed-URL bursts, or offensive scanner user agents).'),
      ...kqlPanel({
        tab: 'WebEdge',
        name: 'waf-allowed-vs-blocked-attack-trend',
        title: '7.1 AWS WAF Suspicious Traffic — Blocked vs. Allowed-With-Count-Match Trend',
        whatYouSee: '15-minute stacked bar chart of non-benign `AWSWAF` requests, contrasting `BLOCKED` traffic against requests allowed despite matching non-terminating/count-mode rules.',
        viz: 'barchart',
        question: 'Are web exploit campaigns being blocked cleanly, or are suspicious requests slipping through as ALLOW?',
        drillThrough: 'Inspect Panel 7.2 below for specific hosts, URIs, and attacker IPs.',
        emptyStateContract: 'No AWSWAF suspicious/blocked records in window (verify AWSWAF connector status in Tab 2).',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, Action:string, NonTerminatingMatchingRules:dynamic)[]),
    (AWSWAF | where TimeGenerated between (Start .. End)
     | project TimeGenerated, Action, NonTerminatingMatchingRules=todynamic(NonTerminatingMatchingRules))
| extend HasNonTermMatch = array_length(NonTerminatingMatchingRules) > 0
| where isnotempty(Action) and (Action != "ALLOW" or HasNonTermMatch)
| extend TrafficOutcome = case(
    Action == "ALLOW" and HasNonTermMatch, "ALLOW_WITH_COUNT_MODE_MATCH",
    Action == "BLOCK", "BLOCKED",
    strcat("CHALLENGE_OR_", Action))
| summarize Requests=count() by bin(TimeGenerated, 15m), TrafficOutcome
| order by TimeGenerated asc`
      }),
      ...kqlPanel({
        tab: 'WebEdge',
        name: 'waf-targeted-hosts-and-bypass-candidates',
        title: '7.2 Targeted Hosts/URIs & Block-to-Allow Bypass Candidates (Click Row to Export ClientIp)',
        whatYouSee: 'External `ClientIp` sources that triggered ≥10 WAF `BLOCK` actions and also achieved ≥1 `ALLOW` (`HTTP 200-399`) or `CountModeMatches > 0` against the same `WebAclId`/`HostHeader`.',
        viz: 'table',
        exportField: { column: 'ClientIp', parameter: 'SelectedIp' },
        question: 'Which attacker IPs triggered >= 10 WAF blocks and also achieved HTTP 2xx/3xx ALLOW responses on the same host?',
        drillThrough: 'Click ClientIp to set SelectedIp and inspect downstream VPC/Entra/XDR activity.',
        emptyStateContract: 'No ClientIp exhibited both repeated WAF blocks (>=10) and allowed 2xx/3xx responses in window.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, WebAclId:string, HttpSourceName:string, Headers:dynamic, Uri:string, Action:string, ResponseCodeSent:int, NonTerminatingMatchingRules:dynamic, TerminatingRuleId:string, ClientIp:string, Country:string, Ja3Fingerprint:string)[]),
    (AWSWAF | where TimeGenerated between (Start .. End)
     | project TimeGenerated, WebAclId, HttpSourceName, Headers=todynamic(Headers), Uri, Action, ResponseCodeSent, NonTerminatingMatchingRules=todynamic(NonTerminatingMatchingRules), TerminatingRuleId, ClientIp, Country, Ja3Fingerprint)
| mv-apply Hdr = Headers on (
    summarize HostHeader = take_anyif(tostring(Hdr.value), tolower(tostring(Hdr.name)) == "host")
)
| extend CleanUri = tostring(split(Uri, "?")[0])
| summarize TotalReqs=count(), BlockedReqs=countif(Action == "BLOCK"),
    Allowed2xx3xx=countif(Action == "ALLOW" and ResponseCodeSent between (200 .. 399)),
    CountModeMatches=countif(array_length(NonTerminatingMatchingRules) > 0),
    MatchedRules=make_set(TerminatingRuleId, 10), TargetedUris=make_set(CleanUri, 10)
    by WebAclId, HttpSourceName, HostHeader=coalesce(iff(isnotempty(HostHeader), HostHeader, ""), "UnknownHost"), ClientIp, Country, Ja3Fingerprint
| where BlockedReqs >= 10 and (Allowed2xx3xx > 0 or CountModeMatches > 0)
| order by Allowed2xx3xx desc, BlockedReqs desc`
      }),
      ...kqlPanel({
        tab: 'WebEdge',
        name: 'cloudfront-edge-anomalies',
        title: '7.3 CloudFront Access Log Anomalies — Signed-URL Replay, High 4xx/5xx & Offensive User-Agents',
        whatYouSee: 'Queries custom table `AWSCloudFront_AccessLog_CL` (when onboarded) for client IPs generating ≥40 `4xx`/`5xx` edge errors, ≥20 signed-URL requests, or offensive scanning user agents. Safely returns 0 rows when `AWSCloudFront_AccessLog_CL` is not connected.',
        viz: 'table',
        question: 'Is CloudFront connected, and are signed URLs/cookies being abused or origin paths enumerated?',
        drillThrough: 'Validate AWSCloudFront_AccessLog_CL schema via discovery/D08 if CloudFront logs are stored in S3.',
        emptyStateContract: 'AWSCloudFront_AccessLog_CL is not connected in this workspace or zero edge anomalies matched thresholds.',
        kql: `union isfuzzy=true
    (datatable(HostHeader:string, ClientIp:string, Requests:long, Error4xx5xx:long, DistinctUris:long, SignedRequests:long, SampleUa:string)[]),
    (AWSCloudFront_AccessLog_CL
     | where TimeGenerated between (Start .. End)
     | extend ClientIp = tostring(column_ifexists("c_ip_s", "")),
         HostHeader = tostring(column_ifexists("cs_host_s", "")),
         UriStem = tostring(column_ifexists("cs_uri_stem_s", "")),
         UriQuery = tostring(column_ifexists("cs_uri_query_s", "")),
         StatusCode = toint(column_ifexists("sc_status_d", 0)),
         UserAgent = tostring(column_ifexists("cs_user_agent_s", ""))
     | summarize Requests=count(), Error4xx5xx=countif(StatusCode >= 400), DistinctUris=dcount(UriStem),
         SignedRequests=countif(UriQuery has "Key-Pair-Id="), SampleUa=take_any(UserAgent)
         by HostHeader, ClientIp
     | where Error4xx5xx >= 40 or SignedRequests >= 20 or SampleUa matches regex @"(?i)(artex-enrich/|norma/|sqlmap|nuclei|ffuf)"
     | project HostHeader, ClientIp, Requests, Error4xx5xx, DistinctUris, SignedRequests, SampleUa)
| order by Error4xx5xx desc`
      })
    ]),

    // TAB 8: CONTAINERS
    tabGroup('Containers', 'Tab 8 — EKS Kubernetes Audit Risk Events, Privileged Workloads & Container Findings', [
      md('eks-banner', '### 📦 Section Overview: What You See in Containers\nMonitors Amazon EKS & ECS control/runtime activity:\n- **Panel 8.1:** Parses Kubernetes `audit.k8s.io` JSON records from `AWSCloudWatch` (filtering out routine `system:node:` / `system:kube-` controllers) to surface `pods/exec`, `pods/attach`, `pods/portforward`, privileged/hostPath pod specs, `clusterrolebindings` changes, secret reads, and `system:anonymous` calls.\n- **Panel 8.2:** Combines GuardDuty EKS/ECS container findings with `eks.amazonaws.com` mutating control-plane API calls in `AWSCloudTrail`.'),
      ...kqlPanel({
        tab: 'Containers',
        name: 'eks-audit-high-risk-events',
        title: '8.1 EKS Kubernetes Audit High-Risk Events — Exec/Attach, Privileged Pods, RBAC & Secret Reads',
        whatYouSee: 'Non-controller Kubernetes API audit events parsed from `AWSCloudWatch` grouped by cluster, namespace, Kubernetes `Username`, verb, resource, and subresource.',
        viz: 'table',
        exportField: { column: 'Username', parameter: 'SelectedPrincipal' },
        question: 'Did any non-controller user or service account exec into pods, launch privileged/hostPath containers, bind cluster-admin, or read secrets?',
        drillThrough: 'Click Username to set SelectedPrincipal and correlate with IAM AssumeRole / GuardDuty below.',
        emptyStateContract: 'Zero EKS audit events found in AWSCloudWatch (confirm EKS control-plane audit logging to CloudWatch/S3 via discovery/D07).',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, Message:string)[]),
    (AWSCloudWatch | where TimeGenerated between (Start .. End) | project TimeGenerated, Message)
| where Message has '"kind":"Event"' and Message has "audit.k8s.io/"
| extend Audit = parse_json(Message)
| where tostring(Audit.stage) == "ResponseComplete"
| extend Username = tostring(Audit.user.username),
    Verb = tostring(Audit.verb),
    Resource = tostring(Audit.objectRef.resource),
    Subresource = tostring(Audit.objectRef.subresource),
    Namespace = coalesce(iff(isnotempty(tostring(Audit.objectRef.namespace)), tostring(Audit.objectRef.namespace), ""), "cluster-scoped"),
    ObjectName = tostring(Audit.objectRef.name),
    SourceIp = tostring(Audit.sourceIPs[0]),
    StatusCode = toint(Audit.responseStatus.code),
    ClusterName = coalesce(
        iff(isnotempty(tostring(Audit.annotations["arn.amazonaws.com/cluster-name"])), tostring(Audit.annotations["arn.amazonaws.com/cluster-name"]), ""),
        iff(isnotempty(extract(@"/aws/eks/([^/]+)/cluster", 1, Message)), extract(@"/aws/eks/([^/]+)/cluster", 1, Message), ""),
        "UnknownCluster"),
    ReqText = tostring(Audit.requestObject)
| where not(Username startswith "system:node:" or Username startswith "system:kube-" or Username in ("system:apiserver", "eks:addon-manager"))
| where (Resource == "pods" and Subresource in ("exec", "attach", "portforward"))
    or (Resource == "pods" and ReqText matches regex @"(?i)(""privileged""\\s*:\\s*true|""hostNetwork""\\s*:\\s*true|""hostPID""\\s*:\\s*true|""hostPath""\\s*:)")
    or (Resource in ("clusterrolebindings", "rolebindings") and Verb in ("create", "update", "patch"))
    or (Resource == "secrets" and Verb in ("get", "list"))
    or Username == "system:anonymous"
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Objects=make_set(ObjectName, 10), SourceIps=make_set(SourceIp, 5), StatusCodes=make_set(StatusCode, 5)
    by ClusterName, Namespace, Username, Verb, Resource, Subresource
| order by LastSeen desc`
      }),
      ...kqlPanel({
        tab: 'Containers',
        name: 'guardduty-and-cloudtrail-container-context',
        title: '8.2 GuardDuty EKS/ECS Runtime Findings & CloudTrail EKS Control-Plane Mutations',
        whatYouSee: 'Unified timeline of unarchived GuardDuty `:Kubernetes/` / `:ECS/` / `:Container/` findings alongside mutating `eks.amazonaws.com` API calls (`CreateAccessEntry`, `AssociateAccessPolicy`, `UpdateClusterConfig`).',
        viz: 'table',
        question: 'Are GuardDuty EKS/ECS findings or EKS cluster access-policy changes occurring alongside Kubernetes API anomalies?',
        drillThrough: 'Correlate ClusterOrResource with P1-04b analytic rule.',
        emptyStateContract: 'No GuardDuty EKS/ECS findings or EKS control-plane mutations observed in window.',
        kql: `let GdContainers = union isfuzzy=true
    (datatable(TimeGenerated:datetime, Id:string, AccountId:string, Region:string, ServiceDetails:dynamic, ResourceDetails:dynamic, ActivityType:string, Severity:real)[]),
    (AWSGuardDuty | where TimeGenerated between (Start .. End)
     | project TimeGenerated, Id, AccountId, Region, ServiceDetails=todynamic(ServiceDetails), ResourceDetails=todynamic(ResourceDetails), ActivityType, Severity=todouble(Severity))
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| summarize arg_max(TimeGenerated, *) by Id
| where tobool(ServiceDetails.archived) != true
| where ActivityType has_any (":Kubernetes/", ":ECS/", ":Container/") or isnotempty(tostring(ResourceDetails.eksClusterDetails.name))
| project TimeGenerated, Source="AWSGuardDuty", AccountId, Region,
    ClusterOrResource=coalesce(iff(isnotempty(tostring(ResourceDetails.eksClusterDetails.name)), tostring(ResourceDetails.eksClusterDetails.name), ""), Id),
    Signal=ActivityType, ActorOrSeverity=strcat("Severity:", Severity);
let EksControl = union isfuzzy=true
    (datatable(TimeGenerated:datetime, EventSource:string, ReadOnly:bool, RecipientAccountId:string, AWSRegion:string, RequestParameters:string, EventName:string, UserIdentityArn:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, EventSource, ReadOnly, RecipientAccountId, AWSRegion, RequestParameters, EventName, UserIdentityArn)
| where EventSource == "eks.amazonaws.com" and ReadOnly == false
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter) and (RegionFilter == "*" or AWSRegion == RegionFilter)
| project TimeGenerated, Source="AWSCloudTrail:EKS", AccountId=RecipientAccountId, Region=AWSRegion,
    ClusterOrResource=tostring(parse_json(RequestParameters).name), Signal=EventName, ActorOrSeverity=UserIdentityArn;
union GdContainers, EksControl
| order by TimeGenerated desc`
      })
    ]),

    // TAB 9: S3 & DATA
    tabGroup('S3Data', 'Tab 9 — S3 Public Exposure Mutations, Bucket Sensitivity & Exfiltration Signals', [
      md('s3-banner', '### 🪣 Section Overview: What You See in S3 & Data\nProtects AWS object storage across both control-plane exposure and data-plane bulk reads:\n- **Panel 9.1:** S3 bucket exposure mutations (`PutBucketPublicAccessBlock`, `DeletePublicAccessBlock`, `PutBucketPolicy`, `PutBucketAcl`, `PutBucketReplication`, `PutBucketLifecycleConfiguration`) enriched with `AWS_SensitiveBuckets` classification.\n- **Panel 9.2:** Summary-backed (`AWS_S3DataAccess_5m_CL` with `AWSCloudTrail` fallback) high-volume `GetObject`/`CopyObject` bursts and cross-account bucket reads (**Note:** requires S3 Data Events enabled on target buckets).'),
      ...kqlPanel({
        tab: 'S3Data',
        name: 's3-exposure-and-policy-changes',
        title: '9.1 S3 Public Exposure, Block-Public-Access & Cross-Account Replication/Policy Mutations',
        whatYouSee: 'Every control-plane change to S3 public access blocks, bucket policies, ACLs, lifecycle rules, or cross-account replication, annotated with `DataClassification` and `Workload` from `AWS_SensitiveBuckets`.',
        viz: 'table',
        exportField: { column: 'UserIdentityArn', parameter: 'SelectedPrincipal' },
        question: 'Were any S3 buckets weakened via PublicAccessBlock changes, ACLs, Replication, or bucket policies?',
        drillThrough: 'Click UserIdentityArn to set SelectedPrincipal and pivot into Tab 3 or Tab 10.',
        emptyStateContract: 'No S3 permission, public-access-block, or replication mutations occurred in window.',
        kql: `let BucketCatalog = union isfuzzy=true
    (datatable(SearchKey:string)[]),
    (_GetWatchlist('AWS_SensitiveBuckets'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| project SbAccount=tostring(column_ifexists("AWSAccountId", "")),
    BucketLower=tolower(tostring(column_ifexists("BucketName", ""))),
    DataClassification=tostring(column_ifexists("DataClassification", "")),
    Workload=tostring(column_ifexists("Workload", ""));
union isfuzzy=true
    (datatable(TimeGenerated:datetime, EventSource:string, RecipientAccountId:string, AWSRegion:string, EventName:string, RequestParameters:string, UserIdentityArn:string, SourceIpAddress:string, ErrorCode:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, EventSource, RecipientAccountId, AWSRegion, EventName, RequestParameters, UserIdentityArn, SourceIpAddress, ErrorCode)
| where EventSource == "s3.amazonaws.com"
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter) and (RegionFilter == "*" or AWSRegion == RegionFilter)
| where EventName in ("PutBucketPublicAccessBlock", "DeletePublicAccessBlock", "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutBucketReplication", "PutBucketLifecycleConfiguration")
| extend BucketName = tostring(parse_json(RequestParameters).bucketName)
| extend BucketLower = tolower(BucketName)
| join kind=leftouter BucketCatalog on $left.RecipientAccountId == $right.SbAccount and BucketLower
| project TimeGenerated, RecipientAccountId, AWSRegion, BucketName,
    DataClassification=coalesce(iff(isnotempty(DataClassification), DataClassification, ""), "Unclassified"),
    Workload=coalesce(iff(isnotempty(Workload), Workload, ""), "Unclassified"),
    EventName, UserIdentityArn, SourceIpAddress, ErrorCode, RequestParameters
| order by TimeGenerated desc`
      }),
      ...kqlPanel({
        tab: 'S3Data',
        name: 's3-unusual-reads-and-guardduty-exfil',
        title: '9.2 Sensitive S3 Bucket Read Bursts & Cross-Account Object Access (Summary-Backed)',
        whatYouSee: 'Principals performing cross-account S3 object reads (`ActorAccountId != RecipientAccountId`), exceeding `MaxObjectsPer15m` (default ≥25 distinct objects), or hitting ≥20 `AccessDenied` object reads, using `AWS_S3DataAccess_5m_CL` or raw `AWSCloudTrail` S3 data events.',
        viz: 'table',
        question: 'Which principals are reading high distinct-object counts or accessing S3 buckets across AWS accounts?',
        drillThrough: 'Uses AWS_S3DataAccess_5m_CL (summary-rules/S01) when available with automatic raw AWSCloudTrail fallback.',
        emptyStateContract: 'Zero S3 GetObject/CopyObject bursts observed (verify CloudTrail S3 Data Events are enabled via discovery/D02).',
        kql: `let BucketCatalog = union isfuzzy=true
    (datatable(SearchKey:string)[]),
    (_GetWatchlist('AWS_SensitiveBuckets'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| project BucketLower=tolower(tostring(column_ifexists("BucketName", ""))),
    DataClassification=tostring(column_ifexists("DataClassification", "")),
    MaxObjectsPer15m=toint(column_ifexists("MaxObjectsPer15m", ""));
let SummaryS3 = union isfuzzy=true
    (datatable(WindowStart:datetime, EventName:string, RecipientAccountId:string, ActorAccountId:string, BucketName:string, AwsPrincipalArn:string, SourceIpAddress:string, SuccessEvents:long, DistinctObjects:long, DeniedEvents:long)[]),
    (AWS_S3DataAccess_5m_CL | where WindowStart between (Start .. End)
     | project WindowStart, EventName, RecipientAccountId, ActorAccountId, BucketName, AwsPrincipalArn, SourceIpAddress, SuccessEvents, DistinctObjects, DeniedEvents)
| where SummaryPref == "PreferSummary" and EventName in ("GetObject", "CopyObject") and (AccountFilter == "*" or RecipientAccountId == AccountFilter)
| summarize ObjectReads=sum(SuccessEvents), DistinctObjects=max(DistinctObjects), Denied=sum(DeniedEvents)
    by RecipientAccountId, ActorAccountId, BucketName, AwsPrincipalArn, SourceIpAddress;
let HasS3Summary = toscalar(SummaryS3 | summarize count() > 0);
let RawS3 = union isfuzzy=true
    (datatable(TimeGenerated:datetime, EventSource:string, EventName:string, RecipientAccountId:string, UserIdentityAccountId:string, UserIdentityArn:string, SourceIpAddress:string, RequestParameters:string, ErrorCode:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, EventSource, EventName, RecipientAccountId, UserIdentityAccountId, UserIdentityArn, SourceIpAddress, RequestParameters, ErrorCode)
| where (SummaryPref == "RawOnly" or not(HasS3Summary)) and EventSource == "s3.amazonaws.com" and EventName in ("GetObject", "CopyObject")
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter)
| extend Req = parse_json(RequestParameters)
| extend BucketName = tostring(Req.bucketName), ObjectKey = tostring(Req.key)
| summarize ObjectReads=countif(isempty(ErrorCode)), DistinctObjects=dcountif(ObjectKey, isempty(ErrorCode)), Denied=countif(isnotempty(ErrorCode))
    by RecipientAccountId, ActorAccountId=UserIdentityAccountId, BucketName, AwsPrincipalArn=UserIdentityArn, SourceIpAddress;
union SummaryS3, RawS3
| extend BucketLower = tolower(BucketName), IsCrossAccount = (ActorAccountId != RecipientAccountId and isnotempty(ActorAccountId))
| join kind=leftouter BucketCatalog on BucketLower
| where IsCrossAccount or DistinctObjects >= coalesce(MaxObjectsPer15m, 25) or Denied >= 20 or isnotempty(DataClassification)
| order by IsCrossAccount desc, DistinctObjects desc`
      })
    ]),

    // TAB 10: COVERAGE & OPERATIONS
    tabGroup('CoverageOperations', 'Tab 10 — Detection Engineering Control Plane, AWS-Only Rule Inventory, Fidelity, MTTR & Cross-Cloud Pivot', [
      md('cov-banner', '### ⚙️ Section Overview: What You See in Coverage & Operations\nTurns the workbook into a **Detection Engineering & Cross-Cloud SOC Control Plane**:\n- **Panel 10.1:** Live ARM inventory **automatically filtered to AWS-related Sentinel analytic rules only** (`Enabled`, severity, tactics, frequency, query — excluding unrelated SAP, IoT, or M365 rules).\n- **Panel 10.2:** SOC incident outcomes (`TruePositive`, `BenignPositive`, `FalsePositive`), `MeanTimeToAckMin` (MTTA), `MeanTimeToCloseMin` (MTTR), and automatic `NoisyTuningCandidate` flags.\n- **Panel 10.3:** Complete 26-rule pack catalog (`A01`–`A06` + `P0-01`–`P2-01b`) joined against live `SecurityAlert` counts.\n- **Panel 10.4 (`Analyst` mode):** Interactive cross-cloud pivot into **Microsoft Entra ID** (`SigninLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`) and **Microsoft Defender XDR** (`AlertEvidence`) for `{SelectedPrincipal}` or `{SelectedIp}`.'),
      ...awsOnlyAlertRulesArmItems({
        prefix: 'secops-tab10',
        guideItem: md(
          `guide-${++guideSeq}-CoverageOperations-live-installed-aws-rules`,
          '#### 10.1 Live Installed AWS Sentinel Analytic Rules Inventory (AWS-Only ARM Filter)\n> **What you see:** Only Sentinel Analytic Rules whose KQL references AWS tables or whose display name targets AWS/CloudTrail/GuardDuty/Route 53/CloudFront, showing `Enabled` state, `Kind`, `Severity`, `Tactics`, `Frequency`, `Lookback`, and `Query`.\n> **Security question:** Which native and custom AWS SecOps / Cross-Cloud analytic rules are actually installed and enabled in this workspace?',
          { conditionalVisibility: runGate }
        ),
        title: '10.1 Live Installed AWS Sentinel Analytic Rules Inventory (AWS-Only ARM Filter)',
        noDataMessage: 'No AWS-related Sentinel Analytic Rules are currently installed in this workspace, or caller lacks Microsoft Sentinel Reader permission.',
        runGate
      }),
      ...kqlPanel({
        tab: 'CoverageOperations',
        name: 'incident-outcomes-mttr-and-fidelity',
        title: '10.2 AWS Incident Outcomes, Alert Fidelity (TP / BP / FP) & Mean Time to Triage / Close',
        whatYouSee: 'Groups AWS-related `SecurityIncident` records by incident title and severity, computing `TruePositives`, `BenignPositives`, `FalsePositives`, `MeanTimeToAckMin`, `MeanTimeToCloseMin`, and flagging rules needing watchlist tuning (`NoisyTuningCandidate`).',
        viz: 'table',
        question: 'Which AWS detections produce true positives versus benign/false-positive noise, and what are SOC MTTA/MTTR metrics?',
        drillThrough: 'Prioritize rules with NoisyTuningCandidate == true for watchlist tuning (AWS_ApprovedAutomationPrincipals / AWS_TrustedDomainsAndScanners).',
        emptyStateContract: 'No AWS-related SecurityIncident records in the selected window.',
        kql: `union isfuzzy=true
    (datatable(TimeGenerated:datetime, IncidentName:string, Title:string, Severity:string, Status:string, Classification:string, CreatedTime:datetime, FirstModifiedTime:datetime, ClosedTime:datetime)[]),
    (SecurityIncident | where TimeGenerated between (Start .. End)
     | project TimeGenerated, IncidentName, Title, Severity, Status, Classification, CreatedTime, FirstModifiedTime, ClosedTime)
| summarize arg_max(TimeGenerated, *) by IncidentName
| where Title has_any ("AWS", "GuardDuty", "CloudTrail", "Route 53", "WAF", "VPC", "EKS", "S3")
| extend TriageMinutes = iff(FirstModifiedTime > CreatedTime, round(datetime_diff('second', FirstModifiedTime, CreatedTime) / 60.0, 1), real(null)),
    CloseMinutes = iff(Status == "Closed" and ClosedTime > CreatedTime, round(datetime_diff('second', ClosedTime, CreatedTime) / 60.0, 1), real(null)),
    Outcome = iff(isempty(Classification), "OpenOrUnclassified", Classification)
| summarize
    TotalIncidents = count(),
    OpenIncidents = countif(Status != "Closed"),
    TruePositives = countif(Outcome == "TruePositive"),
    BenignPositives = countif(Outcome == "BenignPositive"),
    FalsePositives = countif(Outcome == "FalsePositive"),
    MeanTimeToAckMin = round(avg(TriageMinutes), 1),
    MeanTimeToCloseMin = round(avg(CloseMinutes), 1)
    by Title, Severity
| extend NoisyTuningCandidate = (FalsePositives + BenignPositives >= 3 and TruePositives == 0)
| order by NoisyTuningCandidate desc, TotalIncidents desc`
      }),
      ...kqlPanel({
        tab: 'CoverageOperations',
        name: 'pack-catalog-observed-firing-audit',
        title: '10.3 Pack v2.0.0 Catalog (All 26 Custom Detections: A01–A06 & P0/P1/P2) — Observed Alert Firing Audit',
        whatYouSee: 'Always lists all 26 custom rules in this pack alongside deduplicated `SecurityAlert` firing counts and `LastFiredUtc` in the selected window.',
        viz: 'table',
        question: 'Which of the 26 authored AWS SecOps & Cross-Cloud detections have fired alerts in the selected window?',
        drillThrough: 'Zero alerts means quiet in window — verify actual Enabled state in Panel 10.1 above!',
        emptyStateContract: 'Pack catalog datatable always renders 26 rows.',
        kql: `let PackRules = dynamic(${packRuleNamesJson});
let Fired = union isfuzzy=true
    (datatable(TimeGenerated:datetime, SystemAlertId:string, AlertName:string)[]),
    (SecurityAlert | where TimeGenerated between (Start .. End) | project TimeGenerated, SystemAlertId, AlertName)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| summarize AlertsFired=count(), LastFiredUtc=max(TimeGenerated) by RuleName=AlertName;
print Seed=1
| mv-expand RuleName = PackRules to typeof(string)
| project RuleName
| join kind=leftouter Fired on RuleName
| extend AlertsFired = coalesce(AlertsFired, 0),
    ContentVersion = "2.1.0-hardened",
    OperationalNote = iff(isnull(LastFiredUtc), "Zero alerts in window (verify Panel 10.1 ARM Enabled state & Tab 2 Data Health)", "Active firing observed - review fidelity in Panel 10.2")
| order by AlertsFired desc, RuleName asc`
      }),
      ...kqlPanel({
        tab: 'CoverageOperations',
        name: 'analyst-crosscloud-entra-xdr-pivot',
        title: '10.4 Analyst Mode: Cross-Cloud AWS -> Microsoft Entra ID & Defender XDR Pivot ({SelectedPrincipal} / {SelectedIp})',
        whatYouSee: 'Visible in `Analyst` mode. Correlates `{SelectedPrincipal}` (via `AWS_EntraIdentityMap` or UPN/SPN match) and `{SelectedIp}` across Entra `SigninLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`, and Defender XDR `AlertEvidence` — or shows recent high-signal cross-cloud events when both are `*`.',
        viz: 'table',
        mode: 'Analyst',
        question: 'When investigating an AWS principal or IP, what correlated Entra sign-ins, service-principal activity, audit changes, or Defender XDR alerts exist?',
        drillThrough: 'Click any principal or IP row in Tabs 1, 3, 4, 5, 6, 7, 8, or 9 to populate SelectedPrincipal / SelectedIp.',
        emptyStateContract: 'Click a principal or IP row in an upstream tab (or populate AWS_EntraIdentityMap) to view correlated Entra & Defender XDR events.',
        kql: `let MappedIds = union isfuzzy=true
    (datatable(SearchKey:string)[]),
    (_GetWatchlist('AWS_EntraIdentityMap'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| where tolower(tostring(column_ifexists("Verified", ""))) == "true"
| extend AwsArn=tostring(column_ifexists("AwsPrincipalArn", "")),
    AwsKey=tostring(column_ifexists("AwsAccessKeyId", "")),
    Upn=tostring(column_ifexists("EntraUPN", "")),
    ObjId=tolower(tostring(column_ifexists("EntraObjectId", "")))
| where isnotempty(ObjId) and (SelectedPrincipalFilter == "*" or AwsArn has SelectedPrincipalFilter or AwsKey == SelectedPrincipalFilter or Upn has SelectedPrincipalFilter)
| project EntraObjectId=ObjId;
let HasMapped = toscalar(MappedIds | summarize count() > 0);
union isfuzzy=true
    (datatable(TimeGenerated:datetime, Workload:string, Actor:string, ObjectId:string, Action:string, Result:string, Ip:string)[]),
    (SigninLogs | where TimeGenerated between (Start .. End)
        | where (SelectedIpFilter != "*" and IPAddress == SelectedIpFilter)
            or (SelectedPrincipalFilter != "*" and (tolower(UserId) in (MappedIds) or UserPrincipalName has SelectedPrincipalFilter))
            or (SelectedIpFilter == "*" and SelectedPrincipalFilter == "*" and HasMapped and tolower(UserId) in (MappedIds))
        | project TimeGenerated, Workload="Entra:SigninLogs", Actor=UserPrincipalName, ObjectId=UserId, Action=AppDisplayName, Result=ResultType, Ip=IPAddress),
    (AADServicePrincipalSignInLogs | where TimeGenerated between (Start .. End)
        | where (SelectedIpFilter != "*" and IPAddress == SelectedIpFilter)
            or (SelectedPrincipalFilter != "*" and (tolower(ServicePrincipalId) in (MappedIds) or ServicePrincipalName has SelectedPrincipalFilter))
            or (SelectedIpFilter == "*" and SelectedPrincipalFilter == "*" and HasMapped and tolower(ServicePrincipalId) in (MappedIds))
        | project TimeGenerated, Workload="Entra:ServicePrincipalSignIn", Actor=ServicePrincipalName, ObjectId=ServicePrincipalId, Action=ResourceDisplayName, Result=ResultType, Ip=IPAddress),
    (AuditLogs | where TimeGenerated between (Start .. End)
        | extend InitUser = tostring(parse_json(tostring(InitiatedBy.user)).userPrincipalName),
            InitUserId = tolower(tostring(parse_json(tostring(InitiatedBy.user)).id)),
            InitSpId = tolower(tostring(parse_json(tostring(InitiatedBy.app)).servicePrincipalId)),
            InitIp = coalesce(iff(isnotempty(tostring(parse_json(tostring(InitiatedBy.user)).ipAddress)), tostring(parse_json(tostring(InitiatedBy.user)).ipAddress), ""), tostring(parse_json(tostring(InitiatedBy.app)).ipAddress))
        | where (SelectedIpFilter != "*" and InitIp == SelectedIpFilter)
            or (SelectedPrincipalFilter != "*" and (InitUserId in (MappedIds) or InitSpId in (MappedIds) or InitUser has SelectedPrincipalFilter))
            or (SelectedIpFilter == "*" and SelectedPrincipalFilter == "*" and HasMapped and (InitUserId in (MappedIds) or InitSpId in (MappedIds)))
        | project TimeGenerated, Workload="Entra:AuditLogs", Actor=coalesce(iff(isnotempty(InitUser), InitUser, ""), InitSpId), ObjectId=coalesce(iff(isnotempty(InitUserId), InitUserId, ""), InitSpId), Action=OperationName, Result, Ip=InitIp),
    (AlertEvidence | where Timestamp between (Start .. End)
        | where (SelectedIpFilter != "*" and RemoteIP == SelectedIpFilter)
            or (SelectedPrincipalFilter != "*" and (tolower(AccountObjectId) in (MappedIds) or AccountUpn has SelectedPrincipalFilter))
            or (SelectedIpFilter == "*" and SelectedPrincipalFilter == "*" and HasMapped and tolower(AccountObjectId) in (MappedIds))
        | project TimeGenerated=Timestamp, Workload=strcat("DefenderXDR:", ServiceSource), Actor=coalesce(iff(isnotempty(AccountUpn), AccountUpn, ""), DeviceName), ObjectId=coalesce(iff(isnotempty(AccountObjectId), AccountObjectId, ""), DeviceId), Action=Title, Result=Severity, Ip=RemoteIP)
| where isnotempty(Workload)
| order by TimeGenerated desc`
      })
    ]),

    // TAB 11: AWS UEBA, BEHAVIORS LAYER (NETWORK & CLOUD) & ANOMALIES
    tabGroup('UebaBehaviors', 'Tab 11 — AWS UEBA, Behaviors Layer (Network & Cloud) & ML Anomalies', [
      md('ueba-banner', uebaSectionOverviewMarkdown),
      ...kqlPanel({
        tab: 'UebaBehaviors',
        name: 'ueba-layer-readiness',
        title: '11.1 AWS UEBA, Behaviors Layer & Anomalies Onboarding Status',
        whatYouSee: 'Checks live row counts, distinct AWS pattern counts, and latest event freshness across `BehaviorAnalytics` (`AWS Cloud Trail` & `AWS Guard Duty`), `Anomalies`, `SentinelBehaviorInfo`/`BehaviorInfo`, and `SentinelBehaviorEntities`.',
        viz: 'table',
        question: 'Are Classic UEBA (AWS CloudTrail & GuardDuty), Anomaly rules, and the New! UEBA Behaviors layer actively generating AWS insights?',
        drillThrough: 'Enable missing toggles under Microsoft Sentinel -> UEBA (Classic UEBA & New! Behaviors layer).',
        emptyStateContract: 'Status catalog always renders 5 rows.',
        kql: buildUebaReadinessKql('')
      }),
      ...kqlPanel({
        tab: 'UebaBehaviors',
        name: 'ueba-aws-network-layer',
        title: '11.2 AWS CloudTrail UEBA Network-Layer Behaviors & Live EC2/VPC Network Control-Plane Fallback',
        whatYouSee: 'Surfaces the **49 AWS CloudTrail UEBA Network-Layer behaviors** from `SentinelBehaviorInfo`/`BehaviorInfo` (VPC Flow Log deletion, Security Group rapid ingress/egress edits, remote-access port exposure, IGW/TGW/route-table hijacking, VPC Peering + DNS resolution, cross-account ENI attach, VPC Endpoints, Traffic Mirroring) with `FirstSeen`/`HighVolumeAnomaly`/`UncommonValue`/`ThreatIntel` badges — plus a live `AWSCloudTrail` network control-plane summary when Behaviors layer has not been toggled on yet.',
        viz: 'table',
        exportField: { column: 'Actor', parameter: 'SelectedPrincipal' },
        question: 'Did AWS CloudTrail UEBA detect anomalous VPC, Security Group, NACL, Gateway, Route, Peering, or Flow Log tampering behaviors?',
        drillThrough: 'Click Actor to export SelectedPrincipal and pivot into Tab 3 (Identity), Tab 5 (Network), or Tab 10 (Entra/XDR Pivot).',
        emptyStateContract: 'No AWS UEBA Network-Layer behaviors or mutating EC2/VPC network control-plane events observed in window.',
        kql: buildUebaNetworkLayerKql('', 'AccountFilter == "*" or RecipientAccountId == AccountFilter')
      }),
      ...kqlPanel({
        tab: 'UebaBehaviors',
        name: 'ueba-cloudtrail-guardduty-priority',
        title: '11.3 Classic UEBA Priority Events — AWS CloudTrail & AWS GuardDuty (`BehaviorAnalytics`)',
        whatYouSee: 'Enriched behavioral records from `BehaviorAnalytics` for `AWSCloudTrail` (`ConsoleLogin`) and `AWSGuardDuty` (identity-associated findings), ranked by `InvestigationPriority` (`0–10`) with first-time country, peer-group rarity, and `BlastRadius`.',
        viz: 'table',
        exportField: { column: 'Actor', parameter: 'SelectedPrincipal' },
        question: 'Which AWS CloudTrail sign-ins or GuardDuty-flagged identities received high UEBA InvestigationPriority scores?',
        drillThrough: 'Click Actor to populate SelectedPrincipal and inspect Tab 10 Cross-Cloud Entra/XDR Pivot.',
        emptyStateContract: 'No AWS records in BehaviorAnalytics in this window (verify AWS Cloud Trail and AWS Guard Duty are enabled in Sentinel -> UEBA).',
        kql: buildUebaClassicPriorityKql('')
      }),
      ...kqlPanel({
        tab: 'UebaBehaviors',
        name: 'ueba-aws-anomalies-detected',
        title: '11.4 AWS Anomalies Detected by Sentinel UEBA & 21-Day ML Engine (`Anomalies` Table)',
        whatYouSee: 'AWS anomalies in the `Anomalies` table (`Production` & `Flighting`) across all **8 built-in AWS templates** (*Logon*, *Federated/SAML*, *STS AssumeRole*, *IAM Privilege Modification*, *Secret/KMS Access*, *GuardDuty Finding Activity*, *Non-AWS IP API Volume*, *Write API Volume*), ranked by `Score`.',
        viz: 'table',
        exportField: { column: 'Actor', parameter: 'SelectedPrincipal' },
        question: 'Which AWS identities triggered statistical or UEBA baseline anomalies across CloudTrail and GuardDuty?',
        drillThrough: 'Click Actor to populate SelectedPrincipal and correlate with deterministic alerts in Tab 10.',
        emptyStateContract: 'No AWS anomalies fired in the Anomalies table during the selected window.',
        kql: buildUebaAwsAnomaliesKql('')
      }),
      ...kqlPanel({
        tab: 'UebaBehaviors',
        name: 'ueba-all-aws-behaviors-and-insights',
        title: '11.5 All AWS CloudTrail UEBA Behaviors & Explainable Insights Explorer (`SentinelBehaviorInfo` + `Entities`)',
        whatYouSee: 'All `184` AWS CloudTrail UEBA behavior patterns across EC2/VPC Network, IAM, S3, EKS, and Secrets Manager, joined to `SentinelBehaviorEntities` (`Amazon Web Services`) and enriched with `Insights.Explainability` (`FirstSeen`, `HighVolumeAnomaly`, `UncommonValue`, `ThreatIntel`) and `ueba.enrichments` (`IPLocation`, `ISP`, `ThreatIntelIndicatorType`).',
        viz: 'table',
        question: 'What aggregated or multi-step sequenced behaviors (and anomaly-on-behavior insights) occurred across our AWS accounts?',
        drillThrough: 'Inspect BehaviorId and AdditionalFields.SupportingEvidence to drill down to underlying AWSCloudTrail events.',
        emptyStateContract: 'No AWS records in SentinelBehaviorInfo / BehaviorInfo yet. Enable Defender Portal -> Sentinel -> UEBA -> New! Behaviors layer -> AWS Cloud Trail.',
        kql: buildUebaAllBehaviorsExplorerKql('')
      })
    ])
  ]
};

const secopsDir = path.join(__dirname, 'secops-queries');
fs.mkdirSync(secopsDir, { recursive: true });
for (const oldFile of fs.readdirSync(secopsDir).filter(f => f.endsWith('.kql'))) {
  fs.unlinkSync(path.join(secopsDir, oldFile));
}
for (const q of secopsQueries) {
  const header = [
    `// REVIEW ONLY - AWS Security Operations Workbook Visual Query`,
    `// Tab: ${q.tab} | Panel: ${q.name} | Visualization: ${q.viz} | Mode: ${q.mode}`,
    `// Security Question: ${q.question}`,
    `// Drill-Through: ${q.drillThrough}`,
    `// Empty/No-Data Contract: ${q.emptyStateContract}`
  ].join('\n');
  fs.writeFileSync(path.join(secopsDir, q.fileName), `${header}\n${q.kql}\n`);
}

fs.writeFileSync(path.join(__dirname, 'AWS-Security-Operations.workbook.json'), JSON.stringify(workbook, null, 2) + '\n');
fs.writeFileSync(path.join(__dirname, 'secops-visual-catalog.json'), JSON.stringify({
  workbook: 'workbook/AWS-Security-Operations.workbook.json',
  tabs: tabDefs.length,
  kqlVisuals: secopsQueries.length,
  armVisuals: 2,
  visuals: visualCatalog
}, null, 2) + '\n');

console.log(`Exported ${allRules.length} standalone analytic KQL files; built 10-tab SecOps workbook with ${secopsQueries.length} KQL visuals and 2 ARM visuals.`);
