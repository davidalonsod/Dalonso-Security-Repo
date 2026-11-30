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
  buildCrossCloudKpiTilesKql,
  buildGeoActivityMapKql,
  buildGeoAttackOriginsMapKql,
  buildGeoTopThreatIpsTableKql,
  buildGeoMultiCountryKeysKql
} = require('./ueba-and-arm-helpers.cjs');

const root = path.resolve(__dirname, '..');
const allRules = fs.readdirSync(path.join(root, 'analytics')).sort()
  .map(file => ({ file, ...YAML.parse(fs.readFileSync(path.join(root, 'analytics', file), 'utf8')) }));
const crossCloudRules = allRules.filter(rule => rule.file.startsWith('A0'));

const savedCatalogPath = path.join(__dirname, 'native-aws-alert-catalog.json');
let nativeRules;
if (process.argv[2] && fs.existsSync(path.resolve(process.argv[2]))) {
  const catalogCache = path.resolve(process.argv[2]);
  nativeRules = [
    path.join(catalogCache, 'Solutions', 'Amazon Web Services', 'Analytic Rules'),
    path.join(catalogCache, 'Solutions', 'AWS Security Hub', 'Analytic Rules')
  ].flatMap(directory => fs.readdirSync(directory).filter(file => file.endsWith('.yaml'))
    .map(file => YAML.parse(fs.readFileSync(path.join(directory, file), 'utf8'))));
} else {
  nativeRules = JSON.parse(fs.readFileSync(savedCatalogPath, 'utf8'));
}

const uniqueNames = [...new Set([...nativeRules.map(r => r.name), ...allRules.map(r => r.name)])];
const literal = value => JSON.stringify(value);
const nativeNames = `dynamic(${JSON.stringify(uniqueNames)})`;
const ruleRows = allRules.flatMap(rule => [
  literal(rule.file.replace(/\.yaml$/, '')),
  literal(rule.id),
  literal(rule.name),
  literal(rule.severity || 'Medium')
]).join(',\n');

const runGate = { parameterName: 'ExecutionMode', comparison: 'isEqualTo', value: 'Run' };
const time = `let Start = {TimeRange:start};
let End = {TimeRange:end};`;

const account = `let AccountFilter = trim(" ", base64_decode_tostring("{AwsAccount:base64}"));
let UseAllAccounts = AccountFilter in ("", "*");`;

const safeTrail = `let SafeCloudTrail = union isfuzzy=true
  (datatable(TimeGenerated:datetime, AwsEventId:string, EventSource:string, EventName:string, AWSRegion:string,
    RecipientAccountId:string, UserIdentityAccountId:string, UserIdentityType:string, UserIdentityArn:string,
    UserIdentityAccessKeyId:string, SourceIpAddress:string, UserAgent:string,
    ErrorCode:string, ErrorMessage:string, RequestParameters:string, ResponseElements:string, Resources:string,
    ManagementEvent:bool, ReadOnly:bool, SessionMfaAuthenticated:string)[]),
  (AWSCloudTrail
   | where TimeGenerated between (Start .. End)
   | project TimeGenerated, AwsEventId, EventSource, EventName, AWSRegion, RecipientAccountId,
       UserIdentityAccountId, UserIdentityType, UserIdentityArn,
       UserIdentityAccessKeyId, SourceIpAddress, UserAgent, ErrorCode, ErrorMessage,
       RequestParameters, ResponseElements, Resources, ManagementEvent, ReadOnly, SessionMfaAuthenticated);`;

const identityMap = `let IdentityMap = union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('AWS_EntraIdentityMap'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| extend VerifiedVal = tolower(tostring(column_ifexists("Verified", ""))),
    MappingEvidenceVal = tostring(column_ifexists("MappingEvidence", ""))
| where VerifiedVal == "true" and isnotempty(MappingEvidenceVal)
| project AwsAccessKeyId=tostring(column_ifexists("AwsAccessKeyId", "")),
    AwsPrincipalArn=tostring(column_ifexists("AwsPrincipalArn", "")),
    AWSAccountId=tostring(column_ifexists("AWSAccountId", "")),
    EntraTenantId=tolower(tostring(column_ifexists("EntraTenantId", ""))),
    EntraObjectId=tolower(tostring(column_ifexists("EntraObjectId", ""))),
    IdentityType=tostring(column_ifexists("IdentityType", "")),
    AppClientId=tolower(tostring(column_ifexists("AppClientId", ""))),
    ValidFrom=todatetime(column_ifexists("ValidFromUtc", "")),
    ValidTo=todatetime(column_ifexists("ValidToUtc", ""))
| summarize MappingRows=count(), take_any(*) by AwsAccessKeyId, AwsPrincipalArn, AWSAccountId
| where MappingRows == 1 and isnotempty(EntraTenantId) and isnotempty(EntraObjectId);`;

const assetMap = `let AssetMap = union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('AWS_AssetIdentityMap'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| extend VerifiedVal = tolower(tostring(column_ifexists("Verified", ""))),
    MappingEvidenceVal = tostring(column_ifexists("MappingEvidence", ""))
| where VerifiedVal == "true" and isnotempty(MappingEvidenceVal)
| project AWSAccountId=tostring(column_ifexists("AWSAccountId", "")),
    AwsPrincipalArn=tostring(column_ifexists("AwsPrincipalArn", "")),
    AwsAccessKeyId=tostring(column_ifexists("AwsAccessKeyId", "")),
    DeviceId=tostring(column_ifexists("DeviceId", "")),
    XdrTenantId=tolower(tostring(column_ifexists("XdrTenantId", ""))),
    AwsInstanceId=tostring(column_ifexists("AwsInstanceId", "")),
    ValidFrom=todatetime(column_ifexists("ValidFromUtc", "")),
    ValidTo=todatetime(column_ifexists("ValidToUtc", ""))
| summarize MappingRows=count(), take_any(*) by AWSAccountId, AwsPrincipalArn, AwsAccessKeyId
| where MappingRows == 1 and isnotempty(DeviceId) and isnotempty(AwsInstanceId) and isnotempty(AwsAccessKeyId);`;

const alertBase = `${time}
let AlertScope = base64_decode_tostring("{AlertScope:base64}");
let KnownAwsNames = ${nativeNames};
let RawExtraAwsNames = todynamic(base64_decode_tostring("{AdditionalAwsAlertNames:base64}"));
let ExtraAwsNames = iff(isnotnull(array_length(RawExtraAwsNames)), RawExtraAwsNames, dynamic([]));
let AwsAlerts = union isfuzzy=true
  (datatable(TimeGenerated:datetime, SystemAlertId:string, AlertName:string, AlertSeverity:string,
    ProductName:string, ProviderName:string, Status:string, StartTime:datetime, EndTime:datetime,
    Entities:string, ExtendedProperties:string)[]),
  (SecurityAlert
   | where TimeGenerated between (Start .. End)
   | project TimeGenerated, SystemAlertId, AlertName, AlertSeverity, ProductName, ProviderName,
       Status, StartTime, EndTime, Entities, ExtendedProperties)
| extend Ext=parse_json(ExtendedProperties)
| extend ClassificationBasis=case(
    tostring(Entities) matches regex @"arn:aws[a-z-]*:", "AWS ARN in alert entities",
    AlertName in (KnownAwsNames) or AlertName in (ExtraAwsNames), "Reviewed AWS alert name",
    tostring(Ext.Query) has_any ("AWSCloudTrail", "AWSGuardDuty", "AWSVPCFlow", "AWSRoute53Resolver", "AWSWAF"), "Alert query references AWS table",
    ProductName has_any ("GuardDuty", "AWS"), "AWS-related alert product",
    AlertName has "AWS", "AWS name candidate: verify affected environment",
    "Unclassified workspace alert")
| where AlertScope == "All" or ClassificationBasis != "Unclassified workspace alert"
| summarize arg_max(TimeGenerated, *) by SystemAlertId;`;

let itemNumber = 0;
let noteNumber = 0;
const queries = [];
const text = (name, markdown, gated = false) => ({
  type: 1,
  content: { json: markdown },
  ...(gated ? { conditionalVisibility: runGate } : {}),
  name
});

const queryWithGuide = (name, title, whatYouSee, kql, options = {}) => {
  const filename = `${String(++itemNumber).padStart(2, '0')}-${name}.kql`;
  queries.push({ filename, title, kql });
  const { customWidth, ...contentOptions } = options;
  return [
    text(`guide-${++noteNumber}-${name}`, `#### ${title}\n> **What you see:** ${whatYouSee}`, true),
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title,
        query: kql,
        queryType: 0,
        resourceType: 'microsoft.operationalinsights/workspaces',
        crossComponentResources: ['{Workspace}'],
        visualization: contentOptions.visualization || 'table',
        size: contentOptions.size ?? 0,
        noDataMessage: contentOptions.noDataMessage || 'No matching records in the selected investigation window, or the backing table/watchlist currently has 0 matching rows.',
        gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
        showExportToExcel: true,
        ...contentOptions
      },
      ...(customWidth ? { customWidth } : {}),
      conditionalVisibility: runGate,
      name
    }
  ];
};

const armWithGuide = (name, title, whatYouSee, suffix, apiVersion, columns) => ([
  text(`guide-${++noteNumber}-${name}`, `#### ${title}\n> **What you see:** ${whatYouSee}`, true),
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
      noDataMessage: 'No ARM resources returned. Verify Microsoft Sentinel Reader permissions on the selected workspace.',
      gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
      showExportToExcel: true
    },
    conditionalVisibility: runGate,
    name
  }
]);

const group = (tab, title, items) => ({
  type: 12,
  content: { version: 'NotebookGroup/1.0', groupType: 'editable', title, items },
  conditionalVisibility: { parameterName: 'selectedTab', comparison: 'isEqualTo', value: tab },
  name: `group-${tab}`
});

let paramCounter = 0;
const param = (name, label, value, extra = {}) => ({
  id: `b2b6a010-6afa-4a06-988a-${String(++paramCounter).padStart(12, '0')}`,
  version: 'KqlParameterItem/1.0', name, label, type: 1, value, ...extra
});
const dropdown = (name, label, value, choices, description = '') => param(name, label, value, {
  type: 2, isRequired: true, description,
  jsonData: JSON.stringify(choices.map(([val, lbl]) => ({ value: val, label: lbl, selected: val === value }))),
  typeSettings: { additionalResourceOptions: [], showDefault: false }
});

const tabs = [
  ['Readiness', '📡 1. Telemetry & Mapping'],
  ['Detections', '🛡️ 2. AWS Detection Inventory'],
  ['Alerts', '🚨 3. Alerts & Incidents'],
  ['AwsScope', '🔑 4. AWS Cross-Cloud Scope'],
  ['Geolocation', '🌍 5. Geolocation & Source IPs'],
  ['Entra', '🪪 6. Entra ID Pivots'],
  ['Xdr', '💻 7. Defender XDR & Endpoints'],
  ['Threats', '🎯 8. Threat-Chain Hunts'],
  ['RulePreview', '🧪 9. Rule Evidence Preview'],
  ['UebaBehaviors', '🧠 10. AWS UEBA & Behaviors']
];

const mainPageDocumentation = [
  '# 🌐 AWS Cross-Cloud Detection, Geolocation, UEBA & Investigation Workbook',
  '',
  '**Purpose:** Incident-scoped cross-cloud investigation, **interactive IP geolocation mapping**, **AWS UEBA / Behaviors / Anomalies**, and telemetry-readiness workbench correlating **Amazon Web Services (`AWSCloudTrail` & `AWSGuardDuty`)** with **Microsoft Sentinel UEBA**, **Microsoft Entra ID**, and **Microsoft Defender XDR**.',
  '',
  '> 💡 **Quick Start:** By default, **Execution mode** is set to **Review** (zero live queries executed on load). Select your **Sentinel workspace**, switch **Execution mode** to **Run**, and optionally enter incident seed filters (**AWS Account**, **Access Key ID**, **Entra/XDR Tenant GUID**, or **Service Principal / Application GUIDs**) to pivot from broad workspace visibility into a single actor or incident.',
  '',
  '---',
  '',
  '### 📋 Workbook Capabilities (What Each Tab Shows)',
  '',
  '| Tab | Capability | What You See & Investigate |',
  '|---|---|---|',
  '| **📡 1. Telemetry & Mapping** | KPI Summary Tiles, Readiness & Watchlist Health | Top-level cross-cloud KPI summary tiles plus expected vs. observed AWS accounts/regions (`AWS_AccountCoverage`), `AWS_EntraIdentityMap` / `AWS_AssetIdentityMap` quality verdicts, and workspace table plans via ARM. |',
  '| **🛡️ 2. AWS Detection Inventory** | Installed **AWS-Only** Rules vs. Fired Pack Alerts | Lists **only AWS-related** installed Sentinel Analytic Rule definitions via ARM (`GETARRAY` + `Merge/1.0` filter) with colored status icons alongside a live alert-volume check across all **26 pack analytic rules**. |',
  '| **🚨 3. Alerts & Incidents** | AWS-Scoped Alert Triage & Incident Links | Classifies workspace `SecurityAlert` records tied to AWS ARNs, reviewed AWS rule names, or AWS products, charts severity by classification basis, and joins deduplicated alerts to `SecurityIncident` snapshots. |',
  '| **🔑 4. AWS Cross-Cloud Scope** | Verified Session Bridges & Cross-Account Secrets | Shows every active AWS access-key/ARN session in `AWSCloudTrail` with colored Entra mapping badges (`🟢 VERIFIED`, `🟡 PARTIAL`, `🟠 UNMAPPED`) and highlights cross-account `SecretsManager:GetSecretValue` reads. |',
  '| **🌍 5. Geolocation & Source IPs** | Interactive World Maps, Threat IPs & Geo Replay | Plots external AWS caller & attacker IPs on **interactive `greenRed` world bubble maps** (`geo_info_from_ip_address`), ranks **Top External Threat Source IPs** with `ThreatLevel` / `LocationStatus` / Entra overlap, and detects **Multi-Country AWS Access Key Replay**. |',
  '| **🪪 6. Entra ID Pivots** | AWS ↔ Entra Actor & Service-Principal Timelines | Pivots from AWS sessions to Entra interactive/non-interactive/service-principal sign-ins (`H01`), audits service-principal credential/owner/consent/role changes (`H02`), and surfaces unmapped shared-IP candidates (`H04`). |',
  '| **💻 7. Defender XDR & Endpoints** | AWS ↔ MDE Alert Evidence & Egress | Correlates AWS identities and EC2/MDE device bridges against Defender XDR `AlertInfo` + `AlertEvidence` (`H03`) and traces `GetSecretValue` calls followed within 30 minutes by endpoint public network egress (`H07`). |',
  '| **🎯 8. Threat-Chain Hunts** | Machine-Speed Recon, STS Lineage & S3 Bulk Reads | Hunts CloudWatch/S3 log keyword recon chained to secret reads and Bedrock/SageMaker AI model invocations (`H05`), 2-hop STS temporary key lineage (`H06`), and Defender XDR impacted users performing bulk S3 object reads (`H08`). |',
  '| **🧪 9. Rule Evidence Preview** | Live Dry-Run of Cross-Cloud Analytic Chains | Previews candidate matches for the 6 cross-cloud correlation rules (`A01`–`A06`) over your selected time window. |',
  '| **🧠 10. AWS UEBA & Behaviors** | CloudTrail Network Behaviors, GuardDuty UEBA & ML Anomalies | Audits UEBA & `New! Behaviors layer` onboarding, inspects **AWS CloudTrail UEBA Network-Layer behaviors** (`49` VPC/SG/NACL/IGW/TGW/Peering/Endpoint/FlowLog patterns + live fallback), prioritizes **Classic UEBA (`BehaviorAnalytics`)** for `AWS Cloud Trail` & `AWS Guard Duty`, surfaces **8 AWS UEBA/ML `Anomalies`**, and explores `SentinelBehaviorInfo` `Insights.Explainability`. |',
  '',
  '---',
  '',
  '### 🧩 Requirements & Prerequisites (Connectors, UEBA & Behaviors Layer)',
  '',
  '| Category | Required / Optional Components | Used By |',
  '|---|---|---|',
  '| **Core AWS Connectors** | **Amazon Web Services S3 / CCF** ingesting `AWSCloudTrail` (Management events **required**; S3 object data events required for `H05`/`H08`; `AWSGuardDuty` recommended for GuardDuty UEBA, attack maps & alerts). | Tabs 1, 3, 4, 5, 6, 7, 8, 9, 10 |',
  '| **Microsoft Sentinel UEBA & `New! Behaviors layer`** | • **Classic UEBA** (*Sentinel -> UEBA -> Connect data sources*): Enable **`AWS Cloud Trail`** (`ConsoleLogin` profiling) and **`AWS Guard Duty`** (identity-linked GuardDuty findings) -> populates `BehaviorAnalytics` & `Anomalies`.<br>• **`New! Behaviors layer`** (*Defender Portal -> Sentinel -> UEBA -> New! Behaviors layer -> Enable Behaviors layer*): Enable **`AWS Cloud Trail`** -> populates `SentinelBehaviorInfo` & `SentinelBehaviorEntities` (`184` behaviors across **EC2/VPC Network Layer**, IAM, S3, EKS, Secrets Manager; requires Entra **Security Admin / Global Admin** + **Sentinel Contributor**). | Tab 10 (`AWS UEBA & Behaviors`) |',
  '| **Microsoft Sentinel Core Tables** | `SecurityAlert` and `SecurityIncident` (populated automatically by Sentinel rules and connectors). | Tabs 1, 2, 3 |',
  '| **Microsoft Entra ID Connector** | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, and `AuditLogs` (`Analytics` tier required for cross-table joins). | Tabs 5, 6 (`H01`, `H02`, `H04`), 9 (`A01`, `A05`, `A06`) |',
  '| **Microsoft Defender XDR Connector** | `AlertInfo`, `AlertEvidence`, `DeviceProcessEvents`, `DeviceNetworkEvents`, and `DeviceFileEvents` streamed into the Sentinel workspace. | Tabs 7 (`H03`, `H07`), 8 (`H08`), 9 (`A02`, `A03`, `A04`) |',
  '| **Sentinel Watchlists (Recommended)** | `AWS_AccountCoverage`, `AWS_EntraIdentityMap`, `AWS_AssetIdentityMap` *(empty or undeployed watchlists never break queries)*. | Tabs 1, 4, 5, 6, 7, 8, 9 |',
  '| **Azure RBAC Permissions** | **Microsoft Sentinel Reader** (or **Log Analytics Reader** + ARM read on workspace `/tables` and `/alertRules`). | All Tabs (including ARM panels in Tabs 1 & 2) |'
].join('\n');

const previewRuleKql = (ruleId) => {
  const xdrFilter = `let TargetXdrTenant = tolower(trim(" ", base64_decode_tostring("{XdrTenantId:base64}")));`;
  const commonHeader = `${time}\n${account}\n${xdrFilter}\n${safeTrail}\n${identityMap}\n${assetMap}`;
  if (ruleId === 'A01') {
    return `${commonHeader}
let UserBridge = IdentityMap | where IdentityType == "User";
let RiskyEntra = union isfuzzy=true
  (datatable(EntraTime:datetime, EntraTenantId:string, EntraObjectId:string, RiskLevelDuringSignIn:string, RiskLevelAggregated:string, SignInIp:string, SigninTable:string, CorrelationId:string)[]),
  (SigninLogs
   | where TimeGenerated between (Start .. End)
   | where RiskLevelDuringSignIn in ("medium", "high") or RiskLevelAggregated in ("medium", "high")
   | project EntraTime=TimeGenerated, EntraTenantId=tolower(AADTenantId), EntraObjectId=tolower(UserId),
       RiskLevelDuringSignIn, RiskLevelAggregated, SignInIp=IPAddress, SigninTable="SigninLogs", CorrelationId),
  (AADNonInteractiveUserSignInLogs
   | where TimeGenerated between (Start .. End)
   | where RiskLevelDuringSignIn in ("medium", "high") or RiskLevelAggregated in ("medium", "high")
   | project EntraTime=TimeGenerated, EntraTenantId=tolower(AADTenantId), EntraObjectId=tolower(UserId),
       RiskLevelDuringSignIn, RiskLevelAggregated, SignInIp=IPAddress, SigninTable="AADNonInteractiveUserSignInLogs", CorrelationId);
let LogRecon = SafeCloudTrail
| where EventName in ("FilterLogEvents", "StartQuery", "GetLogEvents")
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| summarize ReconStart=min(TimeGenerated), ReconEvents=count(), ReconActions=make_set(EventName, 10)
    by AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn;
let SecretReads = SafeCloudTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| project SecretTime=TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId, RecipientAccountId,
    AWSRegion, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress, UserAgent;
SecretReads
| join kind=inner UserBridge on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where SecretTime between (ValidFrom .. ValidTo)
| join kind=inner LogRecon on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where ReconStart between ((SecretTime - 1h) .. SecretTime)
| join kind=inner RiskyEntra on EntraTenantId, EntraObjectId
| where EntraTime between ((ReconStart - 2h) .. SecretTime)
| summarize EntraRiskStart=min(EntraTime), RiskLevels=make_set(RiskLevelDuringSignIn, 5),
    SignInIps=make_set(SignInIp, 10), SigninTables=make_set(SigninTable, 4), take_any(ReconStart, ReconEvents, ReconActions)
    by TimeGenerated=SecretTime, AwsEventId, AWSAccountId, RecipientAccountId, AWSRegion,
       AwsPrincipalArn, AwsAccessKeyId, SourceIpAddress, EntraTenantId, EntraObjectId
| order by TimeGenerated desc
| take 5000`;
  }
  if (ruleId === 'A02') {
    return `${commonHeader}
let UserBridge = IdentityMap
| where IdentityType == "User" and (isempty(TargetXdrTenant) or EntraTenantId == TargetXdrTenant);
let ScreenConnectProc = union isfuzzy=true
  (datatable(ProcTime:datetime, DeviceId:string, DeviceName:string, AccountObjectId:string, InitiatingProcessFileName:string, FileName:string, ProcessCommandLine:string)[]),
  (DeviceProcessEvents
   | where Timestamp between (Start .. End)
   | where InitiatingProcessFileName has_any ("ScreenConnect.ClientService.exe", "ScreenConnect.WindowsClient.exe")
       or InitiatingProcessCommandLine has "ScreenConnect"
   | where FileName in~ ("aws.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "python.exe")
       and ProcessCommandLine has_any ("aws ", "secretsmanager", "sts ", "configure", "Get-SECSecretValue")
   | project ProcTime=Timestamp, DeviceId, DeviceName, AccountObjectId=tolower(AccountObjectId),
       InitiatingProcessFileName, FileName, ProcessCommandLine)
| where isnotempty(AccountObjectId);
SafeCloudTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| project TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId, RecipientAccountId, AWSRegion,
    AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress, UserAgent
| join kind=inner UserBridge on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where TimeGenerated between (ValidFrom .. ValidTo)
| join kind=inner ScreenConnectProc on $left.EntraObjectId == $right.AccountObjectId
| where ProcTime between ((TimeGenerated - 1h) .. TimeGenerated)
| project TimeGenerated, AwsEventId, AWSAccountId, RecipientAccountId, AWSRegion, AwsPrincipalArn,
    AwsAccessKeyId, SourceIpAddress, EntraObjectId, DeviceId, DeviceName, ProcTime, InitiatingProcessFileName, FileName
| order by TimeGenerated desc
| take 5000`;
  }
  if (ruleId === 'A03') {
    return `${commonHeader}
let ScopedAssets = AssetMap | where isempty(TargetXdrTenant) or XdrTenantId == TargetXdrTenant;
let HookFiles = union isfuzzy=true
  (datatable(FileTime:datetime, DeviceId:string, DeviceName:string, FolderPath:string, FileName:string, SHA256:string)[]),
  (DeviceFileEvents
   | where Timestamp between ((Start - 4h) .. End)
   | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
   | where FileName endswith ".pth" or FileName in~ ("sitecustomize.py", "usercustomize.py")
   | project FileTime=Timestamp, DeviceId, DeviceName, FolderPath, FileName, SHA256);
let PyExec = union isfuzzy=true
  (datatable(PyTime:datetime, DeviceId:string, PyFile:string, ProcessCommandLine:string)[]),
  (DeviceProcessEvents
   | where Timestamp between (Start .. End)
   | where FileName in~ ("python", "python3", "python.exe", "python3.exe")
   | project PyTime=Timestamp, DeviceId, PyFile=FileName, ProcessCommandLine);
SafeCloudTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| project TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId, RecipientAccountId, AWSRegion,
    AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress
| join kind=inner ScopedAssets on AWSAccountId, AwsPrincipalArn, AwsAccessKeyId
| where TimeGenerated between (ValidFrom .. ValidTo)
| join kind=inner HookFiles on DeviceId
| where FileTime between ((TimeGenerated - 4h) .. TimeGenerated)
| join kind=inner PyExec on DeviceId
| where PyTime between (FileTime .. TimeGenerated)
| summarize HookFileTime=min(FileTime), HookFiles=make_set(FileName, 10), PythonTime=max(PyTime), take_any(DeviceName, AwsInstanceId)
    by TimeGenerated, AwsEventId, AWSAccountId, RecipientAccountId, AWSRegion, AwsPrincipalArn, AwsAccessKeyId, SourceIpAddress, DeviceId
| order by TimeGenerated desc
| take 5000`;
  }
  if (ruleId === 'A04') {
    return `${commonHeader}
let ScopedAssets = AssetMap | where isempty(TargetXdrTenant) or XdrTenantId == TargetXdrTenant;
let WebImds = union isfuzzy=true
  (datatable(ImdsTime:datetime, DeviceId:string, DeviceName:string, InitiatingProcessFileName:string, RemotePort:int)[]),
  (DeviceNetworkEvents
   | where Timestamp between (Start .. End)
   | where RemoteIP == "169.254.169.254"
   | where InitiatingProcessFileName in~ ("php-fpm", "php-cgi", "php", "php.exe", "w3wp.exe", "httpd", "apache2", "nginx", "node", "java")
       or InitiatingProcessParentFileName in~ ("php-fpm", "httpd", "apache2", "nginx", "w3wp.exe")
   | project ImdsTime=Timestamp, DeviceId, DeviceName, InitiatingProcessFileName, RemotePort);
SafeCloudTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| project TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId, RecipientAccountId, AWSRegion,
    AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress
| join kind=inner ScopedAssets on AWSAccountId, AwsPrincipalArn, AwsAccessKeyId
| where TimeGenerated between (ValidFrom .. ValidTo)
| join kind=inner WebImds on DeviceId
| where ImdsTime between ((TimeGenerated - 30m) .. TimeGenerated)
| summarize FirstImdsTime=min(ImdsTime), WorkerProcesses=make_set(InitiatingProcessFileName, 10), take_any(DeviceName, AwsInstanceId)
    by TimeGenerated, AwsEventId, AWSAccountId, RecipientAccountId, AWSRegion, AwsPrincipalArn, AwsAccessKeyId, SourceIpAddress, DeviceId
| order by TimeGenerated desc
| take 5000`;
  }
  if (ruleId === 'A05') {
    return `${commonHeader}
let SpBridge = IdentityMap | where IdentityType == "ServicePrincipal" and isnotempty(AppClientId);
let SpSignins = union isfuzzy=true
  (datatable(TimeGenerated:datetime, EntraTenantId:string, EntraObjectId:string, AppClientId:string, IPAddress:string, ResultType:string)[]),
  (AADServicePrincipalSignInLogs
   | where TimeGenerated between ((Start - 7d) .. End)
   | where ResultType == "0" and isnotempty(IPAddress)
   | project TimeGenerated, EntraTenantId=tolower(AADTenantId), EntraObjectId=tolower(ServicePrincipalId),
       AppClientId=tolower(AppId), IPAddress, ResultType);
let BaselineIps = SpSignins
| where TimeGenerated < Start
| distinct EntraTenantId, EntraObjectId, AppClientId, IPAddress;
let NewSpIps = SpSignins
| where TimeGenerated between (Start .. End)
| join kind=leftanti BaselineIps on EntraTenantId, EntraObjectId, AppClientId, IPAddress
| summarize FirstNewSpSignIn=min(TimeGenerated), NewSpIps=make_set(IPAddress, 10)
    by EntraTenantId, EntraObjectId, AppClientId;
SafeCloudTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| project TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId, RecipientAccountId, AWSRegion,
    AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress
| join kind=inner SpBridge on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where TimeGenerated between (ValidFrom .. ValidTo)
| join kind=inner NewSpIps on EntraTenantId, EntraObjectId, AppClientId
| where FirstNewSpSignIn <= TimeGenerated
| project TimeGenerated, AwsEventId, AWSAccountId, RecipientAccountId, AWSRegion, AwsPrincipalArn,
    AwsAccessKeyId, SourceIpAddress, EntraTenantId, EntraObjectId, AppClientId, FirstNewSpSignIn, NewSpIps
| order by TimeGenerated desc
| take 5000`;
  }
  return `${commonHeader}
let SecretReads = SafeCloudTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| project AwsSecretTime=TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId, RecipientAccountId,
    AWSRegion, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress
| join kind=inner IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where AwsSecretTime between (ValidFrom .. ValidTo);
let AppCredChanges = union isfuzzy=true
  (datatable(AuditTime:datetime, OperationName:string, Result:string, EntraObjectId:string, TargetResources:dynamic, CorrelationId:string)[]),
  (AuditLogs
   | where TimeGenerated between (Start .. End)
   | where Result =~ "success"
   | where OperationName has_any ("Update application – Certificates and secrets management", "Add service principal credentials", "Update service principal", "Add owner to application", "Add owner to service principal")
   | extend InitUser = tolower(tostring(parse_json(tostring(InitiatedBy.user)).id)),
       InitSp = tolower(tostring(parse_json(tostring(InitiatedBy.servicePrincipal)).id))
   | extend EntraObjectId = coalesce(iff(isnotempty(InitUser), InitUser, ""), InitSp)
   | where isnotempty(EntraObjectId)
   | project AuditTime=TimeGenerated, OperationName, Result, EntraObjectId, TargetResources=todynamic(TargetResources), CorrelationId);
SecretReads
| join kind=inner AppCredChanges on EntraObjectId
| where AuditTime between (AwsSecretTime .. (AwsSecretTime + 1h))
| extend TargetDisplayName = tostring(TargetResources[0].displayName), TargetId = tostring(TargetResources[0].id)
| project TimeGenerated=AuditTime, AwsSecretTime, AwsEventId, AWSAccountId, RecipientAccountId, AWSRegion,
    AwsPrincipalArn, AwsAccessKeyId, SourceIpAddress, EntraTenantId, EntraObjectId, OperationName, TargetDisplayName, TargetId, CorrelationId
| order by TimeGenerated desc
| take 5000`;
};

const h01Kql = `${time}
${account}
let SeedKey = trim(" ", base64_decode_tostring("{AccessKeyId:base64}"));
${safeTrail}
${identityMap}
let ScopedAws = SafeCloudTrail
| where (UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter)
| where (isempty(SeedKey) or UserIdentityAccessKeyId == SeedKey)
| where isnotempty(UserIdentityAccessKeyId) and isnotempty(UserIdentityArn)
| project AwsTime=TimeGenerated, AwsEventId, EventSource, EventName, AWSRegion,
    AWSAccountId=UserIdentityAccountId, RecipientAccountId, AwsAccessKeyId=UserIdentityAccessKeyId,
    AwsPrincipalArn=UserIdentityArn, AwsIp=SourceIpAddress, ErrorCode
| join kind=inner IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where AwsTime between (ValidFrom .. ValidTo);
let MappedIds = ScopedAws | distinct EntraTenantId, EntraObjectId;
let EntraEvents = union isfuzzy=true
  (datatable(EventTime:datetime, Plane:string, EntraTenantId:string, EntraObjectId:string, ActionOrApp:string, SourceIp:string, Result:string, Detail:string)[]),
  (SigninLogs
   | where TimeGenerated between (Start .. End)
   | project EventTime=TimeGenerated, Plane="Entra:SigninLogs", EntraTenantId=tolower(AADTenantId),
       EntraObjectId=tolower(UserId), ActionOrApp=AppDisplayName, SourceIp=IPAddress,
       Result=ResultType, Detail=strcat("Risk=", RiskLevelDuringSignIn)),
  (AADNonInteractiveUserSignInLogs
   | where TimeGenerated between (Start .. End)
   | project EventTime=TimeGenerated, Plane="Entra:NonInteractiveSignIn", EntraTenantId=tolower(AADTenantId),
       EntraObjectId=tolower(UserId), ActionOrApp=AppDisplayName, SourceIp=IPAddress,
       Result=ResultType, Detail=strcat("Risk=", RiskLevelDuringSignIn)),
  (AADServicePrincipalSignInLogs
   | where TimeGenerated between (Start .. End)
   | project EventTime=TimeGenerated, Plane="Entra:ServicePrincipalSignIn", EntraTenantId=tolower(AADTenantId),
       EntraObjectId=tolower(ServicePrincipalId), ActionOrApp=ServicePrincipalName, SourceIp=IPAddress,
       Result=ResultType, Detail=strcat("AppId=", AppId)),
  (AuditLogs
   | where TimeGenerated between (Start .. End)
   | extend ActorId=coalesce(
       iff(isnotempty(tostring(parse_json(tostring(InitiatedBy.user)).id)), tolower(tostring(parse_json(tostring(InitiatedBy.user)).id)), ""),
       tolower(tostring(parse_json(tostring(InitiatedBy.servicePrincipal)).id)))
   | where isnotempty(ActorId)
   | project EventTime=TimeGenerated, Plane="Entra:AuditLogs", EntraTenantId=tolower(AADTenantId),
       EntraObjectId=ActorId, ActionOrApp=OperationName,
       SourceIp=tostring(parse_json(tostring(InitiatedBy.user)).ipAddress),
       Result=Result, Detail=Category)
| join kind=inner MappedIds on EntraTenantId, EntraObjectId
| project TimeGenerated=EventTime, Plane, EntraTenantId, EntraObjectId, AwsPrincipalArn="", AwsAccessKeyId="",
    ActionOrApp, SourceIp, Result, Detail;
let AwsTimeline = ScopedAws
| project TimeGenerated=AwsTime, Plane=strcat("AWS:", EventSource), EntraTenantId, EntraObjectId,
    AwsPrincipalArn, AwsAccessKeyId, ActionOrApp=EventName, SourceIp=AwsIp,
    Result=iff(isempty(ErrorCode), "Success", ErrorCode), Detail=strcat("Acct=", RecipientAccountId, " Region=", AWSRegion);
union AwsTimeline, EntraEvents
| order by TimeGenerated desc
| take 5000`;

const h02Kql = `${time}
let TenantFilter = tolower(trim(" ", base64_decode_tostring("{XdrTenantId:base64}")));
let SpObjFilter = tolower(trim(" ", base64_decode_tostring("{ServicePrincipalObjectId:base64}")));
let AppObjFilter = tolower(trim(" ", base64_decode_tostring("{ApplicationObjectId:base64}")));
union isfuzzy=true
  (datatable(TimeGenerated:datetime, AADTenantId:string, OperationName:string, Category:string, Result:string, InitiatedBy:dynamic, TargetResources:dynamic, CorrelationId:string)[]),
  (AuditLogs
   | where TimeGenerated between (Start .. End)
   | project TimeGenerated, AADTenantId, OperationName, Category, Result, InitiatedBy=todynamic(InitiatedBy), TargetResources=todynamic(TargetResources), CorrelationId)
| where isempty(TenantFilter) or tolower(AADTenantId) == TenantFilter
| where Category in~ ("ApplicationManagement", "RoleManagement", "DirectoryManagement")
    or OperationName has_any ("service principal", "application", "credential", "certificate", "secret", "owner", "consent", "role")
| mv-expand Target = TargetResources
| extend TargetId = tolower(tostring(Target.id)), TargetName = tostring(Target.displayName), TargetType = tostring(Target.type)
| where (isempty(SpObjFilter) and isempty(AppObjFilter))
    or TargetId == SpObjFilter or TargetId == AppObjFilter
| extend ActorUpn = tostring(InitiatedBy.user.userPrincipalName),
    ActorSp = tostring(InitiatedBy.servicePrincipal.displayName),
    ActorIp = tostring(InitiatedBy.user.ipAddress),
    ModifiedProps = tostring(Target.modifiedProperties)
| extend Actor = coalesce(iff(isnotempty(ActorUpn), ActorUpn, ""), ActorSp, "System/Unknown")
| project TimeGenerated, OperationName, Result, Actor, ActorIp, TargetType, TargetName, TargetId, ModifiedProps, CorrelationId
| order by TimeGenerated desc
| take 5000`;

const h04Kql = `${time}
${account}
let SeedKey = trim(" ", base64_decode_tostring("{AccessKeyId:base64}"));
${safeTrail}
${identityMap}
let UnmappedAwsIps = SafeCloudTrail
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| where isempty(SeedKey) or UserIdentityAccessKeyId == SeedKey
| where isnotempty(SourceIpAddress) and not(SourceIpAddress matches regex @"^[a-z0-9.-]+\\.amazonaws\\.com$")
    and not(ipv4_is_private(SourceIpAddress))
| extend AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn
| join kind=leftanti IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| summarize AwsEvents=count(), FirstAws=min(TimeGenerated), LastAws=max(TimeGenerated),
    AwsActions=make_set(EventName, 15), AwsPrincipals=make_set(AwsPrincipalArn, 10), AwsAccounts=make_set(RecipientAccountId, 10)
    by SourceIp=SourceIpAddress;
let EntraIps = union isfuzzy=true
  (datatable(EntraTime:datetime, SourceTable:string, Principal:string, IPAddress:string, AppName:string, ResultType:string)[]),
  (SigninLogs | where TimeGenerated between (Start .. End) | project EntraTime=TimeGenerated, SourceTable="SigninLogs", Principal=UserPrincipalName, IPAddress, AppName=AppDisplayName, ResultType),
  (AADNonInteractiveUserSignInLogs | where TimeGenerated between (Start .. End) | project EntraTime=TimeGenerated, SourceTable="AADNonInteractive", Principal=UserPrincipalName, IPAddress, AppName=AppDisplayName, ResultType),
  (AADServicePrincipalSignInLogs | where TimeGenerated between (Start .. End) | project EntraTime=TimeGenerated, SourceTable="AADServicePrincipal", Principal=ServicePrincipalName, IPAddress, AppName=ServicePrincipalName, ResultType)
| where isnotempty(IPAddress) and not(ipv4_is_private(IPAddress))
| summarize EntraSignIns=count(), FirstEntra=min(EntraTime), LastEntra=max(EntraTime),
    EntraPrincipals=make_set(Principal, 10), EntraApps=make_set(AppName, 10), SourceTables=make_set(SourceTable, 4)
    by SourceIp=IPAddress;
UnmappedAwsIps
| join kind=inner EntraIps on SourceIp
| extend ConfidenceNote="🟡 LOW CONFIDENCE (IP-ONLY): Shared NAT/VPN/proxy can produce coincidental overlap; verify token/device provenance"
| project SourceIp, ConfidenceNote, AwsEvents, FirstAws, LastAws, AwsAccounts, AwsPrincipals, AwsActions,
    EntraSignIns, FirstEntra, LastEntra, EntraPrincipals, EntraApps, SourceTables
| order by AwsEvents desc
| take 5000`;

const h03Kql = `${time}
${account}
let SeedKey = trim(" ", base64_decode_tostring("{AccessKeyId:base64}"));
let TargetXdrTenant = tolower(trim(" ", base64_decode_tostring("{XdrTenantId:base64}")));
${safeTrail}
${identityMap}
${assetMap}
let AwsSessions = SafeCloudTrail
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| where isempty(SeedKey) or UserIdentityAccessKeyId == SeedKey
| where isnotempty(UserIdentityAccessKeyId) and isnotempty(UserIdentityArn)
| summarize FirstAws=min(TimeGenerated), LastAws=max(TimeGenerated), AwsEvents=count(), AwsActions=make_set(EventName, 15)
    by AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn;
let MappedUsers = AwsSessions
| join kind=inner (IdentityMap | where IdentityType == "User" and (isempty(TargetXdrTenant) or EntraTenantId == TargetXdrTenant))
    on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where FirstAws <= ValidTo and LastAws >= ValidFrom
| project MatchKey=EntraObjectId, MatchKind="EntraUserObjectId", AWSAccountId, AwsPrincipalArn, AwsAccessKeyId, AwsEvents, AwsActions;
let MappedDevices = AwsSessions
| join kind=inner (AssetMap | where isempty(TargetXdrTenant) or XdrTenantId == TargetXdrTenant)
    on AWSAccountId, AwsPrincipalArn, AwsAccessKeyId
| where FirstAws <= ValidTo and LastAws >= ValidFrom
| project MatchKey=tolower(DeviceId), MatchKind="MdeDeviceId", AWSAccountId, AwsPrincipalArn, AwsAccessKeyId, AwsEvents, AwsActions;
let SeedTargets = union MappedUsers, MappedDevices;
let Evidence = union isfuzzy=true
  (datatable(EvTime:datetime, AlertId:string, EntityType:string, EvidenceRole:string, AccountObjectId:string, DeviceId:string, DeviceName:string, RemoteIP:string)[]),
  (AlertEvidence
   | where Timestamp between (Start .. End)
   | project EvTime=Timestamp, AlertId, EntityType, EvidenceRole,
       AccountObjectId=tolower(AccountObjectId), DeviceId=tolower(DeviceId), DeviceName, RemoteIP)
| extend MatchKey = iff(isnotempty(AccountObjectId), AccountObjectId, tolower(DeviceId))
| where isnotempty(MatchKey);
let Alerts = union isfuzzy=true
  (datatable(AlertTime:datetime, AlertId:string, Title:string, Severity:string, Category:string, ServiceSource:string, AttackTechniques:string)[]),
  (AlertInfo
   | where Timestamp between (Start .. End)
   | summarize arg_max(Timestamp, *) by AlertId
   | project AlertTime=Timestamp, AlertId, Title, Severity, Category, ServiceSource, AttackTechniques);
SeedTargets
| join kind=inner Evidence on MatchKey
| join kind=leftouter Alerts on AlertId
| extend DefenderAlertUrl=strcat("https://security.microsoft.com/alerts/", AlertId),
    DefenderDeviceUrl=iff(isnotempty(DeviceId), strcat("https://security.microsoft.com/machines/", DeviceId), "")
| project AlertTime=coalesce(AlertTime, EvTime), AlertId, Severity, Title, Category, ServiceSource,
    MatchKind, MatchKey, EvidenceRole, EntityType, DeviceName, AWSAccountId, AwsPrincipalArn, AwsAccessKeyId, AwsEvents, AwsActions, DefenderAlertUrl, DefenderDeviceUrl
| order by AlertTime desc
| take 5000`;

const h07Kql = `${time}
${account}
let SeedKey = trim(" ", base64_decode_tostring("{AccessKeyId:base64}"));
let TargetXdrTenant = tolower(trim(" ", base64_decode_tostring("{XdrTenantId:base64}")));
${safeTrail}
${assetMap}
let ScopedAssets = AssetMap | where isempty(TargetXdrTenant) or XdrTenantId == TargetXdrTenant;
let SecretReads = SafeCloudTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| where isempty(SeedKey) or UserIdentityAccessKeyId == SeedKey
| project SecretTime=TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId, RecipientAccountId,
    AWSRegion, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress
| join kind=inner ScopedAssets on AWSAccountId, AwsPrincipalArn, AwsAccessKeyId
| where SecretTime between (ValidFrom .. ValidTo);
let Egress = union isfuzzy=true
  (datatable(NetTime:datetime, DeviceId:string, DeviceName:string, RemoteIP:string, RemotePort:int, RemoteUrl:string, InitiatingProcessFileName:string, InitiatingProcessCommandLine:string)[]),
  (DeviceNetworkEvents
   | where Timestamp between (Start .. End)
   | where ActionType == "ConnectionSuccess" and isnotempty(RemoteIP)
       and not(ipv4_is_private(RemoteIP)) and RemoteIP != "169.254.169.254"
   | where not(RemoteUrl has_any (".amazonaws.com", ".windows.net", ".microsoft.com", ".live.com"))
   | project NetTime=Timestamp, DeviceId, DeviceName, RemoteIP, RemotePort, RemoteUrl,
       InitiatingProcessFileName, InitiatingProcessCommandLine);
SecretReads
| join kind=inner Egress on DeviceId
| where NetTime between (SecretTime .. (SecretTime + 30m))
| project NetTime, SecretTime, MinutesAfterSecret=round(datetime_diff('second', NetTime, SecretTime)/60.0, 1),
    AWSAccountId, RecipientAccountId, AwsPrincipalArn, AwsAccessKeyId, AwsInstanceId,
    DeviceId, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl, AwsEventId
| order by NetTime desc
| take 5000`;

const h05Kql = `${time}
${account}
${safeTrail}
let KeywordPattern = @"(?i)(secret|password|passwd|token|apikey|api_key|bearer|authorization|private_key|begin rsa|akias|asia)";
let LogSearches = SafeCloudTrail
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| where (EventSource == "logs.amazonaws.com" and EventName in ("FilterLogEvents", "StartQuery", "GetLogEvents"))
    or (EventSource == "s3.amazonaws.com" and EventName in ("GetObject", "SelectObjectContent") and RequestParameters has_any ("log", "cloudtrail", "audit"))
| where isempty(ErrorCode) and isempty(ErrorMessage)
| extend HasCredentialKeyword = RequestParameters matches regex KeywordPattern
| summarize FirstSearch=min(TimeGenerated), LastSearch=max(TimeGenerated), SearchEvents=count(),
    KeywordSearches=countif(HasCredentialKeyword), SearchApis=make_set(EventName, 10), SourceIps=make_set(SourceIpAddress, 10)
    by AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn;
let SecretFollowUp = SafeCloudTrail
| where EventSource in ("secretsmanager.amazonaws.com", "ssm.amazonaws.com")
    and EventName in ("GetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath")
| where isempty(ErrorCode) and isempty(ErrorMessage)
| summarize FirstSecretRead=min(TimeGenerated), SecretReads=count(), SecretApis=make_set(EventName, 10)
    by AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn;
let AiFollowUp = SafeCloudTrail
| where EventSource has_any ("bedrock", "sagemaker")
    and EventName in ("InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream", "ListFoundationModels", "CreatePresignedDomainUrl")
| summarize FirstAiCall=min(TimeGenerated), AiCalls=count(), AiApis=make_set(EventName, 10)
    by AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn;
LogSearches
| join kind=leftouter SecretFollowUp on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| join kind=leftouter AiFollowUp on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where KeywordSearches > 0 or isnotempty(SecretReads) or isnotempty(AiCalls)
| extend ChainStage = case(
    isnotempty(SecretReads) and isnotempty(AiCalls), "🔴 3-Stage: Log Search + Secret Read + AI Service Call",
    isnotempty(SecretReads), "🟠 2-Stage: Log Search + Secret/Parameter Read",
    isnotempty(AiCalls), "🟠 2-Stage: Log Search + AI Service Call",
    "🟡 1-Stage: Credential-Keyword Log Search Only")
| project FirstSearch, LastSearch, ChainStage, AWSAccountId, AwsPrincipalArn, AwsAccessKeyId,
    SearchEvents, KeywordSearches, SearchApis, SecretReads=coalesce(SecretReads, long(0)),
    FirstSecretRead, AiCalls=coalesce(AiCalls, long(0)), FirstAiCall, SourceIps
| order by SecretReads desc, KeywordSearches desc, SearchEvents desc
| take 5000`;

const h06Kql = `${time}
${account}
let SeedKey = trim(" ", base64_decode_tostring("{AccessKeyId:base64}"));
${safeTrail}
let Hop1Issued = SafeCloudTrail
| where EventSource == "sts.amazonaws.com" and EventName in ("AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity", "GetSessionToken", "GetFederationToken")
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| where isempty(SeedKey) or UserIdentityAccessKeyId == SeedKey
| extend Resp = parse_json(ResponseElements)
| extend IssuedAccessKeyId = tostring(Resp.credentials.accessKeyId),
    AssumedRoleArn = tostring(Resp.assumedRoleUser.arn)
| where isnotempty(IssuedAccessKeyId)
| project Hop1Time=TimeGenerated, ParentAccountId=UserIdentityAccountId, TargetAccountId=RecipientAccountId,
    ParentPrincipalArn=UserIdentityArn, ParentAccessKeyId=UserIdentityAccessKeyId,
    Hop1Event=EventName, IssuedAccessKeyId, AssumedRoleArn, Hop1Ip=SourceIpAddress;
let Hop2Activity = SafeCloudTrail
| where isnotempty(UserIdentityAccessKeyId)
| summarize Hop2Events=count(), Hop2First=min(TimeGenerated), Hop2Last=max(TimeGenerated),
    Hop2Apis=make_set(EventName, 20), Hop2Accounts=make_set(RecipientAccountId, 10),
    Hop2Ips=make_set(SourceIpAddress, 10),
    IssuedHop2Keys=make_set_if(tostring(parse_json(ResponseElements).credentials.accessKeyId), EventName startswith "AssumeRole", 10)
    by IssuedAccessKeyId=UserIdentityAccessKeyId;
Hop1Issued
| join kind=leftouter Hop2Activity on IssuedAccessKeyId
| extend CrossAccount = iff(isnotempty(ParentAccountId) and ParentAccountId != TargetAccountId, "🟠 Cross-Account", "🟢 Same-Account"),
    IpChangedInChildSession = iff(array_length(Hop2Ips) > 0 and not(set_has_element(Hop2Ips, Hop1Ip)), "🔴 YES - Child key used from new IP", "🟢 No / Not yet used")
| project Hop1Time, CrossAccount, IpChangedInChildSession, ParentAccountId, ParentPrincipalArn, ParentAccessKeyId,
    Hop1Event, TargetAccountId, AssumedRoleArn, IssuedAccessKeyId, Hop1Ip,
    Hop2Events=coalesce(Hop2Events, long(0)), Hop2First, Hop2Last, Hop2Ips, Hop2Accounts, Hop2Apis, IssuedHop2Keys
| order by Hop1Time desc
| take 5000`;

const h08Kql = `${time}
${account}
let TargetXdrTenant = tolower(trim(" ", base64_decode_tostring("{XdrTenantId:base64}")));
${safeTrail}
${identityMap}
let ScopedUsers = IdentityMap | where IdentityType == "User" and (isempty(TargetXdrTenant) or EntraTenantId == TargetXdrTenant);
let ImpactedUsers = union isfuzzy=true
  (datatable(AlertTime:datetime, AlertId:string, AccountObjectId:string, EvidenceRole:string)[]),
  (AlertEvidence
   | where Timestamp between (Start .. End)
   | where EntityType == "User" and EvidenceRole == "Impacted" and isnotempty(AccountObjectId)
   | project AlertTime=Timestamp, AlertId, AccountObjectId=tolower(AccountObjectId), EvidenceRole)
| summarize XdrAlertCount=count_distinct(AlertId), XdrAlertIds=make_set(AlertId, 10), FirstXdrAlert=min(AlertTime)
    by EntraObjectId=AccountObjectId;
let S3Bulk = SafeCloudTrail
| where EventSource == "s3.amazonaws.com" and EventName == "GetObject" and ManagementEvent == false
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| extend Req = parse_json(RequestParameters)
| extend Bucket = tostring(Req.bucketName), ObjectKey = tostring(Req.key)
| where isnotempty(Bucket) and isnotempty(ObjectKey)
| summarize TotalGetObjects=count(), DistinctObjects=count_distinct(strcat(Bucket, "/", ObjectKey)),
    Buckets=make_set(Bucket, 20), SourceIps=make_set(SourceIpAddress, 10)
    by Window15m=bin(TimeGenerated, 15m), AWSAccountId=UserIdentityAccountId,
       RecipientAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn
| where DistinctObjects >= 50;
S3Bulk
| join kind=inner ScopedUsers on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| where Window15m between (ValidFrom .. ValidTo)
| join kind=inner ImpactedUsers on EntraObjectId
| project Window15m, AWSAccountId, RecipientAccountId, AwsPrincipalArn, AwsAccessKeyId,
    DistinctObjects, TotalGetObjects, Buckets, SourceIps, EntraTenantId, EntraObjectId,
    XdrAlertCount, FirstXdrAlert, XdrAlertIds
| order by DistinctObjects desc
| take 5000`;

const previewDescriptions = {
  A01: 'Displays candidate matches where a verified human identity had a medium/high-risk Entra sign-in, ran CloudWatch/CloudTrail log queries (`FilterLogEvents`/`StartQuery`/`GetLogEvents`), and then read a secret via `SecretsManager:GetSecretValue`.',
  A02: 'Displays candidate matches where a ScreenConnect client process spawned `aws`/`powershell`/`cmd`/`python` CLI commands on an endpoint for a user whose mapped AWS key read `SecretsManager:GetSecretValue` within 60 minutes.',
  A03: 'Displays candidate matches where a `.pth`, `sitecustomize.py`, or `usercustomize.py` Python startup hook was created/modified, followed by `python` execution on a mapped MDE/EC2 host and `SecretsManager:GetSecretValue` in AWS.',
  A04: 'Displays candidate matches where a web-worker process (`php-fpm`, `w3wp`, `nginx`, `httpd`, `node`, `java`) contacted EC2 IMDS (`169.254.169.254`) within 30 minutes before the mapped EC2 role read `SecretsManager:GetSecretValue`.',
  A05: 'Displays candidate matches where a mapped Entra Service Principal signed in from an IP address unseen in the prior 7 days and then called `SecretsManager:GetSecretValue` in AWS.',
  A06: 'Displays candidate matches where a mapped identity read `SecretsManager:GetSecretValue` in AWS and within 60 minutes added credentials, secrets, certificates, or owners to an Entra Application or Service Principal.'
};

const workbook = {
  version: 'Notebook/1.0',
  '$schema': 'https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json',
  defaultResourceIds: [],
  fallbackResourceIds: [],
  items: [
    text('header', mainPageDocumentation),
    {
      type: 9,
      content: {
        version: 'KqlParameterItem/1.0',
        style: 'above',
        parameters: [
          dropdown('ExecutionMode', 'Execution mode', 'Review', [
            ['Review', 'Review only - no data queries'],
            ['Run', 'Run selected tab - explicit execution']
          ], 'Keep on Review to inspect documentation without executing KQL/ARM queries; switch to Run to query the selected Sentinel workspace.'),
          param('Workspace', 'Sentinel workspace (one)', 'value::1', {
            type: 5, isRequired: true,
            description: 'Target Log Analytics / Microsoft Sentinel workspace hosting AWSCloudTrail, Entra ID, and Defender XDR tables.',
            typeSettings: {
              resourceTypeFilter: { 'microsoft.operationalinsights/workspaces': true },
              additionalResourceOptions: ['value::1'], showDefault: false
            },
            defaultValue: 'value::1'
          }),
          param('TimeRange', 'Investigation window', { durationMs: 86400000 }, {
            type: 4, isRequired: true,
            description: 'Global investigation lookback window applied across all tabs.',
            typeSettings: { allowCustom: true, selectableValues: [
              { durationMs: 3600000 }, { durationMs: 14400000 }, { durationMs: 86400000 },
              { durationMs: 259200000 }, { durationMs: 604800000 }, { durationMs: 2592000000 }
            ] }
          }),
          param('AwsAccount', 'AWS identity account (* for all accounts)', '*', {
            description: 'Enter * to inspect all observed AWS accounts, or enter a 12-digit AWS account ID to scope every panel to one account.'
          }),
          param('AccessKeyId', 'Incident access key ID (optional seed)', '', {
            description: 'Optional AWS Access Key ID (AKIA... or ASIA... — public identifier, never paste secrets) to focus H01/H03/H04/H06/H07 on a single credential.'
          }),
          param('XdrTenantId', 'Entra / XDR tenant GUID (optional filter)', '', {
            description: 'Optional Entra Tenant GUID to scope Entra AuditLogs and Defender XDR identity/device joins in multi-tenant workspaces.'
          }),
          param('ServicePrincipalObjectId', 'Service-principal OBJECT ID (optional H02 filter)', '', {
            description: 'Optional Entra Service Principal Object GUID (not AppId) to scope H02 lifecycle audit events.'
          }),
          param('ApplicationObjectId', 'Application OBJECT ID (optional H02 filter)', '', {
            description: 'Optional Entra Application Object GUID (not client AppId) to scope H02 credential/owner changes.'
          }),
          dropdown('AlertScope', 'Alert scope (Tab 3)', 'AWS', [
            ['AWS', 'AWS-classified and candidate alerts'],
            ['All', 'All workspace alerts - identify classification gaps']
          ], 'Choose whether Tab 3 shows only AWS-classified alerts or all workspace alerts to audit unmapped custom alert names.'),
          param('AdditionalAwsAlertNames', 'Additional custom AWS alert names (JSON array)', '[]', {
            description: 'JSON string array of custom/private AWS alert names, e.g. ["My Custom AWS Alert"]. Invalid JSON safely falls back to [].'
          }),
          param('selectedTab', 'Selected tab', 'Readiness', { isHiddenWhenLocked: true, isGlobal: true })
        ]
      },
      name: 'parameters'
    },
    {
      type: 11,
      content: {
        version: 'LinkItem/1.0', style: 'tabs',
        links: tabs.map(([value, label]) => ({
          id: `tab-${value}`, cellValue: 'selectedTab', linkTarget: 'parameter',
          linkLabel: label, subTarget: value, style: 'link'
        }))
      },
      name: 'tabs'
    },
    group('Readiness', '📡 Tab 1 — Cross-Cloud Executive KPIs, Telemetry Coverage & Watchlist Health', [
      text('readiness-help', '### 📡 Section Overview: What You See in Telemetry & Mapping\nThis section provides **executive security posture tiles** alongside **data-readiness gates**:\n1. **Executive KPI Summary Tiles:** Instant counts of High/Critical AWS alerts, `AccessDenied` calls, unmapped AWS access keys, cross-account secret reads, external countries, and UEBA/Anomaly signals.\n2. **Account & Region Coverage:** Compares your declared AWS estate (`AWS_AccountCoverage` watchlist) against live `AWSCloudTrail` events.\n3. **Identity & Endpoint Bridge Validation (`AWS_EntraIdentityMap` / `AWS_AssetIdentityMap`):** Flags duplicates, expired validity windows, invalid GUIDs, or unverified rows with colored verdicts.\n4. **Workspace Table Tier & Retention Inventory:** Live ARM query showing `Analytics` vs. `Basic`/`Auxiliary` plans.'),
      ...queryWithGuide(
        'executive-kpi-tiles',
        '📊 1.0 Executive Cross-Cloud Security Metrics Summary',
        'Six real-time KPI summary tiles highlighting High/Critical AWS alerts, `AccessDenied` errors, active AWS access keys lacking a verified Entra bridge, cross-account `GetSecretValue` calls, external source countries, and UEBA/Anomaly detections.',
        `${buildCrossCloudKpiTilesKql(time, account, safeTrail, identityMap)}\n| take 10`,
        { visualization: 'tiles', size: 4, tileSettings: defaultTileSettings }
      ),
      ...queryWithGuide(
        'account-coverage',
        '📡 1.1 Expected vs. Observed AWS Account & Region Coverage',
        'Each row represents an AWS 12-digit account from the `AWS_AccountCoverage` watchlist, live `AWSCloudTrail` traffic, or both. Inspect colored `ObservationState`, `FreshnessMin` bars, and `RegionsNotObserved` to spot disconnected accounts or missing regions.',
        `${time}\n${account}\n${safeTrail}
let Expected = union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('AWS_AccountCoverage'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| project AWSAccountId=tostring(column_ifexists("AWSAccountId", "")),
    ExpectedRegions=todynamic(tostring(column_ifexists("ExpectedRegionsJson", "[]"))),
    CloudTrailExpected=tostring(column_ifexists("CloudTrailExpected", "")),
    S3DataEventsExpected=tostring(column_ifexists("S3DataEventsExpected", "")),
    BedrockDataEventsExpected=tostring(column_ifexists("BedrockDataEventsExpected", "")),
    LastReviewedUtc=todatetime(column_ifexists("LastReviewedUtc", "")),
    CoverageEvidence=tostring(column_ifexists("CoverageEvidence", ""))
| where isnotempty(AWSAccountId) and (UseAllAccounts or AWSAccountId == AccountFilter);
let Observed = SafeCloudTrail
| where UseAllAccounts or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter
| summarize LastEvent=max(TimeGenerated),
    FreshnessMin=round(datetime_diff('second', now(), max(TimeGenerated)) / 60.0, 1),
    Events=count(),
    DataEvents=countif(ManagementEvent == false),
    ObservedRegions=make_set(AWSRegion, 100),
    ObservedSources=make_set(EventSource, 100)
    by AWSAccountId=RecipientAccountId;
Expected
| join kind=fullouter Observed on AWSAccountId
| extend Account=coalesce(iff(isnotempty(AWSAccountId), AWSAccountId, ""), AWSAccountId1)
| where isnotempty(Account)
| extend InventoryState=iff(isempty(CoverageEvidence), "🟡 Unregistered in AWS_AccountCoverage", "🟢 Declared in AWS_AccountCoverage"),
    ObservationState=iff(isnull(LastEvent), "🔴 BLIND SPOT: No CloudTrail events in window", "🟢 ACTIVE: CloudTrail events observed"),
    RegionsNotObserved=set_difference(iff(isnotnull(array_length(ExpectedRegions)), ExpectedRegions, dynamic([])), ObservedRegions)
| project Account, ObservationState, InventoryState, LastEvent, FreshnessMin, Events, DataEvents,
    ExpectedRegions, ObservedRegions, RegionsNotObserved, ObservedSources,
    CloudTrailExpected, S3DataEventsExpected, BedrockDataEventsExpected, LastReviewedUtc
| order by Account asc
| take 5000`,
        { noDataMessage: 'No AWS_AccountCoverage watchlist entries and no AWSCloudTrail events found in the selected time range.' }
      ),
      ...queryWithGuide(
        'identity-map-rejections',
        '🪪 1.2 AWS-to-Entra Identity Mapping Health (`AWS_EntraIdentityMap`)',
        'Every row in your `AWS_EntraIdentityMap` watchlist with an automated colored quality-gate verdict (`State`). Analytic rules strictly ignore `🔴 REJECT`, `🟠 REVIEW`, or expired rows.',
        `${account}
union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('AWS_EntraIdentityMap'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| extend AWSAccountId=tostring(column_ifexists("AWSAccountId", "")),
    AwsAccessKeyId=tostring(column_ifexists("AwsAccessKeyId", "")),
    AwsPrincipalArn=tostring(column_ifexists("AwsPrincipalArn", "")),
    EntraTenantId=tostring(column_ifexists("EntraTenantId", "")),
    EntraObjectId=tostring(column_ifexists("EntraObjectId", "")),
    IdentityType=tostring(column_ifexists("IdentityType", "")),
    AppClientId=tostring(column_ifexists("AppClientId", "")),
    Verified=tostring(column_ifexists("Verified", "")),
    MappingEvidence=tostring(column_ifexists("MappingEvidence", "")),
    From=todatetime(column_ifexists("ValidFromUtc", "")),
    To=todatetime(column_ifexists("ValidToUtc", ""))
| where UseAllAccounts or AWSAccountId == AccountFilter
| summarize Rows=count(), take_any(*) by AwsAccessKeyId, AwsPrincipalArn, AWSAccountId
| extend State=case(
    Rows != 1, "🟠 REVIEW: duplicate rows for same AWS key/principal; rejected by rules",
    tolower(Verified) != "true" or isempty(MappingEvidence), "🔴 REJECT: Verified!=true or MappingEvidence empty",
    isnull(toguid(EntraTenantId)) or isnull(toguid(EntraObjectId)), "🔴 REJECT: invalid EntraTenantId or EntraObjectId GUID",
    IdentityType !in ("User", "ServicePrincipal"), "🔴 REJECT: IdentityType must be User or ServicePrincipal",
    IdentityType == "ServicePrincipal" and isnull(toguid(AppClientId)), "🔴 REJECT: ServicePrincipal missing AppClientId GUID",
    isnull(From) or isnull(To) or To < From, "🔴 REJECT: invalid ValidFromUtc/ValidToUtc interval",
    isempty(AwsAccessKeyId) or isempty(AwsPrincipalArn) or isempty(AWSAccountId), "🔴 REJECT: incomplete AWS key/ARN/account",
    To < now(), "🟡 EXPIRED: valid only for historical events inside [From .. To]",
    From > now(), "🟡 FUTURE: validity window has not started yet",
    "🟢 VALID: active & accepted by cross-cloud analytic rules")
| project State, AWSAccountId, AwsAccessKeyId, AwsPrincipalArn, IdentityType, EntraTenantId, EntraObjectId, AppClientId, From, To, Rows
| take 5000`,
        { noDataMessage: 'Watchlist AWS_EntraIdentityMap is not created yet or currently contains 0 rows. Deploy or populate templates/AWS_EntraIdentityMap.csv to enable verified AWS-to-Entra identity attribution.' }
      ),
      ...queryWithGuide(
        'device-map-rejections',
        '💻 1.3 EC2-to-Defender Endpoint Mapping Health (`AWS_AssetIdentityMap`)',
        'Every row in `AWS_AssetIdentityMap` binding an EC2 instance and issued STS role access key to a Microsoft Defender for Endpoint `DeviceId`.',
        `${account}
union isfuzzy=true
  (datatable(SearchKey:string)[]),
  (_GetWatchlist('AWS_AssetIdentityMap'))
| where isnotempty(tostring(column_ifexists("SearchKey", "")))
| extend AWSAccountId=tostring(column_ifexists("AWSAccountId", "")),
    AwsPrincipalArn=tostring(column_ifexists("AwsPrincipalArn", "")),
    AwsAccessKeyId=tostring(column_ifexists("AwsAccessKeyId", "")),
    AwsInstanceId=tostring(column_ifexists("AwsInstanceId", "")),
    DeviceId=tostring(column_ifexists("DeviceId", "")),
    XdrTenantId=tostring(column_ifexists("XdrTenantId", "")),
    Verified=tostring(column_ifexists("Verified", "")),
    MappingEvidence=tostring(column_ifexists("MappingEvidence", "")),
    From=todatetime(column_ifexists("ValidFromUtc", "")),
    To=todatetime(column_ifexists("ValidToUtc", ""))
| where UseAllAccounts or AWSAccountId == AccountFilter
| summarize Rows=count(), take_any(*) by AWSAccountId, AwsPrincipalArn, AwsAccessKeyId
| extend State=case(
    Rows != 1, "🟠 REVIEW: duplicate rows for same AWS account/ARN/key",
    tolower(Verified) != "true" or isempty(MappingEvidence), "🔴 REJECT: Verified!=true or MappingEvidence empty",
    isempty(DeviceId) or isempty(AwsInstanceId) or isempty(AwsAccessKeyId) or isnull(toguid(XdrTenantId)), "🔴 REJECT: missing DeviceId, AwsInstanceId, AwsAccessKeyId, or valid XdrTenantId GUID",
    isnull(From) or isnull(To) or To < From, "🔴 REJECT: invalid ValidFromUtc/ValidToUtc interval",
    To < now(), "🟡 EXPIRED: historical binding only",
    From > now(), "🟡 FUTURE: validity window has not started yet",
    "🟢 VALID: active & accepted by endpoint correlation rules (A03, A04, H03, H07)")
| project State, AWSAccountId, AwsInstanceId, AwsPrincipalArn, AwsAccessKeyId, DeviceId, XdrTenantId, From, To, Rows
| take 5000`,
        { noDataMessage: 'Watchlist AWS_AssetIdentityMap is not created yet or currently contains 0 rows. Deploy or populate templates/AWS_AssetIdentityMap.csv to enable EC2-to-MDE endpoint attribution.' }
      ),
      ...armWithGuide(
        'table-plan-inventory',
        '1.4 Workspace Table Plans & Retention Settings (Live ARM Inventory)',
        'Lists Log Analytics tables in the selected workspace with their ingestion `Plan` (`Analytics`, `Basic`, `Auxiliary`) and retention days. Scheduled Sentinel correlation rules require `Analytics` plan tables.',
        '/tables', '2022-10-01', [
          ['Table', '$.name'], ['Plan', '$.properties.plan'], ['RetentionDays', '$.properties.retentionInDays'],
          ['TotalRetentionDays', '$.properties.totalRetentionInDays']
        ]
      )
    ]),
    group('Detections', 'Tab 2 — Installed AWS Analytic Rule Inventory & Pack Alert Coverage', [
      text('detection-help', '### 🛡️ Section Overview: What You See in AWS Detection Inventory\nThis section separates **what AWS detections are deployed** from **what has fired**:\n- **Panel 2.1 (AWS-Only Installed Analytic Rules via ARM):** Queries the Azure Resource Manager API (`GETARRAY`) and automatically filters results (`Merge/1.0` regex classification) to **only AWS-related analytic rules** (rules whose KQL queries AWS tables or whose display name targets AWS/CloudTrail/GuardDuty/Route 53/CloudFront — excluding unrelated SAP, Squid, Defender for IoT, or M365 rules).\n- **Panel 2.2 (26-Rule Pack Alert Activity):** Joins the full catalog of **26 AWS SecOps & Cross-Cloud rules** against `SecurityAlert` to show which pack detections produced alerts during your selected window.'),
      ...awsOnlyAlertRulesArmItems({
        prefix: 'crosscloud-tab2',
        guideItem: text(
          `guide-${++noteNumber}-installed-aws-analytic-rules`,
          '#### 2.1 Installed AWS Sentinel Analytic Rule Definitions (Filtered Strictly to AWS)\n> **What you see:** Only Sentinel Analytic Rules targeting AWS (`AWSCloudTrail`, `AWSGuardDuty`, `AWSVPCFlow`, `AWSRoute53Resolver`, `AWSWAF`, `AWSNetworkFirewallAlert`, `AWSCloudWatch`, `AWSSecurityHubFindings`, `AWSCloudFront`, or AWS UEBA/Anomaly rules), showing `Enabled` (`true`/`false`), `Kind`, `Severity`, `Tactics`, `Frequency`, `Lookback`, and `Query`.',
          true
        ),
        title: '2.1 Installed AWS Sentinel Analytic Rule Definitions (AWS-Only Live ARM Inventory)',
        noDataMessage: 'No AWS-related Sentinel Analytic Rules are currently installed in this workspace (deploy via deployment/azuredeploy.json or Sentinel Content Hub).',
        runGate
      }),
      ...queryWithGuide(
        'pack-alert-coverage',
        '2.2 Pack Catalog Alert Volume — All 26 Custom AWS & Cross-Cloud Rules',
        'All 26 analytic rules from this detection pack (`A01`–`A06` cross-cloud rules and `P0-01`–`P2-01b` AWS SecOps rules) matched by alert display name against deduplicated `SecurityAlert` records in the selected window.',
        `${time}
let Catalog = datatable(PackCode:string, RuleId:string, RuleName:string, DefaultSeverity:string)[${ruleRows}];
let Observed = union isfuzzy=true
  (datatable(TimeGenerated:datetime, SystemAlertId:string, AlertName:string)[]),
  (SecurityAlert | where TimeGenerated between (Start .. End) | project TimeGenerated, SystemAlertId, AlertName)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| summarize ObservedAlerts=count(), LastObserved=max(TimeGenerated) by RuleName=AlertName;
Catalog
| join kind=leftouter Observed on RuleName
| extend ObservedAlerts=coalesce(ObservedAlerts, long(0)),
    StatusNote=iff(isnull(LastObserved), "0 alerts in window (check Panel 2.1 ARM table to confirm rule is installed & enabled)", "Alerts triggered in window — review Tab 3")
| project PackCode, RuleName, DefaultSeverity, ObservedAlerts, LastObserved, StatusNote, RuleId
| order by ObservedAlerts desc, PackCode asc
| take 50`
      )
    ]),
    group('Alerts', 'Tab 3 — AWS-Classified Security Alerts & Correlated Sentinel Incidents', [
      text('alerts-help', '### 🚨 Section Overview: What You See in Alerts & Incidents\nThis section surfaces all AWS-related detections firing in `SecurityAlert` and traces them into `SecurityIncident` queues:\n- **How classification works:** Alerts are classified as AWS-related when their `Entities` contain an `arn:aws...` identifier, their `AlertName` matches the 115+ native/custom AWS rule catalog (plus any `AdditionalAwsAlertNames`), their query references an AWS table, or `ProductName` references AWS/GuardDuty.\n- **Tip:** Switch the **Alert scope** parameter at the top to **All workspace alerts** to spot renamed custom rules that did not match AWS classification.'),
      ...queryWithGuide(
        'aws-alert-counts',
        '3.1 AWS Alert Volume by Severity & Classification Basis',
        'Bar chart grouping deduplicated alerts by `AlertSeverity` and how the workbook identified them as AWS-related (`ClassificationBasis`). Helps distinguish entity-backed AWS alerts from name-only matches.',
        `${alertBase}
AwsAlerts
| summarize Alerts=count(), LastObserved=max(TimeGenerated) by AlertSeverity, ClassificationBasis
| order by Alerts desc
| take 100`,
        { visualization: 'barchart' }
      ),
      ...queryWithGuide(
        'aws-alert-list',
        '3.2 Deduplicated AWS Security Alerts & Extracted Entities',
        'One row per `SystemAlertId` (latest snapshot in window) showing severity, provider/product (`AWS GuardDuty`, `Azure Sentinel`, `Microsoft Defender XDR`), alert timestamps, classification reason, and raw `Entities` JSON.',
        `${alertBase}
AwsAlerts
| project TimeGenerated, AlertSeverity, AlertName, ProductName, ProviderName,
    Status, StartTime, EndTime, ClassificationBasis, SystemAlertId, Evidence=Entities
| order by TimeGenerated desc
| take 5000`
      ),
      ...queryWithGuide(
        'aws-incident-snapshots',
        '3.3 Sentinel Incidents Linked to AWS Alerts',
        'Latest snapshot per `SecurityIncident` containing one or more AWS `SystemAlertId`s from Panel 3.2, including incident number, status (`New`, `Active`, `Closed`), matched AWS alert count, and direct `IncidentUrl`.',
        `${alertBase}
let AwsAlertIds = AwsAlerts | project AlertId=SystemAlertId;
union isfuzzy=true
  (datatable(TimeGenerated:datetime, IncidentName:string, IncidentNumber:int, Title:string, Severity:string, Status:string, CreatedTime:datetime, LastModifiedTime:datetime, IncidentUrl:string, AlertIds:dynamic)[]),
  (SecurityIncident
   | where TimeGenerated between (Start .. End)
   | project TimeGenerated, IncidentName, IncidentNumber, Title, Severity, Status, CreatedTime, LastModifiedTime, IncidentUrl, AlertIds=todynamic(AlertIds))
| summarize arg_max(TimeGenerated, *) by IncidentName
| mv-expand AlertId=AlertIds to typeof(string)
| join kind=inner AwsAlertIds on AlertId
| summarize MatchedAwsAlerts=count_distinct(AlertId), MatchedAlertIds=make_set(AlertId, 100)
    by TimeGenerated, IncidentName, IncidentNumber, Title, Severity, Status, CreatedTime, LastModifiedTime, IncidentUrl
| project IncidentNumber, Severity, Status, Title, MatchedAwsAlerts, CreatedTime, LastModifiedTime, IncidentUrl, MatchedAlertIds
| order by LastModifiedTime desc
| take 5000`
      )
    ]),
    group('AwsScope', 'Tab 4 — AWS Session Identity Bridges & Cross-Account Secret Exposure', [
      text('aws-scope-help', '### 🔑 Section Overview: What You See in AWS Cross-Cloud Scope\nThis section maps **who is acting in AWS** and **whether they cross AWS account boundaries**:\n- **`UserIdentityAccountId` vs. `RecipientAccountId`:** `UserIdentityAccountId` owns the IAM user/role credential; `RecipientAccountId` owns the targeted AWS resource.\n- **Panel 4.1:** Summarizes active AWS `(Account, AccessKeyId, PrincipalArn)` sessions and shows whether each session is backed by a verified `AWS_EntraIdentityMap` bridge or is `UNMAPPED`.\n- **Panel 4.2:** Highlights cross-account `SecretsManager:GetSecretValue` reads where a principal in one AWS account retrieves secrets owned by another AWS account.'),
      ...queryWithGuide(
        'session-identity-bridge',
        '4.1 Active AWS Credential Sessions & Entra Identity Bridge Coverage',
        'Aggregates observed `AWSCloudTrail` sessions by caller account, access key ID, and ARN, then joins `AWS_EntraIdentityMap` to show which AWS sessions map cleanly to an Entra `User` or `ServicePrincipal` vs. which sessions remain `UNMAPPED`.',
        `${time}\n${account}\n${safeTrail}\n${identityMap}
SafeCloudTrail
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| where isnotempty(UserIdentityAccessKeyId) and isnotempty(UserIdentityArn)
| summarize FirstObserved=min(TimeGenerated), LastObserved=max(TimeGenerated), Events=count(),
    ResourceAccounts=make_set(RecipientAccountId, 100), Regions=make_set(AWSRegion, 25)
    by AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn
| join kind=leftouter IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| extend BridgeState=case(
    isempty(EntraObjectId), "🟠 UNMAPPED: no verified AWS_EntraIdentityMap entry",
    FirstObserved < ValidFrom or LastObserved > ValidTo, "🟡 PARTIAL: activity extends outside watchlist [ValidFrom .. ValidTo]",
    "🟢 VERIFIED: AWS session mapped to Entra identity")
| project BridgeState, AWSAccountId, AwsAccessKeyId, AwsPrincipalArn, Events, FirstObserved, LastObserved,
    ResourceAccounts, Regions, IdentityType, EntraTenantId, EntraObjectId, ValidFrom, ValidTo
| order by Events desc
| take 5000`
      ),
      ...queryWithGuide(
        'cross-account-sensitive-scope',
        '🔑 4.2 Cross-Account Secrets Manager Reads (`Caller Account != Resource Account`)',
        'Successful `SecretsManager:GetSecretValue` events where `UserIdentityAccountId` differs from `RecipientAccountId`, enriched with the caller\'s colored Entra mapping status.',
        `${time}\n${account}\n${safeTrail}\n${identityMap}
SafeCloudTrail
| where UseAllAccounts or UserIdentityAccountId == AccountFilter or RecipientAccountId == AccountFilter
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue"
| where isempty(ErrorCode) and isempty(ErrorMessage)
| where isnotempty(UserIdentityAccountId) and isnotempty(RecipientAccountId)
    and UserIdentityAccountId != RecipientAccountId
| project AwsTime=TimeGenerated, AwsEventId, AWSAccountId=UserIdentityAccountId,
    RecipientAccountId, AWSRegion, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn, SourceIpAddress
| join kind=leftouter IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| extend BridgeState=iff(isnotempty(EntraObjectId) and AwsTime between (ValidFrom .. ValidTo),
    "🟢 VERIFIED at AWS event time", "🔴 UNMAPPED / OUTSIDE VALIDITY")
| project AwsTime, BridgeState, CallerAccountId=AWSAccountId, ResourceOwnerAccountId=RecipientAccountId,
    AWSRegion, AwsPrincipalArn, AwsAccessKeyId, SourceIpAddress, EntraTenantId, EntraObjectId, AwsEventId
| order by AwsTime desc
| take 5000`
      )
    ]),
    group('Geolocation', '🌍 Tab 5 — AWS & Cross-Cloud Geolocation World Maps, Threat Source IPs & Key Replay', [
      text('geo-help', '### 🌍 Section Overview: What You See in Geolocation & Source IPs\nMaps the **geographic origin, city/country distribution, and threat score** of every external IPv4 address interacting with your AWS accounts (`geo_info_from_ip_address`):\n- **Panel 5.1 (`🗺️ AWS CloudTrail Activity World Map`):** Interactive world bubble map sized by API event volume and colored `green -> red` by `RiskRate` (`Denied + Mutating %`) with bottom city callouts.\n- **Panel 5.2 (`🎯 High-Risk & Attack Origins Map`):** World map isolating external IPs behind `AccessDenied` bursts, `Root` sessions, `GetSecretValue`, IAM mutations, and `AWSGuardDuty` findings.\n- **Panel 5.3 (`🌐 Top External Threat Source IPs`):** Ranks external source IPs with colored `ThreatLevel` (`🔴 CRITICAL`, `🟠 HIGH`, `🟡 Medium`, `🟢 Low`), `LocationStatus`, `ThreatScore` progress bars, and Microsoft Entra sign-in IP overlap.\n- **Panel 5.4 (`✈️ Multi-Country AWS Access Key Activity`):** Detects AWS `AccessKeyId` credentials used from **≥2 countries** in the investigation window (credential theft / session replay).'),
      ...queryWithGuide(
        'geo-aws-activity-map',
        '🗺️ 5.1 AWS CloudTrail Activity World Map (Bubble Size = Events · Color = Denied/Mutating Risk %)',
        'Interactive world map of external IPv4 addresses calling AWS APIs (`AWSCloudTrail`), grouped by `Country` and `City` with bottom city metric callouts.',
        `${buildGeoActivityMapKql(`${time}\n${account}`, 'UseAllAccounts or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter')}\n| take 1000`,
        {
          visualization: 'map',
          mapSettings: buildWorldMapSettings({ sizeCol: 'TotalEvents', colorCol: 'RiskRate', labelCol: 'City' }),
          noDataMessage: 'No external public IPv4 addresses observed in AWSCloudTrail during the selected window.'
        }
      ),
      ...queryWithGuide(
        'geo-attack-origins-map',
        '🎯 5.2 High-Risk, Denied & GuardDuty Attack Origins World Map',
        'Plots external IPv4 origins generating `AccessDenied` errors, `Root` activity, `SecretsManager:GetSecretValue`, IAM privilege changes, or `AWSGuardDuty` findings, colored `green -> red` by `ThreatScore`.',
        `${buildGeoAttackOriginsMapKql(`${time}\n${account}`, 'UseAllAccounts or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter')}\n| take 1000`,
        {
          visualization: 'map',
          mapSettings: buildWorldMapSettings({ sizeCol: 'SuspiciousEvents', colorCol: 'ThreatScore', labelCol: 'City' }),
          noDataMessage: 'No high-risk, AccessDenied, or GuardDuty external source IPs observed in the selected window.'
        }
      ),
      ...queryWithGuide(
        'geo-top-threat-ips',
        '🌐 5.3 Top External Threat Source IPs — Geolocation, Trust Status & Microsoft Entra Overlap',
        'Ranks external `SourceIp` addresses by `ThreatScore` (combining secret/IAM/Root calls, `AccessDenied` bursts, unmapped status, and cross-cloud Entra sign-in IP overlap), with colored `ThreatLevel` and `LocationStatus` badges.',
        `${buildGeoTopThreatIpsTableKql(`${time}\n${account}`, identityMap, 'UseAllAccounts or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter')}\n| take 5000`,
        { noDataMessage: 'No external public IPv4 addresses observed in AWSCloudTrail during the selected window.' }
      ),
      ...queryWithGuide(
        'geo-multicountry-keys',
        '✈️ 5.4 Multi-Country AWS Access Key Activity (Potential Credential Theft / Session Replay)',
        'Identifies AWS `AccessKeyId` + `UserIdentityArn` principals used from **2 or more countries** inside the selected window, flagging `🔴 CRITICAL` vs. `🟠 HIGH` `CompromiseRisk` alongside Entra identity bridge status.',
        `${buildGeoMultiCountryKeysKql(`${time}\n${account}`, identityMap, 'UseAllAccounts or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter')}\n| take 5000`,
        { noDataMessage: 'Zero AWS access keys were observed authenticating from multiple countries during the selected window.' }
      )
    ]),
    group('Entra', 'Tab 5 — AWS-to-Microsoft Entra ID Identity & Workload Pivots', [
      text('entra-help', '### 🪪 Section Overview: What You See in Entra ID Pivots\nUse this tab when an AWS incident involves a federated human engineer or workload identity and you need **Microsoft Entra ID context** (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AuditLogs`):\n- **Browse vs. Seeded Mode:** Works immediately with `*` / blank parameters to browse all mapped cross-cloud activity in your window, or enter **AWS Account**, **Access Key ID**, or **Service Principal / Application Object GUIDs** above to isolate a single actor.\n- **Note:** Dedicated Entra password-spray, MFA posture, and geolocation analytics stay in your `SigninLogs-ThreatHunting` workbook; these three panels focus strictly on cross-cloud AWS ↔ Entra pivots.'),
      ...queryWithGuide(
        'h01-actor-timeline',
        '5.1 H01 — Unified AWS CloudTrail & Microsoft Entra Actor Timeline',
        'Interleaves chronological `AWSCloudTrail` API calls with `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, and `AuditLogs` for identities linked via `AWS_EntraIdentityMap`. Narrow to one key by setting `AccessKeyId` above.',
        h01Kql,
        { noDataMessage: 'No correlated AWS + Entra events found. Ensure AWS_EntraIdentityMap has verified rows for active AWS keys, or widen TimeRange.' }
      ),
      ...queryWithGuide(
        'h02-workload-lifecycle',
        '5.2 H02 — Entra Service Principal & Application Credential / Owner / Consent / Role Lifecycle',
        'Shows Entra `AuditLogs` modifications to application secrets, certificates, owners, app role assignments, and OAuth consents. Leave GUID parameters blank to review all recent workload changes, or paste `ServicePrincipalObjectId` / `ApplicationObjectId` to audit a single workload.',
        h02Kql,
        { noDataMessage: 'No Entra application/service-principal lifecycle events found in AuditLogs for the selected window and filters.' }
      ),
      ...queryWithGuide(
        'h04-ip-candidates',
        '5.3 H04 — Unmapped Public IP Overlap Between AWS CloudTrail & Entra Sign-Ins (Low-Confidence Pivot)',
        'Finds public non-AWS IPv4 addresses used in **unmapped** `AWSCloudTrail` calls that also appear in Entra interactive, non-interactive, or service-principal sign-ins during the window. Treat as a **triage lead only** — shared corporate NAT/VPN egress can cause benign overlap.',
        h04Kql,
        { noDataMessage: 'No unmapped public IPv4 addresses overlapped between AWSCloudTrail and Entra sign-in logs during this window.' }
      )
    ]),
    group('Xdr', 'Tab 6 — Microsoft Defender XDR Alert & Endpoint Correlation', [
      text('xdr-help', '### 💻 Section Overview: What You See in Defender XDR & Endpoints\nThis section bridges **AWS control/data-plane events** with **Microsoft Defender XDR (`AlertInfo`, `AlertEvidence`, `DeviceNetworkEvents`)**:\n- **Panel 6.1 (`H03`):** Finds Defender XDR alerts whose `AlertEvidence` (`AccountObjectId` or `DeviceId`) matches an active AWS actor (`AWS_EntraIdentityMap`) or EC2/MDE instance (`AWS_AssetIdentityMap`).\n- **Panel 6.2 (`H07`):** Checks whether an endpoint/EC2 host mapped in `AWS_AssetIdentityMap` read an AWS secret (`GetSecretValue`) and then made outbound public network connections within 30 minutes.'),
      ...queryWithGuide(
        'h03-alert-evidence',
        '6.1 H03 — AWS Sessions Correlated with Microsoft Defender XDR Alert Evidence',
        'Shows Defender XDR alerts (`AlertInfo` + `AlertEvidence`) linked to the same human `AccountObjectId` or endpoint `DeviceId` seen active in `AWSCloudTrail`. Compare `EvidenceRole` (`Impacted` vs. `Related`) and `AwsActions`.',
        h03Kql,
        { noDataMessage: 'No Defender XDR AlertEvidence matched mapped AWS users or devices in this window.' }
      ),
      ...queryWithGuide(
        'h07-egress-candidates',
        '6.2 H07 — AWS Secrets Manager Read Followed by Endpoint Public Egress (≤30m)',
        'Lists public non-AWS/non-Microsoft outbound network connections (`DeviceNetworkEvents`) occurring up to 30 minutes after a mapped `DeviceId` retrieved a secret via `SecretsManager:GetSecretValue`. Use `InitiatingProcessFileName` and `RemoteUrl`/`RemoteIP` to spot credential exfiltration.',
        h07Kql,
        { noDataMessage: 'No mapped endpoints performed public non-cloud egress within 30 minutes after SecretsManager:GetSecretValue in this window.' }
      )
    ]),
    group('Threats', 'Tab 7 — Contemporary Cross-Cloud Threat-Chain Hunting (AI Recon, STS Hopping & S3 Exfil)', [
      text('threat-help', '### 🎯 Section Overview: What You See in Threat-Chain Hunts\nThese three behavioral hunts detect multi-stage cloud tradecraft without relying on brittle tool names or static IOCs:\n- **Panel 7.1 (`H05` — Log Keyword Recon → Secret Read → AI Model Call):** Detects actors grepping CloudWatch/S3 logs for `secret`/`token`/`password`/`AKIA` strings and chaining into Secrets Manager/SSM reads or Bedrock/SageMaker model calls (inspired by agentic AI post-exploitation patterns such as ARTEX).\n- **Panel 7.2 (`H06` — STS Temporary Key Lineage):** Traces `AssumeRole*` / `GetSessionToken` parent sessions to the exact temporary `ASIA...` key issued in `ResponseElements.credentials.accessKeyId` and checks whether the child key was replayed from a different IP.\n- **Panel 7.3 (`H08` — XDR Impacted Identity → Bulk S3 Object Reads):** Finds Entra users flagged as `Impacted` in Defender XDR who also read **≥50 distinct S3 objects** in a 15-minute window (requires S3 data events).'),
      ...queryWithGuide(
        'h05-log-secret-ai',
        '7.1 H05 — Log Credential-Keyword Searches with Secret & Bedrock/SageMaker Follow-Up',
        'Ranks AWS principals searching CloudWatch Logs or S3 log buckets for credential keywords and classifies whether the same credential also read Secrets Manager/SSM parameters or invoked Bedrock/SageMaker APIs (`ChainStage`).',
        h05Kql
      ),
      ...queryWithGuide(
        'h06-sts-lineage',
        '7.2 H06 — Issued STS Access Key Lineage & Child-Session IP Drift',
        'Links each STS `AssumeRole*`/`GetSessionToken` call (`ParentAccessKeyId`) to the newly minted temporary `IssuedAccessKeyId` (`ASIA...`) and summarizes downstream API calls (`Hop2Apis`). `IpChangedInChildSession` highlights stolen temporary credentials replayed from another network.',
        h06Kql
      ),
      ...queryWithGuide(
        'h08-xdr-s3',
        '7.3 H08 — Defender XDR Impacted Users Performing Authenticated S3 Bulk Object Reads (≥50 Objects / 15m)',
        'Correlates Defender XDR `AlertEvidence` (`EntityType == "User"`, `EvidenceRole == "Impacted"`) with verified AWS sessions performing ≥50 distinct `s3:GetObject` data-event reads in 15 minutes.',
        h08Kql,
        { noDataMessage: 'No XDR-impacted mapped users exceeded 50 distinct S3 GetObject reads per 15m window (verify S3 data events are enabled in CloudTrail).' }
      )
    ]),
    group('RulePreview', 'Tab 8 — Cross-Cloud Analytic Rule Evidence Preview (`A01`–`A06` Dry-Run)', [
      text('preview-help', '### 🧪 Section Overview: What You See in Rule Evidence Preview\nThese six panels execute **read-only investigation previews** of the six cross-cloud correlation analytic rules (`A01`–`A06`) across your selected **Investigation window (`TimeRange`)**:\n- Unlike live scheduled rules (which enforce a strict 15-minute `ingestion_time()` freshness gate), these workbook previews evaluate historical data across your selected `TimeRange` without `ingestion_time()` or `assert()` gates so you can validate detections, hunt historical compromises, and tune watchlists before enabling rules in production.'),
      ...crossCloudRules.flatMap(rule => {
        const code = rule.file.slice(0, 3);
        return queryWithGuide(
          rule.file.replace('.yaml', ''),
          `8.${Number(code.slice(1))} ${code} Preview — ${rule.name}`,
          previewDescriptions[code],
          previewRuleKql(code)
        );
      })
    ]),
    group('UebaBehaviors', 'Tab 9 — AWS UEBA, Behaviors Layer (Network & Cloud) & ML Anomalies', [
      text('ueba-help', uebaSectionOverviewMarkdown),
      ...queryWithGuide(
        'ueba-layer-readiness',
        '9.1 AWS UEBA, Behaviors Layer & Anomalies Onboarding Status',
        'Checks all 5 AWS behavioral & anomaly telemetry surfaces (`BehaviorAnalytics` for CloudTrail & GuardDuty, `Anomalies`, `SentinelBehaviorInfo`/`BehaviorInfo`, and `SentinelBehaviorEntities`) so you immediately see which UEBA features are active vs. not yet toggled on in Sentinel.',
        `${buildUebaReadinessKql(time)}\n| take 50`
      ),
      ...queryWithGuide(
        'ueba-aws-network-layer',
        '9.2 AWS CloudTrail UEBA Network-Layer Behaviors & Live EC2/VPC Network Control-Plane Fallback',
        'Surfaces the **49 AWS CloudTrail UEBA Network-Layer behaviors** from `SentinelBehaviorInfo`/`BehaviorInfo` (VPC Flow Log deletion, Security Group rapid ingress/egress edits, remote-access port exposure, IGW/TGW/route-table hijacking, VPC Peering + DNS resolution, cross-account ENI attach, VPC Endpoints, Traffic Mirroring) with `FirstSeen`/`HighVolumeAnomaly`/`UncommonValue`/`ThreatIntel` badges — plus a live `AWSCloudTrail` network control-plane summary so network changes are visible even before `Enable Behaviors layer` is turned on.',
        `${buildUebaNetworkLayerKql(`${time}\n${account}`, 'UseAllAccounts or RecipientAccountId == AccountFilter')}\n| take 5000`,
        { noDataMessage: 'No AWS UEBA Network-Layer behaviors or mutating EC2/VPC network control-plane calls observed in the selected window.' }
      ),
      ...queryWithGuide(
        'ueba-cloudtrail-guardduty-priority',
        '9.3 Classic UEBA High-Priority Events — AWS CloudTrail & AWS GuardDuty (`BehaviorAnalytics`)',
        'Displays enriched behavioral records from `BehaviorAnalytics` generated by the **`AWS Cloud Trail`** (`ConsoleLogin`) and **`AWS Guard Duty`** (identity-linked findings) UEBA connectors, ranked by `InvestigationPriority` (`0–10`), `FirstTimeUserConnectedFromCountry`, peer rarity, and user `BlastRadius`.',
        `${buildUebaClassicPriorityKql(time)}\n| take 5000`,
        { noDataMessage: 'No AWS rows in BehaviorAnalytics for this window. Verify AWS Cloud Trail and AWS Guard Duty are checked under Microsoft Sentinel -> UEBA.' }
      ),
      ...queryWithGuide(
        'ueba-aws-anomalies-detected',
        '9.4 AWS Anomalies Detected from Sentinel UEBA & 21-Day ML Engine (`Anomalies` Table)',
        'Lists AWS anomalies written to the `Anomalies` table across all **8 built-in AWS UEBA & ML templates** (*Anomalous Logon*, *Federated/SAML Activity*, *STS AssumeRole*, *IAM Privilege Modification*, *Secret/KMS Access*, *GuardDuty Finding Activity*, *Non-AWS IP API Volume*, and *Write API Volume*), sorted by anomaly `Score`.',
        `${buildUebaAwsAnomaliesKql(time)}\n| take 5000`,
        { noDataMessage: 'No AWS anomalies fired in the Anomalies table during the selected window (check Sentinel -> Analytics -> Anomalies rule status).' }
      ),
      ...queryWithGuide(
        'ueba-all-aws-behaviors-and-insights',
        '9.5 All AWS CloudTrail UEBA Behaviors & Explainable Anomaly Insights (`SentinelBehaviorInfo` + `Entities`)',
        'Explores all `184` AWS CloudTrail UEBA behavior patterns across EC2/VPC, IAM, S3, EKS, and Secrets Manager, enriched with `Insights.Explainability` flags (`FirstSeen`, `HighVolumeAnomaly`, `UncommonValue`, `ThreatIntel`), `ueba.enrichments` (`IPLocation`, `ISP`, `ThreatIntelIndicatorType`), and linked `Amazon Web Services` entities.',
        `${buildUebaAllBehaviorsExplorerKql(time)}\n| take 5000`,
        { noDataMessage: 'No AWS records in SentinelBehaviorInfo / BehaviorInfo yet. Enable the UEBA Behaviors layer (Defender Portal -> Sentinel -> UEBA -> New! Behaviors layer -> AWS Cloud Trail).' }
      )
    ])
  ]
};

fs.mkdirSync(path.join(__dirname, 'queries'), { recursive: true });
for (const oldFile of fs.readdirSync(path.join(__dirname, 'queries')).filter(f => f.endsWith('.kql'))) {
  fs.unlinkSync(path.join(__dirname, 'queries', oldFile));
}
for (const entry of queries) {
  fs.writeFileSync(path.join(__dirname, 'queries', entry.filename), `// REVIEW ONLY workbook query: ${entry.title}\n${entry.kql}\n`);
}
fs.writeFileSync(path.join(__dirname, 'AWS-CrossCloud-Investigation.workbook.json'), JSON.stringify(workbook, null, 2) + '\n');
if (process.argv[2] && fs.existsSync(path.resolve(process.argv[2]))) {
  fs.writeFileSync(savedCatalogPath, JSON.stringify(nativeRules.map(rule => ({ id: rule.id, name: rule.name })), null, 2) + '\n');
}
console.log(`Built ${tabs.length} tabs, ${queries.length} KQL panels and 2 paginated read-only ARM panels.`);

