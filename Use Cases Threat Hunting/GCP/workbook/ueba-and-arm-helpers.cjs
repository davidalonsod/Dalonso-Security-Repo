const defaultGridFormatters = [
  {
    columnMatch: '^(?:Enabled)$',
    formatter: 18,
    formatOptions: {
      thresholdsOptions: 'icons',
      thresholdsGrid: [
        { operator: '==', thresholdValue: 'true', representation: 'success', text: '{0} (Enabled)' },
        { operator: 'Default', thresholdValue: null, representation: 'disabled', text: '{0} (Disabled)' }
      ]
    }
  },
  {
    columnMatch: '^(?:Severity|AlertSeverity|SeverityBand|DefaultSeverity|SccSeverity)$',
    formatter: 18,
    formatOptions: {
      thresholdsOptions: 'icons',
      thresholdsGrid: [
        { operator: '==', thresholdValue: 'Critical', representation: '4', text: '{0}' },
        { operator: '==', thresholdValue: 'CRITICAL', representation: '4', text: '{0}' },
        { operator: '==', thresholdValue: 'High', representation: '3', text: '{0}' },
        { operator: '==', thresholdValue: 'HIGH', representation: '3', text: '{0}' },
        { operator: '==', thresholdValue: 'Medium', representation: '2', text: '{0}' },
        { operator: '==', thresholdValue: 'MEDIUM', representation: '2', text: '{0}' },
        { operator: '==', thresholdValue: 'Low', representation: '1', text: '{0}' },
        { operator: 'Default', thresholdValue: null, representation: 'info', text: '{0}' }
      ]
    }
  },
  {
    columnMatch: '^(?:RiskScore|ThreatScore|Score|InvestigationPriority|DeniedCount|DeniedCalls|Denied|DeniedReqs|GcpConnectorErrors|XdrAlerts|FalsePositives|ExposureScore)$',
    formatter: 4,
    formatOptions: { palette: 'red' }
  },
  {
    columnMatch: '^(?:FreshnessMin|P95LagMin|OpenAgeHours|MeanTimeToAckMin|MeanTimeToCloseMin|DistinctSubdomains|NxDomains|DistinctResources|TotalMB|SecretReads)$',
    formatter: 4,
    formatOptions: { palette: 'orange' }
  },
  {
    columnMatch: '^(?:Events|EventsInWindow|GcpEvents|ObservedAlerts|AlertsFired|UniqueFindings|Hits|Changes|TotalEvents|TotalQueries|TotalRequests|Requests|GcpRows|BillableGB|DistinctCountries|DistinctIps|MsEvents)$',
    formatter: 4,
    formatOptions: { palette: 'blue' }
  }
];

const defaultTileSettings = {
  showBorder: true,
  titleContent: { columnMatch: 'Metric', formatter: 1 },
  leftContent: {
    columnMatch: 'Value',
    formatter: 12,
    formatOptions: { palette: 'auto' },
    numberFormat: { unit: 17, options: { style: 'decimal', maximumFractionDigits: 1 } }
  }
};

const buildWorldMapSettings = ({ sizeCol, colorCol, labelCol = 'City' }) => ({
  locInfo: 'LatLong',
  latitude: 'Latitude',
  longitude: 'Longitude',
  sizeSettings: sizeCol,
  sizeAggregation: 'Sum',
  labelSettings: labelCol,
  legendMetric: colorCol,
  legendAggregation: 'Max',
  itemColorSettings: {
    nodeColorField: colorCol,
    colorAggregation: 'Max',
    type: 'heatmap',
    heatmapPalette: 'greenRed'
  }
});

const hiddenWhenRun = runGate => ([
  runGate,
  { parameterName: '_InternalHiddenHelper', comparison: 'isEqualTo', value: 'VisibleOnlyInDebug' }
]);

const buildSubscriptionAndLawParameters = nextIdFn => ([
  {
    id: nextIdFn(),
    version: 'KqlParameterItem/1.0',
    name: 'Subscriptions',
    label: '☁️ Subscriptions',
    type: 6,
    description: 'Select one, multiple, or All Azure subscriptions to discover all Log Analytics Workspaces (LAW) across your tenant.',
    isRequired: true,
    multiSelect: true,
    quote: "'",
    delimiter: ',',
    query: "Resources\n| where type =~ 'microsoft.operationalinsights/workspaces'\n| summarize WorkspaceCount = count() by subscriptionId\n| order by WorkspaceCount desc, subscriptionId asc\n| project value = strcat('/subscriptions/', subscriptionId), label = subscriptionId, selected = true",
    crossComponentResources: ['value::all'],
    typeSettings: {
      additionalResourceOptions: ['value::1', 'value::all'],
      includeAll: true,
      showDefault: false
    },
    queryType: 1,
    resourceType: 'microsoft.resourcegraph/resources',
    value: ['value::all'],
    defaultValue: 'value::all'
  },
  {
    id: nextIdFn(),
    version: 'KqlParameterItem/1.0',
    name: 'Workspace',
    label: '🗂️ Log Analytics Workspaces (LAW)',
    type: 5,
    description: 'Select one, multiple, or All Log Analytics Workspaces (LAW) across the selected Azure subscriptions. Multi-selecting workspaces runs cross-workspace KQL correlation automatically.',
    isRequired: true,
    multiSelect: true,
    quote: "'",
    delimiter: ',',
    query: "Resources\n| where type =~ 'microsoft.operationalinsights/workspaces'\n| order by subscriptionId asc, resourceGroup asc, name asc\n| project value = id, label = id, selected = row_number() == 1, group = resourceGroup",
    crossComponentResources: ['{Subscriptions}'],
    typeSettings: {
      resourceTypeFilter: { 'microsoft.operationalinsights/workspaces': true },
      additionalResourceOptions: ['value::1', 'value::all'],
      showDefault: false
    },
    queryType: 1,
    resourceType: 'microsoft.resourcegraph/resources',
    defaultValue: 'value::1'
  },
  {
    id: nextIdFn(),
    version: 'KqlParameterItem/1.0',
    name: 'PrimaryWorkspace',
    label: 'Primary Sentinel Workspace (ARM)',
    type: 5,
    description: 'Resolves a single unquoted workspace resource ID from the selected Log Analytics Workspaces so ARM GETARRAY rule/table inventories succeed even when multiple LAWs are selected.',
    isRequired: true,
    multiSelect: false,
    quote: '',
    delimiter: ',',
    query: "Resources\n| where type =~ 'microsoft.operationalinsights/workspaces'\n| extend IsPicked = tolower(\"{Workspace:value}\") contains strcat(\"'\", tolower(id), \"'\")\n| order by IsPicked desc, name asc\n| take 1\n| project value = id, label = id, selected = true",
    crossComponentResources: ['{Subscriptions}'],
    isHiddenWhenLocked: true,
    typeSettings: {
      resourceTypeFilter: { 'microsoft.operationalinsights/workspaces': true },
      additionalResourceOptions: ['value::1'],
      showDefault: false
    },
    queryType: 1,
    resourceType: 'microsoft.resourcegraph/resources',
    defaultValue: 'value::1'
  }
]);

const gcpOnlyAlertRulesArmItems = ({ prefix, guideItem, title, noDataMessage, runGate }) => {
  const seedName = `${prefix}-gcp-filter-seed`;
  const rawName = `${prefix}-arm-all-rules-raw`;
  const taggedName = `${prefix}-arm-rules-tagged`;
  const finalName = `${prefix}-installed-gcp-analytic-rules`;
  const tableMergeId = '22222222-3333-4444-5555-666666666661';
  const joinMergeId = '22222222-3333-4444-5555-666666666662';

  const gcpQueryRegex = '^[\\s\\S]*(?:GCPAuditLogs|GCPIAM|GoogleCloudSCC|GCPVPCFlow|GCPDNS|GCPLoadBalancerLogs_CL|GCPCDN|GKEAudit|GCPCloudRun|GCPCloudSQL|GCPIDS|GCP_EntraIdentityMap|GCP_AssetIdentityMap|GCP_DataAccess_5m_CL|GCP_DNS_5m_CL|GCP_EdgeWAF_5m_CL|GCP_VPCFlow_5m_CL|GCP_VPCFlow_Rollup_5m_CL)[\\s\\S]*$';
  const gcpNameRegex = '^[\\s\\S]*(?:\\b[Gg][Cc][Pp]\\b|[Gg]oogle [Cc]loud|[Ss]ecurity [Cc]ommand [Cc]enter|[Cc]loud [Aa]rmor|[Bb]ig[Qq]uery|[Gg][Kk][Ee]|[Vv]ertex [Aa][Ii])[\\s\\S]*$';

  return [
    guideItem,
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title: 'Internal GCP Filter Seed',
        query: 'datatable(GcpFilter:string)["GCP_MATCH"]\n| take 1',
        queryType: 0,
        resourceType: 'microsoft.operationalinsights/workspaces',
        crossComponentResources: ['{Workspace}'],
        size: 4,
        visualization: 'table',
        noDataMessage: 'Internal filter seed.',
        gridSettings: { filter: true, rowLimit: 5000 }
      },
      conditionalVisibilities: hiddenWhenRun(runGate),
      name: seedName
    },
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title: 'Internal Raw Sentinel Alert Rules (ARM)',
        queryType: 12,
        query: JSON.stringify({
          version: 'ARMEndpoint/1.0',
          method: 'GETARRAY',
          path: '{PrimaryWorkspace}/providers/Microsoft.SecurityInsights/alertRules',
          headers: [],
          urlParams: [{ key: 'api-version', value: '2025-09-01' }],
          batchDisabled: false,
          transformers: [{
            type: 'jsonpath',
            settings: {
              tablePath: '$[*]',
              columns: [
                { columnid: 'InstanceId', path: '$.name' },
                { columnid: 'Name', path: '$.properties.displayName' },
                { columnid: 'Kind', path: '$.kind' },
                { columnid: 'Enabled', path: '$.properties.enabled' },
                { columnid: 'Severity', path: '$.properties.severity' },
                { columnid: 'Tactics', path: '$.properties.tactics' },
                { columnid: 'Frequency', path: '$.properties.queryFrequency' },
                { columnid: 'Lookback', path: '$.properties.queryPeriod' },
                { columnid: 'TemplateId', path: '$.properties.alertRuleTemplateName' },
                { columnid: 'Query', path: '$.properties.query' },
                {
                  columnid: 'GcpQueryFlag',
                  path: '$.properties.query',
                  columnType: 'string',
                  substringRegexMatch: gcpQueryRegex,
                  substringReplace: 'GCP_MATCH'
                },
                {
                  columnid: 'GcpNameFlag',
                  path: '$.properties.displayName',
                  columnType: 'string',
                  substringRegexMatch: gcpNameRegex,
                  substringReplace: 'GCP_MATCH'
                }
              ]
            }
          }]
        }),
        size: 0,
        visualization: 'table',
        noDataMessage: 'No ARM alertRules returned.',
        gridSettings: { filter: true, rowLimit: 5000 }
      },
      conditionalVisibilities: hiddenWhenRun(runGate),
      name: rawName
    },
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title: 'Internal Tagged GCP Alert Rules',
        queryType: 7,
        query: JSON.stringify({
          version: 'Merge/1.0',
          merges: [{ id: tableMergeId, mergeType: 'table', leftTable: rawName }],
          projectRename: [
            { originalName: `[${rawName}].Name`, mergedName: 'Name', fromId: tableMergeId },
            { originalName: `[${rawName}].Kind`, mergedName: 'Kind', fromId: tableMergeId },
            { originalName: `[${rawName}].Enabled`, mergedName: 'Enabled', fromId: tableMergeId },
            { originalName: `[${rawName}].Severity`, mergedName: 'Severity', fromId: tableMergeId },
            { originalName: `[${rawName}].Tactics`, mergedName: 'Tactics', fromId: tableMergeId },
            { originalName: `[${rawName}].Frequency`, mergedName: 'Frequency', fromId: tableMergeId },
            { originalName: `[${rawName}].Lookback`, mergedName: 'Lookback', fromId: tableMergeId },
            { originalName: `[${rawName}].TemplateId`, mergedName: 'TemplateId', fromId: tableMergeId },
            { originalName: `[${rawName}].InstanceId`, mergedName: 'InstanceId', fromId: tableMergeId },
            { originalName: `[${rawName}].Query`, mergedName: 'Query', fromId: tableMergeId },
            { originalName: `[${rawName}].GcpQueryFlag`, mergedName: 'GcpQueryFlag', fromId: tableMergeId },
            { originalName: `[${rawName}].GcpNameFlag`, mergedName: 'GcpNameFlag', fromId: tableMergeId },
            {
              originalName: '[Added column]',
              mergedName: 'GcpMatch',
              fromId: null,
              isNewItem: true,
              newItemData: [
                {
                  criteriaContext: {
                    leftOperand: 'GcpQueryFlag',
                    operator: '==',
                    rightValType: 'static',
                    rightVal: 'GCP_MATCH',
                    resultValType: 'static',
                    resultVal: 'GCP_MATCH'
                  }
                },
                {
                  criteriaContext: {
                    leftOperand: 'GcpNameFlag',
                    operator: '==',
                    rightValType: 'static',
                    rightVal: 'GCP_MATCH',
                    resultValType: 'static',
                    resultVal: 'GCP_MATCH'
                  }
                },
                {
                  criteriaContext: {
                    operator: 'Default',
                    rightValType: 'column',
                    resultValType: 'static',
                    resultVal: 'NON_GCP'
                  }
                }
              ]
            }
          ]
        }),
        size: 0,
        visualization: 'table',
        noDataMessage: 'No tagged rules.',
        gridSettings: { filter: true, rowLimit: 5000 }
      },
      conditionalVisibilities: hiddenWhenRun(runGate),
      name: taggedName
    },
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title,
        queryType: 7,
        query: JSON.stringify({
          version: 'Merge/1.0',
          merges: [{
            id: joinMergeId,
            mergeType: 'innerunique',
            leftTable: seedName,
            rightTable: taggedName,
            leftColumn: 'GcpFilter',
            rightColumn: 'GcpMatch'
          }],
          projectRename: [
            { originalName: `[${taggedName}].Name`, mergedName: 'Name', fromId: joinMergeId },
            { originalName: `[${taggedName}].Kind`, mergedName: 'Kind', fromId: joinMergeId },
            { originalName: `[${taggedName}].Enabled`, mergedName: 'Enabled', fromId: joinMergeId },
            { originalName: `[${taggedName}].Severity`, mergedName: 'Severity', fromId: joinMergeId },
            { originalName: `[${taggedName}].Tactics`, mergedName: 'Tactics', fromId: joinMergeId },
            { originalName: `[${taggedName}].Frequency`, mergedName: 'Frequency', fromId: joinMergeId },
            { originalName: `[${taggedName}].Lookback`, mergedName: 'Lookback', fromId: joinMergeId },
            { originalName: `[${taggedName}].TemplateId`, mergedName: 'TemplateId', fromId: joinMergeId },
            { originalName: `[${taggedName}].InstanceId`, mergedName: 'InstanceId', fromId: joinMergeId },
            { originalName: `[${taggedName}].Query`, mergedName: 'Query', fromId: joinMergeId },
            { originalName: `[${seedName}].GcpFilter`, mergedName: 'Scope', fromId: joinMergeId }
          ]
        }),
        size: 0,
        visualization: 'table',
        noDataMessage: noDataMessage || 'No GCP-related Sentinel Analytic Rules are currently installed in this workspace, or caller lacks Microsoft Sentinel Reader permission.',
        gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
        showExportToExcel: true
      },
      conditionalVisibility: runGate,
      name: finalName
    }
  ];
};

const gcpUebaSectionOverviewMarkdown = [
  '### 🧠 Section Overview: What You See in GCP Audit Logs UEBA, `New! Behaviors layer` (103 Behaviors) & ML Anomalies',
  'Microsoft Sentinel provides **four complementary behavioral & machine-learning layers** for Google Cloud Platform (`GCPAuditLogs`) — matching both **`Sentinel -> UEBA -> GCP Audit Logs`** and **`Sentinel -> UEBA -> New! Behaviors layer -> GCP Audit Logs`**:',
  '',
  '| Sentinel Capability & Portal Toggle | Backing Workspace Tables | GCP Telemetry & High-Value Security Use Cases |',
  '|---|---|---|',
  '| **1. Classic UEBA — `GCP Audit Logs`**<br>*(Defender Portal -> Sentinel -> UEBA -> Microsoft Sentinel data sources -> `GCP Audit Logs` -> Connect)* | `BehaviorAnalytics` | Enriches **`20` Google Cloud APIs** (`iam`, `iamcredentials`, `cloudresourcemanager`, `compute`, `storage`, `container`, `k8s.io`, `cloudsql`, `bigquery`, `bigquerydatatransfer`, `bigquerydatapolicy`, `cloudfunctions`, `appengine`, `dns`, `apigee`, `firestore`, `dataproc`, `osconfig`, `cloudkms`, `secretmanager`) when valid `PrincipalEmail` (`user@domain.com`) and `MethodName` are present, assigning **`InvestigationPriority` (`0–10`)**, first-time country/ISP/UA flags (`ActivityInsights`), and user `BlastRadius` (`UsersInsights`). |',
  '| **2. UEBA `New! Behaviors layer` — `GCP Audit Logs` Network & Perimeter**<br>*(Defender Portal -> Sentinel -> UEBA -> `New! Behaviors layer` -> Enable Behaviors layer + `GCP Audit Logs`)* | `SentinelBehaviorInfo` + `SentinelBehaviorEntities` *(or `BehaviorInfo` + `BehaviorEntities` in Advanced Hunting)* | **Official GCP Network, DNS & GKE Perimeter Behaviors:**<br>• **Evasion & Teardown:** `BehaviorBulkNetworkDeletion` (bulk deletion of Cloud Firewall, VPN & Load Balancer), `BehaviorHighFrequencyDnsDeletion` (Cloud DNS RRset deletions), `BehaviorKubernetesCloudTeardown` (load-balancing/data-transfer deletion).<br>• **Reconfiguration & Discovery:** `BehaviorConfigConnectorBurst` (burst reconfiguration of Compute network-security resources), `BehaviorVpcSubnetworkProvisioning`, `BehaviorNetworkResourceDiscovery`, `BehaviorGkeTrafficEnumeration`, `BehaviorGkeMultiClusterDiscovery`, `BehaviorCrossNamespaceIngressWatch`, `BehaviorIngressLeasePersistence` — plus a live `GCPAuditLogs` Compute/DNS network fallback when the Behaviors toggle is not yet enabled! |',
  '| **3. UEBA `New! Behaviors layer` — Full 103 `GCP Audit Logs` Behaviors & Explainability**<br>*(Admin Activity, Data Access & Access Transparency logs; requires Entra **Security Admin / Global Admin** + **Sentinel Contributor**)* | `SentinelBehaviorInfo` (`Insights` & `AdditionalFields.SupportingEvidence`) | **103 Total Built-in GCP Audit Logs Behaviors** across:<br>• **WIF, Federation & IAM:** `BehaviorWorkloadIdentityEnumeration`, `BehaviorCloudFederationEnumeration`, `BehaviorServiceAccountKeyEnumeration`, `BehaviorGcpKeyDeletionEvasion`, `BehaviorServiceAccountPolicyChange`, `BehaviorRapidIamModification`, `BehaviorMultipleIPAdminActivity`, `BehaviorOrgPolicyClearGCP`.<br>• **Secrets, KMS & Backup Sabotage:** `BehaviorSecretEnumeration`, `BehaviorRapidSecretDestruction`, `BehaviorExternalKmsAccess`, `BehaviorHighVolumeKMSOperations`, `BehaviorCloudDataExportSetup`, `BehaviorCoordinatedCloudVeleroDeletion`, `BehaviorBulkBackupDeletion`.<br>• **GKE, Cloud Run, MLflow & Vertex AI:** `BehaviorAnonymousMlflowRunCreation`, `BehaviorVertexAIDeletion`, `BehaviorCloudRunJobBurst`, `BehaviorPublicAccessK8sToken`, `BehaviorK8sTokenReuse`, `BehaviorWebhookConfigReplace`. |',
  '| **4. Built-in Sentinel ML UEBA `Anomalies` for GCP**<br>*(Sentinel -> Analytics -> Anomalies)* | `Anomalies` | **6 Official Built-in GCP UEBA ML Anomaly Templates:**<br>1. *UEBA Anomalous Login in GCP Audit Logs* (`login.googleapis.com`, `T1078`)<br>2. *UEBA Anomalous Privileged Action in GCP Audit Logs* (`T1098`/`T1078`)<br>3. *UEBA Anomalous Secret or KMS Key Access in GCP Audit Logs* (`secretmanager`/`cloudkms` admin ops — complemented by Rules **`G01`**, **`G09`**, **`P0-04`** for `AccessSecretVersion`)<br>4. *UEBA Anomalous Resource Deployment in GCP Audit Logs* (`T1610`/`T1578`)<br>5. *UEBA Anomalous Activity in GCP Audit Logs* (`T1087`/`T1069`)<br>6. *UEBA Anomalous Infrastructure Usage in GCP Audit Logs* (`T1580`/`T1496`) |'
].join('\n');

const buildGcpUebaReadinessKql = timeSetup => `${timeSetup}
let ExpectedLayers = datatable(Order:int, LayerName:string, BackingTables:string, PortalSetting:string)[
    1, "Classic UEBA — GCP Audit Logs (20 Google APIs)", "BehaviorAnalytics", "Defender Portal -> Sentinel -> UEBA -> GCP Audit Logs -> Connect",
    2, "Sentinel ML UEBA Anomalies — GCP Audit Logs (6 Templates)", "Anomalies", "Sentinel -> Analytics -> Anomaly rules (Production / Flighting)",
    3, "New! UEBA Behaviors Layer — GCP Audit Logs (103 Behaviors)", "SentinelBehaviorInfo / BehaviorInfo", "Defender Portal -> Sentinel -> UEBA -> New! Behaviors layer -> Enable + GCP Audit Logs",
    4, "New! UEBA Behaviors Entities — Google Cloud Platform", "SentinelBehaviorEntities / BehaviorEntities", "Populated automatically when New! Behaviors layer processes GCPAuditLogs"
];
let Observed = union isfuzzy=true
    (datatable(LayerName:string, TimeGenerated:datetime, Signal:string)[]),
    (BehaviorAnalytics | where TimeGenerated between (Start .. End)
     | where EventSource =~ "GCP Audit Logs" or NativeTableName =~ "GCPAuditLogs" or EventVendor =~ "Google"
     | project LayerName="Classic UEBA — GCP Audit Logs (20 Google APIs)", TimeGenerated, Signal=coalesce(ActivityType, ActionType)),
    (Anomalies | where TimeGenerated between (Start .. End)
     | where AnomalyTemplateName has_any ("GCP", "Google Cloud") or Description has_any ("GCP Audit Logs", "Google Cloud")
     | project LayerName="Sentinel ML UEBA Anomalies — GCP Audit Logs (6 Templates)", TimeGenerated, Signal=coalesce(AnomalyTemplateName, RuleName)),
    (SentinelBehaviorInfo | where TimeGenerated between (Start .. End)
     | where DataSources has_any ("GCP", "GCPAuditLogs", "Google") or ServiceSource has_any ("GCP", "Google") or AdditionalFields has "GCPAuditLogs"
     | project LayerName="New! UEBA Behaviors Layer — GCP Audit Logs (103 Behaviors)", TimeGenerated, Signal=ActionType),
    (BehaviorInfo | where TimeGenerated between (Start .. End) and ServiceSource == "Microsoft Sentinel"
     | where DataSources has_any ("GCP", "GCPAuditLogs", "Google") or AdditionalFields has "GCPAuditLogs"
     | project LayerName="New! UEBA Behaviors Layer — GCP Audit Logs (103 Behaviors)", TimeGenerated, Signal=ActionType),
    (SentinelBehaviorEntities | where TimeGenerated between (Start .. End)
     | where CloudPlatform has_any ("Google", "GCP") or DataSources has_any ("GCP", "GCPAuditLogs")
     | project LayerName="New! UEBA Behaviors Entities — Google Cloud Platform", TimeGenerated, Signal=coalesce(CloudResourceType, EntityType))
| summarize GcpRows=count(), DistinctPatterns=dcount(Signal), LastEventUtc=max(TimeGenerated), SamplePatterns=make_set(Signal, 8)
    by LayerName;
ExpectedLayers
| join kind=leftouter Observed on LayerName
| extend LayerStatus = iff(coalesce(GcpRows, 0) > 0, "🟢 ACTIVE: GCP behavioral records observed", "🟡 NO_ROWS_IN_WINDOW: Ingest GCPAuditLogs & connect GCP Audit Logs in UEBA + New! Behaviors layer"),
    FreshnessMin = iff(isnull(LastEventUtc), -1.0, round(datetime_diff('second', now(), LastEventUtc) / 60.0, 1))
| order by Order asc
| project LayerName, LayerStatus, GcpRows=coalesce(GcpRows, long(0)), DistinctPatterns=coalesce(DistinctPatterns, long(0)),
    LastEventUtc, FreshnessMin, BackingTables, PortalSetting, SamplePatterns`;

const buildGcpUebaNetworkLayerKql = (timeSetup, projectFilterExpr = 'true') => `${timeSetup}
let OfficialGcpNetworkBehaviors = dynamic([
    "BehaviorBulkNetworkDeletion",
    "BehaviorConfigConnectorBurst",
    "BehaviorVpcSubnetworkProvisioning",
    "BehaviorHighFrequencyDnsDeletion",
    "BehaviorKubernetesCloudTeardown",
    "BehaviorNetworkResourceDiscovery",
    "BehaviorGkeTrafficEnumeration",
    "BehaviorGkeMultiClusterDiscovery",
    "BehaviorCrossNamespaceIngressWatch",
    "BehaviorIngressLeasePersistence",
    "BehaviorSharedIPEnumeration"
]);
let UebaNetBehaviors = union isfuzzy=true
    (datatable(TimeGenerated:datetime, ActionType:string, Title:string, Categories:string, AttackTechniques:string, DataSources:string, Description:string, Insights:string, AdditionalFields:string, AccountUpn:string)[]),
    (SentinelBehaviorInfo | where TimeGenerated between (Start .. End)
     | project TimeGenerated, ActionType, Title, Categories, AttackTechniques, DataSources, Description, Insights, AdditionalFields, AccountUpn),
    (BehaviorInfo | where TimeGenerated between (Start .. End) and ServiceSource == "Microsoft Sentinel"
     | project TimeGenerated, ActionType, Title=tostring(column_ifexists("Title", ActionType)), Categories, AttackTechniques, DataSources, Description, Insights=tostring(column_ifexists("Insights", "")), AdditionalFields, AccountUpn)
| where DataSources has_any ("GCP", "GCPAuditLogs", "Google") or AdditionalFields has "GCPAuditLogs" or ActionType in (OfficialGcpNetworkBehaviors)
| where ActionType in (OfficialGcpNetworkBehaviors)
    or ActionType has_any ("Network", "Firewall", "Route", "Vpc", "Peering", "Dns", "Nat", "Armor", "Ingress")
    or Title has_any ("VPC", "Firewall", "Route", "Peering", "DNS", "Subnetwork", "Load Balancer", "VPN", "Ingress")
| extend AnomalyFlags = strcat_delim(",",
    iff(Insights has "FirstSeen", "FirstSeen", ""),
    iff(Insights has "HighVolumeAnomaly", "HighVolumeAnomaly", ""),
    iff(Insights has "UncommonValue", "UncommonValue", ""),
    iff(Insights has "ThreatIntel", "ThreatIntelMatch", ""))
| project TimeGenerated, SourceLayer="🧠 UEBA New! Behaviors Layer (SentinelBehaviorInfo)",
    NetworkBehavior=coalesce(iff(isnotempty(Title), Title, ""), ActionType),
    MethodOrAction=ActionType, Actor=coalesce(AccountUpn, "See BehaviorEntities"),
    GCPProjectOrScope="GCPAuditLogs", CallerIp="Enriched",
    MitreMapping=strcat(Categories, " | ", AttackTechniques),
    AnomalyInsights=iff(isnotempty(AnomalyFlags), strcat("🔴 ", AnomalyFlags), "🟢 Neutral Behavior Summary"),
    Summary=Description;
let RawGcpNetFallback = union isfuzzy=true
    (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, GCPResourceName:string, Status:dynamic)[]),
    (GCPAuditLogs | where TimeGenerated between (Start .. End)
     | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), GCPResourceName, Status=todynamic(Status))
| where (${projectFilterExpr})
| where (ServiceName == "compute.googleapis.com" and MethodName has_any ("firewalls.", "networks.", "subnetworks.", "routes.", "routers.", "securityPolicies.", "packetMirrorings.", "vpnTunnels.", "interconnectAttachments."))
    or (ServiceName == "dns.googleapis.com" and MethodName has_any ("managedZones.", "policies.", "changes."))
| extend ActorEmail = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    CallerIp = tostring(RequestMetadata.callerIp),
    IsErr = tostring(Status.code) !in ("", "0", "OK", "200")
| summarize LastTime=max(TimeGenerated), Calls=count(), Denied=countif(IsErr), Resources=make_set(GCPResourceName, 6)
    by ProjectId, ServiceName, MethodName, ActorEmail, CallerIp
| extend NetUseCase = case(
    MethodName has "packetMirrorings" or MethodName has "subnetworks.patch", "🔴 Visibility / Flow Log / Mirroring Change",
    MethodName has "firewalls" or MethodName has "securityPolicies", "🟠 VPC Firewall / Cloud Armor Policy Mutation",
    MethodName has "Peering" or MethodName has "vpnTunnels" or MethodName has "interconnect", "🟠 Hybrid / Cross-VPC Peering & Tunnel Change",
    MethodName has "routes" or MethodName has "routers", "🟡 VPC Routing & Cloud NAT Egress Change",
    "🟡 Cloud DNS Zone / Policy Modification")
| project TimeGenerated=LastTime, SourceLayer="📡 GCPAuditLogs Network Control-Plane (Live Fallback)",
    NetworkBehavior=NetUseCase, MethodOrAction=strcat(ServiceName, ":", MethodName), Actor=ActorEmail,
    GCPProjectOrScope=ProjectId, CallerIp,
    MitreMapping="Cloud Network Control Plane | T1578 / T1562.008",
    AnomalyInsights=iff(Denied > 0, strcat("🟠 Calls=", Calls, " Denied=", Denied), strcat("🔵 Calls=", Calls, " Denied=0")),
    Summary=strcat("Targets=", tostring(Resources));
union UebaNetBehaviors, RawGcpNetFallback
| order by SourceLayer desc, TimeGenerated desc`;

const buildGcpUebaClassicPriorityKql = timeSetup => `${timeSetup}
union isfuzzy=true
    (datatable(TimeGenerated:datetime, NativeTableName:string, EventSource:string, EventVendor:string, ActivityType:string, ActionType:string, InvestigationPriority:int, UserPrincipalName:string, ActorPrincipalName:string, UserName:string, ActorName:string, SourceIPAddress:string, SourceIPLocation:string, ActivityInsights:dynamic, UsersInsights:dynamic, SourceRecordId:string)[]),
    (BehaviorAnalytics | where TimeGenerated between (Start .. End)
     | project TimeGenerated, NativeTableName, EventSource, EventVendor, ActivityType, ActionType, InvestigationPriority=toint(InvestigationPriority), UserPrincipalName, ActorPrincipalName, UserName, ActorName, SourceIPAddress, SourceIPLocation, ActivityInsights=todynamic(ActivityInsights), UsersInsights=todynamic(UsersInsights), SourceRecordId)
| where EventSource =~ "GCP Audit Logs" or NativeTableName =~ "GCPAuditLogs" or EventVendor =~ "Google"
| extend Actor = coalesce(
        iff(isnotempty(UserPrincipalName), UserPrincipalName, ""),
        iff(isnotempty(ActorPrincipalName), ActorPrincipalName, ""),
        iff(isnotempty(UserName), UserName, ""),
        ActorName),
    BlastRadius = tostring(UsersInsights.BlastRadius),
    IsNewCountry = tostring(ActivityInsights.FirstTimeUserConnectedFromCountry),
    UncommonForPeers = tostring(ActivityInsights.ActionUncommonlyPerformedAmongPeers),
    PriorityLevel = case(
        InvestigationPriority >= 7, "🔴 CRITICAL - Immediate Review",
        InvestigationPriority >= 4, "🟠 HIGH - Elevated Deviation",
        InvestigationPriority >= 1, "🟡 Medium - Baseline Deviation",
        "🟢 Low - Routine")
| project TimeGenerated, PriorityLevel, InvestigationPriority, Actor, ActivityType, ActionType,
    SourceIPAddress, SourceIPLocation, IsNewCountry, UncommonForPeers, BlastRadius,
    ActivityInsights, UsersInsights, SourceRecordId
| order by InvestigationPriority desc, TimeGenerated desc`;

const buildGcpUebaAnomaliesKql = timeSetup => `${timeSetup}
union isfuzzy=true
    (datatable(TimeGenerated:datetime, RuleStatus:string, Score:real, AnomalyTemplateName:string, RuleName:string, UserPrincipalName:string, UserName:string, SourceIpAddress:string, SourceLocation:dynamic, Tactics:string, Techniques:string, Description:string, AnomalyReasons:dynamic, Entities:dynamic)[]),
    (Anomalies | where TimeGenerated between (Start .. End)
     | project TimeGenerated, RuleStatus, Score=todouble(Score), AnomalyTemplateName, RuleName, UserPrincipalName, UserName, SourceIpAddress, SourceLocation=todynamic(SourceLocation), Tactics, Techniques, Description, AnomalyReasons=todynamic(AnomalyReasons), Entities=todynamic(Entities))
| where AnomalyTemplateName has_any ("GCP", "Google Cloud")
    or RuleName has_any ("GCP", "Google Cloud")
    or Description has_any ("GCP Audit Logs", "Google Cloud Platform", "Google Cloud Secret Manager")
| extend GcpAnomalyDomain = case(
    AnomalyTemplateName has "Secret" or AnomalyTemplateName has "KMS", "🔴 GCP Secret Manager / KMS UEBA Anomaly",
    AnomalyTemplateName has "Privileged Action", "🔴 GCP Privileged IAM Action UEBA Anomaly",
    AnomalyTemplateName has "Login", "🟠 GCP Login Geo/ISP/UA UEBA Anomaly",
    AnomalyTemplateName has "Resource Deployment", "🟠 GCP Resource Deployment Spike Anomaly",
    AnomalyTemplateName has "Infrastructure Usage", "🟡 GCP Infrastructure Usage UEBA Anomaly",
    "🟡 GCP Failed IAM Probing / Activity Anomaly"),
    Actor = coalesce(iff(isnotempty(UserPrincipalName), UserPrincipalName, ""), UserName)
| project TimeGenerated, GcpAnomalyDomain, RuleStatus, Score=round(Score, 2),
    AnomalyName=coalesce(iff(isnotempty(AnomalyTemplateName), AnomalyTemplateName, ""), RuleName),
    Actor, SourceIpAddress, SourceLocation, Tactics, Techniques, Description, AnomalyReasons, Entities
| order by Score desc, TimeGenerated desc`;

const buildGcpGeoActivityMapKql = (headerSetup, projectFilterExpr = 'true') => `${headerSetup}
union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End)
   | project TimeGenerated, ProjectId, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), Status=todynamic(Status))
| where (${projectFilterExpr})
| extend CallerIp = tostring(RequestMetadata.callerIp),
    ActorEmail = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    IsErr = tostring(Status.code) !in ("", "0", "OK", "200")
| where isnotempty(CallerIp) and isnotnull(parse_ipv4(CallerIp)) and not(ipv4_is_private(CallerIp))
| extend Geo = geo_info_from_ip_address(CallerIp)
| extend Country = tostring(Geo.country),
    City = coalesce(iff(isnotempty(tostring(Geo.city)), tostring(Geo.city), ""), tostring(Geo.country)),
    Latitude = todouble(Geo.latitude),
    Longitude = todouble(Geo.longitude)
| where isnotnull(Latitude) and isnotnull(Longitude) and isnotempty(City)
| summarize TotalEvents = count(),
    DeniedCalls = countif(IsErr),
    UniqueIps = dcount(CallerIp),
    UniquePrincipals = dcount(ActorEmail)
    by Country, City, Latitude, Longitude
| extend RiskRate = round(todouble(DeniedCalls) / todouble(max_of(TotalEvents, 1)) * 100.0, 2)
| order by TotalEvents desc`;

const buildGcpGeoAttackOriginsMapKql = (headerSetup, projectFilterExpr = 'true') => `${headerSetup}
let SuspiciousAuditIps = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, RequestMetadata:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End)
   | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, RequestMetadata=todynamic(RequestMetadata), Status=todynamic(Status))
| where (${projectFilterExpr})
| extend SourceIp = tostring(RequestMetadata.callerIp),
    IsErr = tostring(Status.code) !in ("", "0", "OK", "200")
| where isnotempty(SourceIp) and isnotnull(parse_ipv4(SourceIp)) and not(ipv4_is_private(SourceIp))
| where IsErr
    or (ServiceName == "secretmanager.googleapis.com" and MethodName has "AccessSecretVersion")
    or (ServiceName in ("iam.googleapis.com", "cloudresourcemanager.googleapis.com") and MethodName has_any ("SetIamPolicy", "CreateServiceAccountKey"))
    or (ServiceName == "iamcredentials.googleapis.com" and MethodName has "GenerateAccessToken")
| project SourceIp, TargetKey = coalesce(PrincipalEmail, ProjectId), Weight = iff(MethodName has_any ("AccessSecretVersion", "SetIamPolicy"), 5, 1);
let SccRemoteIps = union isfuzzy=true
  (datatable(TimeGenerated:datetime, Findings:dynamic)[]),
  (GoogleCloudSCC | where TimeGenerated between (Start .. End) | project TimeGenerated, Findings=todynamic(Findings))
| extend FindingName = tostring(Findings.name),
    SourceIp = coalesce(tostring(Findings.access.callerIp), tostring(Findings.connections[0].sourceIp), ""),
    TargetKey = tostring(Findings.resourceName)
| where isnotempty(FindingName) and isnotempty(SourceIp) and isnotnull(parse_ipv4(SourceIp)) and not(ipv4_is_private(SourceIp))
| summarize arg_max(TimeGenerated, *) by FindingName
| project SourceIp, TargetKey, Weight = 10;
let IdsIps = union isfuzzy=true
  (datatable(SourceIPAddress:string, ResourceLabelsProjectId:string, AlertSeverity:string)[]),
  (GCPIDS | where TimeGenerated between (Start .. End) | project SourceIPAddress, ResourceLabelsProjectId, AlertSeverity)
| where isnotempty(SourceIPAddress) and isnotnull(parse_ipv4(SourceIPAddress)) and not(ipv4_is_private(SourceIPAddress))
| project SourceIp = SourceIPAddress, TargetKey = ResourceLabelsProjectId, Weight = iff(toupper(AlertSeverity) in ("CRITICAL", "HIGH"), 10, 3);
union SuspiciousAuditIps, SccRemoteIps, IdsIps
| extend Geo = geo_info_from_ip_address(SourceIp)
| extend Country = tostring(Geo.country),
    City = coalesce(iff(isnotempty(tostring(Geo.city)), tostring(Geo.city), ""), tostring(Geo.country)),
    Latitude = todouble(Geo.latitude),
    Longitude = todouble(Geo.longitude)
| where isnotnull(Latitude) and isnotnull(Longitude) and isnotempty(City)
| summarize SuspiciousEvents = count(), AttackingIps = dcount(SourceIp), Targets = dcount(TargetKey), WeightedSum = sum(Weight)
    by Country, City, Latitude, Longitude
| extend ThreatScore = WeightedSum * max_of(Targets, 1)
| order by ThreatScore desc`;

const buildGcpGeoTopThreatIpsTableKql = (headerSetup, identityMapSetup, projectFilterExpr = 'true') => `${headerSetup}
${identityMapSetup}
let GcpByIp = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, ServiceName:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End)
   | project TimeGenerated, ProjectId, ServiceName, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), Status=todynamic(Status))
| where (${projectFilterExpr})
| extend SourceIp = tostring(RequestMetadata.callerIp),
    GcpPrincipalEmail = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    IsErr = tostring(Status.code) !in ("", "0", "OK", "200")
| where isnotempty(SourceIp) and isnotnull(parse_ipv4(SourceIp)) and not(ipv4_is_private(SourceIp))
| join kind=leftouter IdentityMap on GcpPrincipalEmail
| summarize GcpEvents = count(),
    DeniedCalls = countif(IsErr),
    SecretOrIamCalls = countif(MethodName has_any ("AccessSecretVersion", "SetIamPolicy", "GenerateAccessToken", "CreateServiceAccountKey")),
    MappedEvents = countif(isnotempty(EntraObjectId)),
    TargetProjects = dcount(ProjectId),
    SamplePrincipals = make_set(GcpPrincipalEmail, 5),
    SampleMethods = make_set(MethodName, 8)
    by SourceIp;
let MsByIp = union isfuzzy=true
  (datatable(IPAddress:string, Principal:string)[]),
  (SigninLogs | where TimeGenerated between (Start .. End) | project IPAddress, Principal=UserPrincipalName),
  (AzureActivity | where TimeGenerated between (Start .. End) | project IPAddress=CallerIpAddress, Principal=Caller)
| where isnotempty(IPAddress) and isnotnull(parse_ipv4(IPAddress)) and not(ipv4_is_private(IPAddress))
| summarize MsEvents = count(), MsPrincipals = make_set(Principal, 5) by SourceIp = IPAddress;
GcpByIp
| join kind=leftouter MsByIp on SourceIp
| extend Geo = geo_info_from_ip_address(SourceIp)
| extend Country = coalesce(iff(isnotempty(tostring(Geo.country)), tostring(Geo.country), ""), "Unknown"),
    City = coalesce(iff(isnotempty(tostring(Geo.city)), tostring(Geo.city), ""), "Unknown"),
    MsEvents = coalesce(MsEvents, long(0)),
    ThreatScore = (SecretOrIamCalls * 15) + (DeniedCalls * 3) + iff(MappedEvents == 0, 20, 0) + iff(coalesce(MsEvents, long(0)) > 0 and MappedEvents == 0, 25, 0)
| extend LocationStatus = case(
    MappedEvents == 0 and DeniedCalls >= 5, "🔴 Untrusted / Unmapped Recon IP",
    MappedEvents == 0, "🟠 Unmapped External Location",
    "🟢 Verified Identity Bridge"),
    ThreatLevel = case(
    ThreatScore >= 60 or (SecretOrIamCalls > 0 and MappedEvents == 0), "🔴 CRITICAL - Compromise / Secret Risk",
    ThreatScore >= 30 or DeniedCalls >= 10, "🟠 HIGH - Active Recon / Mutation",
    MappedEvents == 0, "🟡 Medium - Unmapped External IP",
    "🟢 Low - Verified Routine IP")
| project ThreatLevel, LocationStatus, SourceIp, Country, City, ThreatScore, GcpEvents, DeniedCalls, SecretOrIamCalls, MsEvents, TargetProjects, SamplePrincipals, MsPrincipals, SampleMethods
| order by ThreatScore desc, GcpEvents desc`;

const buildGcpGeoMultiCountryPrincipalsKql = (headerSetup, identityMapSetup, projectFilterExpr = 'true') => `${headerSetup}
${identityMapSetup}
union isfuzzy=true
  (datatable(TimeGenerated:datetime, ProjectId:string, MethodName:string, PrincipalEmail:string, AuthenticationInfo:dynamic, RequestMetadata:dynamic, Status:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End)
   | project TimeGenerated, ProjectId, MethodName, PrincipalEmail, AuthenticationInfo=todynamic(AuthenticationInfo), RequestMetadata=todynamic(RequestMetadata), Status=todynamic(Status))
| where (${projectFilterExpr})
| extend SourceIp = tostring(RequestMetadata.callerIp),
    GcpPrincipalEmail = tolower(coalesce(PrincipalEmail, tostring(AuthenticationInfo.principalEmail), "")),
    IsErr = tostring(Status.code) !in ("", "0", "OK", "200")
| where isnotempty(GcpPrincipalEmail) and isnotempty(SourceIp) and isnotnull(parse_ipv4(SourceIp)) and not(ipv4_is_private(SourceIp))
| extend Geo = geo_info_from_ip_address(SourceIp)
| extend Country = tostring(Geo.country), City = tostring(Geo.city)
| where isnotempty(Country)
| summarize DistinctCountries = dcount(Country), Countries = make_set(Country, 10), Cities = make_set(City, 10),
    DistinctIps = dcount(SourceIp), SourceIps = make_set(SourceIp, 10),
    Events = count(), DeniedCalls = countif(IsErr), SampleMethods = make_set(MethodName, 10),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by GCPProjectId = ProjectId, GcpPrincipalEmail
| where DistinctCountries >= 2
| join kind=leftouter IdentityMap on GcpPrincipalEmail
| extend CompromiseRisk = case(
    DistinctCountries >= 3 or isempty(EntraObjectId), "🔴 CRITICAL - Multi-Country Unmapped / Token Replay Likely",
    "🟠 HIGH - Multi-Country Principal Activity"),
    BridgeState = iff(isnotempty(EntraObjectId), strcat("🟢 Verified (", EntraObjectId, ")"), "🔴 UNMAPPED PRINCIPAL")
| project CompromiseRisk, BridgeState, GCPProjectId, GcpPrincipalEmail, DistinctCountries, Countries, Cities, DistinctIps, Events, DeniedCalls, SourceIps, SampleMethods, FirstSeen, LastSeen
| order by DistinctCountries desc, Events desc`;

const buildGcpUebaAllBehaviorsExplorerKql = timeSetup => `${timeSetup}
let GcpBehaviors = union isfuzzy=true
    (datatable(TimeGenerated:datetime, BehaviorId:string, Title:string, ActionType:string, Categories:string, AttackTechniques:string, DataSources:string, Description:string, Insights:string, AdditionalFields:string, AccountUpn:string)[]),
    (SentinelBehaviorInfo | where TimeGenerated between (Start .. End)
     | project TimeGenerated, BehaviorId, Title, ActionType, Categories, AttackTechniques, DataSources, Description, Insights, AdditionalFields, AccountUpn),
    (BehaviorInfo | where TimeGenerated between (Start .. End) and ServiceSource == "Microsoft Sentinel"
     | project TimeGenerated, BehaviorId, Title=tostring(column_ifexists("Title", ActionType)), ActionType, Categories, AttackTechniques, DataSources, Description, Insights=tostring(column_ifexists("Insights", "")), AdditionalFields, AccountUpn)
| where DataSources has_any ("GCP", "GCPAuditLogs", "Google") or AdditionalFields has "GCPAuditLogs";
let GcpEntities = union isfuzzy=true
    (datatable(BehaviorId:string, EntityType:string, EntityRole:string, CloudPlatform:string, CloudResource:string, CloudSubscriptionId:string, AccountName:string, RemoteIP:string)[]),
    (SentinelBehaviorEntities | where TimeGenerated between (Start .. End)
     | project BehaviorId, EntityType, EntityRole, CloudPlatform, CloudResource, CloudSubscriptionId, AccountName, RemoteIP),
    (BehaviorEntities | where TimeGenerated between (Start .. End) and ServiceSource == "Microsoft Sentinel"
     | project BehaviorId, EntityType, EntityRole, CloudPlatform="Google Cloud Platform", CloudResource="", CloudSubscriptionId="", AccountName, RemoteIP)
| summarize InvolvedEntities=make_set_if(strcat(EntityType, ":", coalesce(iff(isnotempty(CloudResource), CloudResource, ""), iff(isnotempty(AccountName), AccountName, ""), RemoteIP)), isnotempty(EntityType), 10),
    GcpProjects=make_set_if(CloudSubscriptionId, isnotempty(CloudSubscriptionId), 5),
    RemoteIps=make_set_if(RemoteIP, isnotempty(RemoteIP), 5)
    by BehaviorId;
GcpBehaviors
| join kind=leftouter GcpEntities on BehaviorId
| extend AF = parse_json(AdditionalFields)
| extend Enrich = AF["ueba.enrichments"],
    SupportingEvidence = tostring(AF.SupportingEvidence),
    GcpServiceDomain = case(
        ActionType has_any ("Network", "Vpc", "Dns", "Ingress", "Traffic", "CloudTeardown", "ConfigConnectorBurst"), "GCP Network, DNS & Perimeter Layer",
        ActionType has_any ("WorkloadIdentity", "Federation", "IdentityTenant", "ServiceAccount", "Iam", "OrgPolicy", "AdminScope", "UserSuspension", "UserUnsuspend"), "GCP WIF, IAM & Identity Layer",
        ActionType has_any ("Secret", "Kms", "KMS"), "GCP Secret Manager & KMS Layer",
        ActionType has_any ("Backup", "Velero", "BigQuery", "GCS", "Gcsfuse", "Storage", "DataExport", "PubSub"), "GCP Storage, BigQuery & Backup Layer",
        ActionType has_any ("GKE", "Gke", "K8s", "Kubernetes", "Kubectl", "Kube", "Pod", "Webhook", "Kyverno", "GitOps"), "GKE & Kubernetes Layer",
        "GCP Compute, Cloud Run, Vertex AI & MLflow Layer"),
    ExplainabilityBadges = strcat_delim(",",
        iff(Insights has "FirstSeen", "FirstSeen", ""),
        iff(Insights has "HighVolumeAnomaly", "HighVolumeAnomaly", ""),
        iff(Insights has "UncommonValue", "UncommonValue", ""),
        iff(Insights has "ThreatIntel", "ThreatIntel", ""))
| project TimeGenerated, GcpServiceDomain, Title, ActionType, ExplainabilityBadges,
    Categories, AttackTechniques, AccountUpn, GcpProjects, RemoteIps,
    IPLocation=tostring(Enrich.IPLocation), ISP=tostring(Enrich.ISP),
    InvolvedEntities, SupportingEvidence, Description, BehaviorId
| order by isnotempty(ExplainabilityBadges) desc, TimeGenerated desc`;

const dfcPostureSectionOverviewMarkdown = [
  '### 🛡️ Section Overview: What You See in Microsoft Defender for Cloud (CSPM) Posture, Vulns, Secrets & Attack Paths',
  'Combines **Live Azure Resource Graph (`securityresources` & `resources`)** across all selected **`☁️ Subscriptions`** with **Sentinel-Correlated GCP CSPM & Exploitable Attack Paths (`GoogleCloudSCC` + `GCPAuditLogs` + `GCPCloudRun`)** so you have complete visibility both in production tenants (with onboarded GCP Security Connectors) and in demo environments (without a live GCP connector — controlled via **`DFC Posture Source`** above):',
  '',
  '| Visual | Backing Source | What You See & Actionable Posture Context |',
  '|---|---|---|',
  '| **1. Cloud Secure Score & CSPM KPIs (`DFC.1`)** | `microsoft.security/securescores`, `assessments`, `subassessments`, `attackpaths` | Live Cloud Secure Score percentage, Critical/High misconfigurations, GCP unhealthy recommendations, exploitable attack paths, CVE vulnerability findings, and exposed secrets. |',
  '| **2. Multicloud Security Connectors & Plans (`DFC.2`)** | `microsoft.security/securityconnectors` + `microsoft.security/pricings` | Audits onboarded **GCP Projects/Organizations**, **AWS Accounts**, **GitHub/DevOps**, and **Azure Defender CSPM / Workload Plans** across all selected subscriptions. |',
  '| **3. Misconfigurations, Risk Factors & Owners (`DFC.3` & `DFC.G1`)** | `microsoft.security/assessments` + `GoogleCloudSCC` | Contextual risk-prioritized recommendations (`Critical`/`High`/`Medium`/`Low`), **Exposed Asset** (BigQuery SAs, Cloud Run services, GKE clusters, Pub/Sub/Artifact Registry CMEK, IAP firewalls), **Asset Risk Factors**, **Asset Attack Paths**, and **Governance Owner**. |',
  '| **4. Cloud & Workload Vulnerabilities (`DFC.4` & `DFC.G2`)** | `microsoft.security/assessments/subassessments` + `GCPCloudRun` | Unhealthy VM, Cloud Run (`CVE-2026-0768`), GKE (`CVE-2025-1974`, `CVE-2024-21626`), and container image CVEs with **CVSS v3**, **Exploit Available**, **Patchable** status, and runtime exploit correlation. |',
  '| **5. Exposed Secrets, SA Keys & SSH Keys (`DFC.5` & `DFC.G3`)** | `assessments` + `subassessments` + `GCPAuditLogs` | Surfaces plaintext secrets, **GCP Service Account JSON private keys**, **Entra SP client secrets in GCP Secret Manager**, **exposed VM SSH private keys**, and insecure storage tokens. |',
  '| **6. Exploitable Attack Paths (`DFC.6` & `DFC.G4`)** | `microsoft.security/attackpaths` + `GCPAuditLogs` + `GoogleCloudSCC` | Externally reachable multi-step attack graphs (`Internet / AWS WIF -> Cloud Run / STS / GKE -> SA Impersonation -> Secret Manager / Vertex AI / KMS / Entra ID`) with **Attack Story**, **Risk Factors**, **MITRE**, **Live Sentinel Runtime Correlation**, and **Break-the-Path remediation**. |',
  '',
  '> 💡 **Tip for Demo Environments without a Live GCP Connector:** Azure Resource Graph (`DFC.1`–`DFC.6`) only contains GCP rows when a Google Cloud project/org is connected in *Defender for Cloud -> Environment settings*. Panels **`DFC.G1`–`DFC.G4`** below automatically render **GCP CSPM Misconfigurations, GKE/Cloud Run CVEs, Exposed Secrets, and 6 Exploitable GCP & Multicloud Attack Paths** live-correlated against your Sentinel `GoogleCloudSCC` and `GCPAuditLogs` tables. Set **`DFC Posture Source = GCP CSPM & Attack Paths Demo Only`** in the top bar to hide empty Live ARG panels during a pure GCP demo.'
].join('\n');

const buildDfcPostureArgPanels = ({ prefix, mdFn, runGate }) => {
  const liveArgVis = [
    runGate,
    { parameterName: 'DfcPostureMode', comparison: 'isNotEqualTo', value: 'GcpDemoOnly' }
  ];
  const gcpDemoVis = [
    runGate,
    { parameterName: 'DfcPostureMode', comparison: 'isNotEqualTo', value: 'LiveARGOnly' }
  ];

  const argItem = ({ idx, name, title, whatYouSee, viz = 'table', size = 0, tileSettings = null, query }) => ([
    mdFn(`guide-${prefix}-${idx}-${name}`, `#### ${title}\n> **What you see:** ${whatYouSee}`, { conditionalVisibilities: liveArgVis }),
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title,
        query,
        queryType: 1,
        resourceType: 'microsoft.resourcegraph/resources',
        crossComponentResources: ['{Subscriptions}'],
        visualization: viz,
        size,
        noDataMessage: 'No live Azure Resource Graph posture records matched the selected Subscriptions / DFC Cloud Environment filter (if no live GCP connector is onboarded in Defender for Cloud, scroll down to DFC.G1–DFC.G4 or set DFC Posture Source = GCP CSPM & Attack Paths Demo Only).',
        gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
        ...(tileSettings ? { tileSettings } : {}),
        showExportToExcel: true
      },
      conditionalVisibilities: liveArgVis,
      name: `${prefix}-${name}`
    }
  ]);

  const gcpCspmLawItem = ({ idx, name, title, whatYouSee, query }) => ([
    mdFn(`guide-${prefix}-g${idx}-${name}`, `#### ${title}\n> **What you see:** ${whatYouSee}`, { conditionalVisibilities: gcpDemoVis }),
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title,
        query,
        queryType: 0,
        resourceType: 'microsoft.operationalinsights/workspaces',
        crossComponentResources: ['{Workspace}'],
        visualization: 'table',
        size: 0,
        noDataMessage: 'No GCP CSPM showcase or Sentinel SCC posture records matched the current DFC Cloud Environment filter (set DFC Cloud Environment to All Multicloud or GCP Only).',
        gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
        showExportToExcel: true
      },
      conditionalVisibilities: gcpDemoVis,
      name: `${prefix}-${name}`
    }
  ]);

  return [
    ...argItem({
      idx: 1,
      name: 'dfc-cspm-kpi-tiles',
      title: 'DFC.1 Cloud Secure Score, Misconfigurations, Vulnerabilities, Exposed Secrets & Attack Path KPIs',
      whatYouSee: 'Six summary tiles computed directly from Azure Resource Graph (securityresources) across all selected Subscriptions.',
      viz: 'tiles',
      size: 4,
      tileSettings: defaultTileSettings,
      query: [
        'securityresources',
        "| where type in~ ('microsoft.security/securescores', 'microsoft.security/assessments', 'microsoft.security/assessments/subassessments', 'microsoft.security/attackpaths')",
        '| extend StatusCode = tostring(properties.status.code),',
        '    RiskLvl = toupper(iff(isnotempty(tostring(properties.risk.level)), tostring(properties.risk.level), tostring(properties.metadata.severity))),',
        "    Env = tolower(trim(' ', tostring(properties.resourceDetails.Source))),",
        '    Disp = tostring(properties.displayName),',
        '    SubCat = tostring(properties.category)',
        '| summarize',
        '    AvgSecureScorePct = round(avg(todouble(properties.score.percentage)) * 100.0, 1),',
        "    CriticalOrHighMisconfigs = countif(type =~ 'microsoft.security/assessments' and StatusCode =~ 'Unhealthy' and RiskLvl in ('CRITICAL', 'HIGH')),",
        "    GcpUnhealthyRecs = countif(type =~ 'microsoft.security/assessments' and StatusCode =~ 'Unhealthy' and Env == 'gcp'),",
        "    ActiveAttackPaths = countif(type =~ 'microsoft.security/attackpaths'),",
        "    UnhealthyVulnCves = countif(type =~ 'microsoft.security/assessments/subassessments' and StatusCode =~ 'Unhealthy' and (SubCat has 'Vulnerability' or tostring(properties.id) startswith 'CVE-')),",
        "    ExposedSecrets = countif(StatusCode =~ 'Unhealthy' and (Disp has 'secret' or Disp has 'SAS token' or Disp has 'SSH' or Disp has 'private key' or SubCat has 'Secret'))",
        '| project Metrics = pack_array(',
        "    pack('Metric', '🛡️ Avg Cloud Secure Score (%)', 'Value', iff(isnan(AvgSecureScorePct), 0.0, AvgSecureScorePct)),",
        "    pack('Metric', '🔴 Crit/High Misconfigurations', 'Value', todouble(CriticalOrHighMisconfigs)),",
        "    pack('Metric', '☁️ Unhealthy GCP Posture Recs', 'Value', todouble(GcpUnhealthyRecs)),",
        "    pack('Metric', '⛓️ Exploitable Attack Paths', 'Value', todouble(ActiveAttackPaths)),",
        "    pack('Metric', '🐛 Unhealthy Vulnerability CVEs', 'Value', todouble(UnhealthyVulnCves)),",
        "    pack('Metric', '🔑 Exposed Secrets & SAS/SSH Keys', 'Value', todouble(ExposedSecrets)))",
        '| mv-expand M = Metrics',
        '| project Metric = tostring(M.Metric), Value = todouble(M.Value)'
      ].join('\n')
    }),
    ...argItem({
      idx: 2,
      name: 'dfc-multicloud-connectors-and-plans',
      title: 'DFC.2 Onboarded Multicloud Security Connectors (GCP Projects/Orgs, AWS Accounts) & Defender CSPM Plans',
      whatYouSee: 'Lists all Microsoft Defender for Cloud multicloud connectors (microsoft.security/securityconnectors) and active Standard Defender plans (microsoft.security/pricings) across selected Subscriptions.',
      query: [
        'resources',
        "| where type =~ 'microsoft.security/securityconnectors'",
        '| extend Environment = tostring(properties.environmentName),',
        '    HierarchyOrProjectId = tostring(properties.hierarchyIdentifier),',
        '    Offerings = tostring(properties.offerings)',
        '| project Environment, ConnectorOrPlan = name, HierarchyOrProjectId, ResourceGroup = resourceGroup, SubscriptionId = subscriptionId, Location = location, Offerings',
        '| union (',
        '    securityresources',
        "    | where type =~ 'microsoft.security/pricings' and tostring(properties.pricingTier) =~ 'Standard'",
        "    | project Environment = 'AzureDefenderPlan', ConnectorOrPlan = name, HierarchyOrProjectId = subscriptionId, ResourceGroup = 'SubscriptionScope', SubscriptionId = subscriptionId, Location = 'global', Offerings = strcat(tostring(properties.pricingTier), ' ', tostring(properties.subPlan))",
        ')',
        '| order by Environment asc, ConnectorOrPlan asc',
        '| take 1000'
      ].join('\n')
    }),
    ...argItem({
      idx: 3,
      name: 'dfc-misconfigurations-risk-and-attackpaths',
      title: 'DFC.3 Cloud Misconfigurations — Contextual Risk Level, Exposed Asset, Risk Factors, Attack Paths & Owner',
      whatYouSee: 'Unhealthy Defender for Cloud recommendations enriched with Defender CSPM contextual Risk Level, Exposed Asset (GCP BigQuery/Cloud Run/PubSub/Artifact Registry/IAP Firewall, Azure, AWS), Asset Risk Factors, Asset Attack Paths count, and Governance Owner.',
      query: [
        'securityresources',
        "| where type =~ 'microsoft.security/assessments'",
        "| extend Status = trim(' ', tostring(properties.status.code))",
        "| where Status =~ 'Unhealthy'",
        "| extend Environment = tolower(trim(' ', iff(isnotempty(tostring(properties.resourceDetails.Source)), tostring(properties.resourceDetails.Source), iff(isnotempty(tostring(properties.resourceDetails.source)), tostring(properties.resourceDetails.source), 'azure'))))",
        "| where '{DfcEnvironment}' == '*' or Environment =~ '{DfcEnvironment}'",
        '| extend Severity = iff(isnotempty(tostring(properties.risk.level)), tostring(properties.risk.level), tostring(properties.metadata.severity)),',
        '    RecommendationTitle = tostring(properties.displayName),',
        '    ExposedAsset = iff(isnotempty(tostring(properties.additionalData.ResourceName)), tostring(properties.additionalData.ResourceName),',
        '        iff(isnotempty(tostring(properties.additionalData.resourceName)), tostring(properties.additionalData.resourceName),',
        '        iff(isnotempty(tostring(properties.resourceDetails.GcpResourceId)), tostring(properties.resourceDetails.GcpResourceId),',
        '        iff(isnotempty(tostring(properties.resourceDetails.AwsResourceId)), tostring(properties.resourceDetails.AwsResourceId),',
        "        extract(@'([^/]+)/providers/Microsoft\\.Security/assessments', 1, id))))),",
        "    AssetRiskFactors = iff(isnotempty(tostring(properties.risk.riskFactors)) and tostring(properties.risk.riskFactors) != '[]', tostring(properties.risk.riskFactors), 'No risk factors'),",
        '    AssetAttackPaths = tolong(iff(isnotnull(array_length(properties.risk.attackPathsReferences)), array_length(properties.risk.attackPathsReferences), 0)),',
        '    Categories = tostring(properties.metadata.categories),',
        '    Threats = tostring(properties.metadata.threats),',
        '    AssessmentIdLower = tolower(tostring(id))',
        '| join kind=leftouter (',
        '    securityresources',
        "    | where type =~ 'microsoft.security/assessments/governanceassignments'",
        '    | project AssessmentIdLower = tolower(tostring(properties.assignedResourceId)),',
        '        Owner = tostring(properties.owner),',
        '        DueDate = tostring(properties.remediationDueDate)',
        ') on AssessmentIdLower',
        "| extend RecommendationOwner = iff(isnotempty(Owner), Owner, 'Unassigned'),",
        "    RiskOrder = case(Severity =~ 'Critical', 4, Severity =~ 'High', 3, Severity =~ 'Medium', 2, 1)",
        '| project Severity, RecommendationTitle, Environment, ExposedAsset, AssetRiskFactors, AssetAttackPaths, RecommendationOwner, DueDate, Status, Categories, Threats, SubscriptionId = subscriptionId, RiskOrder',
        '| order by AssetAttackPaths desc, RiskOrder desc, RecommendationTitle asc',
        '| project-away RiskOrder',
        '| take 1000'
      ].join('\n')
    }),
    ...argItem({
      idx: 4,
      name: 'dfc-vulnerabilities-cves-and-exploits',
      title: 'DFC.4 Cloud, VM & Container Vulnerabilities (CVEs, CVSS, Exploit Available & Patchability)',
      whatYouSee: 'Unhealthy vulnerability sub-assessments across GCP, Azure, and AWS machines, GKE/AKS/EKS containers, and registries, ranked by Severity, Exploit Available, and CVSS v3 score.',
      query: [
        'securityresources',
        "| where type =~ 'microsoft.security/assessments/subassessments'",
        "| where tostring(properties.status.code) =~ 'Unhealthy'",
        "| extend Environment = tolower(trim(' ', iff(isnotempty(tostring(properties.resourceDetails.source)), tostring(properties.resourceDetails.source), iff(isnotempty(tostring(properties.resourceDetails.Source)), tostring(properties.resourceDetails.Source), 'azure')))),",
        '    AssessedType = tostring(properties.additionalData.assessedResourceType),',
        '    VulnId = iff(isnotempty(tostring(properties.id)), tostring(properties.id), tostring(properties.additionalData.cve)),',
        '    Category = tostring(properties.category)',
        "| where ('{DfcEnvironment}' == '*' or Environment =~ '{DfcEnvironment}')",
        "    and (AssessedType has 'Vulnerability' or Category has 'Vulnerability' or VulnId startswith 'CVE-')",
        '| extend Severity = tostring(properties.status.severity),',
        "    CvssScore = todouble(iff(isnotempty(tostring(properties.additionalData.cvss['3.1'].base)), tostring(properties.additionalData.cvss['3.1'].base), tostring(properties.additionalData.cvss['3.0'].base))),",
        '    ExploitAvailable = tostring(iff(isnotempty(tostring(properties.additionalData.isExploitAvailable)), properties.additionalData.isExploitAvailable, properties.additionalData.exploitAvailable)),',
        '    Patchable = tostring(properties.additionalData.patchable),',
        '    ExposedAsset = iff(isnotempty(tostring(properties.resourceDetails.id)), tostring(properties.resourceDetails.id), tostring(properties.resourceDetails.Id)),',
        '    FindingTitle = tostring(properties.displayName),',
        '    Remediation = tostring(properties.remediation)',
        "| extend SevOrder = case(Severity =~ 'Critical', 4, Severity =~ 'High', 3, Severity =~ 'Medium', 2, 1)",
        '| project Severity, VulnId, CvssScore, ExploitAvailable, Patchable, FindingTitle, Environment, ExposedAsset, AssessedType, Remediation, SubscriptionId = subscriptionId, SevOrder',
        '| order by SevOrder desc, CvssScore desc',
        '| project-away SevOrder',
        '| take 1000'
      ].join('\n')
    }),
    ...argItem({
      idx: 5,
      name: 'dfc-exposed-secrets-sas-and-ssh-keys',
      title: 'DFC.5 Exposed Secrets — Insecure Storage SAS Tokens, Plaintext VM/Cloud Keys & Deployment Secrets',
      whatYouSee: 'Defender CSPM agentless secret-scanning findings across VMs, storage SAS tokens, SSH private keys, and cloud deployments, showing Risk Level, Exposed Asset, Risk Factors, and Attack Paths.',
      query: [
        'securityresources',
        "| where type =~ 'microsoft.security/assessments'",
        "| where tostring(properties.status.code) =~ 'Unhealthy'",
        '| extend Title = tostring(properties.displayName),',
        '    Desc = tostring(properties.metadata.description),',
        "    Environment = tolower(trim(' ', iff(isnotempty(tostring(properties.resourceDetails.Source)), tostring(properties.resourceDetails.Source), 'azure'))),",
        '    Severity = iff(isnotempty(tostring(properties.risk.level)), tostring(properties.risk.level), tostring(properties.metadata.severity)),',
        "    ExposedAsset = iff(isnotempty(tostring(properties.additionalData.ResourceName)), tostring(properties.additionalData.ResourceName), extract(@'([^/]+)/providers/Microsoft\\.Security/assessments', 1, id)),",
        "    AssetRiskFactors = iff(isnotempty(tostring(properties.risk.riskFactors)) and tostring(properties.risk.riskFactors) != '[]', tostring(properties.risk.riskFactors), 'Exposed Secrets'),",
        '    AssetAttackPaths = tolong(iff(isnotnull(array_length(properties.risk.attackPathsReferences)), array_length(properties.risk.attackPathsReferences), 0))',
        "| where ('{DfcEnvironment}' == '*' or Environment =~ '{DfcEnvironment}')",
        "    and (Title has 'secret' or Title has 'SAS token' or Title has 'SSH' or Title has 'private key' or Title has 'access key' or Title has 'credential' or Desc has 'plaintext secret')",
        "| project SourceType = 'Assessment', Severity, SecretRecommendationTitle = Title, Environment, ExposedAsset, AssetRiskFactors, AssetAttackPaths, Details = Desc, SubscriptionId = subscriptionId",
        '| union (',
        '    securityresources',
        "    | where type =~ 'microsoft.security/assessments/subassessments'",
        "    | where tostring(properties.status.code) =~ 'Unhealthy'",
        '    | extend Title = tostring(properties.displayName),',
        '        Cat = tostring(properties.category),',
        "        Environment = tolower(trim(' ', iff(isnotempty(tostring(properties.resourceDetails.source)), tostring(properties.resourceDetails.source), 'azure'))),",
        '        Severity = tostring(properties.status.severity),',
        "        ExposedAsset = iff(isnotempty(tostring(properties.resourceDetails.id)), tostring(properties.resourceDetails.id), extract(@'([^/]+)/providers/Microsoft\\.Security/assessments', 1, id))",
        "    | where ('{DfcEnvironment}' == '*' or Environment =~ '{DfcEnvironment}')",
        "        and (Title has 'secret' or Title has 'SAS token' or Title has 'SSH' or Title has 'private key' or Cat has 'Secret')",
        "    | project SourceType = 'SubAssessment', Severity, SecretRecommendationTitle = Title, Environment, ExposedAsset, AssetRiskFactors = Cat, AssetAttackPaths = tolong(0), Details = tostring(properties.description), SubscriptionId = subscriptionId",
        ')',
        '| order by AssetAttackPaths desc, Severity asc',
        '| take 1000'
      ].join('\n')
    }),
    ...argItem({
      idx: 6,
      name: 'dfc-attack-paths-and-dspm-exposure',
      title: 'DFC.6 Defender CSPM Exploitable Attack Paths (Live Azure Resource Graph — microsoft.security/attackpaths)',
      whatYouSee: 'Graph-validated externally reachable Attack Paths from microsoft.security/attackpaths, detailing Risk Level, Attack Path Title, Entry Point, Target Asset, Attack Story, Risk Factors, MITRE Techniques, and Break-the-Path remediation steps.',
      query: [
        'securityresources',
        "| where type =~ 'microsoft.security/attackpaths'",
        '| extend RiskLevel = tostring(properties.riskLevel),',
        '    AttackPathTitle = tostring(properties.displayName),',
        '    EntryPoint = tostring(properties.entryPoint.entityName),',
        '    TargetAsset = tostring(properties.target.entityName),',
        '    AttackStory = tostring(properties.attackStory),',
        '    RiskCategories = tostring(iff(isnotempty(tostring(properties.riskCategories)), properties.riskCategories, properties.riskFactors)),',
        '    MitreTechniques = tostring(properties.mITRETacticsAndTechniques),',
        '    BreakThePathRemediation = tostring(properties.manualRemediationSteps),',
        '    GraphEntities = tostring(properties.graphComponent.entities),',
        '    GraphInsights = tostring(properties.graphComponent.insights)',
        "| where '{DfcEnvironment}' == '*'",
        "    or ('{DfcEnvironment}' == 'gcp' and (AttackPathTitle has 'GCP' or AttackPathTitle has 'Google' or GraphEntities has 'gcp'))",
        "    or ('{DfcEnvironment}' == 'aws' and (AttackPathTitle has 'AWS' or AttackPathTitle has 'EC2' or AttackPathTitle has 'S3' or GraphEntities has 'aws'))",
        "    or ('{DfcEnvironment}' == 'azure' and not(GraphEntities has 'gcp' or GraphEntities has 'aws'))",
        "| extend RiskOrder = case(RiskLevel =~ 'Critical', 4, RiskLevel =~ 'High', 3, RiskLevel =~ 'Medium', 2, 1)",
        '| project RiskLevel, AttackPathTitle, EntryPoint, TargetAsset, AttackStory, RiskCategories, MitreTechniques, BreakThePathRemediation, GraphInsights, GraphEntities, SubscriptionId = subscriptionId, AttackPathId = name, RiskOrder',
        '| order by RiskOrder desc, AttackPathTitle asc',
        '| project-away RiskOrder',
        '| take 1000'
      ].join('\n')
    }),
    ...gcpCspmLawItem({
      idx: 1,
      name: 'dfc-gcp-cspm-misconfigurations-showcase',
      title: 'DFC.G1 GCP Cloud Misconfigurations — Contextual Risk Level, Exposed Asset, Risk Factors, Attack Paths & Live SCC Correlation',
      whatYouSee: 'GCP Defender CSPM misconfigurations across Cloud Run, Workload Identity Federation, GKE, BigQuery, Cloud KMS CMEK, Cloud SQL, and VPC IAP firewalls, live-enriched with active GoogleCloudSCC findings and GCPAuditLogs hits in the selected Sentinel workspace(s).',
      query: `let Start = {TimeRange:start};
let End = {TimeRange:end};
let EnvFilter = tolower(trim(" ", base64_decode_tostring("{DfcEnvironment:base64}")));
let LiveScc = union isfuzzy=true
  (datatable(TimeGenerated:datetime, Findings:dynamic, FindingsResource:dynamic)[]),
  (GoogleCloudSCC | where TimeGenerated between (Start .. End) | project TimeGenerated, Findings=todynamic(Findings), FindingsResource=todynamic(FindingsResource))
| extend GCPProjectId = coalesce(tostring(FindingsResource.projectDisplayName), extract("projects/([^/]+)", 1, tostring(Findings.resourceName)), "gcp-prod-ai-platform-01"),
    SccCategory = tostring(Findings.category)
| summarize LiveSccFindings=count(), SampleSccCategories=make_set(SccCategory, 5) by GCPProjectId;
let GcpCspmRecs = datatable(
    RiskOrder:int, Severity:string, RecommendationTitle:string, Environment:string, GCPProjectId:string,
    ExposedAsset:string, AssetRiskFactors:string, AssetAttackPaths:long, RecommendationOwner:string,
    Categories:string, Threats:string, RemediationStep:string
)[
    4, "🔴 Critical", "GCP Cloud Run services should restrict unauthenticated public ingress (--no-allow-unauthenticated) and avoid Default Compute Service Account", "gcp", "gcp-prod-ai-platform-01", "//run.googleapis.com/projects/gcp-prod-ai-platform-01/locations/us-central1/services/langflow-studio-prod", "Internet exposure, High-privilege Compute SA (roles/editor), Critical RCE CVE-2026-0768", 2, "ai-platform-secops@contoso.com", "Compute, IdentityAndAccess", "Remote Code Execution, Lateral Movement to Vertex AI & Secret Manager", "Remove allUsers from roles/run.invoker and bind a dedicated least-privilege service account.",
    4, "🔴 Critical", "GCP Workload Identity Pool providers should enforce strict attribute-condition pinning on external AWS / OIDC subjects", "gcp", "gcp-prod-finops-01", "//iam.googleapis.com/projects/440192837465/locations/global/workloadIdentityPools/aws-multicloud-pool/providers/aws-prod-federation", "External Federation Trust, Privileged SA Impersonation, Sensitive Secret Access", 2, "cloud-iam-governance@contoso.com", "IdentityAndAccess", "Cross-Cloud AWS -> GCP -> Entra ID Lateral Pivot", "Restrict attributeCondition to exact AWS Role ARN + aws:SourceIdentity and split Secret Manager access per workload.",
    4, "🔴 Critical", "GKE clusters should enforce Pod Security Standards (Restricted), Workload Identity, and disable legacy Compute Metadata endpoints", "gcp", "gcp-prod-ai-platform-01", "//container.googleapis.com/projects/gcp-prod-ai-platform-01/locations/us-central1/clusters/prod-ai-gke-us-central1", "Privileged Container, HostPath Mount, Cluster-Admin Escalation, Cryptomining Risk", 2, "k8s-platform-team@contoso.com", "Container, Compute", "Container Escape, K8s CSR Backdoor, KMS/SQL Sabotage", "Enforce Pod Security Admission 'restricted', enable GKE Workload Identity, and block cluster-admin bindings.",
    3, "🟠 High", "BigQuery datasets containing sensitive PII should prohibit public/cross-project export SAs and enforce VPC Service Controls", "gcp", "gcp-prod-data-lake-01", "//bigquery.googleapis.com/projects/gcp-prod-data-lake-01/datasets/customers_pii_eu", "Sensitive Data (GDPR PII), Over-Permissive Export SA, External Bucket Exfiltration Path", 1, "data-governance@contoso.com", "Data, IdentityAndAccess", "Data Exfiltration via BigQuery Extract Job", "Place dataset inside enforced VPC-SC perimeter with ingress/egress policies and revoke user-managed SA keys.",
    3, "🟠 High", "GCP VPC firewall rules should not allow unrestricted ingress (0.0.0.0/0) on SSH (22) or RDP (3389); enforce Identity-Aware Proxy (IAP)", "gcp", "gcp-prod-finops-01", "//compute.googleapis.com/projects/gcp-prod-finops-01/global/firewalls/allow-ssh-debug-external", "Internet exposure, Plaintext SSH Key on VM, Lateral Subnet Reachability", 1, "netsec-cloud@contoso.com", "Networking", "Brute Force, SSH Key Replay, Internal East-West Scanning", "Replace 0.0.0.0/0 ingress with IAP TCP forwarding range 35.235.240.0/20 and enable OS Login with 2FA.",
    3, "🟠 High", "Cloud SQL instances should disable public IP, enforce SSL/IAM authentication, and enable deletion & automated backup retention protection", "gcp", "gcp-prod-finops-01", "//cloudsql.googleapis.com/projects/gcp-prod-finops-01/instances/finops-ledger-pg-prod", "Financial Ledger Data, Backup Sabotage Exposure, KMS Key Dependency", 1, "dba-finops@contoso.com", "Data", "Ransomware Recovery Sabotage (backupRuns.delete)", "Enable deletionProtectionEnabled, private VPC PSA connectivity only, and organization policy denying backup deletion.",
    3, "🟠 High", "Organization and Project Cloud Logging sinks exporting to Microsoft Sentinel should be locked via IAM deny policies", "gcp", "gcp-prod-finops-01", "//logging.googleapis.com/projects/gcp-prod-finops-01/sinks/sentinel-audit-export-sink", "Defense Evasion Target, Telemetry Blind-Spot Risk", 1, "Unassigned", "LoggingAndMonitoring", "Defense Evasion (UpdateSink / DeleteSink)", "Apply GCP IAM Deny Policy on logging.sinks.delete and logging.sinks.update for all principals except break-glass.",
    2, "🟡 Medium", "Pub/Sub topics and Artifact Registry repositories should enforce Customer-Managed Encryption Keys (CMEK) with 90-day KMS rotation", "gcp", "gcp-prod-ai-platform-01", "//artifactregistry.googleapis.com/projects/gcp-prod-ai-platform-01/locations/us-central1/repositories/ml-serving-images", "Untrusted Image Swap Risk, Missing CMEK", 1, "Unassigned", "Encryption, Container", "Supply-Chain Container Image Tampering", "Configure Cloud KMS CMEK key rings and Binary Authorization attestation policies on Cloud Run and GKE."
];
GcpCspmRecs
| where EnvFilter in ("*", "", "gcp")
| join kind=leftouter LiveScc on GCPProjectId
| extend RuntimeTelemetryStatus = iff(coalesce(LiveSccFindings, 0) > 0, strcat("🔴 ", LiveSccFindings, " active GoogleCloudSCC finding(s): ", tostring(SampleSccCategories)), "🟡 Posture Showcase Ready (run Send-GcpDemoData.ps1 to attach live SCC findings)")
| order by AssetAttackPaths desc, RiskOrder desc
| project Severity, RecommendationTitle, GCPProjectId, ExposedAsset, AssetRiskFactors, AssetAttackPaths, RuntimeTelemetryStatus, RecommendationOwner, Categories, Threats, RemediationStep
| take 100`
    }),
    ...gcpCspmLawItem({
      idx: 2,
      name: 'dfc-gcp-cspm-vulnerabilities-showcase',
      title: 'DFC.G2 GCP Cloud Run, GKE & Compute Workload Vulnerabilities (CVEs, CVSS v3, Exploit Available & Runtime Correlation)',
      whatYouSee: 'Agentless vulnerability findings across GCP Cloud Run revisions, GKE nodes/pods, Artifact Registry images, and Compute Engine VMs, correlated with live runtime exploitation signals in GCPCloudRun and GCPAuditLogs.',
      query: `let Start = {TimeRange:start};
let End = {TimeRange:end};
let EnvFilter = tolower(trim(" ", base64_decode_tostring("{DfcEnvironment:base64}")));
let CloudRunExploits = union isfuzzy=true
  (datatable(TimeGenerated:datetime, HttpRequest:dynamic)[]),
  (GCPCloudRun | where TimeGenerated between (Start .. End) | project TimeGenerated, HttpRequest=todynamic(HttpRequest))
| where tostring(HttpRequest.requestUrl) has "/api/v1/validate/code"
| summarize CrHits=count();
let GkeExecHits = union isfuzzy=true
  (datatable(TimeGenerated:datetime, MethodName:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, MethodName)
| where MethodName has_any ("pods/exec", "clusterrolebindings.create", "certificatesigningrequests")
| summarize GkeHits=count();
let CrCount = toscalar(CloudRunExploits);
let GkeCount = toscalar(GkeExecHits);
datatable(
    SevOrder:int, Severity:string, VulnId:string, CvssScore:real, ExploitAvailable:string, Patchable:string,
    FindingTitle:string, GCPProjectId:string, ExposedAsset:string, AssessedType:string, RuntimeKey:string, Remediation:string
)[
    4, "🔴 Critical", "CVE-2026-0768", 9.8, "Yes (Active KEV / Weaponized)", "Yes", "Langflow Unauthenticated Code Validation Remote Code Execution (/api/v1/validate/code)", "gcp-prod-ai-platform-01", "Cloud Run: projects/gcp-prod-ai-platform-01/locations/us-central1/services/langflow-studio-prod", "GcpCloudRunContainerImageVulnerability", "CR_LANGFLOW", "Upgrade Langflow >= 1.3.0, disable anonymous Cloud Run ingress, and rotate attached SA credentials.",
    4, "🔴 Critical", "CVE-2025-1974", 9.8, "Yes (Public PoC)", "Yes", "Kubernetes Ingress-NGINX Admission Controller Unauthenticated RCE ('IngressNightmare')", "gcp-prod-ai-platform-01", "GKE Cluster: projects/gcp-prod-ai-platform-01/locations/us-central1/clusters/prod-ai-gke-us-central1", "GkeContainerVulnerabilityAssessment", "GKE_EXEC", "Upgrade ingress-nginx controller >= v1.12.1 / v1.11.5 and restrict admission webhook network policy.",
    3, "🟠 High", "CVE-2024-21626", 8.6, "Yes (Public Exploit)", "Yes", "runc Process Working Directory Host File-Descriptor Leak Container Escape ('Leaky Vessels')", "gcp-prod-ai-platform-01", "GKE NodePool: gke-ai-worker-pool-01 (Container-Optimized OS)", "GkeNodeVulnerabilityAssessment", "GKE_EXEC", "Upgrade GKE node pool to patched COS image with runc >= 1.1.12 and block privileged / hostPath pods.",
    4, "🔴 Critical", "CVE-2024-45337", 9.1, "Yes", "Yes", "Go golang.org/x/crypto/ssh ServerConfig PublicKeyCallback Authorization Bypass", "gcp-prod-finops-01", "Artifact Registry: us-central1-docker.pkg.dev/gcp-prod-finops-01/finops/wif-sync-worker:1.4.2", "GcpArtifactRegistryVulnerability", "NONE", "Rebuild container image with golang.org/x/crypto >= v0.31.0 and enforce Binary Authorization.",
    3, "🟠 High", "CVE-2024-6387", 8.1, "Yes", "Yes", "OpenSSH Server Signal Handler Race Condition Unauthenticated RCE ('regreSSHion')", "gcp-prod-finops-01", "Compute VM: projects/gcp-prod-finops-01/zones/us-central1-a/instances/finops-worker-vm-02", "GcpVirtualMachineVulnerability", "NONE", "Patch openssh-server via GCP OS Patch Management and restrict TCP/22 behind IAP tunnel.",
    2, "🟡 Medium", "CVE-2024-47533", 6.8, "No", "Yes", "Cobbler / Cloud-Init Metadata Token Exposure in Legacy Startup Script", "gcp-prod-data-lake-01", "Compute VM: projects/gcp-prod-data-lake-01/zones/europe-west3-a/instances/bq-etl-runner-01", "GcpVirtualMachineVulnerability", "NONE", "Migrate startup secrets to GCP Secret Manager and enforce v1 metadata-flavor header."
]
| where EnvFilter in ("*", "", "gcp")
| extend RuntimeCorrelation = case(
    RuntimeKey == "CR_LANGFLOW" and coalesce(CrCount, 0) > 0, strcat("🔴 EXPLOITED IN RUNTIME (", CrCount, " GCPCloudRun RCE request(s))"),
    RuntimeKey == "GKE_EXEC" and coalesce(GkeCount, 0) > 0, strcat("🔴 POST-EXPLOIT ACTIVITY (", GkeCount, " GKE exec/RBAC audit event(s))"),
    "🟡 Vulnerable Asset Posture")
| order by SevOrder desc, CvssScore desc
| project Severity, VulnId, CvssScore, ExploitAvailable, Patchable, RuntimeCorrelation, FindingTitle, GCPProjectId, ExposedAsset, AssessedType, Remediation
| take 100`
    }),
    ...gcpCspmLawItem({
      idx: 3,
      name: 'dfc-gcp-cspm-exposed-secrets-showcase',
      title: 'DFC.G3 GCP Exposed Secrets — Service Account JSON Keys, Entra SP Client Secrets, VM SSH Keys & Storage Tokens',
      whatYouSee: 'Agentless secret-scanning posture findings across GCP VMs, Cloud Run environment variables, and Secret Manager cross-cloud credentials, live-correlated against AccessSecretVersion & CreateServiceAccountKey telemetry in GCPAuditLogs.',
      query: `let Start = {TimeRange:start};
let End = {TimeRange:end};
let EnvFilter = tolower(trim(" ", base64_decode_tostring("{DfcEnvironment:base64}")));
let SecretReads = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ServiceName:string, MethodName:string, GCPResourceName:string)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ServiceName, MethodName, GCPResourceName)
| where (ServiceName == "secretmanager.googleapis.com" and MethodName has "AccessSecretVersion")
    or (ServiceName == "iam.googleapis.com" and MethodName has "CreateServiceAccountKey");
let EntraSecretHits = toscalar(SecretReads | where GCPResourceName has "entra-" | count);
let AllSecretHits = toscalar(SecretReads | count);
datatable(
    SevOrder:int, Severity:string, SecretFindingTitle:string, SecretType:string, GCPProjectId:string,
    ExposedAsset:string, AssetRiskFactors:string, AssetAttackPaths:long, MatchKey:string, DetailsAndRemediation:string
)[
    4, "🔴 Critical", "Cross-cloud Microsoft Entra ID Service Principal client secret stored & accessed by federated workload SA", "Entra App Client Secret", "gcp-prod-finops-01", "projects/gcp-prod-finops-01/secrets/entra-prod-sync-sp-client-secret", "Cross-Cloud Pivot to Microsoft Entra ID, Privileged WIF Federation, Internet Attacker IP", 2, "ENTRA_SECRET", "Replace static Entra client secret in GCP Secret Manager with Azure Workload Identity Federation (FIC) eliminating exportable secrets.",
    4, "🔴 Critical", "Plaintext GCP Service Account private key JSON file discovered on Compute VM filesystem (/opt/sync/sa-key.json)", "GCP SA Private Key (JSON)", "gcp-prod-finops-01", "projects/gcp-prod-finops-01/zones/us-central1-a/instances/finops-worker-vm-02", "Internet SSH Exposure, Non-Rotating User-Managed Key, Secret Manager Access", 2, "ANY_SECRET", "Delete user-managed SA key, enforce constraints/iam.disableServiceAccountKeyCreation, and use attached VM Service Account.",
    4, "🔴 Critical", "Plaintext Vertex AI & Langflow admin API credentials exposed in Cloud Run container environment variables", "Cloud Run Env Plaintext Secret", "gcp-prod-ai-platform-01", "projects/gcp-prod-ai-platform-01/locations/us-central1/services/langflow-studio-prod", "Internet Exposed Cloud Run, CVE-2026-0768 RCE, AI Model Invocation Abuse", 1, "ANY_SECRET", "Reference secrets via Secret Manager volume/env mounts with least-privilege per-service IAM bindings.",
    3, "🟠 High", "Unencrypted SSH private key (~/.ssh/id_ed25519) with lateral VPC reachability found on GCP worker disk", "SSH Private Key", "gcp-prod-finops-01", "projects/gcp-prod-finops-01/zones/us-central1-a/instances/finops-worker-vm-02", "East-West Subnet Lateral Movement (32 internal hosts reachable)", 1, "NONE", "Purge static SSH private keys from VM disks and enforce ephemeral OS Login certificates.",
    3, "🟠 High", "Long-lived Cloud Storage HMAC key & over-broad signed URL configuration on BigQuery export staging bucket", "GCS HMAC Access Key", "gcp-prod-data-lake-01", "projects/gcp-prod-data-lake-01/buckets/contoso-bq-pii-staging-eu", "Sensitive PII Dataset Staging, External Exfiltration Risk", 1, "NONE", "Deactivate legacy GCS HMAC keys and enforce short-lived V4 signed URLs scoped by VPC Service Controls."
]
| where EnvFilter in ("*", "", "gcp")
| extend LiveHarvestStatus = case(
    MatchKey == "ENTRA_SECRET" and coalesce(EntraSecretHits, 0) > 0, strcat("🔴 HARVESTED IN LOGS (", EntraSecretHits, " Entra secret read(s) in GCPAuditLogs)"),
    MatchKey == "ANY_SECRET" and coalesce(AllSecretHits, 0) > 0, strcat("🟠 ACTIVE SECRET/KEY OPS (", AllSecretHits, " secret/key event(s) in GCPAuditLogs)"),
    "🟡 Exposed Credential Posture")
| order by AssetAttackPaths desc, SevOrder desc
| project Severity, SecretFindingTitle, SecretType, LiveHarvestStatus, GCPProjectId, ExposedAsset, AssetRiskFactors, AssetAttackPaths, DetailsAndRemediation
| take 100`
    }),
    ...gcpCspmLawItem({
      idx: 4,
      name: 'dfc-gcp-cspm-attack-paths-showcase',
      title: 'DFC.G4 GCP & Multicloud Exploitable Attack Paths (Entry Point -> Lateral Movement -> Crown-Jewel Target & Live Sentinel Correlation)',
      whatYouSee: 'Graph-modeled externally reachable GCP & Cross-Cloud Attack Paths (AWS -> GCP WIF -> Entra ID, Cloud Run CVE-2026-0768 -> Vertex AI, GKE Escape -> KMS/Cloud SQL, BigQuery PII Exfil), live-correlated against GCPAuditLogs, GoogleCloudSCC, and GCPCloudRun in your workspace.',
      query: `let Start = {TimeRange:start};
let End = {TimeRange:end};
let EnvFilter = tolower(trim(" ", base64_decode_tostring("{DfcEnvironment:base64}")));
let AuditSignals = union isfuzzy=true
  (datatable(TimeGenerated:datetime, ServiceName:string, MethodName:string, GCPResourceName:string, AuthenticationInfo:dynamic)[]),
  (GCPAuditLogs | where TimeGenerated between (Start .. End) | project TimeGenerated, ServiceName, MethodName, GCPResourceName, AuthenticationInfo=todynamic(AuthenticationInfo));
let WifEntraHits = toscalar(AuditSignals | where (ServiceName == "sts.googleapis.com" and MethodName has "ExchangeToken") or (ServiceName == "secretmanager.googleapis.com" and GCPResourceName has "entra-") | count);
let AiCloudRunHits = toscalar(AuditSignals | where ServiceName == "aiplatform.googleapis.com" or MethodName has "StreamGenerateContent" or GCPResourceName has "langflow" | count);
let GkeKmsSqlHits = toscalar(AuditSignals | where MethodName has_any ("pods/exec", "DestroyCryptoKeyVersion", "backupRuns.delete", "clusterrolebindings") | count);
let BqExfilHits = toscalar(AuditSignals | where ServiceName == "bigquery.googleapis.com" or MethodName has_any ("CreateServiceAccountKey", "InsertJob") | count);
let IamSinkHits = toscalar(AuditSignals | where MethodName has_any ("SetIamPolicy", "UpdateSink", "DeleteSink") | count);
let SccCount = toscalar(union isfuzzy=true (datatable(TimeGenerated:datetime)[]), (GoogleCloudSCC | where TimeGenerated between (Start .. End) | project TimeGenerated) | count);
datatable(
    RiskOrder:int, RiskLevel:string, CloudsInPath:string, AttackPathTitle:string,
    EntryPoint:string, LateralMovementChain:string, CrownJewelTarget:string,
    AttackStory:string, RiskCategories:string, MitreTacticsAndTechniques:string,
    SignalType:string, BreakThePathRemediation:string
)[
    4, "🔴 Critical", "AWS -> GCP -> Entra ID", "Compromised AWS Role pivots via GCP Workload Identity Federation to harvest Entra SP Secret in GCP Secret Manager", "AWS AssumedRole (ProdMulticloudFederationRole) + AWS Secrets Manager", "sts.googleapis.com:ExchangeToken -> iamcredentials:GenerateAccessToken (entra-sync-bridge-sa) -> secretmanager:AccessSecretVersion", "GCP Secret Manager (entra-prod-sync-sp-client-secret) -> Microsoft Entra ID App Persistence", "1- Attacker compromises AWS role & steals GCP WIF seed -> 2- Exchanges AWS token at GCP STS -> 3- Impersonates GCP sync SA & reads Entra client secret -> 4- Authenticates/backdoors App Registration in Microsoft Entra ID", "External Federation, Exposed Cross-Cloud Secret, Lateral Movement, Identity Bridge", "InitialAccess, LateralMovement, CredentialAccess, Persistence (T1078.004, T1550.001, T1555.006, T1098.001)", "WIF_ENTRA", "Pin GCP WIF attributeCondition to verified AWS source identities, eliminate static Entra SP secrets in Secret Manager via federated credentials, and alert on cross-cloud IP reuse.",
    4, "🔴 Critical", "GCP", "Internet-exposed GCP Cloud Run service (Langflow CVE-2026-0768) compromises Default Compute SA to abuse Vertex AI & Secrets", "Internet -> Cloud Run (langflow-studio-prod /api/v1/validate/code)", "Unauthenticated RCE -> Metadata Token Theft (Compute Default SA roles/editor) -> Artifact Registry Image Swap", "Vertex AI (gemini-1.5-pro StreamGenerateContent) & Production Secret Manager", "1- Attacker exploits CVE-2026-0768 on public Cloud Run URL -> 2- Extracts Default Compute SA token from metadata server -> 3- Invokes Vertex AI LLMs & reads project secrets", "Internet exposure, Critical RCE Vulnerability (CVSS 9.8), Over-permissive Compute SA", "InitialAccess, Execution, CredentialAccess, Impact (T1190, T1552.005, T1078.004)", "AI_CLOUDRUN", "Patch Langflow >= 1.3.0, require IAM authentication on Cloud Run (--no-allow-unauthenticated), and revoke roles/editor from Default Compute SA.",
    4, "🔴 Critical", "GCP", "Public GKE Ingress & Privileged Pod escape escalates to cluster-admin and sabotages Cloud KMS & Cloud SQL Backups", "Internet -> GKE Cluster (prod-ai-gke-us-central1)", "Pod RCE -> pods/exec & HostPath Escape -> cluster-admin ClusterRoleBinding & K8s CSR -> Node SA Impersonation", "Cloud KMS Key (cardholder-dek) & Cloud SQL Backups (finops-ledger-pg-prod)", "1- Attacker compromises exposed GKE pod -> 2- Escalates to cluster-admin & issues rogue K8s client cert -> 3- Calls DestroyCryptoKeyVersion on KMS & deletes Cloud SQL backups for extortion", "Internet exposure, Privileged Container, Cluster-Admin Escalation, Destructive Impact", "Execution, PrivilegeEscalation, Persistence, Impact (T1609, T1098, T1485, T1490)", "GKE_KMS_SQL", "Enforce GKE Pod Security 'restricted', enable GKE Workload Identity, restrict cluster-admin RBAC, and apply IAM Deny on KMS key destruction & SQL backup deletion.",
    3, "🟠 High", "Entra ID -> GCP", "Risky Microsoft Entra ID sign-in pivots via federated admin session to grant GCP IAM Owner & tamper with Sentinel Logging Sink", "Compromised Entra User (Risky Sign-In / Anonymous IP)", "Federated GCP Console/gcloud Session -> cloudresourcemanager:SetIamPolicy -> logging.sinks.update/delete", "GCP Project IAM Policy & Organization Sentinel Audit Sink", "1- Attacker hijacks federated Entra identity -> 2- Elevates privileges via GCP SetIamPolicy -> 3- Modifies or deletes Cloud Logging export sink to blind Sentinel detections", "Federated Identity Risk, High Privilege IAM, Defense Evasion", "InitialAccess, PrivilegeEscalation, DefenseEvasion (T1078.004, T1098.003, T1562.008)", "IAM_SINK", "Enforce Entra Conditional Access Phishing-Resistant MFA for GCP SSO app and lock Cloud Logging sinks with GCP Organization IAM Deny policies.",
    3, "🟠 High", "GCP", "Exposed GCP Service Account JSON key enables BigQuery PII dataset bulk export to external Cloud Storage bucket", "Leaked User-Managed SA Key (bq-export-sa@gcp-prod-data-lake-01)", "Static SA JSON Key Replay -> bigquery.jobs.insert (ExtractJob) -> Cross-Region GCS Write", "BigQuery Dataset (customers_pii_eu — Regulated Customer PII)", "1- Attacker obtains leaked SA JSON key -> 2- Authenticates from untrusted ASN -> 3- Runs BigQuery extract job exporting EU customer PII table to attacker-accessible GCS bucket", "Exposed SA Key, Sensitive Data (PII), Missing VPC Service Controls", "CredentialAccess, Collection, Exfiltration (T1552.001, T1530, T1567)", "BQ_EXFIL", "Enforce constraints/iam.disableServiceAccountKeyCreation and wrap BigQuery + GCS inside a strict VPC Service Controls perimeter.",
    3, "🟠 High", "GCP", "Internet-exposed GCP Compute VM (0.0.0.0/0 SSH + CVE-2024-6387) enables internal VPC host discovery & C2 beaconing", "Internet 0.0.0.0/0 -> Compute VM (finops-worker-vm-02:22)", "SSH Compromise / Plaintext Key -> 32-Host Internal Subnet Scan -> 135 MB Encrypted C2 Egress", "Internal FinOps VPC Subnet (prod-finops-vpc)", "1- Attacker reaches VM over unrestricted 0.0.0.0/0 SSH rule -> 2- Pivots across 32 internal VPC hosts on SMB/SSH -> 3- Establishes periodic HTTPS C2 beacon & exfiltrates 135 MB", "Internet exposure, High-Severity Vulnerability, Unrestricted VPC Egress", "InitialAccess, Discovery, CommandAndControl, Exfiltration (T1190, T1046, T1071, T1041)", "SCC_NET", "Remove 0.0.0.0/0 SSH firewall rules in favor of IAP TCP forwarding and restrict egress via Cloud NAT / Cloud NGFW FQDN policies."
]
| where EnvFilter in ("*", "", "gcp") or (EnvFilter == "aws" and CloudsInPath has "AWS")
| extend RuntimeActivityStatus = case(
    SignalType == "WIF_ENTRA" and coalesce(WifEntraHits, 0) > 0, strcat("🔴 ACTIVE IN SENTINEL (", WifEntraHits, " WIF/Secret events observed)"),
    SignalType == "AI_CLOUDRUN" and coalesce(AiCloudRunHits, 0) > 0, strcat("🔴 ACTIVE IN SENTINEL (", AiCloudRunHits, " Cloud Run/Vertex AI events observed)"),
    SignalType == "GKE_KMS_SQL" and coalesce(GkeKmsSqlHits, 0) > 0, strcat("🔴 ACTIVE IN SENTINEL (", GkeKmsSqlHits, " GKE/KMS/SQL sabotage events observed)"),
    SignalType == "IAM_SINK" and coalesce(IamSinkHits, 0) > 0, strcat("🟠 ACTIVE IN SENTINEL (", IamSinkHits, " IAM/Sink events observed)"),
    SignalType == "BQ_EXFIL" and coalesce(BqExfilHits, 0) > 0, strcat("🟠 ACTIVE IN SENTINEL (", BqExfilHits, " BigQuery/Key events observed)"),
    SignalType == "SCC_NET" and coalesce(SccCount, 0) > 0, strcat("🟠 ACTIVE IN SENTINEL (", SccCount, " GoogleCloudSCC findings observed)"),
    "🟡 Modeled Attack Path (run demo injector to light up runtime telemetry)")
| order by RiskOrder desc, AttackPathTitle asc
| project RiskLevel, CloudsInPath, RuntimeActivityStatus, AttackPathTitle, EntryPoint, LateralMovementChain, CrownJewelTarget, AttackStory, RiskCategories, MitreTacticsAndTechniques, BreakThePathRemediation
| take 100`
    })
  ];
};

module.exports = {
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
};
