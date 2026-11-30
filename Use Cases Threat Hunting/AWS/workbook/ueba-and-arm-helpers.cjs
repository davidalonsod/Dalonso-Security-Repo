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
    columnMatch: '^(?:Severity|AlertSeverity|SeverityBand|DefaultSeverity)$',
    formatter: 18,
    formatOptions: {
      thresholdsOptions: 'icons',
      thresholdsGrid: [
        { operator: '==', thresholdValue: 'Critical', representation: '4', text: '{0}' },
        { operator: '==', thresholdValue: 'High', representation: '3', text: '{0}' },
        { operator: '==', thresholdValue: 'Medium', representation: '2', text: '{0}' },
        { operator: '==', thresholdValue: 'Low', representation: '1', text: '{0}' },
        { operator: '==', thresholdValue: 'Informational', representation: 'info', text: '{0}' },
        { operator: 'Default', thresholdValue: null, representation: 'info', text: '{0}' }
      ]
    }
  },
  {
    columnMatch: '^(?:RiskScore|ThreatScore|Score|InvestigationPriority|DeniedCount|DeniedCalls|Denied|BlockedReqs|Allowed2xx3xx|Error4xx5xx|AwsConnectorErrors|XdrAlertCount|FalsePositives)$',
    formatter: 4,
    formatOptions: { palette: 'red' }
  },
  {
    columnMatch: '^(?:FreshnessMin|P95LagMin|MedianLagMin|AgeHours|MaxAgeHours|MeanTimeToAckMin|MeanTimeToCloseMin|DistinctSubdomains|NxDomains|DistinctObjects|TotalMB|SecretReads|KeywordSearches)$',
    formatter: 4,
    formatOptions: { palette: 'orange' }
  },
  {
    columnMatch: '^(?:Events|EventsInWindow|AwsEvents|ObservedAlerts|AlertsFired|MatchedAwsAlerts|UniqueFindings|Hits|Changes|Assumptions|TotalEvents|TotalQueries|TotalReqs|Requests|AwsRows|BillableGB|DistinctCountries|DistinctIps)$',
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

const awsOnlyAlertRulesArmItems = ({ prefix, guideItem, title, noDataMessage, runGate }) => {
  const seedName = `${prefix}-aws-filter-seed`;
  const rawName = `${prefix}-arm-all-rules-raw`;
  const taggedName = `${prefix}-arm-rules-tagged`;
  const finalName = `${prefix}-installed-aws-analytic-rules`;
  const tableMergeId = '11111111-2222-3333-4444-555555555551';
  const joinMergeId = '11111111-2222-3333-4444-555555555552';

  const awsQueryRegex = '^[\\s\\S]*(?:[Aa][Ww][Ss]CloudTrail|[Aa][Ww][Ss]GuardDuty|[Aa][Ww][Ss]VPCFlow|[Aa][Ww][Ss]Route53Resolver|[Aa][Ww][Ss]WAF|[Aa][Ww][Ss]NetworkFirewall|[Aa][Ww][Ss]CloudWatch|[Aa][Ww][Ss]SecurityHubFindings|[Aa][Ww][Ss]CloudFront|AWS_EntraIdentityMap|AWS_AssetIdentityMap|AWS_S3DataAccess_5m_CL|AWS_Route53_5m_CL|AWS_WAF_5m_CL|AWS_VPCFlow_5m_CL)[\\s\\S]*$';
  const awsNameRegex = '^[\\s\\S]*(?:\\b[Aa][Ww][Ss]\\b|[Aa]mazon [Ww]eb [Ss]ervices|[Gg]uard[Dd]uty|[Cc]loud[Tt]rail|[Rr]oute ?53|[Cc]loud[Ff]ront)[\\s\\S]*$';

  return [
    guideItem,
    {
      type: 3,
      content: {
        version: 'KqlItem/1.0',
        title: 'Internal AWS Filter Seed',
        query: 'datatable(AwsFilter:string)["AWS_MATCH"]\n| take 1',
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
          path: '{Workspace}/providers/Microsoft.SecurityInsights/alertRules',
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
                  columnid: 'AwsQueryFlag',
                  path: '$.properties.query',
                  columnType: 'string',
                  substringRegexMatch: awsQueryRegex,
                  substringReplace: 'AWS_MATCH'
                },
                {
                  columnid: 'AwsNameFlag',
                  path: '$.properties.displayName',
                  columnType: 'string',
                  substringRegexMatch: awsNameRegex,
                  substringReplace: 'AWS_MATCH'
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
        title: 'Internal Tagged Alert Rules',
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
            { originalName: `[${rawName}].AwsQueryFlag`, mergedName: 'AwsQueryFlag', fromId: tableMergeId },
            { originalName: `[${rawName}].AwsNameFlag`, mergedName: 'AwsNameFlag', fromId: tableMergeId },
            {
              originalName: '[Added column]',
              mergedName: 'AwsMatch',
              fromId: null,
              isNewItem: true,
              newItemData: [
                {
                  criteriaContext: {
                    leftOperand: 'AwsQueryFlag',
                    operator: '==',
                    rightValType: 'static',
                    rightVal: 'AWS_MATCH',
                    resultValType: 'static',
                    resultVal: 'AWS_MATCH'
                  }
                },
                {
                  criteriaContext: {
                    leftOperand: 'AwsNameFlag',
                    operator: '==',
                    rightValType: 'static',
                    rightVal: 'AWS_MATCH',
                    resultValType: 'static',
                    resultVal: 'AWS_MATCH'
                  }
                },
                {
                  criteriaContext: {
                    operator: 'Default',
                    rightValType: 'column',
                    resultValType: 'static',
                    resultVal: 'NON_AWS'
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
            leftColumn: 'AwsFilter',
            rightColumn: 'AwsMatch'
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
            { originalName: `[${seedName}].AwsFilter`, mergedName: 'Scope', fromId: joinMergeId }
          ]
        }),
        size: 0,
        visualization: 'table',
        noDataMessage: noDataMessage || 'No AWS-related Sentinel Analytic Rules are currently installed in this workspace, or caller lacks Microsoft Sentinel Reader permission.',
        gridSettings: { filter: true, rowLimit: 5000, formatters: defaultGridFormatters },
        showExportToExcel: true
      },
      conditionalVisibility: runGate,
      name: finalName
    }
  ];
};

const uebaSectionOverviewMarkdown = [
  '### 🧠 Section Overview: What You See in AWS UEBA, Behaviors Layer (Network & Cloud) & Anomalies',
  'Microsoft Sentinel provides **three complementary behavioral & machine-learning layers** for AWS that enrich and complement deterministic KQL rules:',
  '',
  '| Sentinel Capability & Portal Toggle | Backing Workspace Tables | AWS Telemetry & High-Value Security Use Cases |',
  '|---|---|---|',
  '| **1. UEBA `New! Behaviors layer` — AWS CloudTrail Network Layer**<br>*(Defender Portal -> Sentinel -> UEBA -> New! Behaviors layer -> Enable Behaviors layer -> `AWS Cloud Trail`)* | `SentinelBehaviorInfo` + `SentinelBehaviorEntities` *(or `BehaviorInfo` + `BehaviorEntities` in Unified Hunting)* | **49 Built-in AWS Network-Layer Behaviors:**<br>• **Logging & Visibility Evasion:** Repeated VPC Flow Logs deletion (`BehaviorRepeatedFlowLogsDeletion`), Traffic Mirroring session tampering (`BehaviorMirrorSessionErrorEnumeration`), Network Insights deletion.<br>• **Perimeter & Firewall Exposure:** Rapid Security Group ingress/egress changes (`BehaviorRapidRuleChange`), remote admin port exposure (`BehaviorRemoteAccessExposure`), Network ACL bursts (`BehaviorEc2AclTerraformBurst`).<br>• **Routing, Gateways & Lateral Movement:** Internet/Customer/Virtual Private Gateway attachment (`BehaviorGatewayAttach`, `BehaviorVpcGatewayAttachment`), Transit Gateway route manipulation (`BehaviorTransitGatewayRouteManipulation`), bulk subnet route-table swaps (`BehaviorBulkRouteTableReassignment`), VPC Peering + remote DNS enablement (`BehaviorVPCPeeringDNSResolution`), cross-account ENI attach (`BehaviorCrossAccountInterfaceAttach`), and VPC Endpoint permission changes (`BehaviorVpcEndpointPermissionChange`). |',
  '| **2. UEBA `New! Behaviors layer` — Multi-Service & Anomalies-on-Behaviors**<br>*(184 Total AWS CloudTrail Behaviors across EC2, IAM, S3, EKS, Secrets Manager)* | `SentinelBehaviorInfo` (`Insights` & `AdditionalFields["ueba.enrichments"]`) | Summarizes noisy raw CloudTrail sequences into plain-language *"who did what to whom"* stories with MITRE ATT&CK tags AND evaluates **`Insights.Explainability`** (`FirstSeen` action/country/ISP/`AmazonResource`, `HighVolumeAnomaly`, `UncommonValue`, `ThreatIntel` C2/Botnet/Honeypot match) + ISP/Geo enrichments. *(Requires Entra ID **Security Administrator** / **Global Administrator** + **Microsoft Sentinel Contributor** to toggle on; billed at standard Log Analytics ingestion rates).* |',
  '| **3. Classic UEBA — `AWS Cloud Trail` & `AWS Guard Duty`**<br>*(Sentinel -> UEBA -> Connect data sources -> `AWS Cloud Trail` + `AWS Guard Duty`)* | `BehaviorAnalytics` | • **`AWSCloudTrail`:** Profiles `ConsoleLogin` (`signin.amazonaws.com` with valid `UserIdentityPrincipalid`) against user & peer-group baselines, assigning **`InvestigationPriority` (`0–10`)**, first-time country/ISP/device flags (`ActivityInsights`), and user `BlastRadius` (`UsersInsights`).<br>• **`AWSGuardDuty`:** Profiles identity-associated GuardDuty findings (`accessKeyDetails.principalId`) against historical & peer activity to elevate multi-signal compromises. |',
  '| **4. UEBA & 21-Day ML AWS `Anomalies`**<br>*(Sentinel -> Analytics -> Anomalies)* | `Anomalies` | **8 Built-in AWS Anomaly Detections:**<br>1. *UEBA Anomalous Logon in AwsCloudTrail* (`T1078`)<br>2. *UEBA Anomalous Federated or SAML Identity Activity in AwsCloudTrail* (`T1078`, `T1550`)<br>3. *UEBA Anomalous STS AssumeRole Behavior in AwsCloudTrail* (`T1548`, `T1078`)<br>4. *UEBA Anomalous IAM Privilege Modification in AwsCloudTrail* (`T1136`, `T1098`)<br>5. *UEBA Anomalous Secret or KMS Key Access in AwsCloudTrail* (`T1555`)<br>6. *UEBA Anomalous GuardDuty Finding Activity in AWS* (`T1078.004`, `T1110`, `T1087.004`, `T1567.002`)<br>7. *Suspicious volume of AWS API calls from Non-AWS source IP address* (21d ML baseline)<br>8. *Suspicious volume of AWS write API calls from a user account* (21d ML baseline) |'
].join('\n');

const buildUebaReadinessKql = timeSetup => `${timeSetup}
let ExpectedLayers = datatable(Order:int, LayerName:string, BackingTables:string, PortalSetting:string)[
    1, "Classic UEBA — AWS CloudTrail", "BehaviorAnalytics", "Sentinel -> UEBA -> Connect data sources -> AWS Cloud Trail",
    2, "Classic UEBA — AWS GuardDuty", "BehaviorAnalytics", "Sentinel -> UEBA -> Connect data sources -> AWS Guard Duty",
    3, "UEBA & ML Anomalies — AWS CloudTrail & GuardDuty", "Anomalies", "Sentinel -> Analytics -> Anomaly rules (Production / Flighting)",
    4, "New! UEBA Behaviors Layer — AWS CloudTrail (184 Behaviors)", "SentinelBehaviorInfo / BehaviorInfo", "Sentinel -> UEBA -> New! Behaviors layer -> Enable + AWS Cloud Trail",
    5, "New! UEBA Behaviors Entities — Amazon Web Services", "SentinelBehaviorEntities / BehaviorEntities", "Populated automatically when UEBA Behaviors layer processes AWSCloudTrail"
];
let Observed = union isfuzzy=true
    (datatable(LayerName:string, TimeGenerated:datetime, Signal:string)[]),
    (BehaviorAnalytics | where TimeGenerated between (Start .. End)
     | where NativeTableName == "AWSCloudTrail" or EventSource has "CloudTrail" or (EventVendor has_any ("AWS", "Amazon") and ActivityType has_any ("LogOn", "SignIn", "ConsoleLogin"))
     | project LayerName="Classic UEBA — AWS CloudTrail", TimeGenerated, Signal=coalesce(ActivityType, ActionType)),
    (BehaviorAnalytics | where TimeGenerated between (Start .. End)
     | where NativeTableName == "AWSGuardDuty" or EventSource has "GuardDuty"
     | project LayerName="Classic UEBA — AWS GuardDuty", TimeGenerated, Signal=coalesce(ActivityType, ActionType)),
    (Anomalies | where TimeGenerated between (Start .. End)
     | where AnomalyTemplateName has_any ("AwsCloudTrail", "AWS", "GuardDuty") or RuleName has_any ("AwsCloudTrail", "AWS", "GuardDuty")
     | project LayerName="UEBA & ML Anomalies — AWS CloudTrail & GuardDuty", TimeGenerated, Signal=coalesce(AnomalyTemplateName, RuleName)),
    (SentinelBehaviorInfo | where TimeGenerated between (Start .. End)
     | where DataSources has_any ("AWS", "CloudTrail", "Amazon") or AdditionalFields has "AWSCloudTrail"
     | project LayerName="New! UEBA Behaviors Layer — AWS CloudTrail (184 Behaviors)", TimeGenerated, Signal=ActionType),
    (BehaviorInfo | where TimeGenerated between (Start .. End)
     | where ServiceSource == "Microsoft Sentinel" and (DataSources has_any ("AWS", "CloudTrail", "Amazon") or AdditionalFields has "AWSCloudTrail")
     | project LayerName="New! UEBA Behaviors Layer — AWS CloudTrail (184 Behaviors)", TimeGenerated, Signal=ActionType),
    (SentinelBehaviorEntities | where TimeGenerated between (Start .. End)
     | where CloudPlatform =~ "Amazon Web Services" or DataSources has_any ("AWS", "CloudTrail")
     | project LayerName="New! UEBA Behaviors Entities — Amazon Web Services", TimeGenerated, Signal=coalesce(CloudResourceType, EntityType))
| summarize AwsRows=count(), DistinctPatterns=dcount(Signal), LastEventUtc=max(TimeGenerated), SamplePatterns=make_set(Signal, 8)
    by LayerName;
ExpectedLayers
| join kind=leftouter Observed on LayerName
| extend LayerStatus = iff(coalesce(AwsRows, 0) > 0, "🟢 ACTIVE: AWS behavioral records observed", "🟡 NO_ROWS_IN_WINDOW: Enable toggle in UEBA settings or widen TimeRange"),
    FreshnessMin = iff(isnull(LastEventUtc), -1.0, round(datetime_diff('second', now(), LastEventUtc) / 60.0, 1))
| order by Order asc
| project LayerName, LayerStatus, AwsRows=coalesce(AwsRows, long(0)), DistinctPatterns=coalesce(DistinctPatterns, long(0)),
    LastEventUtc, FreshnessMin, BackingTables, PortalSetting, SamplePatterns`;

const buildUebaNetworkLayerKql = (timeSetup, accountFilterExpr = 'true') => `${timeSetup}
let NetworkBehaviorActions = dynamic([
    "BehaviorAwsVpnVpcEnumeration", "BehaviorBulkRouteTableReassignment", "BehaviorCloudCidrAllocation",
    "BehaviorCloudIPAMEnumeration", "BehaviorCloudPermissionDiscovery", "BehaviorCloudTopologyEnumeration",
    "BehaviorConcentratedRouteChanges", "BehaviorCrossAccountInterfaceAttach", "BehaviorEc2AclTerraformBurst",
    "BehaviorEc2InterfacePermissionDiscovery", "BehaviorEc2NetworkEnumeration", "BehaviorEndpointCreationEnumeration",
    "BehaviorEphemeralS3Endpoint", "BehaviorGatewayAttach", "BehaviorGatewayEnumerationBurst",
    "BehaviorGatewayEnumerationModification", "BehaviorGatewayPropagationToggle", "BehaviorIaCSecurityGroupManagement",
    "BehaviorIpv6PoolAssignment", "BehaviorMulticastGroupEnumeration", "BehaviorNetworkEnumerationBlocked",
    "BehaviorNetworkInterfaceRapidReattach", "BehaviorNetworkVisibilityEnumeration", "BehaviorPrivateConnectivityEnumeration",
    "BehaviorPrivateEndpointEnumeration", "BehaviorRapidNetworkInsightsDeletion", "BehaviorRapidRuleChange",
    "BehaviorRemoteAccessExposure", "BehaviorRepeatedEC2PolicyUnauthorized", "BehaviorRepeatedFlowLogsDeletion",
    "BehaviorRepeatedMirrorSessionFailures", "BehaviorRepeatedNetworkAnalysisAdmin", "BehaviorRepeatedNetworkInterfaceModificationFailures",
    "BehaviorSubnetEIPReconfig", "BehaviorTransitGatewayConfigBurst", "BehaviorTransitGatewayEnumeration",
    "BehaviorTransitGatewayRouteManipulation", "BehaviorTransitGatewayRouteModification", "BehaviorVPCDefaultRouteTableDeletion",
    "BehaviorVPCPeeringDNSResolution", "BehaviorVpcBlockAccessEnumeration", "BehaviorVpcBulkDeletion",
    "BehaviorVpcCidrReassignment", "BehaviorVpcEndpointAdminActivity", "BehaviorVpcEndpointPermissionChange",
    "BehaviorVpcEndpointServiceCreation", "BehaviorVpcGatewayAttachment", "BehaviorVpcSubnetDeletion"
]);
let UebaNetBehaviors = union isfuzzy=true
    (datatable(TimeGenerated:datetime, BehaviorId:string, ActionType:string, Title:string, Categories:string, AttackTechniques:string, DataSources:string, Description:string, Insights:string, AdditionalFields:string, AccountUpn:string, AccountObjectId:string)[]),
    (SentinelBehaviorInfo | where TimeGenerated between (Start .. End)
     | project TimeGenerated, BehaviorId, ActionType, Title, Categories, AttackTechniques, DataSources, Description, Insights, AdditionalFields, AccountUpn, AccountObjectId),
    (BehaviorInfo | where TimeGenerated between (Start .. End) and ServiceSource == "Microsoft Sentinel"
     | project TimeGenerated, BehaviorId, ActionType, Title=tostring(column_ifexists("Title", ActionType)), Categories, AttackTechniques, DataSources, Description, Insights=tostring(column_ifexists("Insights", "")), AdditionalFields, AccountUpn, AccountObjectId)
| where DataSources has_any ("AWS", "CloudTrail", "Amazon") or AdditionalFields has "AWSCloudTrail"
| where ActionType in (NetworkBehaviorActions)
    or Title has_any ("VPC", "Security Group", "Network ACL", "Transit Gateway", "Internet Gateway", "Route Table", "Flow Logs", "Network Interface", "Peering", "Traffic Mirroring", "Endpoint")
| extend Enrich = parse_json(AdditionalFields)["ueba.enrichments"]
| extend AnomalyFlags = strcat_delim(",",
    iff(Insights has "FirstSeen", "FirstSeen", ""),
    iff(Insights has "HighVolumeAnomaly", "HighVolumeAnomaly", ""),
    iff(Insights has "UncommonValue", "UncommonValue", ""),
    iff(Insights has "ThreatIntel" or isnotempty(tostring(Enrich.ThreatIntelIndicatorType)), "ThreatIntelMatch", ""))
| project TimeGenerated, SourceLayer="🧠 UEBA Behaviors Layer (SentinelBehaviorInfo)",
    NetworkBehavior=coalesce(iff(isnotempty(Title), Title, ""), ActionType),
    ActionOrApi=ActionType, Actor=coalesce(iff(isnotempty(AccountUpn), AccountUpn, ""), AccountObjectId, "See BehaviorEntities"),
    AWSAccountOrScope="AWSCloudTrail", SourceIpOrIsp=strcat(tostring(Enrich.IPLocation), " ", tostring(Enrich.ISP)),
    MitreMapping=strcat(Categories, " | ", AttackTechniques),
    AnomalyInsights=iff(isnotempty(AnomalyFlags), strcat("🔴 ", AnomalyFlags), "🟢 Neutral Behavior Summary"),
    Summary=Description;
let RawCloudTrailNetFallback = union isfuzzy=true
    (datatable(TimeGenerated:datetime, EventSource:string, EventName:string, RecipientAccountId:string, AWSRegion:string, UserIdentityArn:string, SourceIpAddress:string, ErrorCode:string)[]),
    (AWSCloudTrail | where TimeGenerated between (Start .. End)
     | project TimeGenerated, EventSource, EventName, RecipientAccountId, AWSRegion, UserIdentityArn, SourceIpAddress, ErrorCode)
| where (${accountFilterExpr}) and EventSource == "ec2.amazonaws.com"
| where EventName in (
    "DeleteFlowLogs", "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
    "CreateNetworkAclEntry", "ReplaceNetworkAclEntry", "CreateInternetGateway", "AttachInternetGateway", "DetachInternetGateway",
    "AcceptVpcPeeringConnection", "CreateVpcPeeringConnection", "ModifyVpcPeeringConnectionOptions",
    "CreateTransitGatewayRoute", "ReplaceTransitGatewayRoute", "CreateRoute", "ReplaceRoute", "DeleteRouteTable",
    "CreateVpcEndpoint", "ModifyVpcEndpoint", "ModifyVpcEndpointServicePermissions", "AttachNetworkInterface",
    "CreateTrafficMirrorSession", "DeleteTrafficMirrorSession")
| summarize LastTime=max(TimeGenerated), Calls=count(), Denied=countif(isnotempty(ErrorCode)), Regions=make_set(AWSRegion, 10)
    by RecipientAccountId, EventName, UserIdentityArn, SourceIpAddress
| extend NetUseCase = case(
    EventName == "DeleteFlowLogs" or EventName has "TrafficMirror", "🔴 Defense Evasion: Flow Log / Traffic Mirror Tampering",
    EventName has "SecurityGroup" or EventName has "NetworkAcl", "🟠 Firewall / Perimeter Rule Modification",
    EventName has "Peering" or EventName == "AttachNetworkInterface", "🟠 Lateral Movement / Cross-VPC Connectivity",
    EventName has "Gateway" or EventName has "Route", "🟡 VPC Routing & Internet/TGW Egress Path Change",
    "🟡 VPC Endpoint / Private Connectivity Modification")
| project TimeGenerated=LastTime, SourceLayer="📡 AWSCloudTrail Network Control-Plane (Live Fallback)",
    NetworkBehavior=NetUseCase, ActionOrApi=EventName, Actor=UserIdentityArn,
    AWSAccountOrScope=RecipientAccountId, SourceIpOrIsp=SourceIpAddress,
    MitreMapping=iff(EventName == "DeleteFlowLogs", "Defense Evasion | T1562.008", "Cloud Network Control Plane | T1578"),
    AnomalyInsights=iff(Denied > 0, strcat("🟠 Calls=", Calls, " Denied=", Denied), strcat("🔵 Calls=", Calls, " Denied=0")),
    Summary=strcat("Regions=", tostring(Regions));
union UebaNetBehaviors, RawCloudTrailNetFallback
| order by SourceLayer desc, TimeGenerated desc`;

const buildUebaClassicPriorityKql = timeSetup => `${timeSetup}
union isfuzzy=true
    (datatable(TimeGenerated:datetime, NativeTableName:string, EventSource:string, EventVendor:string, ActivityType:string, ActionType:string, InvestigationPriority:int, UserPrincipalName:string, ActorPrincipalName:string, UserName:string, ActorName:string, SourceIPAddress:string, SourceIPLocation:string, ActivityInsights:dynamic, UsersInsights:dynamic, SourceRecordId:string)[]),
    (BehaviorAnalytics | where TimeGenerated between (Start .. End)
     | project TimeGenerated, NativeTableName, EventSource, EventVendor, ActivityType, ActionType, InvestigationPriority=toint(InvestigationPriority), UserPrincipalName, ActorPrincipalName, UserName, ActorName, SourceIPAddress, SourceIPLocation, ActivityInsights=todynamic(ActivityInsights), UsersInsights=todynamic(UsersInsights), SourceRecordId)
| where NativeTableName in ("AWSCloudTrail", "AWSGuardDuty")
    or EventSource has_any ("AWS", "CloudTrail", "GuardDuty")
    or EventVendor has_any ("AWS", "Amazon")
| extend AwsSource = case(
    NativeTableName == "AWSGuardDuty" or EventSource has "GuardDuty", "AWS GuardDuty UEBA",
    "AWS CloudTrail UEBA (ConsoleLogin)"),
    Actor = coalesce(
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
| project TimeGenerated, PriorityLevel, AwsSource, InvestigationPriority, Actor, ActivityType, ActionType,
    SourceIPAddress, SourceIPLocation, IsNewCountry, UncommonForPeers, BlastRadius,
    ActivityInsights, UsersInsights, SourceRecordId
| order by InvestigationPriority desc, TimeGenerated desc`;

const buildUebaAwsAnomaliesKql = timeSetup => `${timeSetup}
union isfuzzy=true
    (datatable(TimeGenerated:datetime, RuleStatus:string, Score:real, AnomalyTemplateName:string, RuleName:string, UserPrincipalName:string, UserName:string, SourceIpAddress:string, SourceLocation:dynamic, Tactics:string, Techniques:string, Description:string, AnomalyReasons:dynamic, AnomalyDetails:dynamic, Entities:dynamic)[]),
    (Anomalies | where TimeGenerated between (Start .. End)
     | project TimeGenerated, RuleStatus, Score=todouble(Score), AnomalyTemplateName, RuleName, UserPrincipalName, UserName, SourceIpAddress, SourceLocation=todynamic(SourceLocation), Tactics, Techniques, Description, AnomalyReasons=todynamic(AnomalyReasons), AnomalyDetails=todynamic(AnomalyDetails), Entities=todynamic(Entities))
| where AnomalyTemplateName has_any ("AwsCloudTrail", "AWS", "GuardDuty")
    or RuleName has_any ("AwsCloudTrail", "AWS", "GuardDuty")
    or Description has_any ("AWS CloudTrail", "AWS GuardDuty", "AWS Security Token Service", "AWS Secrets Manager")
| extend AwsAnomalyDomain = case(
    AnomalyTemplateName has "GuardDuty" or RuleName has "GuardDuty", "🔴 AWS GuardDuty UEBA Anomaly",
    AnomalyTemplateName has "AssumeRole", "🟠 AWS STS AssumeRole UEBA Anomaly",
    AnomalyTemplateName has "Secret" or AnomalyTemplateName has "KMS", "🔴 AWS Secrets/KMS UEBA Anomaly",
    AnomalyTemplateName has "Privilege" or AnomalyTemplateName has "IAM", "🔴 AWS IAM Privilege UEBA Anomaly",
    AnomalyTemplateName has "Federated" or AnomalyTemplateName has "SAML", "🟠 AWS Federated/SAML UEBA Anomaly",
    AnomalyTemplateName has "Logon", "🟠 AWS ConsoleLogin UEBA Anomaly",
    "🟡 AWS 21-Day ML Volume Anomaly"),
    Actor = coalesce(iff(isnotempty(UserPrincipalName), UserPrincipalName, ""), UserName)
| project TimeGenerated, AwsAnomalyDomain, RuleStatus, Score=round(Score, 2),
    AnomalyName=coalesce(iff(isnotempty(AnomalyTemplateName), AnomalyTemplateName, ""), RuleName),
    Actor, SourceIpAddress, SourceLocation, Tactics, Techniques, Description, AnomalyReasons, Entities
| order by Score desc, TimeGenerated desc`;

const buildUebaAllBehaviorsExplorerKql = timeSetup => `${timeSetup}
let AwsBehaviors = union isfuzzy=true
    (datatable(TimeGenerated:datetime, BehaviorId:string, Title:string, ActionType:string, Categories:string, AttackTechniques:string, DataSources:string, Description:string, Insights:string, AdditionalFields:string, AccountUpn:string)[]),
    (SentinelBehaviorInfo | where TimeGenerated between (Start .. End)
     | project TimeGenerated, BehaviorId, Title, ActionType, Categories, AttackTechniques, DataSources, Description, Insights, AdditionalFields, AccountUpn),
    (BehaviorInfo | where TimeGenerated between (Start .. End) and ServiceSource == "Microsoft Sentinel"
     | project TimeGenerated, BehaviorId, Title=tostring(column_ifexists("Title", ActionType)), ActionType, Categories, AttackTechniques, DataSources, Description, Insights=tostring(column_ifexists("Insights", "")), AdditionalFields, AccountUpn)
| where DataSources has_any ("AWS", "CloudTrail", "Amazon") or AdditionalFields has "AWSCloudTrail";
let AwsEntities = union isfuzzy=true
    (datatable(BehaviorId:string, EntityType:string, EntityRole:string, CloudPlatform:string, CloudResource:string, CloudResourceType:string, CloudSubscriptionId:string, AccountName:string, RemoteIP:string)[]),
    (SentinelBehaviorEntities | where TimeGenerated between (Start .. End)
     | project BehaviorId, EntityType, EntityRole, CloudPlatform, CloudResource, CloudResourceType, CloudSubscriptionId, AccountName, RemoteIP),
    (BehaviorEntities | where TimeGenerated between (Start .. End) and ServiceSource == "Microsoft Sentinel"
     | project BehaviorId, EntityType, EntityRole, CloudPlatform="Amazon Web Services", CloudResource="", CloudResourceType="", CloudSubscriptionId="", AccountName, RemoteIP)
| summarize InvolvedEntities=make_set_if(strcat(EntityType, ":", coalesce(iff(isnotempty(CloudResource), CloudResource, ""), iff(isnotempty(AccountName), AccountName, ""), RemoteIP)), isnotempty(EntityType), 10),
    AwsAccountIds=make_set_if(CloudSubscriptionId, isnotempty(CloudSubscriptionId), 5),
    RemoteIps=make_set_if(RemoteIP, isnotempty(RemoteIP), 5)
    by BehaviorId;
AwsBehaviors
| join kind=leftouter AwsEntities on BehaviorId
| extend Enrich = parse_json(AdditionalFields)["ueba.enrichments"]
| extend ServiceLayer = case(
    ActionType has_any ("Vpc", "Gateway", "Route", "Network", "Mirror", "Subnet", "Peering", "FlowLogs", "RuleChange", "RemoteAccess"), "EC2 / VPC Network Layer",
    ActionType has_any ("S3", "StorageLens", "ObjectLock"), "Amazon S3 Storage Layer",
    ActionType has_any ("Secret", "Kms"), "Secrets Manager & KMS Layer",
    ActionType has "EKS", "Amazon EKS Container Layer",
    "AWS IAM, STS & Compute Layer"),
    ExplainabilityBadges = strcat_delim(",",
        iff(Insights has "FirstSeen", "FirstSeen", ""),
        iff(Insights has "HighVolumeAnomaly", "HighVolumeAnomaly", ""),
        iff(Insights has "UncommonValue", "UncommonValue", ""),
        iff(Insights has "ThreatIntel", "ThreatIntel", ""))
| project TimeGenerated, ServiceLayer, Title, ActionType, ExplainabilityBadges,
    Categories, AttackTechniques, AccountUpn, AwsAccountIds, RemoteIps,
    IPLocation=tostring(Enrich.IPLocation), ISP=tostring(Enrich.ISP),
    ThreatIntelType=tostring(Enrich.ThreatIntelIndicatorType),
    InvolvedEntities, Description, BehaviorId
| order by isnotempty(ExplainabilityBadges) desc, TimeGenerated desc`;

const buildCrossCloudKpiTilesKql = (timeSetup, accountSetup, safeTrailSetup, identityMapSetup) => `${timeSetup}
${accountSetup}
${safeTrailSetup}
${identityMapSetup}
let ScopedTrail = SafeCloudTrail
| where UseAllAccounts or RecipientAccountId == AccountFilter or UserIdentityAccountId == AccountFilter;
let DeniedCalls = toscalar(ScopedTrail | where isnotempty(ErrorCode) | count);
let CrossAcctSecrets = toscalar(ScopedTrail
| where EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue" and isempty(ErrorCode)
    and isnotempty(UserIdentityAccountId) and UserIdentityAccountId != RecipientAccountId | count);
let UnmappedKeys = toscalar(ScopedTrail
| where isnotempty(UserIdentityAccessKeyId) and isnotempty(UserIdentityArn)
| distinct AWSAccountId=UserIdentityAccountId, AwsAccessKeyId=UserIdentityAccessKeyId, AwsPrincipalArn=UserIdentityArn
| join kind=leftanti IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn | count);
let GeoCountries = toscalar(ScopedTrail
| where isnotempty(SourceIpAddress) and isnotnull(parse_ipv4(SourceIpAddress)) and not(ipv4_is_private(SourceIpAddress))
| extend Country = tostring(geo_info_from_ip_address(SourceIpAddress).country)
| where isnotempty(Country)
| summarize dcount(Country));
let HighAlerts = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime, SystemAlertId:string, AlertSeverity:string, AlertName:string, ProductName:string)[]),
  (SecurityAlert | where TimeGenerated between (Start .. End) | project TimeGenerated, SystemAlertId, AlertSeverity, AlertName, ProductName)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| where (ProductName has_any ("AWS", "GuardDuty") or AlertName has "AWS") and AlertSeverity in ("High", "Critical")
| count);
let UebaSignals = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime)[]),
  (Anomalies | where TimeGenerated between (Start .. End) and (AnomalyTemplateName has_any ("AwsCloudTrail", "AWS", "GuardDuty") or RuleName has_any ("AwsCloudTrail", "AWS", "GuardDuty")) | project TimeGenerated),
  (SentinelBehaviorInfo | where TimeGenerated between (Start .. End) and (DataSources has_any ("AWS", "CloudTrail") or AdditionalFields has "AWSCloudTrail") | project TimeGenerated)
| count);
print
  M1 = "🔴 High/Critical AWS Alerts", V1 = HighAlerts,
  M2 = "❌ AccessDenied API Calls", V2 = DeniedCalls,
  M3 = "🟠 Unmapped Active AWS Keys", V3 = UnmappedKeys,
  M4 = "🔑 Cross-Account Secret Reads", V4 = CrossAcctSecrets,
  M5 = "🌍 External Source Countries", V5 = GeoCountries,
  M6 = "🧠 UEBA & Anomaly Signals", V6 = UebaSignals
| project Metric = pack_array(M1, M2, M3, M4, M5, M6),
    Value = pack_array(V1, V2, V3, V4, V5, V6)
| mv-expand Metric to typeof(string), Value to typeof(long)`;

const buildSecOpsKpiTilesKql = () => `let GdHigh = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime, Id:string, AccountId:string, Region:string, ServiceDetails:dynamic, Severity:real)[]),
  (AWSGuardDuty | where TimeGenerated between (Start .. End) | project TimeGenerated, Id, AccountId, Region, ServiceDetails=todynamic(ServiceDetails), Severity=todouble(Severity))
| where (AccountFilter == "*" or AccountId == AccountFilter) and (RegionFilter == "*" or Region == RegionFilter)
| summarize arg_max(TimeGenerated, *) by Id
| where tobool(ServiceDetails.archived) != true and Severity >= 7.0
| count);
let OpenIncidents = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime, IncidentName:string, Status:string, Title:string)[]),
  (SecurityIncident | where TimeGenerated between (Start .. End) | project TimeGenerated, IncidentName, Status, Title)
| summarize arg_max(TimeGenerated, *) by IncidentName
| where Status != "Closed" and Title has_any ("AWS", "GuardDuty", "CloudTrail", "Route 53", "VPC", "S3", "EKS")
| count);
let Trail = union isfuzzy=true
  (datatable(TimeGenerated:datetime, RecipientAccountId:string, AWSRegion:string, UserIdentityType:string, SessionMfaAuthenticated:string, ReadOnly:bool, EventSource:string, EventName:string, ErrorCode:string, SourceIpAddress:string)[]),
  (AWSCloudTrail | where TimeGenerated between (Start .. End)
   | project TimeGenerated, RecipientAccountId, AWSRegion, UserIdentityType, SessionMfaAuthenticated=tostring(SessionMfaAuthenticated), ReadOnly, EventSource, EventName, ErrorCode, SourceIpAddress)
| where (AccountFilter == "*" or RecipientAccountId == AccountFilter) and (RegionFilter == "*" or AWSRegion == RegionFilter);
let RootOrNoMfa = toscalar(Trail | where UserIdentityType =~ "Root" or (tolower(SessionMfaAuthenticated) != "true" and ReadOnly == false and EventSource in ("iam.amazonaws.com", "kms.amazonaws.com", "cloudtrail.amazonaws.com")) | count);
let DeniedCalls = toscalar(Trail | where isnotempty(ErrorCode) | count);
let ExternalCountries = toscalar(Trail | where isnotempty(SourceIpAddress) and isnotnull(parse_ipv4(SourceIpAddress)) and not(ipv4_is_private(SourceIpAddress))
| extend Country = tostring(geo_info_from_ip_address(SourceIpAddress).country) | where isnotempty(Country) | summarize dcount(Country));
let UebaAnom = toscalar(union isfuzzy=true
  (datatable(TimeGenerated:datetime)[]),
  (Anomalies | where TimeGenerated between (Start .. End) and (AnomalyTemplateName has_any ("AwsCloudTrail", "AWS", "GuardDuty") or RuleName has_any ("AwsCloudTrail", "AWS", "GuardDuty")) | project TimeGenerated),
  (SentinelBehaviorInfo | where TimeGenerated between (Start .. End) and (DataSources has_any ("AWS", "CloudTrail") or AdditionalFields has "AWSCloudTrail") | project TimeGenerated)
| count);
print
  M1 = "🔴 High/Critical GuardDuty", V1 = GdHigh,
  M2 = "🚨 Open AWS Incidents", V2 = OpenIncidents,
  M3 = "👑 Root / No-MFA Mutations", V3 = RootOrNoMfa,
  M4 = "❌ AccessDenied API Calls", V4 = DeniedCalls,
  M5 = "🌍 External Geo Countries", V5 = ExternalCountries,
  M6 = "🧠 UEBA & Anomaly Signals", V6 = UebaAnom
| project Metric = pack_array(M1, M2, M3, M4, M5, M6),
    Value = pack_array(V1, V2, V3, V4, V5, V6)
| mv-expand Metric to typeof(string), Value to typeof(long)`;

const buildGeoActivityMapKql = (headerSetup, accountFilterExpr = 'true') => `${headerSetup}
union isfuzzy=true
  (datatable(TimeGenerated:datetime, RecipientAccountId:string, UserIdentityAccountId:string, SourceIpAddress:string, ErrorCode:string, ReadOnly:bool, UserIdentityArn:string)[]),
  (AWSCloudTrail | where TimeGenerated between (Start .. End)
   | project TimeGenerated, RecipientAccountId, UserIdentityAccountId, SourceIpAddress, ErrorCode, ReadOnly, UserIdentityArn)
| where (${accountFilterExpr})
| where isnotempty(SourceIpAddress) and isnotnull(parse_ipv4(SourceIpAddress)) and not(ipv4_is_private(SourceIpAddress))
| extend Geo = geo_info_from_ip_address(SourceIpAddress)
| extend Country = tostring(Geo.country),
    City = coalesce(iff(isnotempty(tostring(Geo.city)), tostring(Geo.city), ""), tostring(Geo.country)),
    Latitude = todouble(Geo.latitude),
    Longitude = todouble(Geo.longitude)
| where isnotnull(Latitude) and isnotnull(Longitude) and isnotempty(City)
| summarize TotalEvents = count(),
    DeniedCalls = countif(isnotempty(ErrorCode)),
    MutatingCalls = countif(ReadOnly == false),
    UniqueIps = dcount(SourceIpAddress),
    UniquePrincipals = dcount(UserIdentityArn)
    by Country, City, Latitude, Longitude
| extend RiskRate = round(todouble(DeniedCalls + MutatingCalls) / todouble(max_of(TotalEvents, 1)) * 100.0, 2)
| order by TotalEvents desc`;

const buildGeoAttackOriginsMapKql = (headerSetup, accountFilterExpr = 'true') => `${headerSetup}
let SuspiciousTrailIps = union isfuzzy=true
  (datatable(TimeGenerated:datetime, RecipientAccountId:string, UserIdentityAccountId:string, SourceIpAddress:string, ErrorCode:string, EventSource:string, EventName:string, UserIdentityType:string, UserIdentityArn:string)[]),
  (AWSCloudTrail | where TimeGenerated between (Start .. End)
   | project TimeGenerated, RecipientAccountId, UserIdentityAccountId, SourceIpAddress, ErrorCode, EventSource, EventName, UserIdentityType, UserIdentityArn)
| where (${accountFilterExpr})
| where isnotempty(SourceIpAddress) and isnotnull(parse_ipv4(SourceIpAddress)) and not(ipv4_is_private(SourceIpAddress))
| where isnotempty(ErrorCode)
    or UserIdentityType =~ "Root"
    or (EventSource == "secretsmanager.amazonaws.com" and EventName == "GetSecretValue")
    or (EventSource == "iam.amazonaws.com" and EventName in ("CreateAccessKey", "CreateLoginProfile", "AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy", "UpdateAssumeRolePolicy"))
| project SourceIp = SourceIpAddress, TargetKey = coalesce(UserIdentityArn, RecipientAccountId), Weight = iff(UserIdentityType =~ "Root" or EventName == "GetSecretValue", 5, 1);
let GdRemoteIps = union isfuzzy=true
  (datatable(TimeGenerated:datetime, Id:string, AccountId:string, ServiceDetails:dynamic)[]),
  (AWSGuardDuty | where TimeGenerated between (Start .. End) | project TimeGenerated, Id, AccountId, ServiceDetails=todynamic(ServiceDetails))
| summarize arg_max(TimeGenerated, *) by Id
| extend SourceIp = coalesce(
    iff(isnotempty(tostring(ServiceDetails.action.awsApiCallAction.remoteIpDetails.ipAddressV4)), tostring(ServiceDetails.action.awsApiCallAction.remoteIpDetails.ipAddressV4), ""),
    tostring(ServiceDetails.action.networkConnectionAction.remoteIpDetails.ipAddressV4))
| where isnotempty(SourceIp) and isnotnull(parse_ipv4(SourceIp)) and not(ipv4_is_private(SourceIp))
| project SourceIp, TargetKey = AccountId, Weight = 10;
union SuspiciousTrailIps, GdRemoteIps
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

const buildGeoTopThreatIpsTableKql = (headerSetup, identityMapSetup, accountFilterExpr = 'true') => `${headerSetup}
${identityMapSetup}
let AwsByIp = union isfuzzy=true
  (datatable(TimeGenerated:datetime, RecipientAccountId:string, UserIdentityAccountId:string, UserIdentityAccessKeyId:string, UserIdentityArn:string, UserIdentityType:string, SourceIpAddress:string, EventSource:string, EventName:string, ReadOnly:bool, ErrorCode:string)[]),
  (AWSCloudTrail | where TimeGenerated between (Start .. End)
   | project TimeGenerated, RecipientAccountId, UserIdentityAccountId, UserIdentityAccessKeyId, UserIdentityArn, UserIdentityType, SourceIpAddress, EventSource, EventName, ReadOnly, ErrorCode)
| where (${accountFilterExpr})
| where isnotempty(SourceIpAddress) and isnotnull(parse_ipv4(SourceIpAddress)) and not(ipv4_is_private(SourceIpAddress))
| extend AWSAccountId = UserIdentityAccountId, AwsAccessKeyId = UserIdentityAccessKeyId, AwsPrincipalArn = UserIdentityArn
| join kind=leftouter IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| summarize AwsEvents = count(),
    DeniedCalls = countif(isnotempty(ErrorCode)),
    MutatingCalls = countif(ReadOnly == false),
    SecretOrIamCalls = countif(EventName == "GetSecretValue" or (EventSource == "iam.amazonaws.com" and ReadOnly == false) or UserIdentityType =~ "Root"),
    MappedEvents = countif(isnotempty(EntraObjectId)),
    TargetAwsAccounts = dcount(RecipientAccountId),
    SamplePrincipals = make_set(UserIdentityArn, 5),
    SampleApis = make_set(EventName, 8)
    by SourceIp = SourceIpAddress;
let EntraByIp = union isfuzzy=true
  (datatable(IPAddress:string, Principal:string)[]),
  (SigninLogs | where TimeGenerated between (Start .. End) | project IPAddress, Principal=UserPrincipalName),
  (AADNonInteractiveUserSignInLogs | where TimeGenerated between (Start .. End) | project IPAddress, Principal=UserPrincipalName),
  (AADServicePrincipalSignInLogs | where TimeGenerated between (Start .. End) | project IPAddress, Principal=ServicePrincipalName)
| where isnotempty(IPAddress) and isnotnull(parse_ipv4(IPAddress)) and not(ipv4_is_private(IPAddress))
| summarize EntraSignIns = count(), EntraPrincipals = make_set(Principal, 5) by SourceIp = IPAddress;
AwsByIp
| join kind=leftouter EntraByIp on SourceIp
| extend Geo = geo_info_from_ip_address(SourceIp)
| extend Country = coalesce(iff(isnotempty(tostring(Geo.country)), tostring(Geo.country), ""), "Unknown"),
    City = coalesce(iff(isnotempty(tostring(Geo.city)), tostring(Geo.city), ""), "Unknown"),
    EntraSignIns = coalesce(EntraSignIns, long(0)),
    ThreatScore = (SecretOrIamCalls * 15) + (DeniedCalls * 3) + (MutatingCalls * 2) + iff(MappedEvents == 0, 20, 0) + iff(coalesce(EntraSignIns, long(0)) > 0 and MappedEvents == 0, 25, 0)
| extend LocationStatus = case(
    MappedEvents == 0 and DeniedCalls >= 5, "🔴 Untrusted / Unmapped Recon IP",
    MappedEvents == 0, "🟠 Unmapped External Location",
    "🟢 Verified Identity Bridge"),
    ThreatLevel = case(
    ThreatScore >= 60 or (SecretOrIamCalls > 0 and MappedEvents == 0), "🔴 CRITICAL - Compromise / Secret Risk",
    ThreatScore >= 30 or DeniedCalls >= 10, "🟠 HIGH - Active Recon / Mutation",
    MappedEvents == 0, "🟡 Medium - Unmapped External IP",
    "🟢 Low - Verified Routine IP")
| project ThreatLevel, LocationStatus, SourceIp, Country, City, ThreatScore, AwsEvents, DeniedCalls, MutatingCalls, SecretOrIamCalls, EntraSignIns, TargetAwsAccounts, SamplePrincipals, EntraPrincipals, SampleApis
| order by ThreatScore desc, AwsEvents desc`;

const buildGeoMultiCountryKeysKql = (headerSetup, identityMapSetup, accountFilterExpr = 'true') => `${headerSetup}
${identityMapSetup}
union isfuzzy=true
  (datatable(TimeGenerated:datetime, RecipientAccountId:string, UserIdentityAccountId:string, UserIdentityAccessKeyId:string, UserIdentityArn:string, SourceIpAddress:string, EventName:string, ErrorCode:string)[]),
  (AWSCloudTrail | where TimeGenerated between (Start .. End)
   | project TimeGenerated, RecipientAccountId, UserIdentityAccountId, UserIdentityAccessKeyId, UserIdentityArn, SourceIpAddress, EventName, ErrorCode)
| where (${accountFilterExpr})
| where isnotempty(UserIdentityAccessKeyId) and isnotempty(SourceIpAddress) and isnotnull(parse_ipv4(SourceIpAddress)) and not(ipv4_is_private(SourceIpAddress))
| extend Geo = geo_info_from_ip_address(SourceIpAddress)
| extend Country = tostring(Geo.country), City = tostring(Geo.city)
| where isnotempty(Country)
| summarize DistinctCountries = dcount(Country), Countries = make_set(Country, 10), Cities = make_set(City, 10),
    DistinctIps = dcount(SourceIpAddress), SourceIps = make_set(SourceIpAddress, 10),
    Events = count(), DeniedCalls = countif(isnotempty(ErrorCode)), SampleApis = make_set(EventName, 10),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by AWSAccountId = UserIdentityAccountId, AwsAccessKeyId = UserIdentityAccessKeyId, AwsPrincipalArn = UserIdentityArn
| where DistinctCountries >= 2
| join kind=leftouter IdentityMap on AWSAccountId, AwsAccessKeyId, AwsPrincipalArn
| extend CompromiseRisk = case(
    DistinctCountries >= 3 or isempty(EntraObjectId), "🔴 CRITICAL - Multi-Country Unmapped / Replay Likely",
    "🟠 HIGH - Multi-Country Access Key Activity"),
    BridgeState = iff(isnotempty(EntraObjectId), strcat("🟢 Verified (", EntraObjectId, ")"), "🔴 UNMAPPED KEY")
| project CompromiseRisk, BridgeState, AWSAccountId, AwsAccessKeyId, AwsPrincipalArn, DistinctCountries, Countries, Cities, DistinctIps, Events, DeniedCalls, SourceIps, SampleApis, FirstSeen, LastSeen
| order by DistinctCountries desc, Events desc`;

module.exports = {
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
  buildSecOpsKpiTilesKql,
  buildGeoActivityMapKql,
  buildGeoAttackOriginsMapKql,
  buildGeoTopThreatIpsTableKql,
  buildGeoMultiCountryKeysKql
};
