const fs = require('node:fs');
const path = require('node:path');
const YAML = require('../validation/node_modules/yaml');

const root = path.resolve(__dirname, '..');
const outDir = __dirname;

const escapeArmLiteral = value => {
  if (typeof value !== 'string') return value;
  return value.startsWith('[') ? `[${value}` : value;
};

// Log Analytics savedSearches TagValue XSD max length is 256 chars; strip review boilerplate and cap at <= 220 chars
const sanitizeSavedSearchTagValue = (text, fallback = '') => {
  const cleaned = String(text || fallback)
    .replace(/^REVIEW ONLY\s*[-.:]*\s*(Do not deploy, run, or schedule automatically\.\s*)?/i, '')
    .replace(/\s+/g, ' ')
    .trim();
  const out = cleaned || String(fallback).trim();
  return out.length <= 220 ? out : `${out.slice(0, 217).trimEnd()}...`;
};

const toIso8601Duration = raw => {
  const upper = String(raw).trim().toUpperCase();
  if (upper.startsWith('P')) return upper;
  if (upper.endsWith('D')) return `P${upper}`;
  return `PT${upper}`;
};

const mapTriggerOperator = op => {
  const map = {
    gt: 'GreaterThan',
    lt: 'LessThan',
    eq: 'Equal',
    ne: 'NotEqual',
    GreaterThan: 'GreaterThan',
    LessThan: 'LessThan',
    Equal: 'Equal',
    NotEqual: 'NotEqual'
  };
  if (!map[op]) throw new Error(`Unsupported triggerOperator: ${op}`);
  return map[op];
};

// 1. Watchlist Catalog (12 Watchlists with safe Verified=false / Enabled=false placeholder rows)
const watchlistSpecs = [
  {
    alias: 'AWS_EntraIdentityMap',
    displayName: 'AWS to Entra Identity Bridge Map',
    searchKey: 'AwsAccessKeyId',
    description: 'Verified AWS AccessKeyId + Principal ARN + AccountId to Microsoft Entra User or ServicePrincipal mapping.',
    seedRows: [
      'PLACEHOLDER_ACCESS_KEY_ID,arn:aws:sts::000000000000:assumed-role/PlaceholderRole/session,000000000000,00000000-0000-0000-0000-000000000000,00000000-0000-0000-0000-000000000000,User,placeholder@example.invalid,,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,false,'
    ]
  },
  {
    alias: 'AWS_AssetIdentityMap',
    displayName: 'AWS EC2 Role Session to Defender Device Map',
    searchKey: 'AwsAccessKeyId',
    description: 'Verified AWS EC2-issued AccessKeyId + Session ARN + AccountId to Microsoft Defender for Endpoint DeviceId.',
    seedRows: [
      '000000000000,arn:aws:sts::000000000000:assumed-role/PlaceholderRole/i-00000000000000000,PLACEHOLDER_ACCESS_KEY_ID,placeholder-device-id,00000000-0000-0000-0000-000000000000,i-00000000000000000,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,false,'
    ]
  },
  {
    alias: 'AWS_AccountCoverage',
    displayName: 'AWS Expected Account & Region Coverage',
    searchKey: 'AWSAccountId',
    description: 'Expected AWS accounts, JSON region arrays, and CloudTrail / S3 / Bedrock data-event logging expectations.',
    seedRows: [
      '000000000000,"[""us-east-1""]",false,false,false,2026-01-01T00:00:00Z,'
    ]
  },
  {
    alias: 'AWS_BreakGlassWindows',
    displayName: 'AWS Approved Root & Break-Glass Windows',
    searchKey: 'AWSAccountId',
    description: 'Time-bounded change-controlled AWS Root / break-glass maintenance windows and allowed source CIDRs.',
    seedRows: [
      '000000000000,CHG-PLACEHOLDER,192.0.2.0/32,us-east-1,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,PlaceholderApprover,false'
    ]
  },
  {
    alias: 'AWS_ApprovedAutomationPrincipals',
    displayName: 'AWS Approved IaC & CI/CD Automation Principals',
    searchKey: 'AWSAccountId',
    description: 'Verified Terraform, CloudFormation, onboarding, and EKS controller roles allowed to perform scoped IAM changes.',
    seedRows: [
      '000000000000,arn:aws:iam::000000000000:role/placeholder-automation,PlaceholderAutomation,"[]","[]",2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,false'
    ]
  },
  {
    alias: 'AWS_SensitiveRolesAndPolicies',
    displayName: 'AWS Sensitive & Admin-Equivalent Roles and Policies',
    searchKey: 'ResourceArnPattern',
    description: 'Crown-jewel IAM roles, groups, and policies weighted for PassRole, trust-policy, and AssumeRole chain alerts.',
    seedRows: [
      '000000000000,arn:aws:iam::000000000000:role/placeholder-admin,Role,High,false,SecurityOps,false'
    ]
  },
  {
    alias: 'AWS_ProtectedLoggingAssets',
    displayName: 'AWS Protected Logging Buckets, KMS Keys & Trails',
    searchKey: 'AssetIdentifier',
    description: 'S3 log archive buckets, KMS keys, and trails protected by P0-05 logging defense-evasion detections.',
    seedRows: [
      '000000000000,S3Bucket,placeholder-cloudtrail-logs-bucket,us-east-1,org-trail-placeholder,false'
    ]
  },
  {
    alias: 'AWS_CriticalAssets',
    displayName: 'AWS Critical Assets, Firewalls & Workload Tags',
    searchKey: 'ResourceIdOrName',
    description: 'Asset criticality, Network Firewall Account/VPC mapping, Environment, Workload, and Organization metadata.',
    seedRows: [
      '000000000000,i-00000000000000000,EC2Instance,us-east-1,vpc-00000000,NonProd,PlaceholderWorkload,Standard,DefaultOrg,false'
    ]
  },
  {
    alias: 'AWS_SensitiveBuckets',
    displayName: 'AWS Sensitive S3 Buckets & Read Thresholds',
    searchKey: 'BucketName',
    description: 'Classified S3 buckets, expected reader ARNs, 15-minute object read thresholds, and allowed AWS regions.',
    seedRows: [
      '000000000000,placeholder-sensitive-bucket,Confidential,"[]",100,"[""us-east-1""]",Prod,PlaceholderWorkload,false'
    ]
  },
  {
    alias: 'AWS_SourceSlaConfig',
    displayName: 'AWS Telemetry Source Freshness & Volume SLAs',
    searchKey: 'SourceTable',
    description: 'Expected freshness (minutes), zero-volume alert windows, and 24h volume-drop thresholds per AWS table (set Enabled=true for active sources).',
    seedRows: [
      'AWSCloudTrail,awss3,*,30,180,75,Prod,false',
      'AWSGuardDuty,awss3,*,60,720,75,Prod,false',
      'AWSVPCFlow,awss3,*,30,120,75,Prod,false',
      'AWSRoute53Resolver,awsroute53resolver,*,30,120,75,Prod,false',
      'AWSWAF,awswaf,*,30,180,75,Prod,false',
      'AWSNetworkFirewallAlert,awsnetworkfirewall,*,60,720,75,Prod,false'
    ]
  },
  {
    alias: 'AWS_TrustedDomainsAndScanners',
    displayName: 'AWS Trusted Parent Domains, Scanners & Suricata SIDs',
    searchKey: 'IndicatorValue',
    description: 'Approved vulnerability scanner IPs, high-fanout CDN/EDR parent domains, and tuned Network Firewall Suricata SIDs.',
    seedRows: [
      'SourceIp,192.0.2.1,*,PlaceholderScanner,2026-01-01T00:00:00Z,false'
    ]
  },
  {
    alias: 'AWS_NetworkInfraAllowlist',
    displayName: 'AWS Network Infrastructure ENI & NAT Allowlist',
    searchKey: 'InterfaceId',
    description: 'Approved NAT Gateway, Transit Gateway, and Load Balancer ENIs/IPs excluded from workload scan/egress baselines.',
    seedRows: [
      '000000000000,vpc-00000000,eni-00000000000000000,192.0.2.2,NatGatewayPlaceholder,false'
    ]
  }
];

// 2. Custom Log Analytics Tables (4 Summary Destination Tables + 1 Optional CloudFront Table)
const customTableSpecs = [
  {
    name: 'AWS_S3DataAccess_5m_CL',
    description: '5-minute summarized AWS S3 data-event and bucket-exposure rollups populated by Summary Rule S01.',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['RecipientAccountId', 'string'],
      ['ActorAccountId', 'string'], ['AWSRegion', 'string'], ['EventName', 'string'],
      ['UserIdentityType', 'string'], ['AwsPrincipalArn', 'string'], ['AwsAccessKeyId', 'string'],
      ['SourceIpAddress', 'string'], ['BucketName', 'string'], ['TotalEvents', 'long'],
      ['SuccessEvents', 'long'], ['DeniedEvents', 'long'], ['DistinctObjects', 'long'],
      ['DistinctPrefixes', 'long'], ['SampleEvents', 'dynamic']
    ]
  },
  {
    name: 'AWS_Route53_5m_CL',
    description: '5-minute summarized AWS Route 53 Resolver query metrics populated by Summary Rule S02.',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['AccountId', 'string'],
      ['Region', 'string'], ['VpcId', 'string'], ['SrcAddr', 'string'], ['InstanceId', 'string'],
      ['ParentDomain', 'string'], ['TotalQueries', 'long'], ['NxDomainCount', 'long'],
      ['ServFailCount', 'long'], ['FirewallBlocks', 'long'], ['DistinctSubdomains', 'long'],
      ['MaxLabelLength', 'long'], ['AvgLabelLength', 'real'], ['LongLabelQueries', 'long'],
      ['TxtOrNullQueries', 'long'], ['QueryTypes', 'dynamic']
    ]
  },
  {
    name: 'AWS_WAF_5m_CL',
    description: '5-minute summarized AWS WAF request, rule, and host/URI rollups populated by Summary Rule S03.',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['WebAclId', 'string'],
      ['HttpSourceName', 'string'], ['HttpSourceId', 'string'], ['HostHeader', 'string'],
      ['UriSegment', 'string'], ['ClientIp', 'string'], ['Country', 'string'], ['Action', 'string'],
      ['TerminatingRuleId', 'string'], ['Ja3Fingerprint', 'string'], ['TotalRequests', 'long'],
      ['AllowedCount', 'long'], ['BlockedCount', 'long'], ['ChallengeOrCaptchaCount', 'long'],
      ['Success2xx3xxAllowed', 'long'], ['Error4xx5xxCount', 'long'], ['DistinctUris', 'long'],
      ['SampleRules', 'dynamic'], ['SampleUserAgents', 'dynamic']
    ]
  },
  {
    name: 'AWS_VPCFlow_5m_CL',
    description: '5-minute summarized AWS VPC Flow 5-tuple aggregates populated by Summary Rule S04.',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['AccountId', 'string'],
      ['Region', 'string'], ['VpcId', 'string'], ['SubnetId', 'string'], ['InterfaceId', 'string'],
      ['InstanceId', 'string'], ['FlowDirection', 'string'], ['Action', 'string'],
      ['EffectiveSrcAddr', 'string'], ['EffectiveDstAddr', 'string'], ['DstPort', 'int'],
      ['Protocol', 'int'], ['PktDstAwsService', 'string'], ['SublocationType', 'string'],
      ['FlowRecords', 'long'], ['TotalBytes', 'long'], ['TotalPackets', 'long'],
      ['DistinctDstIps', 'long'], ['DistinctDstPorts', 'long'], ['SynOnlyFlows', 'long']
    ]
  },
  {
    name: 'AWSCloudFront_AccessLog_CL',
    description: 'Custom AWS CloudFront access-log table schema supporting P1-05 and fn_AWS_CloudFrontNormalized.',
    columns: [
      ['TimeGenerated', 'datetime'], ['c_ip_s', 'string'], ['cs_host_s', 'string'],
      ['cs_uri_stem_s', 'string'], ['cs_uri_query_s', 'string'], ['sc_status_d', 'real'],
      ['cs_user_agent_s', 'string'], ['cs_cookie_s', 'string'], ['x_edge_result_type_s', 'string'],
      ['x_edge_location_s', 'string'], ['sc_bytes_d', 'real']
    ]
  }
];

// 3. KQL Functions (6 SavedSearch Functions)
const functionSpecs = [
  {
    file: 'fn_AWS_ActorNormalized.kql',
    alias: 'fn_AWS_ActorNormalized',
    displayName: 'AWS CloudTrail Actor & MFA Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Normalizes AWSCloudTrail principal ARN, account ID, UPN/short name, MFA state, and service-internal flags.'
  },
  {
    file: 'fn_AWS_SensitiveTargetEval.kql',
    alias: 'fn_AWS_SensitiveTargetEval',
    displayName: 'AWS Sensitive Role, Trust & Policy Evaluator',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Classifies IAM policy/role/trust/PassRole targets and joins AWS_SensitiveRolesAndPolicies.'
  },
  {
    file: 'fn_AWS_GuardDutyNormalized.kql',
    alias: 'fn_AWS_GuardDutyNormalized',
    displayName: 'AWS GuardDuty Deduplicated Finding Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Deduplicates AWSGuardDuty by Finding ID (Id) + latest TimeGenerated and extracts resource/actor/IP fields.'
  },
  {
    file: 'fn_AWS_EKSAuditNormalized.kql',
    alias: 'fn_AWS_EKSAuditNormalized',
    displayName: 'AWS EKS Kubernetes Audit Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Parses Kubernetes audit.k8s.io/v1 JSON events from AWSCloudWatch and flags system/controller actors.'
  },
  {
    file: 'fn_AWS_CloudFrontNormalized.kql',
    alias: 'fn_AWS_CloudFrontNormalized',
    displayName: 'AWS CloudFront Access Log Resilient Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Normalizes AWSCloudFront_AccessLog_CL using column_ifexists() across S3/CCF DCR schemas.'
  },
  {
    file: 'fn_AWS_SourceAvailabilityContract.kql',
    alias: 'fn_AWS_SourceAvailabilityContract',
    displayName: 'AWS Telemetry Source Availability Contract',
    params: '',
    description: 'Evaluates HEALTHY / DELAYED / NO_DATA / CONNECTOR_ERROR / NOT_CONNECTED state across AWS tables and SentinelHealth.'
  }
];

// 4. Summary Rules (4 Azure Monitor summaryLogs resources)
const summarySpecs = [
  {
    id: 'S01',
    file: 'S01-s3-data-access-5m-summary.kql',
    ruleName: 'aws-secops-s01-s3-data-access-5m',
    displayName: 'AWS SecOps S01 - S3 Data Access 5m Rollup',
    destinationTable: 'AWS_S3DataAccess_5m_CL',
    description: 'Aggregates S3 GetObject/CopyObject/ListObjects and bucket-policy events into 5-minute bins so detections and workbooks avoid re-parsing RequestParameters.'
  },
  {
    id: 'S02',
    file: 'S02-route53-dns-5m-summary.kql',
    ruleName: 'aws-secops-s02-route53-dns-5m',
    displayName: 'AWS SecOps S02 - Route 53 DNS 5m Rollup',
    destinationTable: 'AWS_Route53_5m_CL',
    description: 'Aggregates AWSRoute53Resolver queries into 5-minute parent-domain, subdomain fan-out, label-length, and NXDOMAIN metrics.'
  },
  {
    id: 'S03',
    file: 'S03-waf-traffic-5m-summary.kql',
    ruleName: 'aws-secops-s03-waf-traffic-5m',
    displayName: 'AWS SecOps S03 - AWS WAF Traffic 5m Rollup',
    destinationTable: 'AWS_WAF_5m_CL',
    description: 'Extracts Host/User-Agent headers once and summarizes AWSWAF actions, status codes, and matched rules in 5-minute bins.'
  },
  {
    id: 'S04',
    file: 'S04-vpcflow-5m-summary.kql',
    ruleName: 'aws-secops-s04-vpcflow-5m',
    displayName: 'AWS SecOps S04 - VPC Flow 5m Rollup',
    destinationTable: 'AWS_VPCFlow_5m_CL',
    description: 'Compresses high-volume AWSVPCFlow traffic into 5-minute 5-tuple, ENI, instance, action, and byte/packet rollups.'
  }
];

// 5. Hunting Queries Metadata (14 Sentinel Hunting Queries)
const huntingSpecs = [
  ['H01', 'H01-aws-to-entra-actor-timeline.kql', 'AWS Cross-Cloud H01 - AWS Access Key to Entra Actor Timeline', 'InitialAccess,CredentialAccess', 'T1078.004'],
  ['H02', 'H02-service-principal-lifecycle.kql', 'AWS Cross-Cloud H02 - Entra Service Principal Credential & Role Lifecycle', 'Persistence,PrivilegeEscalation', 'T1098.001'],
  ['H03', 'H03-aws-to-xdr-alert-evidence.kql', 'AWS Cross-Cloud H03 - AWS Session to Defender XDR Alert Evidence', 'CredentialAccess,LateralMovement', 'T1078.004'],
  ['H04', 'H04-ip-only-crosscloud-candidates.kql', 'AWS Cross-Cloud H04 - Low-Confidence Shared-IP Entra Candidates', 'InitialAccess', 'T1078.004'],
  ['H05', 'H05-log-secret-ai-service-chain.kql', 'AWS Cross-Cloud H05 - CloudWatch Log Mining to Secrets & Bedrock Chain', 'Discovery,CredentialAccess', 'T1555.006,T1526'],
  ['H06', 'H06-sts-issued-key-lineage.kql', 'AWS Cross-Cloud H06 - Two-Hop STS AssumeRole Issued-Key Lineage', 'LateralMovement,PrivilegeEscalation', 'T1550,T1078.004'],
  ['H07', 'H07-aws-secrets-to-endpoint-egress.kql', 'AWS Cross-Cloud H07 - EC2-Origin Secret Read Followed by Endpoint Egress', 'CredentialAccess,CommandAndControl', 'T1555.006,T1071'],
  ['H08', 'H08-xdr-identity-to-authenticated-s3-reads.kql', 'AWS Cross-Cloud H08 - High-Severity XDR User to Bulk Authenticated S3 Reads', 'Collection,Exfiltration', 'T1530'],
  ['H09', 'H09-cloudtrail-rare-mutating-api-and-error-spikes.kql', 'AWS SecOps H09 - Rare Mutating APIs (14d) & AccessDenied Recon Spikes', 'Discovery,PrivilegeEscalation', 'T1078'],
  ['H10', 'H10-guardduty-repeat-actor-and-aging-audit.kql', 'AWS SecOps H10 - GuardDuty Deduplicated Repeat Actors & Unarchived Aging', 'InitialAccess,Persistence', 'T1078'],
  ['H11', 'H11-route53-rare-domains-and-periodic-dns.kql', 'AWS SecOps H11 - Route 53 Rare Parent Domains & Periodic DNS Callback Hunt', 'CommandAndControl', 'T1071,T1568'],
  ['H12', 'H12-waf-rule-efficacy-and-countmode-bypass-hunt.kql', 'AWS SecOps H12 - AWS WAF Count-Mode Drift & Allowed 5xx Outliers', 'InitialAccess', 'T1190'],
  ['H13', 'H13-vpcflow-rare-port-and-asymmetric-egress-hunt.kql', 'AWS SecOps H13 - VPC Flow New External Ports & High-Volume Egress', 'Exfiltration,CommandAndControl', 'T1048'],
  ['H14', 'H14-eks-interactive-vs-controller-audit-hunt.kql', 'AWS SecOps H14 - EKS Interactive IAM/ServiceAccount vs Controller Baseline', 'Execution,PrivilegeEscalation', 'T1609'],
  ['H15', 'H15-aws-ueba-behaviors-network-and-anomalies-hunt.kql', 'AWS SecOps H15 - UEBA Network-Layer Behaviors, CloudTrail/GuardDuty Priority & ML Anomalies', 'DefenseEvasion,PrivilegeEscalation,LateralMovement', 'T1562,T1078']
];

// 6. Discovery Queries Metadata (9 Saved Searches)
const discoverySpecs = [
  ['D01', 'D01-workspace-aws-table-inventory.kql', 'AWS Discovery D01 - Workspace AWS Table Inventory, Lag & Billable GB'],
  ['D02', 'D02-awscloudtrail-schema-and-dataevents-check.kql', 'AWS Discovery D02 - AWSCloudTrail Schema, Bag Keys & Data-Events Check'],
  ['D03', 'D03-awsguardduty-schema-check.kql', 'AWS Discovery D03 - AWSGuardDuty Duplicate Ratio, Archive & Payload Keys'],
  ['D04', 'D04-awsvpcflow-schema-check.kql', 'AWS Discovery D04 - AWSVPCFlow v2-v5 Custom Format Field Population'],
  ['D05', 'D05-awsroute53resolver-schema-check.kql', 'AWS Discovery D05 - AWSRoute53Resolver SrcIds & Answer Keys Check'],
  ['D06', 'D06-awswaf-schema-check.kql', 'AWS Discovery D06 - AWSWAF Headers Casing, JA3 & RuleGroup Check'],
  ['D07', 'D07-eks-audit-discovery.kql', 'AWS Discovery D07 - EKS Kubernetes Audit Destination & JSON Schema Check'],
  ['D08', 'D08-cloudfront-and-netfw-discovery.kql', 'AWS Discovery D08 - AWSNetworkFirewallAlert & CloudFront Schema Check'],
  ['D09', 'D09-aws-ueba-behaviors-and-anomalies-check.kql', 'AWS Discovery D09 - AWS UEBA, Behaviors Layer (Network/Cloud) & Anomalies Check']
];

const schemas = JSON.parse(fs.readFileSync(path.join(root, 'validation', 'schemas.json'), 'utf8'));

// Build ARM-safe resilient KQL wrapper so Scheduled Analytic Rules, Hunting Queries, and Functions
// validate and deploy cleanly in Azure Resource Manager even when optional AWS/Entra/XDR tables or
// Watchlists are not yet onboarded in the target Sentinel workspace.
const allKnownTables = {
  ...Object.fromEntries(Object.entries(schemas.tables).map(([name, s]) => [name, s.columns])),
  AWSCloudFront_AccessLog_CL: {
    TimeGenerated: 'datetime', c_ip_s: 'string', cs_host_s: 'string', cs_uri_stem_s: 'string',
    cs_uri_query_s: 'string', sc_status_d: 'real', cs_user_agent_s: 'string', cs_cookie_s: 'string',
    x_edge_result_type_s: 'string', x_edge_location_s: 'string', sc_bytes_d: 'real'
  }
};

const makeDeploymentResilientKql = rawKql => {
  let kql = rawKql;
  // 1. Wrap _GetWatchlist('Alias') so rules/hunts/functions compile even when deployWatchlists == false
  kql = kql.replace(/_GetWatchlist\('([^']+)'\)/g,
    "(union isfuzzy=true (datatable(SearchKey:string)[]), (_GetWatchlist('$1')))");

  // 2. Wrap referenced workspace tables with 0-row typed datatable anchor legs + SafeIngest
  const usesIngestionTime = /\bingestion_time\s*\(\s*\)/.test(kql);
  const shims = [];
  for (const [tblName, colsObj] of Object.entries(allKnownTables)) {
    const regex = new RegExp(`(?<!["'.])\\b${tblName}\\b(?!["'])`, 'g');
    if (!regex.test(kql)) continue;
    const safeName = `SafeSrc_${tblName}`;
    const colDefs = Object.entries(colsObj)
      .filter(([col]) => !col.startsWith('_') || kql.includes(col))
      .map(([col, typ]) => `${col}:${typ}`);
    if (usesIngestionTime) colDefs.push('SafeIngestUtc:datetime');
    const realLeg = usesIngestionTime
      ? `(${tblName} | extend SafeIngestUtc = ingestion_time())`
      : `(${tblName})`;
    shims.push(`let ${safeName} = union isfuzzy=true (datatable(${colDefs.join(', ')})[]), ${realLeg};`);
    // Replace standalone table identifier occurrences (not string literals like "AWSCloudTrail")
    kql = kql.replace(new RegExp(`(^|[^"'.A-Za-z0-9_])(${tblName})(?![A-Za-z0-9_"])`, 'gm'), `$1${safeName}`);
  }
  if (usesIngestionTime && shims.length > 0) {
    kql = kql.replace(/\bingestion_time\s*\(\s*\)/g, 'SafeIngestUtc');
  }
  return shims.length > 0 ? `${shims.join('\n')}\n${kql}` : kql;
};

// Build ARM template structures (Simplified: pure boolean Implement / Don't Implement toggles — no item arrays or 26 per-rule dropdowns)
const parameters = {
  workspaceName: {
    type: 'string',
    minLength: 1,
    metadata: {
      description: 'Name of the existing Microsoft Sentinel Log Analytics Workspace (must reside in the target deployment resource group).'
    }
  },
  workspaceLocation: {
    type: 'string',
    defaultValue: '[resourceGroup().location]',
    metadata: {
      description: 'Azure region of the Log Analytics Workspace (used by Microsoft.Insights/workbooks resources).'
    }
  },
  xdrEntraTenantId: {
    type: 'string',
    defaultValue: '[subscription().tenantId]',
    metadata: {
      description: 'Microsoft Entra Tenant ID (GUID) supplying Defender XDR and Entra tables for cross-cloud rules (A02-A04) and hunts (H02, H03, H07, H08).'
    }
  },
  defaultHuntAwsAccountId: {
    type: 'string',
    defaultValue: '000000000000',
    metadata: {
      description: 'Default 12-digit AWS Account ID placeholder seeded into incident-scoped Hunting Queries (H01, H03-H08) so Sentinel Hunting "Run all queries" executes without assertion errors.'
    }
  },
  deployWatchlists: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Choose true to deploy all 12 Sentinel Watchlists (with safe Verified=false / Enabled=false placeholder rows), or false to skip Watchlists.'
    }
  },
  deployCustomTables: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Choose true to create/ensure all 5 custom Analytics _CL tables (AWS_S3DataAccess_5m_CL, AWS_Route53_5m_CL, AWS_WAF_5m_CL, AWS_VPCFlow_5m_CL, AWSCloudFront_AccessLog_CL), or false to skip.'
    }
  },
  deployFunctions: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Choose true to deploy all 6 reusable workspace KQL normalization and availability functions (fn_AWS_*), or false to skip.'
    }
  },
  deploySummaryRules: {
    type: 'bool',
    defaultValue: false,
    metadata: {
      description: 'Choose true to deploy all 4 scheduled Log Analytics Summary Rules (S01-S04), or false to skip. Keep false until AWS source tables exist.'
    }
  },
  summaryBinSizeMinutes: {
    type: 'int',
    defaultValue: 20,
    allowedValues: [20, 30, 60],
    metadata: {
      description: 'Execution bin window in minutes when deploySummaryRules is true (minimum allowed by Azure Monitor summaryLogs is 20 minutes).'
    }
  },
  deployHuntingQueries: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Choose true to deploy all 14 Microsoft Sentinel Hunting Queries (H01-H14), or false to skip.'
    }
  },
  deployDiscoveryQueries: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Choose true to deploy all 8 AWS Schema & Connector Discovery Saved Searches (D01-D08), or false to skip.'
    }
  },
  deployWorkbooks: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Master toggle to deploy Microsoft Sentinel Workbooks (true = deploy selected workbooks below, false = skip all workbooks).'
    }
  },
  deploySecOpsWorkbook: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy the 10-Tab AWS Security Operations & Cross-Cloud Control Plane Workbook (defaults to Review mode on open).'
    }
  },
  secOpsWorkbookDisplayName: {
    type: 'string',
    defaultValue: 'AWS Security Operations & Cross-Cloud Control Plane',
    metadata: {
      description: 'Display name in Microsoft Sentinel Workbooks for the 10-Tab AWS Security Operations Workbook.'
    }
  },
  deployCrossCloudWorkbook: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy the 8-Tab AWS Cross-Cloud Detection & Investigation Workbook (defaults to Review mode on open).'
    }
  },
  crossCloudWorkbookDisplayName: {
    type: 'string',
    defaultValue: 'AWS Cross-Cloud Detection & Investigation',
    metadata: {
      description: 'Display name in Microsoft Sentinel Workbooks for the 8-Tab Cross-Cloud Investigation Workbook.'
    }
  },
  deployAnalyticRules: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Choose true to deploy all 26 Scheduled Analytic Rules (A01-A06 and P0-01 through P2-01b), or false to skip Analytic Rules.'
    }
  },
  enableAnalyticRules: {
    type: 'bool',
    defaultValue: false,
    metadata: {
      description: 'Initial state when deployAnalyticRules is true: false deploys all 26 Analytic Rules Disabled for safe review/tuning; true deploys them Enabled.'
    }
  }
};

const variables = {
  workspaceResourceId: "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
  secOpsWorkbookGuid: "[guid(resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName')), 'aws-secops-workbook-v2')]",
  crossCloudWorkbookGuid: "[guid(resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName')), 'aws-crosscloud-workbook-v2')]"
};

const resources = [];

const watchlistResourceIdExpr = alias =>
  `[resourceId('Microsoft.OperationalInsights/workspaces/providers/watchlists', parameters('workspaceName'), 'Microsoft.SecurityInsights', '${alias}')]`;
const tableResourceIdExpr = tableName =>
  `[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspaceName'), '${tableName}')]`;

// Emit 12 Watchlists
for (const w of watchlistSpecs) {
  const headerLine = fs.readFileSync(path.join(root, 'templates', `${w.alias}.csv`), 'utf8').trim();
  const rawCsv = [headerLine, ...w.seedRows].join('\r\n') + '\r\n';
  const varName = `watchlistCsv_${w.alias}`;
  variables[varName] = escapeArmLiteral(rawCsv);

  resources.push({
    type: 'Microsoft.OperationalInsights/workspaces/providers/watchlists',
    apiVersion: '2024-09-01',
    name: `[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', '${w.alias}')]`,
    condition: "[parameters('deployWatchlists')]",
    properties: {
      displayName: w.displayName,
      watchlistAlias: w.alias,
      provider: 'AWS SecOps & Cross-Cloud Pack',
      source: `${w.alias}.csv`,
      sourceType: 'Local',
      description: w.description,
      isDeleted: false,
      defaultDuration: 'P1000Y',
      contentType: 'text/csv',
      numberOfLinesToSkip: 0,
      itemsSearchKey: w.searchKey,
      rawContent: `[variables('${varName}')]`
    }
  });
}

// Emit 5 Custom Tables
for (const t of customTableSpecs) {
  resources.push({
    type: 'Microsoft.OperationalInsights/workspaces/tables',
    apiVersion: '2022-10-01',
    name: `[concat(parameters('workspaceName'), '/', '${t.name}')]`,
    condition: "[parameters('deployCustomTables')]",
    properties: {
      plan: 'Analytics',
      schema: {
        name: t.name,
        description: t.description,
        columns: t.columns.map(([colName, colType]) => ({ name: colName, type: colType }))
      }
    }
  });
}

// Helper to detect Watchlist & Custom Table dependencies in KQL
const inferKqlDependencies = kql => {
  const deps = [];
  for (const w of watchlistSpecs) {
    if (kql.includes(`_GetWatchlist('${w.alias}')`)) {
      deps.push(watchlistResourceIdExpr(w.alias));
    }
  }
  for (const t of customTableSpecs) {
    if (new RegExp(`\\b${t.name}\\b`).test(kql)) {
      deps.push(tableResourceIdExpr(t.name));
    }
  }
  return deps;
};

// Emit 6 KQL Functions
for (const fn of functionSpecs) {
  let body = fs.readFileSync(path.join(root, 'functions', fn.file), 'utf8').trim();
  if (fn.params) {
    body = body.replace(/^let\s+Lookback\s*=\s*24h;\s*\r?\n/m, '');
  }
  body = body.replace(/\r?\n\|\s*take\s+\d+\s*$/, '');
  const deps = inferKqlDependencies(body);
  const resilientBody = makeDeploymentResilientKql(body);
  const varName = `rawFunc_${fn.alias}`;
  variables[varName] = escapeArmLiteral(resilientBody);

  const props = {
    eTag: '*',
    category: 'AWS SecOps Functions',
    displayName: fn.displayName,
    functionAlias: fn.alias,
    query: `[variables('${varName}')]`,
    version: 2,
    tags: [{ name: 'description', value: sanitizeSavedSearchTagValue(fn.description, fn.displayName) }]
  };
  if (fn.params) props.functionParameters = fn.params;

  const res = {
    type: 'Microsoft.OperationalInsights/workspaces/savedSearches',
    apiVersion: '2022-10-01',
    name: `[concat(parameters('workspaceName'), '/', '${fn.alias}')]`,
    condition: "[parameters('deployFunctions')]",
    properties: props
  };
  if (deps.length) res.dependsOn = deps;
  resources.push(res);
}

// Emit 4 Summary Rules
for (const s of summarySpecs) {
  let body = fs.readFileSync(path.join(root, 'summary-rules', s.file), 'utf8').trim();
  body = body
    .replace(/^\s*\|\s*where\s+TimeGenerated\s*>\s*ago\(\d+[mhd]\)\s*\r?\n/m, '')
    .replace(/\r?\n\|\s*take\s+\d+\s*$/, '');
  const varName = `rawSummary_${s.id}`;
  variables[varName] = escapeArmLiteral(body);

  resources.push({
    type: 'Microsoft.OperationalInsights/workspaces/summaryLogs',
    apiVersion: '2025-07-01',
    name: `[concat(parameters('workspaceName'), '/', '${s.ruleName}')]`,
    condition: "[parameters('deploySummaryRules')]",
    dependsOn: [tableResourceIdExpr(s.destinationTable)],
    properties: {
      displayName: s.displayName,
      description: s.description,
      ruleType: 'User',
      ruleDefinition: {
        binSize: "[parameters('summaryBinSizeMinutes')]",
        binDelay: 10,
        destinationTable: s.destinationTable,
        timeSelector: 'TimeGenerated',
        query: `[variables('${varName}')]`
      }
    }
  });
}

// Emit 14 Hunting Queries
for (const [id, file, displayName, tactics, techniques] of huntingSpecs) {
  const rawText = fs.readFileSync(path.join(root, 'hunting', file), 'utf8').trim().replace(/;\s*$/, '');
  const commentDesc = rawText
    .split(/\r?\n/)
    .filter(l => l.startsWith('//'))
    .map(l => l.replace(/^\/\/\s*/, ''))
    .join(' ')
    .trim();
  const deps = inferKqlDependencies(rawText);
  const resilientHunt = makeDeploymentResilientKql(rawText);
  const varName = `rawHunt_${id}`;
  variables[varName] = escapeArmLiteral(resilientHunt);

  // Substitute placeholders with ARM parameters / safe valid GUIDs & non-placeholder strings so Sentinel Hunting "Run all queries" executes cleanly
  let queryExpr = `variables('${varName}')`;
  if (resilientHunt.includes('REPLACE_WITH_12_DIGIT_ACCOUNT')) {
    queryExpr = `replace(${queryExpr}, 'REPLACE_WITH_12_DIGIT_ACCOUNT', parameters('defaultHuntAwsAccountId'))`;
  }
  if (resilientHunt.includes('REPLACE_WITH_ACCESS_KEY_ID')) {
    queryExpr = `replace(replace(${queryExpr}, ' and SeedAccessKeyId != "REPLACE_WITH_ACCESS_KEY_ID"', ''), 'REPLACE_WITH_ACCESS_KEY_ID', 'SPECIFY_INCIDENT_ACCESS_KEY_ID')`;
  }
  if (resilientHunt.includes('REPLACE_WITH_XDR_ENTRA_TENANT_GUID')) {
    queryExpr = `replace(${queryExpr}, 'REPLACE_WITH_XDR_ENTRA_TENANT_GUID', parameters('xdrEntraTenantId'))`;
  }
  if (resilientHunt.includes('REPLACE_WITH_ENTRA_TENANT_GUID')) {
    queryExpr = `replace(${queryExpr}, 'REPLACE_WITH_ENTRA_TENANT_GUID', parameters('xdrEntraTenantId'))`;
  }
  if (resilientHunt.includes('REPLACE_WITH_SERVICE_PRINCIPAL_OBJECT_GUID')) {
    queryExpr = `replace(${queryExpr}, 'REPLACE_WITH_SERVICE_PRINCIPAL_OBJECT_GUID', '00000000-0000-0000-0000-000000000000')`;
  }
  if (resilientHunt.includes('REPLACE_WITH_APPLICATION_OBJECT_GUID')) {
    queryExpr = `replace(${queryExpr}, 'REPLACE_WITH_APPLICATION_OBJECT_GUID', '00000000-0000-0000-0000-000000000000')`;
  }

  const res = {
    type: 'Microsoft.OperationalInsights/workspaces/savedSearches',
    apiVersion: '2022-10-01',
    name: `[concat(parameters('workspaceName'), '/', 'aws-pack-hunt-${id.toLowerCase()}')]`,
    condition: "[parameters('deployHuntingQueries')]",
    properties: {
      eTag: '*',
      category: 'Hunting Queries',
      displayName,
      query: `[${queryExpr}]`,
      version: 2,
      tags: [
        { name: 'description', value: sanitizeSavedSearchTagValue(commentDesc, displayName) },
        { name: 'tactics', value: sanitizeSavedSearchTagValue(tactics) },
        { name: 'techniques', value: sanitizeSavedSearchTagValue(techniques) }
      ]
    }
  };
  if (deps.length) res.dependsOn = deps;
  resources.push(res);
}

// Emit 9 Discovery Queries
for (const [id, file, displayName] of discoverySpecs) {
  const rawText = fs.readFileSync(path.join(root, 'discovery', file), 'utf8').trim().replace(/;\s*$/, '');
  const resilientDisc = makeDeploymentResilientKql(rawText);
  const varName = `rawDisc_${id}`;
  variables[varName] = escapeArmLiteral(resilientDisc);

  resources.push({
    type: 'Microsoft.OperationalInsights/workspaces/savedSearches',
    apiVersion: '2022-10-01',
    name: `[concat(parameters('workspaceName'), '/', 'aws-pack-discovery-${id.toLowerCase()}')]`,
    condition: "[parameters('deployDiscoveryQueries')]",
    properties: {
      eTag: '*',
      category: 'AWS Schema Discovery',
      displayName,
      query: `[variables('${varName}')]`,
      version: 2,
      tags: [
        {
          name: 'description',
          value: sanitizeSavedSearchTagValue(`Mandatory Step-1 read-only schema & connector discovery query (${file}).`, displayName)
        }
      ]
    }
  });
}

// Emit 26 Scheduled Analytic Rules controlled by deployAnalyticRules + enableAnalyticRules (no per-rule clutter)
const ruleFiles = fs.readdirSync(path.join(root, 'analytics')).filter(f => f.endsWith('.yaml')).sort();

for (const file of ruleFiles) {
  const rule = YAML.parse(fs.readFileSync(path.join(root, 'analytics', file), 'utf8'));
  const codePrefix = file.split('-').slice(0, file.startsWith('A0') ? 1 : 2).join('_').replace(/[^A-Za-z0-9_]/g, '_');

  const rawQuery = rule.query.trim();
  const deps = inferKqlDependencies(rawQuery);
  const resilientRuleQuery = makeDeploymentResilientKql(rawQuery);
  const queryVarName = `rawRuleQuery_${codePrefix}`;
  variables[queryVarName] = escapeArmLiteral(resilientRuleQuery);
  const guidVarName = `ruleGuid_${codePrefix}`;
  variables[guidVarName] = rule.id && rule.id !== 'REPLACE_WITH_RULE_GUID'
    ? rule.id
    : `[guid(variables('workspaceResourceId'), 'aws-pack-rule-${codePrefix}')]`;

  const queryExpr = resilientRuleQuery.includes('REPLACE_WITH_XDR_ENTRA_TENANT_GUID')
    ? `[replace(variables('${queryVarName}'), 'REPLACE_WITH_XDR_ENTRA_TENANT_GUID', parameters('xdrEntraTenantId'))]`
    : `[variables('${queryVarName}')]`;

  const techniques = [];
  const subTechniques = [];
  for (const tech of rule.relevantTechniques || []) {
    const clean = String(tech).trim();
    const parent = clean.split('.')[0];
    if (!techniques.includes(parent)) techniques.push(parent);
    if (clean.includes('.') && !subTechniques.includes(clean)) subTechniques.push(clean);
  }

  const armSeverity = rule.severity === 'Critical' ? 'High' : rule.severity;

  const ruleProps = {
    displayName: rule.name,
    description: rule.description.trim(),
    severity: armSeverity,
    enabled: "[parameters('enableAnalyticRules')]",
    query: queryExpr,
    queryFrequency: toIso8601Duration(rule.queryFrequency),
    queryPeriod: toIso8601Duration(rule.queryPeriod),
    triggerOperator: mapTriggerOperator(rule.triggerOperator),
    triggerThreshold: rule.triggerThreshold,
    suppressionDuration: 'PT1H',
    suppressionEnabled: false,
    tactics: rule.tactics || [],
    techniques,
    subTechniques,
    alertRuleTemplateName: null,
    templateVersion: null,
    eventGroupingSettings: rule.eventGroupingSettings || { aggregationKind: 'AlertPerResult' },
    incidentConfiguration: rule.incidentConfiguration || {
      createIncident: true,
      groupingConfiguration: {
        enabled: false,
        reopenClosedIncident: false,
        lookbackDuration: 'PT5H',
        matchingMethod: 'AllEntities',
        groupByEntities: [],
        groupByAlertDetails: [],
        groupByCustomDetails: []
      }
    }
  };
  if (rule.entityMappings) ruleProps.entityMappings = rule.entityMappings;
  if (rule.customDetails) ruleProps.customDetails = rule.customDetails;
  if (rule.alertDetailsOverride) ruleProps.alertDetailsOverride = rule.alertDetailsOverride;

  const res = {
    type: 'Microsoft.OperationalInsights/workspaces/providers/alertRules',
    apiVersion: '2023-12-01-preview',
    name: `[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', variables('${guidVarName}'))]`,
    kind: 'Scheduled',
    condition: "[parameters('deployAnalyticRules')]",
    properties: ruleProps
  };
  if (deps.length) res.dependsOn = deps;
  resources.push(res);
}

// Emit 2 Microsoft Sentinel Workbooks
// IMPORTANT: serializedData is emitted as a plain non-expression JSON string literal (NOT an ARM [...] expression),
// avoiding ARM's 131,072-character template expression literal limit while binding the Sentinel workspace via sourceId.
const secOpsWbText = fs.readFileSync(path.join(root, 'workbook', 'AWS-Security-Operations.workbook.json'), 'utf8');
const crossCloudWbText = fs.readFileSync(path.join(root, 'workbook', 'AWS-CrossCloud-Investigation.workbook.json'), 'utf8');
const secOpsWbCompact = JSON.stringify(JSON.parse(secOpsWbText));
const crossCloudWbCompact = JSON.stringify(JSON.parse(crossCloudWbText));

const allWatchlistAndTableDeps = [
  ...watchlistSpecs.map(w => watchlistResourceIdExpr(w.alias)),
  ...customTableSpecs.map(t => tableResourceIdExpr(t.name))
];

resources.push({
  type: 'Microsoft.Insights/workbooks',
  apiVersion: '2023-06-01',
  name: "[variables('secOpsWorkbookGuid')]",
  location: "[parameters('workspaceLocation')]",
  kind: 'shared',
  condition: "[and(parameters('deployWorkbooks'), parameters('deploySecOpsWorkbook'))]",
  dependsOn: allWatchlistAndTableDeps,
  properties: {
    displayName: "[parameters('secOpsWorkbookDisplayName')]",
    description: '11-Tab AWS Security Operations, UEBA/Behaviors, Geolocation & Cross-Cloud Control Plane Workbook.',
    serializedData: escapeArmLiteral(secOpsWbCompact),
    version: 'Notebook/1.0',
    sourceId: "[variables('workspaceResourceId')]",
    category: 'sentinel'
  }
});

resources.push({
  type: 'Microsoft.Insights/workbooks',
  apiVersion: '2023-06-01',
  name: "[variables('crossCloudWorkbookGuid')]",
  location: "[parameters('workspaceLocation')]",
  kind: 'shared',
  condition: "[and(parameters('deployWorkbooks'), parameters('deployCrossCloudWorkbook'))]",
  dependsOn: [
    watchlistResourceIdExpr('AWS_EntraIdentityMap'),
    watchlistResourceIdExpr('AWS_AssetIdentityMap'),
    watchlistResourceIdExpr('AWS_AccountCoverage')
  ],
  properties: {
    displayName: "[parameters('crossCloudWorkbookDisplayName')]",
    description: '10-Tab AWS Cross-Cloud Incident Investigation, Geolocation & UEBA Workbook.',
    serializedData: escapeArmLiteral(crossCloudWbCompact),
    version: 'Notebook/1.0',
    sourceId: "[variables('workspaceResourceId')]",
    category: 'sentinel'
  }
});

const armTemplate = {
  $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
  contentVersion: '2.1.0.0',
  metadata: {
    title: 'AWS Security Operations & Cross-Cloud Detection Pack for Microsoft Sentinel',
    description: 'Deploys Watchlists, Custom _CL Tables, KQL Functions, Summary Rules, Hunting Queries, Discovery Queries, Scheduled Analytic Rules (Deploy + Enabled/Disabled), and Sentinel Workbooks with simple section toggles.',
    version: '2.1.0'
  },
  parameters,
  variables,
  resources,
  outputs: {
    workspaceResourceId: {
      type: 'string',
      value: "[variables('workspaceResourceId')]"
    },
    secOpsWorkbookResourceId: {
      type: 'string',
      value: "[if(and(parameters('deployWorkbooks'), parameters('deploySecOpsWorkbook')), resourceId('Microsoft.Insights/workbooks', variables('secOpsWorkbookGuid')), 'NotDeployed')]"
    },
    crossCloudWorkbookResourceId: {
      type: 'string',
      value: "[if(and(parameters('deployWorkbooks'), parameters('deployCrossCloudWorkbook')), resourceId('Microsoft.Insights/workbooks', variables('crossCloudWorkbookGuid')), 'NotDeployed')]"
    },
    analyticRulesDeployed: {
      type: 'bool',
      value: "[parameters('deployAnalyticRules')]"
    },
    analyticRulesEnabled: {
      type: 'bool',
      value: "[and(parameters('deployAnalyticRules'), parameters('enableAnalyticRules'))]"
    }
  }
};

// Build Azure Portal CreateUIDefinition (createUiDefinition.json) matching the exact 18 clean parameters
const uiOutputs = {
  workspaceName: '[steps(\'workspaceStep\').workspace.name]',
  workspaceLocation: '[steps(\'workspaceStep\').workspace.location]',
  xdrEntraTenantId: '[steps(\'workspaceStep\').xdrEntraTenantId]',
  defaultHuntAwsAccountId: '[steps(\'workspaceStep\').defaultHuntAwsAccountId]',
  deployWatchlists: '[steps(\'componentsStep\').deployWatchlists]',
  deployCustomTables: '[steps(\'componentsStep\').deployCustomTables]',
  deployFunctions: '[steps(\'componentsStep\').deployFunctions]',
  deploySummaryRules: '[steps(\'componentsStep\').deploySummaryRules]',
  summaryBinSizeMinutes: '[int(steps(\'componentsStep\').summaryBinSizeMinutes)]',
  deployHuntingQueries: '[steps(\'componentsStep\').deployHuntingQueries]',
  deployDiscoveryQueries: '[steps(\'componentsStep\').deployDiscoveryQueries]',
  deployAnalyticRules: '[steps(\'componentsStep\').deployAnalyticRules]',
  enableAnalyticRules: '[steps(\'componentsStep\').enableAnalyticRules]',
  deployWorkbooks: '[steps(\'workbooksStep\').deployWorkbooks]',
  deploySecOpsWorkbook: '[steps(\'workbooksStep\').deploySecOpsWorkbook]',
  secOpsWorkbookDisplayName: '[steps(\'workbooksStep\').secOpsWorkbookDisplayName]',
  deployCrossCloudWorkbook: '[steps(\'workbooksStep\').deployCrossCloudWorkbook]',
  crossCloudWorkbookDisplayName: '[steps(\'workbooksStep\').crossCloudWorkbookDisplayName]'
};

const createUiDefinition = {
  $schema: 'https://schema.management.azure.com/schemas/0.1.2-preview/CreateUIDefinition.MultiVm.json#',
  handler: 'Microsoft.Azure.CreateUIDef',
  version: '0.1.2-preview',
  parameters: {
    config: {
      isWizard: true,
      basics: {
        description: 'Deploy the AWS Security Operations & Cross-Cloud (AWS <-> Microsoft Entra ID <-> Microsoft Defender XDR) Pack into Microsoft Sentinel using simple section-level toggles (Deploy / Skip).'
      }
    },
    basics: [],
    steps: [
      {
        name: 'workspaceStep',
        label: 'Workspace & Tenant',
        elements: [
          {
            name: 'workspace',
            type: 'Microsoft.Solutions.ResourceSelector',
            label: 'Microsoft Sentinel Workspace',
            resourceType: 'Microsoft.OperationalInsights/workspaces',
            options: { filter: { subscription: 'onBasics', location: 'onBasics' } }
          },
          {
            name: 'xdrEntraTenantId',
            type: 'Microsoft.Common.TextBox',
            label: 'Microsoft Entra / Defender XDR Tenant ID (GUID)',
            defaultValue: '[subscription().tenantId]',
            toolTip: 'Used by cross-cloud rules (A02-A04) and hunts (H02, H03, H07, H08). Defaults to current subscription Entra tenant ID.'
          },
          {
            name: 'defaultHuntAwsAccountId',
            type: 'Microsoft.Common.TextBox',
            label: 'Default AWS Account ID Placeholder for Seeded Hunts',
            defaultValue: '000000000000',
            constraints: { regex: '^[0-9]{12}$', validationMessage: 'Enter a 12-digit AWS account ID (or keep 000000000000).' }
          }
        ]
      },
      {
        name: 'componentsStep',
        label: 'Pack Components',
        elements: [
          {
            name: 'deployWatchlists',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy all 12 Sentinel Watchlists (with safe Verified=false placeholder rows)',
            defaultValue: true
          },
          {
            name: 'deployCustomTables',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy all 5 Custom _CL Analytics Tables (Summary destinations + CloudFront)',
            defaultValue: true
          },
          {
            name: 'deployFunctions',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy all 6 Workspace KQL Functions (fn_AWS_*)',
            defaultValue: true
          },
          {
            name: 'deploySummaryRules',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy all 4 Scheduled Summary Rules (S01-S04)',
            defaultValue: false
          },
          {
            name: 'summaryBinSizeMinutes',
            type: 'Microsoft.Common.DropDown',
            label: 'Summary Rule Execution Bin Size (Minutes)',
            defaultValue: '20 minutes',
            constraints: {
              allowedValues: [
                { label: '20 minutes', value: '20' },
                { label: '30 minutes', value: '30' },
                { label: '60 minutes', value: '60' }
              ]
            },
            visible: '[steps(\'componentsStep\').deploySummaryRules]'
          },
          {
            name: 'deployHuntingQueries',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy all 15 Sentinel Hunting Queries (H01-H15)',
            defaultValue: true
          },
          {
            name: 'deployDiscoveryQueries',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy all 9 AWS Schema & UEBA Discovery Queries (D01-D09)',
            defaultValue: true
          },
          {
            name: 'deployAnalyticRules',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy all 26 Scheduled Analytic Rules (A01-A06 & P0-01..P2-01b)',
            defaultValue: true
          },
          {
            name: 'enableAnalyticRules',
            type: 'Microsoft.Common.CheckBox',
            label: 'Enable Analytic Rules immediately (unchecked = deploy Disabled for safe review)',
            defaultValue: false,
            visible: '[steps(\'componentsStep\').deployAnalyticRules]'
          }
        ]
      },
      {
        name: 'workbooksStep',
        label: 'Workbooks',
        elements: [
          {
            name: 'deployWorkbooks',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy Microsoft Sentinel Workbooks',
            defaultValue: true
          },
          {
            name: 'deploySecOpsWorkbook',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy 10-Tab AWS Security Operations & Cross-Cloud Control Plane Workbook',
            defaultValue: true,
            visible: '[steps(\'workbooksStep\').deployWorkbooks]'
          },
          {
            name: 'secOpsWorkbookDisplayName',
            type: 'Microsoft.Common.TextBox',
            label: '10-Tab Security Operations Workbook Display Name',
            defaultValue: 'AWS Security Operations & Cross-Cloud Control Plane',
            visible: '[and(steps(\'workbooksStep\').deployWorkbooks, steps(\'workbooksStep\').deploySecOpsWorkbook)]'
          },
          {
            name: 'deployCrossCloudWorkbook',
            type: 'Microsoft.Common.CheckBox',
            label: 'Deploy 8-Tab AWS Cross-Cloud Detection & Investigation Workbook',
            defaultValue: true,
            visible: '[steps(\'workbooksStep\').deployWorkbooks]'
          },
          {
            name: 'crossCloudWorkbookDisplayName',
            type: 'Microsoft.Common.TextBox',
            label: '8-Tab Cross-Cloud Investigation Workbook Display Name',
            defaultValue: 'AWS Cross-Cloud Detection & Investigation',
            visible: '[and(steps(\'workbooksStep\').deployWorkbooks, steps(\'workbooksStep\').deployCrossCloudWorkbook)]'
          }
        ]
      }
    ],
    outputs: uiOutputs
  }
};

// Build sample azuredeploy.parameters.json
const paramValues = {};
for (const [k, spec] of Object.entries(parameters)) {
  if (k === 'workspaceName') {
    paramValues[k] = { value: 'REPLACE_WITH_SENTINEL_WORKSPACE_NAME' };
  } else if (k === 'workspaceLocation' || k === 'xdrEntraTenantId') {
    // Omit dynamic ARM default expressions from static parameters file so ARM evaluates [resourceGroup().location] and [subscription().tenantId] natively unless overridden
    continue;
  } else {
    paramValues[k] = { value: spec.defaultValue };
  }
}

const armParametersFile = {
  $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#',
  contentVersion: '2.0.0.0',
  parameters: paramValues
};

fs.writeFileSync(path.join(outDir, 'azuredeploy.json'), JSON.stringify(armTemplate, null, 2) + '\n');
fs.writeFileSync(path.join(outDir, 'createUiDefinition.json'), JSON.stringify(createUiDefinition, null, 2) + '\n');
fs.writeFileSync(path.join(outDir, 'azuredeploy.parameters.json'), JSON.stringify(armParametersFile, null, 2) + '\n');

console.log(`Built ARM template: ${Object.keys(parameters).length} parameters, ${Object.keys(variables).length} variables, ${resources.length} conditional resources.`);
