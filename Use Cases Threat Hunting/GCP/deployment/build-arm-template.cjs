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
    alias: 'GCP_EntraIdentityMap',
    displayName: 'GCP to Microsoft Entra & Azure Identity Bridge Map',
    searchKey: 'GcpPrincipalEmail',
    description: 'Verified GCP PrincipalEmail / WIF Subject to Microsoft Entra User/ServicePrincipal and Azure Subscription mapping.',
    seedRows: [
      'placeholder-sa@gcp-project-placeholder.iam.gserviceaccount.com,principal://iam.googleapis.com/projects/000000000000/locations/global/workloadIdentityPools/pool/subject/sub,gcp-project-placeholder,00000000-0000-0000-0000-000000000000,00000000-0000-0000-0000-000000000000,User,placeholder@example.invalid,00000000-0000-0000-0000-000000000000,00000000-0000-0000-0000-000000000000,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,false,PlaceholderRow'
    ]
  },
  {
    alias: 'GCP_AssetIdentityMap',
    displayName: 'GCP Developer Endpoint & CI Runner Asset Map',
    searchKey: 'GcpPrincipalEmail',
    description: 'Maps developer MDE endpoints and CI/CD runners to authorized GCP principals and projects.',
    seedRows: [
      'placeholder-dev@example.invalid,gcp-project-placeholder,000000000000000000000,0000000000000000000000000000000000000000,dev-workstation-placeholder,/subscriptions/00000000-0000-0000-0000-000000000000,NonProd,PlatformSec,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,false,PlaceholderRow'
    ]
  },
  {
    alias: 'GCP_ProjectCoverage',
    displayName: 'Expected GCP Organization, Folder & Project Inventory',
    searchKey: 'GCPProjectId',
    description: 'Expected GCP projects, environment tiers, and required audit/SCC/VPC Flow logging state.',
    seedRows: [
      'gcp-project-placeholder,000000000000,000000000000,000000000000,Prod,CorePlatform,CloudSecOps,true,true,true,true,false'
    ]
  },
  {
    alias: 'GCP_BreakGlassWindows',
    displayName: 'Approved GCP Super-Admin & Break-Glass Maintenance Windows',
    searchKey: 'PrincipalEmail',
    description: 'Approved emergency or change-controlled super-admin maintenance windows.',
    seedRows: [
      'gcp-project-placeholder,breakglass-placeholder@example.invalid,CHG0000000,192.0.2.0/24,2026-01-01T00:00:00Z,2026-01-01T01:00:00Z,SecOpsLead,false'
    ]
  },
  {
    alias: 'GCP_ApprovedAutomationPrincipals',
    displayName: 'Approved GCP Terraform, Cloud Build & GitOps Principals',
    searchKey: 'PrincipalPattern',
    description: 'Approved IaC, Cloud Build, ArgoCD, and CI/CD automation service accounts.',
    seedRows: [
      'gcp-project-placeholder,terraform-placeholder@gcp-project-placeholder.iam.gserviceaccount.com,Terraform,SetIamPolicy,192.0.2.0/24,PlatformEng,false'
    ]
  },
  {
    alias: 'GCP_SensitiveRolesAndPermissions',
    displayName: 'Sensitive GCP IAM Roles & Escalation Permissions Catalog',
    searchKey: 'RoleOrPermissionPattern',
    description: 'High-risk GCP IAM roles and permission patterns used by privilege-escalation detections.',
    seedRows: [
      'roles/owner,ExactRole,Critical,FullResourceTakeover,Organization or Project Owner role,false'
    ]
  },
  {
    alias: 'GCP_ProtectedLoggingAssets',
    displayName: 'Protected GCP Cloud Logging Sinks & Sentinel Pub/Sub Exports',
    searchKey: 'AssetIdentifier',
    description: 'Protected Cloud Logging sinks, log buckets, and Pub/Sub topics/subscriptions feeding Microsoft Sentinel.',
    seedRows: [
      'gcp-project-placeholder,LogSink,sentinel-audit-export-sink-placeholder,SentinelSiemExport,SecOps,false'
    ]
  },
  {
    alias: 'GCP_CriticalAssets',
    displayName: 'Critical GCP Compute, GKE, Cloud Run, SQL & Vertex AI Assets',
    searchKey: 'ResourceIdOrName',
    description: 'Crown-jewel GCP workloads for alert prioritization and SCC enrichment.',
    seedRows: [
      'gcp-project-placeholder,GKECluster,projects/gcp-project-placeholder/locations/us-central1/clusters/prod-gke-placeholder,Critical,Prod,Payments,PlatformSec,false'
    ]
  },
  {
    alias: 'GCP_SensitiveAssets',
    displayName: 'Sensitive GCS Buckets, BigQuery Datasets & Secret Manager Secrets',
    searchKey: 'AssetNamePattern',
    description: 'Classified data stores, expected reader regexes, and burst read thresholds.',
    seedRows: [
      'gcp-project-placeholder,SecretManager,prod-db-secret-placeholder,Restricted,^app-sa@gcp-project-placeholder\\.iam\\.gserviceaccount\\.com$,25,DataSec,false'
    ]
  },
  {
    alias: 'GCP_SourceSlaConfig',
    displayName: 'GCP Connector Freshness & Zero-Volume SLA Thresholds',
    searchKey: 'SourceTable',
    description: 'Per-table freshness and volume-drop thresholds consumed by Rule P0-08.',
    seedRows: [
      'GCPAuditLogs,gcp pub/sub audit logs,*,30,180,75,false'
    ]
  },
  {
    alias: 'GCP_TrustedDomainsAndScanners',
    displayName: 'Approved Security Scanners, Trusted Domains & Apps Script Macros',
    searchKey: 'IndicatorValue',
    description: 'Approved DAST scanner IPs, internal DNS zones, and vetted Google Apps Script URLs.',
    seedRows: [
      '192.0.2.55,SourceIp,ApprovedVulnScanner,SecOps,2099-01-01T00:00:00Z,false'
    ]
  },
  {
    alias: 'GCP_NetworkInfraAllowlist',
    displayName: 'Approved Cloud NAT, GKE Proxy & Load Balancer IP Allowlist',
    searchKey: 'NatOrProxyIp',
    description: 'Approved Cloud NAT and proxy IPs excluded from VPC scan/egress anomaly baselines.',
    seedRows: [
      'gcp-project-placeholder,prod-vpc,prod-subnet-us,192.0.2.10,cloud-nat-gateway-placeholder,CloudNAT,false'
    ]
  }
];

// 2. Custom Log Analytics Tables (4 Summary Destination Tables + GCPLoadBalancerLogs_CL CCF Table)
const customTableSpecs = [
  {
    name: 'GCPLoadBalancerLogs_CL',
    description: 'Google Cloud Platform HTTP(S) Load Balancer & Cloud Armor WAF custom log table (matches official Azure-Sentinel GCPFLoadBalancerLogs_table.json schema).',
    columns: [
      ['TimeGenerated', 'datetime'], ['BackendTargetProjectNumber', 'string'], ['CacheDecision', 'dynamic'],
      ['EnforcedSecurityPolicy', 'dynamic'], ['PreviewSecurityPolicy', 'dynamic'],
      ['EnforcedEdgeSecurityPolicy', 'dynamic'], ['PreviewEdgeSecurityPolicy', 'dynamic'],
      ['PayloadRemoteIp', 'string'], ['SecurityPolicyRequestData', 'dynamic'], ['StatusDetails', 'string'],
      ['Latency', 'string'], ['RemoteIp', 'string'], ['RequestMethod', 'string'], ['RequestSize', 'string'],
      ['RequestUrl', 'string'], ['RequestStatus', 'string'], ['UserAgent', 'string'],
      ['BackendServiceName', 'string'], ['ForwardingRuleName', 'string'], ['ProjectId', 'string'],
      ['UrlMapName', 'string'], ['Zone', 'string'], ['Severity', 'string'], ['LogName', 'string'],
      ['Timestamp', 'datetime'], ['InsertId', 'string']
    ]
  },
  {
    name: 'GCP_DataAccess_5m_CL',
    description: '5-minute summarized GCP Secret Manager, GCS, BigQuery, KMS, and Vertex AI data-access rollups (Summary Rule S01).',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['GCPProjectId', 'string'],
      ['ServiceName', 'string'], ['MethodName', 'string'], ['PrincipalEmail', 'string'],
      ['PrincipalSubject', 'string'], ['CallerIp', 'string'], ['CallerUserAgent', 'string'],
      ['TargetContainer', 'string'], ['TotalEvents', 'long'], ['SuccessEvents', 'long'],
      ['DeniedEvents', 'long'], ['DistinctResources', 'long'], ['SampleResources', 'dynamic']
    ]
  },
  {
    name: 'GCP_DNS_5m_CL',
    description: '5-minute summarized GCPDNS query, NXDOMAIN, and label-length rollups (Summary Rule S02).',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['GCPProjectId', 'string'],
      ['SourceNetwork', 'string'], ['SourceIP', 'string'], ['VmInstanceName', 'string'],
      ['VmZoneName', 'string'], ['ParentDomain', 'string'], ['TotalQueries', 'long'],
      ['NxDomainCount', 'long'], ['ServFailCount', 'long'], ['DistinctSubdomains', 'long'],
      ['MaxLabelLength', 'long'], ['AvgLabelLength', 'real'], ['LongLabelQueries', 'long'],
      ['TxtOrNullQueries', 'long'], ['QueryTypes', 'dynamic']
    ]
  },
  {
    name: 'GCP_EdgeWAF_5m_CL',
    description: '5-minute summarized GCPLoadBalancerLogs_CL Cloud Armor WAF rollups (Summary Rule S03).',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['GCPProjectId', 'string'],
      ['BackendServiceName', 'string'], ['UrlMapName', 'string'], ['Zone', 'string'],
      ['ClientIp', 'string'], ['PolicyName', 'string'], ['PolicyOutcome', 'string'],
      ['UriSegment', 'string'], ['TotalRequests', 'long'], ['AllowedCount', 'long'],
      ['DeniedCount', 'long'], ['Success2xx3xxAllowed', 'long'], ['Error4xx5xxCount', 'long'],
      ['DistinctUris', 'long'], ['SamplePreconfiguredRules', 'dynamic'], ['SampleUserAgents', 'dynamic']
    ]
  },
  {
    name: 'GCP_VPCFlow_Rollup_5m_CL',
    description: '5-minute summarized GCPVPCFlow 5-tuple, GKE/VM workload, and Geo/ASN rollups (Summary Rule S04).',
    columns: [
      ['TimeGenerated', 'datetime'], ['WindowStart', 'datetime'], ['GCPProjectId', 'string'],
      ['FlowLocation', 'string'], ['VpcName', 'string'], ['SubnetworkName', 'string'],
      ['Reporter', 'string'], ['SrcIp', 'string'], ['DestIp', 'string'], ['DestPort', 'long'],
      ['Protocol', 'long'], ['WorkloadId', 'string'], ['DestCountry', 'string'], ['DestAsn', 'string'],
      ['DestGoogleService', 'string'], ['FlowRecords', 'long'], ['TotalBytes', 'long'],
      ['TotalPackets', 'long'], ['DistinctDestIps', 'long'], ['DistinctDestPorts', 'long']
    ]
  }
];

// 3. KQL Functions (6 SavedSearch Functions)
const functionSpecs = [
  {
    file: 'fn_GCP_ActorNormalized.kql',
    alias: 'fn_GCP_ActorNormalized',
    displayName: 'GCP Audit & IAM Actor, WIF & Delegation Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Normalizes GCPAuditLogs + GCPIAM principal email, WIF subject, SA delegation chain, IP, and UA.'
  },
  {
    file: 'fn_GCP_SensitiveTargetEval.kql',
    alias: 'fn_GCP_SensitiveTargetEval',
    displayName: 'GCP Sensitive IAM Role, Secret & Logging Sink Evaluator',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Classifies high-risk IAM role grants, SA token minting, logging sink changes, and secret reads.'
  },
  {
    file: 'fn_GCP_SCCNormalized.kql',
    alias: 'fn_GCP_SCCNormalized',
    displayName: 'GCP Security Command Center Deduplicated Finding Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Deduplicates GoogleCloudSCC findings by FindingName and extracts active state, class, and exposure score.'
  },
  {
    file: 'fn_GCP_GKEAuditNormalized.kql',
    alias: 'fn_GCP_GKEAuditNormalized',
    displayName: 'GCP GKE Kubernetes Audit Payload Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Unifies GKEAudit ProtoPayload and JsonPayload Kubernetes audit fields across GKE clusters.'
  },
  {
    file: 'fn_GCP_EdgeWafNormalized.kql',
    alias: 'fn_GCP_EdgeWafNormalized',
    displayName: 'GCP Cloud Armor Load Balancer & CDN Normalizer',
    params: 'Lookback:timespan = timespan(24h)',
    description: 'Unifies GCPLoadBalancerLogs_CL and GCPCDN Cloud Armor outcomes, status codes, URLs, and client IPs.'
  },
  {
    file: 'fn_GCP_SourceAvailabilityContract.kql',
    alias: 'fn_GCP_SourceAvailabilityContract',
    displayName: 'GCP & Multicloud Telemetry Source Availability Contract',
    params: '',
    description: 'Evaluates HEALTHY / DELAYED / NO_DATA_24H / NOT_CONNECTED across all GCP and Cross-Cloud tables.'
  }
];

// 4. Summary Rules (4 Azure Monitor summaryLogs resources)
const summarySpecs = [
  {
    id: 'S01',
    file: 'S01-gcp-data-access-5m-summary.kql',
    ruleName: 'gcp-secops-s01-data-access-5m',
    displayName: 'GCP SecOps S01 - Data Access 5m Rollup',
    destinationTable: 'GCP_DataAccess_5m_CL',
    description: 'Aggregates high-volume GCP Secret Manager, GCS, BigQuery, KMS, and Vertex AI data-access events into 5-minute bins.'
  },
  {
    id: 'S02',
    file: 'S02-gcp-dns-5m-summary.kql',
    ruleName: 'gcp-secops-s02-dns-5m',
    displayName: 'GCP SecOps S02 - Cloud DNS 5m Rollup',
    destinationTable: 'GCP_DNS_5m_CL',
    description: 'Aggregates GCPDNS queries into 5-minute parent-domain, subdomain fan-out, label-length, and NXDOMAIN metrics.'
  },
  {
    id: 'S03',
    file: 'S03-gcp-edge-waf-5m-summary.kql',
    ruleName: 'gcp-secops-s03-edge-waf-5m',
    displayName: 'GCP SecOps S03 - Cloud Armor Edge WAF 5m Rollup',
    destinationTable: 'GCP_EdgeWAF_5m_CL',
    description: 'Summarizes GCPLoadBalancerLogs_CL Cloud Armor policies, outcomes, status codes, and URI segments in 5-minute bins.'
  },
  {
    id: 'S04',
    file: 'S04-gcp-vpcflow-5m-summary.kql',
    ruleName: 'gcp-secops-s04-vpcflow-rollup-5m',
    displayName: 'GCP SecOps S04 - GCP VPC Flow 5m Rollup',
    destinationTable: 'GCP_VPCFlow_Rollup_5m_CL',
    description: 'Compresses high-volume GCPVPCFlow traffic into 5-minute 5-tuple, GKE/VM workload, and Geo/ASN rollups.'
  }
];

// 5. Hunting Queries (16 Sentinel Hunting Queries)
const huntingSpecs = [
  ['H01', 'H01-gcp-entra-azureactivity-actor-timeline.kql', 'GCP Cross-Cloud H01 - GCP, Entra ID & AzureActivity Unified Actor Timeline', 'InitialAccess,PrivilegeEscalation', 'T1078.004'],
  ['H02', 'H02-wif-oidc-and-entra-service-principal-lifecycle.kql', 'GCP Cross-Cloud H02 - WIF OIDC & Entra Service Principal Lifecycle', 'Persistence,PrivilegeEscalation', 'T1098.001,T1550.001'],
  ['H03', 'H03-gcp-to-defender-xdr-alert-evidence.kql', 'GCP Cross-Cloud H03 - GCP Principal & IP to Defender XDR Alert Evidence', 'CredentialAccess,LateralMovement', 'T1078.004'],
  ['H04', 'H04-shared-external-ip-gcp-azureactivity-entra-pivot.kql', 'GCP Cross-Cloud H04 - Shared External IP Across GCP, AzureActivity & Entra', 'InitialAccess,LateralMovement', 'T1078.004'],
  ['H05', 'H05-supplychain-gcloud-adc-stealer-to-gcp-hunt.kql', 'GCP Cross-Cloud H05 - Supply-Chain Endpoint gcloud/ADC Theft to GCP Replay', 'Persistence,CredentialAccess', 'T1546.018,T1552.001'],
  ['H06', 'H06-google-apps-script-phishing-and-malvertising-hunt.kql', 'GCP Cross-Cloud H06 - Google Apps Script Phishing & Malvertising Pivot', 'InitialAccess,CredentialAccess', 'T1566.002,T1528'],
  ['H07', 'H07-service-account-impersonation-lineage-graph.kql', 'GCP SecOps H07 - Service Account Impersonation & Delegation Lineage Graph', 'PrivilegeEscalation,LateralMovement', 'T1550.001,T1078.004'],
  ['H08', 'H08-langflow-cloudrun-and-vertex-ai-llmjacking-hunt.kql', 'GCP SecOps H08 - Langflow/Cloud Run RCE & Vertex AI LLM-Jacking Hunt', 'InitialAccess,Execution,Impact', 'T1190,T1496'],
  ['H09', 'H09-azureactivity-and-gcp-rbac-iam-comparison-hunt.kql', 'GCP Cross-Cloud H09 - AzureActivity ARM & GCP RBAC/IAM Mutation Comparison', 'PrivilegeEscalation,Persistence', 'T1098'],
  ['H10', 'H10-bigquery-and-gcs-exfiltration-and-transfer-hunt.kql', 'GCP SecOps H10 - BigQuery & Cloud Storage Extract/Transfer Exfiltration Hunt', 'Collection,Exfiltration', 'T1530,T1537'],
  ['H11', 'H11-googlecloudscc-aging-exposure-and-repeat-actor-hunt.kql', 'GCP SecOps H11 - Security Command Center Active Aging & Attack Exposure Hunt', 'InitialAccess,Discovery', 'T1078'],
  ['H12', 'H12-gcpdns-rare-parent-domains-and-periodic-beacon-hunt.kql', 'GCP SecOps H12 - Cloud DNS Rare Parent Domains & Periodic Beaconing Hunt', 'CommandAndControl', 'T1071.004,T1568'],
  ['H13', 'H13-cloud-armor-waf-efficacy-and-preview-policy-hunt.kql', 'GCP SecOps H13 - Cloud Armor Preview-Only Matches & WAF Bypass Hunt', 'InitialAccess', 'T1190'],
  ['H14', 'H14-gcpvpcflow-gke-and-vm-rare-port-country-egress-hunt.kql', 'GCP SecOps H14 - GCPVPCFlow GKE/VM Rare Port, Country & ASN Egress Hunt', 'Exfiltration,CommandAndControl', 'T1048'],
  ['H15', 'H15-gkeaudit-and-cloudsql-interactive-admin-audit-hunt.kql', 'GCP SecOps H15 - GKE Interactive kubectl & Cloud SQL pgAudit Admin Hunt', 'Execution,PrivilegeEscalation', 'T1609'],
  ['H16', 'H16-gcp-ueba-behaviors-network-and-anomalies-hunt.kql', 'GCP SecOps H16 - GCP Audit Logs UEBA Network Layer, Priority & 6 ML Anomalies', 'DefenseEvasion,PrivilegeEscalation,Discovery', 'T1078,T1580'],
  ['H17', 'H17-secret-discovery-to-access-and-vpcsc-exfil-chain.kql', 'GCP SecOps H17 - Secret Discovery to Access, Exfiltration & VPC-SC Violations', 'CredentialAccess,Collection,Exfiltration', 'T1555.006,T1530'],
  ['H18', 'H18-backup-kms-destruction-and-recovery-denial-hunt.kql', 'GCP SecOps H18 - Backup Deletion, KMS Destruction & Control Degradation Hunt', 'Impact,DefenseEvasion', 'T1490,T1485,T1562'],
  ['H19', 'H19-rce-to-xmrig-cryptomining-and-k8s-csr-hunt.kql', 'GCP SecOps H19 - Rapid RCE-to-XMRig Cryptomining & GKE CSR Persistence Hunt', 'Execution,Persistence,Impact', 'T1496,T1609']
];

// 6. Discovery Queries (9 Saved Searches)
const discoverySpecs = [
  ['D01', 'D01-workspace-gcp-multicloud-table-inventory.kql', 'GCP Discovery D01 - Workspace GCP, Entra, AzureActivity & XDR Table Inventory'],
  ['D02', 'D02-gcpauditlogs-schema-and-dataaccess-check.kql', 'GCP Discovery D02 - GCPAuditLogs Admin vs Data Access Coverage Check'],
  ['D03', 'D03-gcpiam-delegation-and-wif-schema-check.kql', 'GCP Discovery D03 - GCPIAM Delegation Chain & WIF Subject Check'],
  ['D04', 'D04-googlecloudscc-threat-and-exposure-check.kql', 'GCP Discovery D04 - GoogleCloudSCC Finding Classes & Exposure Score Check'],
  ['D05', 'D05-gcpvpcflow-and-gcpids-schema-check.kql', 'GCP Discovery D05 - GCPVPCFlow GKE/Geo Metadata & GCPIDS Schema Check'],
  ['D06', 'D06-gcpdns-loadbalancer-and-cdn-schema-check.kql', 'GCP Discovery D06 - GCPDNS, GCPLoadBalancerLogs_CL & GCPCDN Schema Check'],
  ['D07', 'D07-gkeaudit-and-cloudrun-schema-check.kql', 'GCP Discovery D07 - GKEAudit & GCPCloudRun Serverless Schema Check'],
  ['D08', 'D08-gcpcloudsql-pgaudit-and-admin-check.kql', 'GCP Discovery D08 - GCPCloudSQL pgAudit & Engine Session Log Check'],
  ['D09', 'D09-gcp-ueba-behaviors-and-anomalies-check.kql', 'GCP Discovery D09 - GCP UEBA (20 APIs), Behaviors Layer & 6 ML Anomalies Check']
];

const schemas = JSON.parse(fs.readFileSync(path.join(root, 'validation', 'schemas.json'), 'utf8'));
const allKnownTables = Object.fromEntries(Object.entries(schemas.tables).map(([name, s]) => [name, s.columns]));

const makeDeploymentResilientKql = rawKql => {
  let kql = rawKql;
  kql = kql.replace(/_GetWatchlist\('([^']+)'\)/g,
    "(union isfuzzy=true (datatable(SearchKey:string)[]), (_GetWatchlist('$1')))");

  const usesIngestionTime = /\bingestion_time\s*\(\s*\)/.test(kql);
  const shims = [];
  for (const [tblName, colsObj] of Object.entries(allKnownTables)) {
    const regex = new RegExp(`(?<!["'.])\\b${tblName}\\b(?!["'])`, 'g');
    if (!regex.test(kql)) continue;
    const safeName = `SafeSrc_${tblName}`;
    // Project only TimeGenerated + columns actually referenced in rawKql so multi-table rules/functions/discovery
    // queries stay compact (well below Log Analytics savedSearches & Sentinel alertRules 10,000 / 15,000-char limits).
    const colDefs = Object.entries(colsObj)
      .filter(([col]) => col === 'TimeGenerated' || new RegExp(`\\b${col}\\b`).test(rawKql))
      .map(([col, typ]) => `${col}:${typ}`);
    if (colDefs.length === 0) {
      const [fallbackCol, fallbackTyp] = Object.entries(colsObj)[0];
      colDefs.push(`${fallbackCol}:${fallbackTyp}`);
    }
    if (usesIngestionTime) colDefs.push('SafeIngestUtc:datetime');
    const realLeg = usesIngestionTime
      ? `(${tblName} | extend SafeIngestUtc = ingestion_time())`
      : `(${tblName})`;
    shims.push(`let ${safeName} = union isfuzzy=true (datatable(${colDefs.join(', ')})[]), ${realLeg};`);
    kql = kql.replace(new RegExp(`(^|[^"'.A-Za-z0-9_])(${tblName})(?![A-Za-z0-9_"])`, 'gm'), `$1${safeName}`);
  }
  if (usesIngestionTime && shims.length > 0) {
    kql = kql.replace(/\bingestion_time\s*\(\s*\)/g, 'SafeIngestUtc');
  }
  return shims.length > 0 ? `${shims.join('\n')}\n${kql}` : kql;
};

// Clean 18-parameter interface (simple boolean Implement / Skip toggles)
const parameters = {
  workspaceName: {
    type: 'string',
    minLength: 1,
    metadata: {
      description: 'Name of the existing Microsoft Sentinel Log Analytics Workspace.'
    }
  },
  workspaceLocation: {
    type: 'string',
    defaultValue: '[resourceGroup().location]',
    metadata: {
      description: 'Azure region of the Log Analytics Workspace (used by Microsoft.Insights/workbooks).'
    }
  },
  defaultHuntGcpProjectId: {
    type: 'string',
    defaultValue: 'REPLACE_WITH_GCP_PROJECT_ID',
    metadata: {
      description: 'Optional default GCP Project ID seeded into H01.'
    }
  },
  defaultHuntPrincipalEmail: {
    type: 'string',
    defaultValue: 'REPLACE_WITH_PRINCIPAL_EMAIL',
    metadata: {
      description: 'Optional default GCP PrincipalEmail seeded into H01.'
    }
  },
  deployWatchlists: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy all 12 GCP Sentinel Watchlists with safe Verified=false / Enabled=false seed rows.'
    }
  },
  deployCustomTables: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy all 5 Custom _CL Analytics tables (GCPLoadBalancerLogs_CL + 4 summary destination tables: GCP_DataAccess_5m_CL, GCP_DNS_5m_CL, GCP_EdgeWAF_5m_CL, GCP_VPCFlow_Rollup_5m_CL).'
    }
  },
  deployFunctions: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy all 6 reusable KQL Functions (fn_GCP_*).'
    }
  },
  deploySummaryRules: {
    type: 'bool',
    defaultValue: false,
    metadata: {
      description: 'Deploy all 4 Log Analytics Summary Rules (S01-S04). Keep false until GCP connectors are streaming.'
    }
  },
  summaryBinSizeMinutes: {
    type: 'int',
    defaultValue: 20,
    allowedValues: [20, 30, 60],
    metadata: {
      description: 'Summary rule bin window in minutes when deploySummaryRules is true.'
    }
  },
  deployHuntingQueries: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy all 19 Microsoft Sentinel Hunting Queries (H01-H19).'
    }
  },
  deployDiscoveryQueries: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy all 9 GCP Schema & UEBA Discovery Saved Searches (D01-D09).'
    }
  },
  deployWorkbooks: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Master toggle to deploy Microsoft Sentinel Workbooks.'
    }
  },
  deploySecOpsWorkbook: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy the 12-Tab GCP Security Operations, UEBA, Defender CSPM & Multicloud Workbook.'
    }
  },
  secOpsWorkbookDisplayName: {
    type: 'string',
    defaultValue: 'GCP Security Operations, UEBA & Multicloud Control Plane',
    metadata: {
      description: 'Display name for the 12-Tab GCP Security Operations Workbook.'
    }
  },
  deployCrossCloudWorkbook: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy the 11-Tab GCP Cross-Cloud Incident Investigation, Defender CSPM & Geolocation Workbook.'
    }
  },
  crossCloudWorkbookDisplayName: {
    type: 'string',
    defaultValue: 'GCP Cross-Cloud Detection, Geolocation & Investigation',
    metadata: {
      description: 'Display name for the 11-Tab GCP Cross-Cloud Investigation Workbook.'
    }
  },
  deployAnalyticRules: {
    type: 'bool',
    defaultValue: true,
    metadata: {
      description: 'Deploy all 30 Scheduled Analytic Rules (G01-G10 and P0-01 through P2-01).'
    }
  },
  enableAnalyticRules: {
    type: 'bool',
    defaultValue: false,
    metadata: {
      description: 'Initial state when deployAnalyticRules is true: false deploys all 30 rules Disabled for review/tuning; true deploys them Enabled.'
    }
  }
};

const variables = {
  workspaceResourceId: "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
  secOpsWorkbookGuid: "[guid(resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName')), 'gcp-secops-workbook-v1')]",
  crossCloudWorkbookGuid: "[guid(resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName')), 'gcp-crosscloud-workbook-v1')]"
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
      provider: 'GCP SecOps & Cross-Cloud Pack',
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

// Emit 5 Custom Tables (created whenever deployCustomTables OR deploySummaryRules is true so S01-S04 always have source/destination _CL tables)
for (const t of customTableSpecs) {
  resources.push({
    type: 'Microsoft.OperationalInsights/workspaces/tables',
    apiVersion: '2022-10-01',
    name: `[concat(parameters('workspaceName'), '/', '${t.name}')]`,
    condition: "[or(parameters('deployCustomTables'), parameters('deploySummaryRules'))]",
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

// Emit 6 KQL Functions (eTag inside properties, apiVersion 2022-10-01)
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
    category: 'GCP SecOps Functions',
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
    .replace(/^[ \t]*\|\s*where\s+TimeGenerated\s*>\s*ago\(\d+[mhd]\)[ \t]*\r?\n/m, '')
    .replace(/\r?\n[ \t]*\|\s*take\s+\d+\s*$/, '');
  const varName = `rawSummary_${s.id}`;
  variables[varName] = escapeArmLiteral(body);
  const summaryDeps = [...new Set([tableResourceIdExpr(s.destinationTable), ...inferKqlDependencies(body)])];

  resources.push({
    type: 'Microsoft.OperationalInsights/workspaces/summaryLogs',
    apiVersion: '2025-07-01',
    name: `[concat(parameters('workspaceName'), '/', '${s.ruleName}')]`,
    condition: "[parameters('deploySummaryRules')]",
    dependsOn: summaryDeps,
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

// Emit 16 Hunting Queries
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

  let queryExpr = `variables('${varName}')`;
  if (resilientHunt.includes('REPLACE_WITH_GCP_PROJECT_ID')) {
    queryExpr = `replace(${queryExpr}, 'REPLACE_WITH_GCP_PROJECT_ID', parameters('defaultHuntGcpProjectId'))`;
  }
  if (resilientHunt.includes('REPLACE_WITH_PRINCIPAL_EMAIL')) {
    queryExpr = `replace(${queryExpr}, 'REPLACE_WITH_PRINCIPAL_EMAIL', parameters('defaultHuntPrincipalEmail'))`;
  }

  const res = {
    type: 'Microsoft.OperationalInsights/workspaces/savedSearches',
    apiVersion: '2022-10-01',
    name: `[concat(parameters('workspaceName'), '/', 'gcp-pack-hunt-${id.toLowerCase()}')]`,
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
  const deps = inferKqlDependencies(rawText);
  const resilientDisc = makeDeploymentResilientKql(rawText);
  const varName = `rawDisc_${id}`;
  variables[varName] = escapeArmLiteral(resilientDisc);

  const discRes = {
    type: 'Microsoft.OperationalInsights/workspaces/savedSearches',
    apiVersion: '2022-10-01',
    name: `[concat(parameters('workspaceName'), '/', 'gcp-pack-discovery-${id.toLowerCase()}')]`,
    condition: "[parameters('deployDiscoveryQueries')]",
    properties: {
      eTag: '*',
      category: 'GCP Schema Discovery',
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
  };
  if (deps.length) discRes.dependsOn = deps;
  resources.push(discRes);
}

// Emit 26 Scheduled Analytic Rules
const ruleFiles = fs.readdirSync(path.join(root, 'analytics')).filter(f => f.endsWith('.yaml')).sort();

for (const file of ruleFiles) {
  const rule = YAML.parse(fs.readFileSync(path.join(root, 'analytics', file), 'utf8'));
  const codePrefix = file.split('-').slice(0, /^G\d{2}-/.test(file) ? 1 : 2).join('_').replace(/[^A-Za-z0-9_]/g, '_');

  const rawQuery = rule.query.trim();
  const deps = inferKqlDependencies(rawQuery);
  const resilientRuleQuery = makeDeploymentResilientKql(rawQuery);
  const queryVarName = `rawRuleQuery_${codePrefix}`;
  variables[queryVarName] = escapeArmLiteral(resilientRuleQuery);
  const guidVarName = `ruleGuid_${codePrefix}`;
  variables[guidVarName] = rule.id && rule.id !== 'REPLACE_WITH_RULE_GUID'
    ? rule.id
    : `[guid(variables('workspaceResourceId'), 'gcp-pack-rule-${codePrefix}')]`;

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
    query: `[variables('${queryVarName}')]`,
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

// Emit 2 Microsoft Sentinel Workbooks (plain non-expression serializedData literal avoiding 131,072-char ARM limit)
const secOpsWbText = fs.readFileSync(path.join(root, 'workbook', 'GCP-Security-Operations.workbook.json'), 'utf8');
const crossCloudWbText = fs.readFileSync(path.join(root, 'workbook', 'GCP-CrossCloud-Investigation.workbook.json'), 'utf8');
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
    description: '12-Tab GCP Security Operations, UEBA/Behaviors (103), Defender CSPM, Geolocation & Multicloud Control Plane Workbook.',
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
    watchlistResourceIdExpr('GCP_EntraIdentityMap'),
    watchlistResourceIdExpr('GCP_AssetIdentityMap'),
    watchlistResourceIdExpr('GCP_ProjectCoverage')
  ],
  properties: {
    displayName: "[parameters('crossCloudWorkbookDisplayName')]",
    description: '11-Tab GCP Cross-Cloud Incident Investigation, Defender CSPM, Geolocation & UEBA (103 Behaviors) Workbook.',
    serializedData: escapeArmLiteral(crossCloudWbCompact),
    version: 'Notebook/1.0',
    sourceId: "[variables('workspaceResourceId')]",
    category: 'sentinel'
  }
});

const armTemplate = {
  $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
  contentVersion: '1.2.0.0',
  metadata: {
    title: 'Google Cloud Platform (GCP) Security Operations & Cross-Cloud Detection Pack for Microsoft Sentinel',
    description: 'Deploys 12 Watchlists, 5 Custom _CL Tables (including GCPLoadBalancerLogs_CL), 6 KQL Functions, 4 Summary Rules, 19 Hunting Queries, 9 Discovery Queries, 30 Scheduled Analytic Rules, and 2 Sentinel Workbooks.',
    version: '1.2.0'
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

const createUiDefinition = {
  $schema: 'https://schema.management.azure.com/schemas/0.1.2-preview/CreateUIDefinition.MultiVm.json#',
  handler: 'Microsoft.Azure.CreateUIDef',
  version: '0.1.2-preview',
  parameters: {
    config: {
      isWizard: true,
      basics: {
        description: 'Deploy the Google Cloud Platform (GCP) Security Operations, UEBA & Cross-Cloud (GCP <-> Microsoft Entra ID <-> AzureActivity <-> Microsoft Defender XDR) Pack into Microsoft Sentinel.'
      }
    },
    basics: [],
    steps: [
      {
        name: 'workspaceStep',
        label: 'Workspace & Defaults',
        elements: [
          {
            name: 'workspace',
            type: 'Microsoft.Solutions.ResourceSelector',
            label: 'Microsoft Sentinel Workspace',
            resourceType: 'Microsoft.OperationalInsights/workspaces',
            options: { filter: { subscription: 'onBasics', location: 'onBasics' } }
          },
          {
            name: 'defaultHuntGcpProjectId',
            type: 'Microsoft.Common.TextBox',
            label: 'Default GCP Project ID Seed for H01',
            defaultValue: 'REPLACE_WITH_GCP_PROJECT_ID'
          },
          {
            name: 'defaultHuntPrincipalEmail',
            type: 'Microsoft.Common.TextBox',
            label: 'Default GCP Principal Email Seed for H01',
            defaultValue: 'REPLACE_WITH_PRINCIPAL_EMAIL'
          }
        ]
      },
      {
        name: 'componentsStep',
        label: 'Pack Components',
        elements: [
          { name: 'deployWatchlists', type: 'Microsoft.Common.CheckBox', label: 'Deploy all 12 GCP Watchlists', defaultValue: true },
          { name: 'deployCustomTables', type: 'Microsoft.Common.CheckBox', label: 'Deploy all 5 Custom _CL Analytics Tables (GCPLoadBalancerLogs_CL + 4 Summary destinations)', defaultValue: true },
          { name: 'deployFunctions', type: 'Microsoft.Common.CheckBox', label: 'Deploy all 6 Workspace KQL Functions (fn_GCP_*)', defaultValue: true },
          { name: 'deploySummaryRules', type: 'Microsoft.Common.CheckBox', label: 'Deploy all 4 Summary Rules (S01-S04)', defaultValue: false },
          {
            name: 'summaryBinSizeMinutes',
            type: 'Microsoft.Common.DropDown',
            label: 'Summary Rule Bin Size (Minutes)',
            defaultValue: '20 minutes',
            constraints: {
              allowedValues: [
                { label: '20 minutes', value: '20' },
                { label: '30 minutes', value: '30' },
                { label: '60 minutes', value: '60' }
              ]
            },
            visible: "[steps('componentsStep').deploySummaryRules]"
          },
          { name: 'deployHuntingQueries', type: 'Microsoft.Common.CheckBox', label: 'Deploy all 19 Hunting Queries (H01-H19)', defaultValue: true },
          { name: 'deployDiscoveryQueries', type: 'Microsoft.Common.CheckBox', label: 'Deploy all 9 Discovery Saved Searches (D01-D09)', defaultValue: true },
          { name: 'deployAnalyticRules', type: 'Microsoft.Common.CheckBox', label: 'Deploy all 30 Scheduled Analytic Rules (G01-G10 & P0-P2)', defaultValue: true },
          { name: 'enableAnalyticRules', type: 'Microsoft.Common.CheckBox', label: 'Enable Analytic Rules immediately (unchecked = deploy Disabled for safe review)', defaultValue: false, visible: "[steps('componentsStep').deployAnalyticRules]" }
        ]
      },
      {
        name: 'workbooksStep',
        label: 'Workbooks',
        elements: [
          { name: 'deployWorkbooks', type: 'Microsoft.Common.CheckBox', label: 'Deploy Microsoft Sentinel Workbooks', defaultValue: true },
          { name: 'deploySecOpsWorkbook', type: 'Microsoft.Common.CheckBox', label: 'Deploy 12-Tab GCP Security Operations, UEBA (103) & Defender CSPM Workbook', defaultValue: true, visible: "[steps('workbooksStep').deployWorkbooks]" },
          { name: 'secOpsWorkbookDisplayName', type: 'Microsoft.Common.TextBox', label: 'SecOps Workbook Display Name', defaultValue: 'GCP Security Operations, UEBA & Multicloud Control Plane', visible: "[and(steps('workbooksStep').deployWorkbooks, steps('workbooksStep').deploySecOpsWorkbook)]" },
          { name: 'deployCrossCloudWorkbook', type: 'Microsoft.Common.CheckBox', label: 'Deploy 11-Tab GCP Cross-Cloud Investigation, Defender CSPM & Geolocation Workbook', defaultValue: true, visible: "[steps('workbooksStep').deployWorkbooks]" },
          { name: 'crossCloudWorkbookDisplayName', type: 'Microsoft.Common.TextBox', label: 'Cross-Cloud Workbook Display Name', defaultValue: 'GCP Cross-Cloud Detection, Geolocation & Investigation', visible: "[and(steps('workbooksStep').deployWorkbooks, steps('workbooksStep').deployCrossCloudWorkbook)]" }
        ]
      }
    ],
    outputs: {
      workspaceName: "[steps('workspaceStep').workspace.name]",
      workspaceLocation: "[steps('workspaceStep').workspace.location]",
      defaultHuntGcpProjectId: "[steps('workspaceStep').defaultHuntGcpProjectId]",
      defaultHuntPrincipalEmail: "[steps('workspaceStep').defaultHuntPrincipalEmail]",
      deployWatchlists: "[steps('componentsStep').deployWatchlists]",
      deployCustomTables: "[steps('componentsStep').deployCustomTables]",
      deployFunctions: "[steps('componentsStep').deployFunctions]",
      deploySummaryRules: "[steps('componentsStep').deploySummaryRules]",
      summaryBinSizeMinutes: "[int(steps('componentsStep').summaryBinSizeMinutes)]",
      deployHuntingQueries: "[steps('componentsStep').deployHuntingQueries]",
      deployDiscoveryQueries: "[steps('componentsStep').deployDiscoveryQueries]",
      deployAnalyticRules: "[steps('componentsStep').deployAnalyticRules]",
      enableAnalyticRules: "[steps('componentsStep').enableAnalyticRules]",
      deployWorkbooks: "[steps('workbooksStep').deployWorkbooks]",
      deploySecOpsWorkbook: "[steps('workbooksStep').deploySecOpsWorkbook]",
      secOpsWorkbookDisplayName: "[steps('workbooksStep').secOpsWorkbookDisplayName]",
      deployCrossCloudWorkbook: "[steps('workbooksStep').deployCrossCloudWorkbook]",
      crossCloudWorkbookDisplayName: "[steps('workbooksStep').crossCloudWorkbookDisplayName]"
    }
  }
};

const parametersSample = {
  $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#',
  contentVersion: '1.0.0.0',
  parameters: {
    workspaceName: { value: 'REPLACE_WITH_SENTINEL_WORKSPACE_NAME' },
    deployWatchlists: { value: true },
    deployCustomTables: { value: true },
    deployFunctions: { value: true },
    deploySummaryRules: { value: false },
    summaryBinSizeMinutes: { value: 20 },
    deployHuntingQueries: { value: true },
    deployDiscoveryQueries: { value: true },
    deployWorkbooks: { value: true },
    deploySecOpsWorkbook: { value: true },
    deployCrossCloudWorkbook: { value: true },
    deployAnalyticRules: { value: true },
    enableAnalyticRules: { value: false }
  }
};

fs.writeFileSync(path.join(outDir, 'azuredeploy.json'), JSON.stringify(armTemplate, null, 2) + '\n');
fs.writeFileSync(path.join(outDir, 'createUiDefinition.json'), JSON.stringify(createUiDefinition, null, 2) + '\n');
fs.writeFileSync(path.join(outDir, 'azuredeploy.parameters.json'), JSON.stringify(parametersSample, null, 2) + '\n');

console.log(`Built GCP ARM template: ${Object.keys(parameters).length} parameters, ${Object.keys(variables).length} variables, ${resources.length} conditional resources.`);
