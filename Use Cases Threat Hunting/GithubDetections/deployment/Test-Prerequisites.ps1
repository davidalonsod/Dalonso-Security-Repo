[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [Parameter(Mandatory)][string]$WorkspaceName,
    [string]$OutputPath = (Join-Path $PSScriptRoot 'prerequisite-report.json')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
function Invoke-AzJson([string[]]$Arguments) {
    $result = & az @Arguments --output json --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw 'Azure metadata request failed. No deployment or data query was attempted.' }
    return ($result -join "`n" | ConvertFrom-Json -Depth 100)
}
$workspace = Invoke-AzJson -Arguments @('monitor','log-analytics','workspace','show',
    '--subscription',$SubscriptionId,'--resource-group',$ResourceGroupName,'--workspace-name',$WorkspaceName)
$tables = @(Invoke-AzJson -Arguments @('monitor','log-analytics','workspace','table','list',
    '--subscription',$SubscriptionId,'--resource-group',$ResourceGroupName,'--workspace-name',$WorkspaceName))
$url = "https://management.azure.com$($workspace.id)/providers/Microsoft.SecurityInsights/watchlists?api-version=2024-03-01"
$watchlists = @()
do {
    $page = Invoke-AzJson -Arguments @('rest','--method','get','--url',$url)
    $watchlists += @($page.value)
    $url = $page.nextLink
} while ($url)
$catalog = Get-Content -LiteralPath (Join-Path $root 'evidence\table-schemas.json') -Raw | ConvertFrom-Json -Depth 30
$knownTables = @('GitHubAuditLogsV3_CL') + @($catalog.tables.name)
$manifest = Get-Content -LiteralPath (Join-Path $root 'manifest.json') -Raw | ConvertFrom-Json -Depth 30
$rules = foreach ($rule in $manifest.rules) {
    $definition = Get-Content -LiteralPath (Join-Path $root $rule.file.Replace('/','\')) -Raw | ConvertFrom-Json -Depth 30
    $query = $definition.properties.query
    $requiredTables = @($knownTables | Where-Object { $query -cmatch ('\b' + [regex]::Escape($_) + '\b') })
    $requiredWatchlists = @([regex]::Matches($query, '_GetWatchlist\("([^"]+)"\)') |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    $missingTables = @($requiredTables | Where-Object { $tables.name -cnotcontains $_ })
    $missingWatchlists = @($requiredWatchlists | Where-Object { $watchlists.properties.watchlistAlias -cnotcontains $_ })
    $unsupportedPlans = @($tables | Where-Object { $_.name -cin $requiredTables -and $_.plan -cne 'Analytics' } |
        ForEach-Object { "$($_.name):$($_.plan)" })
    [ordered]@{
        ruleId = $rule.id
        tables = $requiredTables
        watchlists = $requiredWatchlists
        missingTables = $missingTables
        missingWatchlists = $missingWatchlists
        unsupportedPlans = $unsupportedPlans
        metadataPrerequisitesPresent = ($missingTables.Count + $missingWatchlists.Count + $unsupportedPlans.Count -eq 0)
    }
}
$tableReport = foreach ($name in $knownTables) {
    $found = @($tables | Where-Object { $_.name -ceq $name })
    [ordered]@{
        name = $name
        exists = ($found.Count -eq 1)
        plan = if ($found.Count -eq 1) { $found[0].plan } else { $null }
    }
}
$watchlistReport = foreach ($alias in $manifest.watchlists.PSObject.Properties.Name) {
    [ordered]@{ alias = $alias; exists = ($watchlists.properties.watchlistAlias -ccontains $alias) }
}
$report = [ordered]@{
    checkedAtUtc = [DateTime]::UtcNow.ToString('o')
    workspaceResourceId = $workspace.id
    mode = 'ARM metadata only: no log queries, deployments, source creation, or role changes.'
    limitations = @(
        'Table presence does not establish row population, connector delivery, event coverage or ingestion-time policy.',
        'Watchlist presence does not establish schema, unique keys, reviewed contents or unexpired mappings.',
        'Production readiness and alert fidelity require a separately authorized validation.',
        'Private personal-repository synthetic telemetry is not native organization/enterprise GitHub audit coverage.'
    )
    tables = @($tableReport)
    watchlists = @($watchlistReport)
    rules = @($rules)
}
$report | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $OutputPath -Encoding utf8
$tableReport | ForEach-Object { [pscustomobject]$_ } | Format-Table name,exists,plan -AutoSize
$watchlistReport | ForEach-Object { [pscustomobject]$_ } | Format-Table alias,exists -AutoSize
$ready = @($rules | Where-Object { $_.metadataPrerequisitesPresent })
Write-Output "$($ready.Count)/$($rules.Count) rule families have the required table/watchlist metadata. This is not a production-readiness certification."
Write-Output "Saved metadata prerequisite report: $OutputPath"
