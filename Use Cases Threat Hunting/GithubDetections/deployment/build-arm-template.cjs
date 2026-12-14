'use strict';
const fs=require('node:fs');
const path=require('node:path');
const root=path.resolve(__dirname,'..');
const manifest=JSON.parse(fs.readFileSync(path.join(root,'manifest.json'),'utf8'));
const requiredTactics={
  T1078:'InitialAccess',
  T1098:'Persistence',
  T1195:'InitialAccess',
  T1552:'CredentialAccess'
};
const armLiteral=value=>{
  if(typeof value==='string')return value.startsWith('[')&&value.endsWith(']')?'['+value:value;
  if(Array.isArray(value))return value.map(armLiteral);
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,armLiteral(v)]));
  return value;
};
const huntingResources=manifest.hunts.map(h=>{
  if(!h.resourceName||!h.description)throw new Error('Rebuild the pack manifest before building ARM hunting resources.');
  return {
    type:'Microsoft.OperationalInsights/workspaces/savedSearches',apiVersion:'2020-08-01',
    name:`[format('{0}/${h.resourceName}',parameters('workspaceName'))]`,
    metadata:{sourceHuntId:h.id,sourceFile:h.file},
    properties:{
      category:'Hunting Queries',displayName:`[GH-XC] ${h.id} ${h.name}`,
      query:fs.readFileSync(path.join(root,h.file),'utf8'),version:2,
      tags:[{name:'description',value:`${h.id}: ${h.name}. Review source prerequisites before running; saving is not execution.`}]
    }
  };
});
const template={
  $schema:'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
  contentVersion:'1.1.0.0',
  metadata:{description:'All production GitHub analytic rules and saved hunting queries. No source connectors/tables/watchlists, telemetry ingestion, or hunting-query execution.'},
  parameters:{
    workspaceName:{type:'string',minLength:1,metadata:{description:'Existing Sentinel workspace in the target resource group.'}},
    enableAnalyticRules:{type:'bool',defaultValue:false,
      metadata:{description:'Keep false until source schemas, inventory and permissions have been verified.'}}
  },
  resources:[...manifest.rules.map(r=>{
    const body=JSON.parse(fs.readFileSync(path.join(root,r.file),'utf8'));
    return {
      type:'Microsoft.OperationalInsights/workspaces/providers/alertRules',apiVersion:'2024-03-01',
      name:`[format('{0}/Microsoft.SecurityInsights/${r.resourceName}', parameters('workspaceName'))]`,
      kind:body.kind,
      metadata:{sourceRuleId:r.id,originalTechniques:body.properties.techniques,originalTactics:body.properties.tactics},
      properties:{...armLiteral(body.properties),
        techniques:[...new Set(body.properties.techniques.map(t=>t.split('.')[0]))],
        tactics:[...new Set([...body.properties.tactics,...body.properties.techniques
          .map(t=>requiredTactics[t.split('.')[0]]).filter(Boolean)])],
        enabled:"[parameters('enableAnalyticRules')]"}
    };
  }),...huntingResources],
  outputs:{
    workspaceResourceId:{type:'string',value:"[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]"},
    deployedRuleCount:{type:'int',value:manifest.rules.length},
    deployedHuntingQueryCount:{type:'int',value:manifest.hunts.length},
    rulesEnabled:{type:'bool',value:"[parameters('enableAnalyticRules')]"}
  }
};
fs.writeFileSync(path.join(__dirname,'azuredeploy.json'),JSON.stringify(template,null,2)+'\n');
fs.writeFileSync(path.join(__dirname,'azuredeploy.parameters.json'),JSON.stringify({
  $schema:'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#',
  contentVersion:'1.1.0.0',parameters:{
    workspaceName:{value:'SentinelDetections'},enableAnalyticRules:{value:false}
  }
},null,2)+'\n');
const huntingTemplate={
  $schema:template.$schema,contentVersion:template.contentVersion,
  metadata:{description:'Hunting library only. Saves queries but does not execute them, create analytics rules, or satisfy source prerequisites.'},
  parameters:{workspaceName:template.parameters.workspaceName},resources:huntingResources,
  outputs:{
    deployedHuntingQueryCount:{type:'int',value:manifest.hunts.length},
    huntingQueriesExecuted:{type:'bool',value:false}
  }
};
fs.writeFileSync(path.join(__dirname,'azuredeploy.hunting.json'),JSON.stringify(huntingTemplate,null,2)+'\n');
console.log(`Generated full ARM: ${manifest.rules.length} disabled analytics + ${manifest.hunts.length} saved hunts; hunting-only ARM: ${huntingResources.length}. No query execution.`);
