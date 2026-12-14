'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const root=path.resolve(__dirname,'..');
test('production ARM deploys all current rules with no Rule IDs field and stays disabled by default',()=>{
  const arm=JSON.parse(fs.readFileSync(path.join(__dirname,'azuredeploy.json'),'utf8'));
  const manifest=JSON.parse(fs.readFileSync(path.join(root,'manifest.json'),'utf8'));
  assert.equal(arm.resources.length,manifest.rules.length+manifest.hunts.length);
  assert.equal(arm.resources.filter(r=>r.kind==='Scheduled').length,manifest.rules.length);
  assert.deepEqual(Object.keys(arm.parameters).sort(),['enableAnalyticRules','workspaceName']);
  const parameters=JSON.parse(fs.readFileSync(path.join(__dirname,'azuredeploy.parameters.json'),'utf8'));
  assert.deepEqual(Object.keys(parameters.parameters).sort(),['enableAnalyticRules','workspaceName']);
  assert(!JSON.stringify(arm).includes("parameters('ruleIds')"));
  assert.equal(arm.outputs.deployedRuleCount.value,manifest.rules.length);
  assert.equal(arm.parameters.enableAnalyticRules.defaultValue,false);
  for(const item of manifest.rules) {
    const resource=arm.resources.find(r=>r.metadata.sourceRuleId===item.id);
    assert(!Object.hasOwn(resource,'condition'));
    const source=JSON.parse(fs.readFileSync(path.join(root,item.file),'utf8'));
    assert.equal(resource.properties.query,source.properties.query);
    assert.equal(resource.properties.enabled,"[parameters('enableAnalyticRules')]");
    assert.equal(resource.properties.displayName,source.properties.displayName);
    assert.deepEqual(resource.metadata.originalTechniques,source.properties.techniques);
    assert.deepEqual(resource.metadata.originalTactics,source.properties.tactics);
    assert(resource.properties.techniques.every(t=>/^T\d{4}$/.test(t)));
    assert(resource.name.includes(item.resourceName));
  }
});
test('deployment technique parents retain a valid corresponding tactic',()=>{
  const arm=JSON.parse(fs.readFileSync(path.join(__dirname,'azuredeploy.json'),'utf8'));
  const required={T1078:['InitialAccess','Persistence','PrivilegeEscalation','DefenseEvasion'],
    T1098:['Persistence','PrivilegeEscalation'],T1195:['InitialAccess'],T1552:['CredentialAccess']};
  for(const resource of arm.resources.filter(r=>r.kind==='Scheduled')) {
    for(const technique of resource.properties.techniques) {
      if(required[technique])assert(resource.properties.tactics.some(t=>required[technique].includes(t)),
        `${resource.metadata.sourceRuleId}: ${technique} has no corresponding tactic`);
    }
    for(const tactic of resource.metadata.originalTactics)assert(resource.properties.tactics.includes(tactic));
  }
});
test('all18 hunts are saved in the Sentinel hunting category with stable IDs and exact unmodified KQL',()=>{
  const full=JSON.parse(fs.readFileSync(path.join(__dirname,'azuredeploy.json'),'utf8'));
  const hunting=JSON.parse(fs.readFileSync(path.join(__dirname,'azuredeploy.hunting.json'),'utf8'));
  const manifest=JSON.parse(fs.readFileSync(path.join(root,'manifest.json'),'utf8'));
  assert.equal(hunting.resources.length,manifest.hunts.length);
  assert.equal(hunting.resources.length,18);
  assert.deepEqual(Object.keys(hunting.parameters),['workspaceName']);
  assert.equal(hunting.outputs.huntingQueriesExecuted.value,false);
  const resources=full.resources.filter(r=>r.type==='Microsoft.OperationalInsights/workspaces/savedSearches');
  assert.deepEqual(resources,hunting.resources);
  assert.equal(full.outputs.deployedHuntingQueryCount.value,manifest.hunts.length);
  const names=new Set();
  for(const h of manifest.hunts) {
    const r=resources.find(r=>r.metadata.sourceHuntId===h.id);
    assert(r);
    assert.equal(r.properties.category,'Hunting Queries');
    assert.equal(r.properties.version,2);
    assert.equal(r.properties.query,fs.readFileSync(path.join(root,h.file),'utf8'));
    assert.equal(crypto.createHash('sha256').update(r.properties.query).digest('hex'),h.sha256);
    assert(r.name.includes(h.resourceName));
    assert(!names.has(r.name));names.add(r.name);
    assert(!r.kind);
    assert(!Object.hasOwn(r.properties,'enabled'));
    assert(!Object.hasOwn(r.properties,'queryFrequency'));
    assert(r.properties.query.includes(`// ${h.description}`));
    assert(r.properties.tags.some(t=>t.name==='description'&&t.value.includes(h.id)));
    assert(r.properties.tags.every(t=>t.value.length<=256),'Saved-search tag exceeds service limit');
  }
});
