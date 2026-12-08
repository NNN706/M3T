const fs = require('node:fs');
const {isDeepStrictEqual} = require('node:util');
const jsonc = require('../../tests/xray/node_modules/jsonc-parser');

function mergeTemplate(template, source) {
  const result = structuredClone(template);
  if (!source.dns || !Array.isArray(source.routing?.rules)) throw Error('Invalid source DNS/routing');
  const balancers = template.routing?.balancers || [];
  const rules = structuredClone(source.routing.rules);
  if (rules.some(rule => rule.outboundTag === 'proxy')) {
    if (!balancers.some(b => b.tag === 'BalancerTCP')) throw Error('Target has no BalancerTCP');
    for (const rule of rules) {
      if (rule.outboundTag === 'proxy') {
        delete rule.outboundTag;
        rule.balancerTag = 'BalancerTCP';
      }
    }
  }
  result.dns = structuredClone(source.dns);
  result.routing = {...result.routing, rules};
  return result;
}

function isAutoTemplate(template) {
  return template.templateType === 'XRAY_JSON'
    && typeof template.name === 'string'
    && /^auto/i.test(template.name);
}

async function main() {
  const base = process.env.PANEL_URL;
  const token = process.env.PANEL_TOKEN;
  if (!base || !token) throw Error('PANEL_URL and PANEL_TOKEN are required');
  const origin = new URL(base);
  if (origin.protocol !== 'https:' || origin.username || origin.password) throw Error('HTTPS panel URL required');
  const apply = process.argv.includes('--apply');
  const errors = [];
  const source = jsonc.parse(fs.readFileSync(process.argv[2], 'utf8'), errors, {allowTrailingComma: true});
  if (errors.length) throw Error('Invalid routing JSONC');
  async function api(method, path, body) {
    let response;
    try {
      response = await fetch(new URL('/api/subscription-templates' + path, origin), {
        method, redirect: 'error', signal: AbortSignal.timeout(30000),
        headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
        ...(body ? {body: JSON.stringify(body)} : {}),
      });
    } catch { throw Error('Panel connection failed'); }
    if (!response.ok) throw Error('Panel API returned HTTP ' + response.status);
    try { return (await response.json()).response; }
    catch { throw Error('Panel returned invalid JSON'); }
  }
  const listing = await api('GET', '');
  const plans = [];
  for (const item of listing.templates) {
    if (!isAutoTemplate(item)) continue;
    const current = await api('GET', '/' + item.uuid);
    if (!isAutoTemplate(current)) continue;
    const updated = mergeTemplate(current.templateJson, source);
    if (!isDeepStrictEqual(updated, current.templateJson)) plans.push({current, updated});
  }
  console.log('JSON templates requiring update: ' + plans.length);
  for (const {current, updated} of plans) {
    if (!apply) continue;
    // Refuse to overwrite edits made after preflight.
    const latest = await api('GET', '/' + current.uuid);
    if (!isAutoTemplate(latest)) throw Error('Template no longer matches Auto prefix');
    if (!isDeepStrictEqual(latest.templateJson, current.templateJson)) throw Error('Template changed during preflight');
    await api('PATCH', '', {uuid: current.uuid, templateJson: updated});
    const saved = await api('GET', '/' + current.uuid);
    if (!isDeepStrictEqual(saved.templateJson, updated)) throw Error('Template verification failed');
    console.log('Template updated and verified');
  }
  console.log(apply ? 'Panel sync completed' : 'Preview completed');
}
module.exports = {mergeTemplate, isAutoTemplate};
if (require.main === module) main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
