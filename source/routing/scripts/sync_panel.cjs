const fs = require('node:fs');
const {isDeepStrictEqual} = require('node:util');
const jsonc = require('../../tests/xray/node_modules/jsonc-parser');

// Preferred balancer tags for rewriting source outboundTag "proxy".
// Auto* Remnawave XRAY_JSON templates typically use "Balancer" (see Templates/Balancer);
// "BalancerTCP" is kept as a legacy/explicit alias when present.
const PREFERRED_BALANCER_TAGS = ['BalancerTCP', 'Balancer'];

function resolveProxyTarget(template) {
  const balancers = template.routing?.balancers || [];
  const tags = balancers.map(b => b?.tag).filter(Boolean);
  for (const preferred of PREFERRED_BALANCER_TAGS) {
    if (tags.includes(preferred)) return {kind: 'balancer', tag: preferred};
  }
  if (tags.length === 1) return {kind: 'balancer', tag: tags[0]};
  const outbounds = template.outbounds || [];
  if (outbounds.some(o => o?.tag === 'proxy')) return {kind: 'outbound', tag: 'proxy'};
  const listed = tags.length ? tags.join(', ') : '(none)';
  throw Error('Target has no proxy balancer/outbound; balancers=[' + listed + ']');
}

function mergeTemplate(template, source) {
  const result = structuredClone(template);
  if (!source.dns || !Array.isArray(source.routing?.rules)) throw Error('Invalid source DNS/routing');
  const rules = structuredClone(source.routing.rules);
  const hasBalancer = template.routing?.balancers?.some(b => b?.tag);
  if (hasBalancer || rules.some(rule => rule.outboundTag === 'proxy')) {
    const target = resolveProxyTarget(template);
    if (target.kind === 'balancer') {
      const fallback = {network: 'tcp,udp', balancerTag: target.tag};
      for (const rule of rules) {
        if (rule.outboundTag === 'proxy') {
          delete rule.outboundTag;
          rule.balancerTag = target.tag;
        }
      }
      if (!isDeepStrictEqual(rules.at(-1), fallback)) rules.push(fallback);
    }
  }
  result.dns = structuredClone(source.dns);
  result.routing = {...result.routing, rules};
  return result;
}

function isAutoTemplate(template) {
  return template.templateType === 'XRAY_JSON'
    && typeof template.name === 'string'
    && /auto|balancer/i.test(template.name);
}

// Config profile Default is the node-side Xray config. Client direct traffic
// is blocked there; client proxy traffic leaves through the profile's direct outbound.
// The main panel's Default profile names those outbounds BLOCK and DIRECT.
const PROFILE_OUTBOUND = {direct: 'block', proxy: 'direct'};

function resolveProfileTag(tag, tags) {
  if (typeof tag !== 'string' || tags.has(tag)) return tag;
  const matches = [...tags].filter(existing => existing.toLowerCase() === tag.toLowerCase());
  return matches.length === 1 ? matches[0] : tag;
}

function mapProfileRules(rules) {
  return rules.map(rule => {
    const next = structuredClone(rule);
    if (typeof next.outboundTag === 'string' && Object.hasOwn(PROFILE_OUTBOUND, next.outboundTag)) {
      next.outboundTag = PROFILE_OUTBOUND[next.outboundTag];
    }
    return next;
  });
}

function mergeProfile(config, source) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) throw Error('Invalid profile config');
  if (!Array.isArray(source.routing?.rules)) throw Error('Invalid source routing');
  const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
  const tags = new Set(outbounds.map(outbound => outbound?.tag).filter(Boolean));
  const rules = mapProfileRules(source.routing.rules).map(rule => {
    if (typeof rule.outboundTag === 'string') rule.outboundTag = resolveProfileTag(rule.outboundTag, tags);
    return rule;
  });
  const missing = [...new Set(rules.map(rule => rule.outboundTag).filter(tag => tag && !tags.has(tag)))];
  if (missing.length) {
    const present = outbounds.length
      ? outbounds.map(outbound => (outbound?.tag || '(untagged)') + '/' + (outbound?.protocol || '?')).join(', ')
      : '(none)';
    throw Error('Default profile is missing outbounds: ' + missing.join(', ') + '; present: ' + present);
  }
  const result = structuredClone(config);
  result.routing = {...(result.routing || {}), rules};
  return result;
}

function isDefaultProfile(profile) {
  return profile && profile.name === 'Default';
}

function connectionReason(error) {
  if (error.name === 'TimeoutError') return 'timeout';
  const code = error.cause?.code;
  if (['ENOTFOUND', 'EAI_AGAIN'].includes(code)) return 'DNS ' + code;
  if (['ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT'].includes(code)) return 'timeout ' + code;
  if (['ECONNRESET', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'UND_ERR_SOCKET'].includes(code)) return code;
  if (/^(ERR_TLS_|ERR_SSL_|CERT_|DEPTH_ZERO_|SELF_SIGNED_|UNABLE_TO_)/.test(code)) return 'TLS/certificate error';
  return 'unknown transport error';
}

function panelApi(origin, token, request = fetch) {
  return async function api(method, path, body) {
    const endpoint = path.startsWith('/api/subscription-templates') ? '/api/subscription-templates' : '/api/config-profiles';
    const context = method + ' ' + endpoint;
    let response;
    try {
      response = await request(new URL(path, origin), {
        method, redirect: 'manual', signal: AbortSignal.timeout(30000),
        headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
        ...(body ? {body: JSON.stringify(body)} : {}),
      });
    } catch (error) {
      throw Error(context + ' connection failed: ' + connectionReason(error));
    }
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      let stub = false;
      try {
        const target = new URL(location, origin);
        stub = target.origin === origin.origin && target.pathname === '/_stub/';
      } catch { /* Never log untrusted Location values. */ }
      throw Error(context + ' HTTP ' + response.status + (stub
        ? ' redirect to /_stub/; check panel_access_api_tokens'
        : ' redirect blocked'));
    }
    if (!response.ok) throw Error(context + ' returned HTTP ' + response.status);
    try { return (await response.json()).response; }
    catch { throw Error(context + ' returned invalid JSON'); }
  };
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
  const api = panelApi(origin, token);
  const listing = await api('GET', '/api/subscription-templates');
  const plans = [];
  for (const item of listing.templates) {
    if (!isAutoTemplate(item)) continue;
    const current = await api('GET', '/api/subscription-templates/' + item.uuid);
    if (!isAutoTemplate(current)) continue;
    let updated;
    try {
      updated = mergeTemplate(current.templateJson, source);
    } catch (error) {
      const name = current.name || item.name || item.uuid;
      throw Error(name + ': ' + error.message);
    }
    if (!isDeepStrictEqual(updated, current.templateJson)) plans.push({current, updated});
  }
  console.log('JSON templates requiring update: ' + plans.length);
  const profiles = await api('GET', '/api/config-profiles');
  const matches = (profiles.configProfiles || []).filter(isDefaultProfile);
  if (matches.length !== 1) throw Error('Expected exactly one config profile named Default, found ' + matches.length);
  const profile = await api('GET', '/api/config-profiles/' + matches[0].uuid);
  if (!isDefaultProfile(profile)) throw Error('Config profile is no longer named Default');
  let profileUpdated;
  try {
    profileUpdated = mergeProfile(profile.config, source);
  } catch (error) {
    throw Error('Default: ' + error.message);
  }
  const profileChanged = !isDeepStrictEqual(profileUpdated, profile.config);
  console.log('Config profile Default requires update: ' + (profileChanged ? 1 : 0));
  for (const {current, updated} of plans) {
    if (!apply) continue;
    // Refuse to overwrite edits made after preflight.
    const latest = await api('GET', '/api/subscription-templates/' + current.uuid);
    if (!isAutoTemplate(latest)) throw Error('Template no longer matches Auto or Balancer pattern');
    if (!isDeepStrictEqual(latest.templateJson, current.templateJson)) throw Error('Template changed during preflight');
    await api('PATCH', '/api/subscription-templates', {uuid: current.uuid, templateJson: updated});
    const saved = await api('GET', '/api/subscription-templates/' + current.uuid);
    if (!isDeepStrictEqual(saved.templateJson, updated)) throw Error('Template verification failed');
    console.log('Template updated and verified');
  }
  if (apply && profileChanged) {
    const latest = await api('GET', '/api/config-profiles/' + profile.uuid);
    if (!isDefaultProfile(latest)) throw Error('Config profile is no longer named Default');
    if (!isDeepStrictEqual(latest.config, profile.config)) throw Error('Config profile changed during preflight');
    await api('PATCH', '/api/config-profiles', {uuid: profile.uuid, config: profileUpdated});
    const saved = await api('GET', '/api/config-profiles/' + profile.uuid);
    if (!isDeepStrictEqual(saved.config, profileUpdated)) throw Error('Config profile verification failed');
    console.log('Config profile Default updated and verified');
  }
  console.log(apply ? 'Panel sync completed' : 'Preview completed');
}
module.exports = {panelApi, mergeTemplate, mergeProfile, mapProfileRules, resolveProfileTag, isAutoTemplate, isDefaultProfile, resolveProxyTarget, PREFERRED_BALANCER_TAGS};
if (require.main === module) main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
