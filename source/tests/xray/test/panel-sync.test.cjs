const test = require('node:test');
const assert = require('node:assert/strict');
const {mergeTemplate, resolveProxyTarget} = require('../../../routing/scripts/sync_panel.cjs');

const source = {
  dns: {servers: ['1.1.1.1']},
  routing: {rules: [
    {outboundTag: 'proxy', domain: ['example.org']},
    {outboundTag: 'direct', ip: ['1.1.1.1/32']},
  ]},
};

test('sync changes only DNS and rules and converts proxy to BalancerTCP', () => {
  const target = {dns: {}, routing: {balancers: [{tag: 'BalancerTCP', selector: ['private']}], domainStrategy: 'AsIs', rules: []}, outbounds: [{tag: 'private'}], custom: true};
  const result = mergeTemplate(target, source);
  assert.deepEqual(result.routing.balancers, target.routing.balancers);
  assert.deepEqual(result.outbounds, target.outbounds);
  assert.equal(result.routing.domainStrategy, 'AsIs');
  assert.equal(result.custom, true);
  assert.deepEqual(result.routing.rules[0], {balancerTag: 'BalancerTCP', domain: ['example.org']});
  assert.equal(result.routing.rules[1].outboundTag, 'direct');
  assert.deepEqual(mergeTemplate(result, source), result);
});

test('maps proxy to Balancer when BalancerTCP is absent', () => {
  const target = {dns: {}, routing: {balancers: [{tag: 'Balancer', selector: ['PROXY']}], rules: []}, outbounds: [{tag: 'direct'}]};
  const result = mergeTemplate(target, source);
  assert.deepEqual(result.routing.rules[0], {balancerTag: 'Balancer', domain: ['example.org']});
  assert.equal(result.routing.rules[1].outboundTag, 'direct');
  assert.equal(resolveProxyTarget(target).tag, 'Balancer');
});

test('maps proxy to the sole balancer tag when preferred names are absent', () => {
  const target = {dns: {}, routing: {balancers: [{tag: 'Super_Balancer', selector: ['proxy']}], rules: []}, outbounds: [{tag: 'direct'}]};
  const result = mergeTemplate(target, source);
  assert.deepEqual(result.routing.rules[0], {balancerTag: 'Super_Balancer', domain: ['example.org']});
});

test('keeps outboundTag proxy when template has proxy outbound and no balancers', () => {
  const target = {dns: {}, routing: {rules: []}, outbounds: [{tag: 'proxy'}, {tag: 'direct'}]};
  const result = mergeTemplate(target, source);
  assert.deepEqual(result.routing.rules[0], {outboundTag: 'proxy', domain: ['example.org']});
  assert.equal(result.routing.rules[1].outboundTag, 'direct');
});

test('prefers BalancerTCP over Balancer when both exist', () => {
  const target = {dns: {}, routing: {balancers: [{tag: 'Balancer'}, {tag: 'BalancerTCP'}], rules: []}, outbounds: []};
  assert.equal(resolveProxyTarget(target).tag, 'BalancerTCP');
  const result = mergeTemplate(target, source);
  assert.equal(result.routing.rules[0].balancerTag, 'BalancerTCP');
});

test('errors with available balancer tags when proxy cannot be mapped', () => {
  assert.throws(
    () => mergeTemplate({dns: {}, routing: {balancers: [{tag: 'BalancerDS'}, {tag: 'BalancerYT'}], rules: []}, outbounds: [{tag: 'direct'}]}, source),
    /balancers=\[BalancerDS, BalancerYT\]/,
  );
  assert.throws(() => mergeTemplate({dns: {}, routing: {}, outbounds: [{tag: 'direct'}]}, source), /balancers=\[\(none\)\]/);
});

test('Default profile maps direct to block and proxy to direct without touching DNS', () => {
  const {mergeProfile, mapProfileRules, isDefaultProfile} = require('../../../routing/scripts/sync_panel.cjs');
  const profile = {
    dns: {servers: ['9.9.9.9']},
    routing: {domainStrategy: 'AsIs', rules: [{outboundTag: 'block', ip: ['10.0.0.0/8']}]},
    outbounds: [{tag: 'direct', protocol: 'freedom'}, {tag: 'block', protocol: 'blackhole'}],
    inbounds: [{tag: 'in'}],
  };
  const result = mergeProfile(profile, source);
  assert.deepEqual(result.dns, profile.dns);
  assert.deepEqual(result.inbounds, profile.inbounds);
  assert.equal(result.routing.domainStrategy, 'AsIs');
  assert.deepEqual(result.routing.rules, [
    {outboundTag: 'direct', domain: ['example.org']},
    {outboundTag: 'block', ip: ['1.1.1.1/32']},
  ]);
  assert.deepEqual(mergeProfile(result, source), result);
  assert.deepEqual(mapProfileRules([{outboundTag: 'block'}, {balancerTag: 'Balancer'}]), [{outboundTag: 'block'}, {balancerTag: 'Balancer'}]);
  assert.equal(isDefaultProfile({name: 'Default'}), true);
  assert.equal(isDefaultProfile({name: 'default'}), false);
  assert.throws(() => mergeProfile({outbounds: [{tag: 'DIRECT', protocol: 'freedom'}], routing: {}}, source), /present: DIRECT\/freedom/);
  const upper = mergeProfile({
    dns: profile.dns,
    routing: {domainStrategy: 'AsIs', rules: []},
    outbounds: [{tag: 'DIRECT', protocol: 'freedom'}, {tag: 'BLOCK', protocol: 'blackhole'}],
    inbounds: profile.inbounds,
  }, {routing: {rules: [
    {outboundTag: 'direct', domain: ['example.org']},
    {outboundTag: 'proxy', ip: ['1.1.1.1/32']},
    {outboundTag: 'block', ip: ['10.0.0.0/8']},
  ]}});
  assert.deepEqual(upper.routing.rules, [
    {outboundTag: 'BLOCK', domain: ['example.org']},
    {outboundTag: 'DIRECT', ip: ['1.1.1.1/32']},
    {outboundTag: 'BLOCK', ip: ['10.0.0.0/8']},
  ]);
});

test('jsonc source keeps uncommented routing rules only', () => {
  const jsonc = require('jsonc-parser');
  const parsed = jsonc.parse(`{
    "routing": {"rules": [
      {"outboundTag": "direct", "ip": ["1.1.1.1"]},
      // {"outboundTag": "direct", "domain": ["domain:hidden.example"]}
      {"outboundTag": "proxy", "ip": ["2.2.2.2"]}
    ]}
  }`);
  assert.deepEqual(parsed.routing.rules, [
    {outboundTag: 'direct', ip: ['1.1.1.1']},
    {outboundTag: 'proxy', ip: ['2.2.2.2']},
  ]);
});

test('only Auto-prefixed XRAY_JSON templates are eligible', () => {
  const {isAutoTemplate} = require('../../../routing/scripts/sync_panel.cjs');
  for (const name of ['AutoRU', 'AutoNL', 'AutoGame', 'autoFIN', 'AUTOUSA']) {
    assert.equal(isAutoTemplate({name, templateType: 'XRAY_JSON'}), true);
  }
  for (const name of ['Default', 'Custom', 'LocalTest', 'TelegramJSON', 'For V2RayTun', 'zoha', 'MyAutoRU', '', undefined]) {
    assert.equal(isAutoTemplate({name, templateType: 'XRAY_JSON'}), false);
  }
  assert.equal(isAutoTemplate({name: 'AutoRU', templateType: 'MIHOMO'}), false);
});
