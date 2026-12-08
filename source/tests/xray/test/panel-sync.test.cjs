const test = require('node:test');
const assert = require('node:assert/strict');
const {mergeTemplate} = require('../../../routing/scripts/sync_panel.cjs');
test('sync changes only DNS and rules and converts proxy to BalancerTCP', () => {
  const target = {dns: {}, routing: {balancers: [{tag: 'BalancerTCP', selector: ['private']}], domainStrategy: 'AsIs', rules: []}, outbounds: [{tag: 'private'}], custom: true};
  const source = {dns: {servers: ['1.1.1.1']}, routing: {rules: [{outboundTag: 'proxy', domain: ['example.org']}, {outboundTag: 'direct', ip: ['1.1.1.1/32']}]}};
  const result = mergeTemplate(target, source);
  assert.deepEqual(result.routing.balancers, target.routing.balancers);
  assert.deepEqual(result.outbounds, target.outbounds);
  assert.equal(result.routing.domainStrategy, 'AsIs');
  assert.equal(result.custom, true);
  assert.deepEqual(result.routing.rules[0], {balancerTag: 'BalancerTCP', domain: ['example.org']});
  assert.equal(result.routing.rules[1].outboundTag, 'direct');
  assert.deepEqual(mergeTemplate(result, source), result);
  assert.throws(() => mergeTemplate({...target, routing: {}}, source), /BalancerTCP/);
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
