const test = require('node:test');
const assert = require('node:assert/strict');
const {build} = require('../../../routing/scripts/build_routing.cjs');
const jsonc = require('jsonc-parser');

test('torrent Dest IPs are active direct IP rules, not domain matchers', () => {
  const template = '{"routing":{"rules":[{"protocol":["bittorrent"],"outboundTag":"direct"},{"outboundTag":"block"}]}}';
  const ips = {rules: [{ruleTag: 'torrent', ip: ['203.0.113.10/32', '203.0.113.11/32']}]};
  const domains = {rules: []};
  const result = build(template, ips, domains);
  const rules = jsonc.parse(result).routing.rules;
  const torrent = rules.find(rule => rule.ruleTag === 'torrent');
  assert.deepEqual(torrent, {
    ruleTag: 'torrent',
    ip: ['203.0.113.10/32', '203.0.113.11/32'],
    outboundTag: 'direct',
  });
  assert.equal(torrent.domain, undefined);
  assert.deepEqual(rules[0], {protocol: ['bittorrent'], outboundTag: 'direct'});
  assert.equal(build(result, ips, domains), result);
  assert.deepEqual(
    jsonc.parse(build(result, {rules: []}, domains)).routing.rules,
    [{protocol: ['bittorrent'], outboundTag: 'direct'}, {outboundTag: 'block'}],
  );
});
