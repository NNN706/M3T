const test = require('node:test');
const assert = require('node:assert/strict');
const {build} = require('../../../routing/scripts/build_routing.cjs');
const jsonc = require('jsonc-parser');
test('torrent direct rules are active, replace previous content and disappear after removal', () => {
  const template = '{"routing":{"rules":[{"ruleTag":"torrent","domain":["domain:old.example"],"outboundTag":"direct"},{"outboundTag":"block"}]}}';
  const empty = {rules: []};
  const torrents = {rules: [{ruleTag: 'torrent', domain: ['domain:new.example']}]};
  const result = build(template, empty, empty, torrents);
  const rules = jsonc.parse(result).routing.rules;
  assert.deepEqual(rules[0], {ruleTag: 'torrent', domain: ['domain:new.example'], outboundTag: 'direct'});
  assert.equal(build(result, empty, empty, torrents), result);
  assert.deepEqual(jsonc.parse(build(result, empty, empty)).routing.rules, [{outboundTag: 'block'}]);
});
