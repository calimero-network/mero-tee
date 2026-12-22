import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareRegisters, fullyMatchingProfiles } from './registers.js';
import { modelFromResult } from './checks.js';

const hex = (c) => c.repeat(96);
const quote = (mrtd, rtmr0) => ({ mrtd: hex(mrtd), rtmr0: hex(rtmr0), rtmr1: hex('e'), rtmr2: hex('e'), rtmr3: hex('e') });
const pair = (mrtd, rtmr0) => ({ mrtd: hex(mrtd), rtmr0: hex(rtmr0) });

// Two firmwares listed, (1, 2) and (3, 4), with the per-register lists they imply.
function policy(kind, pairs = [pair('1', '2'), pair('3', '4')]) {
  const prefix = kind === 'kms' ? 'kms_' : '';
  const lists = { mrtd: [hex('1'), hex('3')], rtmr0: [hex('2'), hex('4')], rtmr1: [hex('e')], rtmr2: [hex('e')], rtmr3: [hex('e')] };
  const out = Object.fromEntries(Object.entries(lists).map(([reg, v]) => [`${prefix}allowed_${reg}`, v]));
  if (pairs !== undefined) out[`${prefix}allowed_firmware`] = pairs;
  return out;
}

const matches = (measurements, p, kind) => fullyMatchingProfiles(measurements, { debug: p }, kind);

for (const kind of ['node', 'kms']) {
  test(`${kind}: MRTD and RTMR0 match only as one published pair`, () => {
    assert.deepEqual(matches(quote('1', '2'), policy(kind), kind), ['debug']);
    assert.deepEqual(matches(quote('3', '4'), policy(kind), kind), ['debug']);
    assert.deepEqual(matches(quote('1', '4'), policy(kind), kind), []);
    const [mrtd, rtmr0, rtmr1] = compareRegisters(quote('1', '4'), policy(kind), kind);
    assert.deepEqual([mrtd.match, rtmr0.match, rtmr1.match], [false, false, true]);
    assert.ok(mrtd.unpaired && rtmr0.unpaired);
  });

  test(`${kind}: only the unlisted register is marked`, () => {
    const [mrtd, rtmr0] = compareRegisters(quote('1', '9'), policy(kind), kind);
    assert.deepEqual([mrtd.match, rtmr0.match, mrtd.unpaired], [true, false, false]);
  });

  test(`${kind}: a malformed pair list matches nothing`, () => {
    for (const bad of [null, [], {}, 'x', [null], [{ mrtd: hex('1') }], [pair('1', '2'), { mrtd: 'ab', rtmr0: hex('2') }],
      [pair('1', '2'), pair('1', '2')], Array.from({ length: 33 }, () => pair('1', '2'))]) {
      assert.deepEqual(matches(quote('1', '2'), policy(kind, bad), kind), [], JSON.stringify(bad)?.slice(0, 60));
    }
  });

  test(`${kind}: a policy from before pairs matches per register`, () => {
    const legacy = policy(kind);
    delete legacy[kind === 'kms' ? 'kms_allowed_firmware' : 'allowed_firmware'];
    assert.deepEqual(matches(quote('1', '4'), legacy, kind), ['debug']);
  });
}

test('the result page fails a mixed pair and says why', () => {
  const model = modelFromResult({
    kind: 'kms', ita_token_verified: true, nonce_verified: true, tagToUse: 'mero-kms-v1.0.0',
    quoteRtmrs: quote('1', '4'), policiesByProfile: { debug: policy('kms') }, matches: [],
  });
  const measure = model.rows.find((r) => r.id === 'measure');
  assert.equal(measure.status, 'fail');
  assert.match(measure.result, /MRTD and RTMR0 are not one firmware pair/);
});
