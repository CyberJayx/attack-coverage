import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  analyzeCoverage,
  formatReport,
  normalizeTechniqueId,
  toNavigatorLayer,
  RETIRED_CROSSWALK,
} from '../src/index.js';

const AS_OF = '2026-12-30';
const coveredRule = (id, techniques, extra = {}) => ({
  id, techniques, enabled: true, logSource: 'idp-auth',
  logSourceFed: true, testedAt: '2026-12-01', partial: false, ...extra,
});
const stateOf = (result, id) =>
  result.techniques.find((t) => t.techniqueId === id)?.state;

test('normalizes Sigma tags, case and whitespace', () => {
  assert.equal(normalizeTechniqueId('attack.t1110.003').id, 'T1110.003');
  assert.equal(normalizeTechniqueId(' t1059.001 ').id, 'T1059.001');
  assert.equal(normalizeTechniqueId('T1048').id, 'T1048');
});

test('invalid technique IDs become findings, not crashes', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('bad', ['attack.t999', 'not-a-technique', 42])],
  });
  assert.equal(result.techniques.length, 0);
  assert.equal(result.findings.filter((f) => f.type === 'invalid-technique-id').length, 3);
});

test('retired IDs map to replacements and flag labelStale', () => {
  assert.equal(RETIRED_CROSSWALK['T1562.001'], 'T1685');
  assert.equal(RETIRED_CROSSWALK['T1070.001'], 'T1685.005');
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('old-label', ['T1562.001'])],
  });
  assert.equal(stateOf(result, 'T1685'), 'covered');
  assert.equal(result.techniques[0].labelStale, true);
  assert.ok(result.findings.some((f) => f.type === 'retired-technique-id'
    && f.replacement === 'T1685'));
});

test('every crosswalk entry normalizes to its replacement', () => {
  for (const [retired, replacement] of Object.entries(RETIRED_CROSSWALK)) {
    const norm = normalizeTechniqueId(retired);
    assert.equal(norm.retired, true);
    assert.equal(norm.id, replacement);
  }
});

test('disabled rules never count as coverage', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('off', ['T1048'], { enabled: false })],
    threatProfile: { T1048: 9 },
  });
  assert.equal(stateOf(result, 'T1048'), 'gap');
  assert.deepEqual(result.techniques[0].disabledRuleIds, ['off']);
});

test('disabled-only technique outside the profile stays out of scope', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('off', ['T1048'], { enabled: false })],
  });
  assert.equal(result.summary.techniquesInScope, 0);
  assert.equal(result.disabledOnlyTechniques[0].techniqueId, 'T1048');
});

test('labeled-only when the log source is not fed, even if tested', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('waiting', ['T1055'], { logSourceFed: false })],
  });
  assert.equal(stateOf(result, 'T1055'), 'labeled-only');
});

test('logSourceFed defaults to false: an unproven feed is not a feed', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [{ id: 'r', techniques: ['T1055'], testedAt: '2026-12-01' }],
  });
  assert.equal(stateOf(result, 'T1055'), 'labeled-only');
});

test('fed but never tested is untested, not covered', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('r', ['T1059.001'], { testedAt: null })],
  });
  assert.equal(stateOf(result, 'T1059.001'), 'untested');
});

test('partial rules report partial even when fed and tested', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('r', ['T1110.004'], { partial: true })],
  });
  assert.equal(stateOf(result, 'T1110.004'), 'partial');
});

test('stale test downgrades covered to untested and is listed', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('r', ['T1071.001'], { testedAt: '2026-03-01' })],
  });
  assert.equal(stateOf(result, 'T1071.001'), 'untested');
  assert.equal(result.staleTests.length, 1);
  assert.ok(result.staleTests[0].ageDays > 180);
});

test('test exactly at the freshness boundary still counts', () => {
  // 2026-07-03 is exactly 180 days before 2026-12-30.
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('r', ['T1071.001'], { testedAt: '2026-07-03' })],
  });
  assert.equal(stateOf(result, 'T1071.001'), 'covered');
  assert.equal(result.staleTests.length, 0);
});

test('future or unparseable testedAt is untested with a finding', () => {
  const future = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('r', ['T1071.001'], { testedAt: '2027-06-01' })],
  });
  assert.equal(stateOf(future, 'T1071.001'), 'untested');
  assert.ok(future.findings.some((f) => f.type === 'future-tested-at'));
  const broken = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('r', ['T1071.001'], { testedAt: 'last Tuesday' })],
  });
  assert.equal(stateOf(broken, 'T1071.001'), 'untested');
  assert.ok(broken.findings.some((f) => f.type === 'invalid-tested-at'));
});

test('best claim wins when rules disagree on one technique', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [
      coveredRule('label-only', ['T1055'], { logSourceFed: false }),
      coveredRule('real', ['T1055']),
    ],
  });
  assert.equal(stateOf(result, 'T1055'), 'covered');
  assert.equal(result.techniques[0].enabledRuleCount, 2);
});

test('gap priority sorts by threat weight descending', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [],
    threatProfile: { T1048: 3, 'T1566.001': 10, T1055: 7 },
  });
  assert.deepEqual(
    result.prioritizedGaps.map((g) => g.techniqueId),
    ['T1566.001', 'T1055', 'T1048'],
  );
  assert.ok(result.prioritizedGaps.every((g) => g.state === 'gap'));
});

test('duplicate coverage flags 3+ covered rules on one technique', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [
      coveredRule('a', ['T1110.003']),
      coveredRule('b', ['attack.t1110.003']),
      coveredRule('c', ['T1110.003']),
      coveredRule('d', ['T1110.001']),
    ],
  });
  assert.equal(result.duplicateCoverage.length, 1);
  assert.equal(result.duplicateCoverage[0].techniqueId, 'T1110.003');
  assert.equal(result.duplicateCoverage[0].coveredRuleCount, 3);
});

test('honest coverage percent sits below labelled percent', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [
      coveredRule('real', ['T1110.001']),
      coveredRule('label', ['T1055'], { logSourceFed: false }),
      coveredRule('untested', ['T1059.001'], { testedAt: null }),
    ],
    threatProfile: { T1048: 5 },
  });
  // Scope 4: 1 covered, 3 labelled, 1 gap.
  assert.equal(result.summary.honestCoveragePercent, 25);
  assert.equal(result.summary.labelledPercent, 75);
  assert.ok(result.summary.labelledPercent > result.summary.honestCoveragePercent);
});

test('threat-weighted coverage only credits covered weight', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('real', ['T1110.001'])],
    threatProfile: { 'T1110.001': 1, T1048: 3 },
  });
  assert.equal(result.summary.threatWeightedCoveragePercent, 25);
});

test('Navigator layer export has domain, scores and comments', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [
      coveredRule('real', ['T1110.001']),
      coveredRule('part', ['T1110.004'], { partial: true }),
      coveredRule('untested', ['T1059.001'], { testedAt: null }),
      coveredRule('label', ['T1055'], { logSourceFed: false }),
    ],
    threatProfile: { T1048: 5 },
  });
  const layer = toNavigatorLayer(result);
  assert.equal(layer.domain, 'enterprise-attack');
  assert.ok(layer.name.length > 0);
  const byId = Object.fromEntries(layer.techniques.map((t) => [t.techniqueID, t]));
  assert.equal(byId['T1110.001'].score, 100);
  assert.equal(byId['T1110.004'].score, 50);
  assert.equal(byId['T1059.001'].score, 25);
  assert.equal(byId['T1055'].score, 10);
  assert.equal(byId['T1048'].score, 0);
  assert.match(byId['T1048'].comment, /state: gap/);
});

test('empty inventory is a clean zero, not a crash', () => {
  const result = analyzeCoverage({});
  assert.equal(result.summary.techniquesInScope, 0);
  assert.equal(result.summary.honestCoveragePercent, 0);
  assert.deepEqual(result.prioritizedGaps, []);
  assert.match(formatReport(result), /Honest coverage: 0%/);
});

test('duplicate labels on one rule count once', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [coveredRule('r', ['T1110.003', 'attack.t1110.003'])],
  });
  assert.equal(result.techniques[0].enabledRuleCount, 1);
  assert.equal(result.techniques[0].coveredRuleCount, 1);
});

test('retired threat-profile key merges into replacement weight', () => {
  const result = analyzeCoverage({
    asOf: AS_OF,
    rules: [],
    threatProfile: { 'T1562.001': 4, T1685: 9 },
  });
  assert.equal(result.techniques.length, 1);
  assert.equal(result.techniques[0].techniqueId, 'T1685');
  assert.equal(result.techniques[0].weight, 9);
});

test('sample inventory demo path: all five states present', () => {
  const inventory = JSON.parse(readFileSync(
    new URL('../samples/sample-inventory.json', import.meta.url), 'utf8',
  ));
  assert.match(inventory._comment, /SYNTHETIC/);
  const result = analyzeCoverage(inventory);
  assert.deepEqual(result.summary.counts, {
    covered: 3, partial: 1, untested: 2, 'labeled-only': 1, gap: 2,
  });
  assert.equal(result.summary.honestCoveragePercent, 33.3);
  assert.equal(result.summary.labelledPercent, 77.8);
  assert.equal(stateOf(result, 'T1685'), 'covered');
  assert.equal(result.duplicateCoverage[0].techniqueId, 'T1110.003');
  assert.equal(result.staleTests[0].ruleId, 'c2-web-protocol-stale');
  assert.match(formatReport(result), /A label is not coverage/);
});
