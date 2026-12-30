// Attack Coverage: honest MITRE ATT&CK detection-coverage accounting.
//
// A technique label on a rule is not coverage. Coverage needs three things
// at once: the rule is enabled, its log source is actually arriving
// (fed), and the detection has been tested recently. This module keeps
// those levels separate so a coverage percentage cannot quietly inflate
// itself with labels nobody can fire.
//
// States, best to worst:
//   covered       enabled + log source fed + tested within the freshness
//                 window (default 180 days) + not partial
//   partial       enabled + fed, but the rule only covers part of the
//                 technique (rule.partial === true)
//   untested      enabled + fed, but no test, a stale test, or a test
//                 dated in the future
//   labeled-only  enabled, but the log source is not fed, so the rule
//                 cannot fire on real data
//   gap           in the threat profile with no enabled rule at all
//
// Retired technique IDs (ATT&CK v19, April 2026, retired the Defense
// Evasion tactic and revoked T1562): a rule still labelled with a retired
// ID counts toward its replacement technique, because the detection logic
// may still work, but the technique is flagged labelStale and a finding
// tells you to relabel. Counting it silently would hide the rot; dropping
// it entirely would understate real detection logic. Stale-but-counted,
// loudly, is the honest middle.
//
// Zero dependencies, no network calls. The inventory is whatever the
// caller supplies; this tool does not fetch ATT&CK, a SIEM, or a feed.

export const RETIRED_CROSSWALK = Object.freeze({
  'T1562': 'T1685',
  'T1562.001': 'T1685',
  'T1562.002': 'T1685.001',
  'T1562.004': 'T1686',
  'T1070.001': 'T1685.005',
});

export const COVERAGE_STATES = ['covered', 'partial', 'untested', 'labeled-only', 'gap'];

const STATE_RANK = { covered: 4, partial: 3, untested: 2, 'labeled-only': 1, gap: 0 };
const NAVIGATOR_SCORES = { covered: 100, partial: 50, untested: 25, 'labeled-only': 10, gap: 0 };
const TECHNIQUE_RE = /^T\d{4}(?:\.\d{3})?$/;
const DAY_MS = 24 * 60 * 60 * 1000;

export function normalizeTechniqueId(raw) {
  if (typeof raw !== 'string') return { valid: false, raw, id: null };
  let text = raw.trim();
  // Sigma-style tags: attack.t1110.003, attack.t1110, also tolerate a
  // leading "attack:" or bare lowercase ids.
  text = text.replace(/^attack[.:]/i, '');
  text = text.toUpperCase();
  if (!TECHNIQUE_RE.test(text)) return { valid: false, raw, id: null };
  const replacement = RETIRED_CROSSWALK[text] ?? null;
  return {
    valid: true,
    raw,
    id: replacement ?? text,
    labelledId: text,
    retired: replacement !== null,
    replacement,
  };
}

function parseDate(value) {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (typeof value !== 'string' || !value.trim()) return null;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function round1(n) {
  return Math.round(n * 10) / 10;
}

function ruleLevel(rule, asOf, staleDays) {
  if (!rule.logSourceFed) return 'labeled-only';
  if (rule.partial) return 'partial';
  const tested = parseDate(rule.testedAt);
  if (!tested) return 'untested';
  const ageDays = Math.floor((asOf.getTime() - tested.getTime()) / DAY_MS);
  if (ageDays < 0 || ageDays > staleDays) return 'untested';
  return 'covered';
}

/**
 * Analyse a detection inventory.
 *
 * @param {object} inventory
 * @param {Array} inventory.rules - {id|name, techniques[], enabled,
 *   logSource, logSourceFed, testedAt, partial}. enabled defaults true;
 *   logSourceFed defaults false (unproven feed is not a feed).
 * @param {object} [inventory.threatProfile] - {techniqueId: weight}.
 * @param {string|Date} [inventory.asOf] - freshness reference date.
 * @param {object} [options] - {asOf, staleDays (default 180),
 *   threatProfile} overrides.
 */
export function analyzeCoverage(inventory = {}, options = {}) {
  const rulesIn = Array.isArray(inventory.rules) ? inventory.rules : [];
  const profileIn = options.threatProfile ?? inventory.threatProfile ?? {};
  const staleDays = options.staleDays ?? 180;
  const asOf = parseDate(options.asOf ?? inventory.asOf) ?? new Date();
  const findings = [];

  // Threat profile: normalize keys, merge retired keys into replacements
  // (keeping the higher weight), report invalid keys instead of crashing.
  const weights = new Map();
  for (const [rawId, weight] of Object.entries(profileIn ?? {})) {
    const norm = normalizeTechniqueId(rawId);
    if (!norm.valid) {
      findings.push({
        type: 'invalid-technique-id', source: 'threatProfile', raw: rawId,
        message: `threat profile key "${rawId}" is not a valid ATT&CK technique ID; ignored`,
      });
      continue;
    }
    if (norm.retired) {
      findings.push({
        type: 'retired-technique-id', source: 'threatProfile', raw: rawId,
        labelledId: norm.labelledId, replacement: norm.replacement,
        message: `threat profile uses retired ${norm.labelledId}; counted under ${norm.replacement}, relabel it`,
      });
    }
    const w = Number.isFinite(Number(weight)) ? Number(weight) : 0;
    weights.set(norm.id, Math.max(weights.get(norm.id) ?? 0, w));
  }

  // Rules: normalize labels, keep disabled rules visible but never counted.
  const byTechnique = new Map(); // id -> {claims: [], disabledRuleIds: []}
  const staleTests = [];
  let enabledRules = 0;

  rulesIn.forEach((rule, index) => {
    const ruleId = rule?.id ?? rule?.name ?? `rule-${index + 1}`;
    const enabled = rule?.enabled !== false;
    if (enabled) enabledRules += 1;
    const labels = Array.isArray(rule?.techniques) ? rule.techniques : [];
    const seen = new Set();
    const claimedIds = [];

    for (const rawLabel of labels) {
      const norm = normalizeTechniqueId(rawLabel);
      if (!norm.valid) {
        findings.push({
          type: 'invalid-technique-id', source: 'rule', ruleId, raw: rawLabel,
          message: `rule "${ruleId}" label "${rawLabel}" is not a valid ATT&CK technique ID; ignored`,
        });
        continue;
      }
      if (norm.retired) {
        findings.push({
          type: 'retired-technique-id', source: 'rule', ruleId, raw: rawLabel,
          labelledId: norm.labelledId, replacement: norm.replacement,
          message: `rule "${ruleId}" is labelled with retired ${norm.labelledId}; counted under ${norm.replacement} with labelStale set, relabel it`,
        });
      }
      if (seen.has(norm.id)) continue;
      seen.add(norm.id);
      claimedIds.push(norm.id);
      if (!byTechnique.has(norm.id)) byTechnique.set(norm.id, { claims: [], disabledRuleIds: [] });
      const entry = byTechnique.get(norm.id);
      if (!enabled) {
        entry.disabledRuleIds.push(ruleId);
        continue;
      }
      entry.claims.push({
        ruleId,
        name: rule?.name ?? ruleId,
        level: ruleLevel(rule ?? {}, asOf, staleDays),
        labelStale: norm.retired,
        labelledId: norm.labelledId,
        logSource: rule?.logSource ?? null,
        logSourceFed: rule?.logSourceFed === true,
        partial: rule?.partial === true,
        testedAt: rule?.testedAt ?? null,
      });
    }

    if (enabled && rule?.logSourceFed === true && claimedIds.length > 0) {
      const tested = parseDate(rule?.testedAt);
      if (rule?.testedAt != null && !tested) {
        findings.push({
          type: 'invalid-tested-at', source: 'rule', ruleId, raw: rule.testedAt,
          message: `rule "${ruleId}" testedAt "${rule.testedAt}" is not a parseable date; treated as untested`,
        });
      } else if (tested) {
        const ageDays = Math.floor((asOf.getTime() - tested.getTime()) / DAY_MS);
        if (ageDays < 0) {
          findings.push({
            type: 'future-tested-at', source: 'rule', ruleId, raw: rule.testedAt,
            message: `rule "${ruleId}" testedAt ${rule.testedAt} is after the as-of date; treated as untested`,
          });
        } else if (ageDays > staleDays) {
          staleTests.push({
            ruleId, techniqueIds: claimedIds, testedAt: rule.testedAt,
            ageDays, staleDays,
          });
        }
      }
    }
  });

  // Scope: union of threat profile and techniques labelled by enabled
  // rules. A technique only on disabled rules and not in the profile is
  // reported separately, not silently added to the denominator.
  const disabledOnlyTechniques = [];
  const techniqueIds = new Set(weights.keys());
  for (const [id, entry] of byTechnique) {
    if (entry.claims.length > 0) techniqueIds.add(id);
    else if (!weights.has(id)) {
      disabledOnlyTechniques.push({ techniqueId: id, disabledRuleIds: entry.disabledRuleIds });
    }
  }

  const techniques = [...techniqueIds].sort().map((id) => {
    const entry = byTechnique.get(id) ?? { claims: [], disabledRuleIds: [] };
    const state = entry.claims.length === 0
      ? 'gap'
      : entry.claims.reduce(
          (best, claim) => (STATE_RANK[claim.level] > STATE_RANK[best] ? claim.level : best),
          'gap',
        );
    const coveredRuleIds = entry.claims.filter((c) => c.level === 'covered').map((c) => c.ruleId);
    return {
      techniqueId: id,
      state,
      weight: weights.get(id) ?? 0,
      inThreatProfile: weights.has(id),
      labelStale: entry.claims.some((c) => c.labelStale),
      enabledRuleCount: entry.claims.length,
      coveredRuleCount: coveredRuleIds.length,
      coveredRuleIds,
      disabledRuleIds: entry.disabledRuleIds,
      rules: entry.claims,
    };
  });

  const counts = { covered: 0, partial: 0, untested: 0, 'labeled-only': 0, gap: 0 };
  for (const t of techniques) counts[t.state] += 1;
  const totalInScope = techniques.length;
  const labelled = totalInScope - counts.gap;
  const totalWeight = techniques.reduce((sum, t) => sum + t.weight, 0);
  const coveredWeight = techniques
    .filter((t) => t.state === 'covered')
    .reduce((sum, t) => sum + t.weight, 0);

  const duplicateCoverage = techniques
    .filter((t) => t.coveredRuleCount >= 3)
    .map((t) => ({
      techniqueId: t.techniqueId,
      coveredRuleCount: t.coveredRuleCount,
      ruleIds: t.coveredRuleIds,
    }));

  const prioritizedGaps = techniques
    .filter((t) => t.state !== 'covered')
    .map((t) => ({
      techniqueId: t.techniqueId, state: t.state, weight: t.weight,
      labelStale: t.labelStale, enabledRuleCount: t.enabledRuleCount,
    }))
    .sort((a, b) =>
      b.weight - a.weight
      || STATE_RANK[a.state] - STATE_RANK[b.state]
      || a.techniqueId.localeCompare(b.techniqueId));

  return {
    asOf: asOf.toISOString().slice(0, 10),
    staleDays,
    summary: {
      totalRules: rulesIn.length,
      enabledRules,
      disabledRules: rulesIn.length - enabledRules,
      techniquesInScope: totalInScope,
      counts,
      // Honest coverage counts only covered. Labelled percentage is shown
      // next to it so label inflation is visible, not hidden.
      honestCoveragePercent: totalInScope ? round1((counts.covered / totalInScope) * 100) : 0,
      labelledPercent: totalInScope ? round1((labelled / totalInScope) * 100) : 0,
      threatWeightedCoveragePercent: totalWeight ? round1((coveredWeight / totalWeight) * 100) : 0,
    },
    techniques,
    prioritizedGaps,
    duplicateCoverage,
    staleTests,
    disabledOnlyTechniques,
    findings,
  };
}

/**
 * Export an ATT&CK Navigator layer (best-effort shape: name, domain,
 * techniques with scores and comments). Verify against your Navigator
 * version before relying on optional fields.
 */
export function toNavigatorLayer(result, { name = 'Attack Coverage (honest states)' } = {}) {
  return {
    name,
    versions: { attack: '19', navigator: '5.1.0', layer: '4.5' },
    domain: 'enterprise-attack',
    description:
      'Generated by attack-coverage. Scores encode honesty states, not ' +
      'detection quality: covered 100, partial 50, untested 25, ' +
      'labeled-only 10, gap 0. Best-effort Navigator layer shape.',
    techniques: result.techniques.map((t) => ({
      techniqueID: t.techniqueId,
      score: NAVIGATOR_SCORES[t.state],
      comment: `state: ${t.state}; enabled rules: ${t.enabledRuleCount}; ` +
        `covered rules: ${t.coveredRuleCount}` +
        (t.labelStale ? '; stale retired label, relabel' : ''),
      enabled: true,
    })),
    gradient: {
      colors: ['#ff6666', '#ffe766', '#8ec843'],
      minValue: 0,
      maxValue: 100,
    },
    legendItems: [
      { label: 'covered (enabled, fed, tested)', color: '#8ec843' },
      { label: 'partial', color: '#c8e67a' },
      { label: 'untested', color: '#ffe766' },
      { label: 'labeled-only (log not fed)', color: '#ffb366' },
      { label: 'gap', color: '#ff6666' },
    ],
    metadata: [
      { name: 'asOf', value: result.asOf },
      { name: 'honestCoveragePercent', value: String(result.summary.honestCoveragePercent) },
      { name: 'labelledPercent', value: String(result.summary.labelledPercent) },
    ],
  };
}

export const exportNavigatorLayer = toNavigatorLayer;

export function formatReport(result) {
  const s = result.summary;
  const lines = [
    `Attack Coverage as of ${result.asOf} (test freshness window ${result.staleDays} days)`,
    `Rules: ${s.totalRules} (${s.enabledRules} enabled, ${s.disabledRules} disabled) | ` +
      `techniques in scope: ${s.techniquesInScope}`,
    `Honest coverage: ${s.honestCoveragePercent}% covered | ` +
      `labelled: ${s.labelledPercent}% | ` +
      `threat-weighted covered: ${s.threatWeightedCoveragePercent}%`,
    `States: covered ${s.counts.covered}, partial ${s.counts.partial}, ` +
      `untested ${s.counts.untested}, labeled-only ${s.counts['labeled-only']}, gap ${s.counts.gap}`,
    '',
    'Techniques:',
  ];
  for (const t of result.techniques) {
    lines.push(
      `  ${t.techniqueId}  ${t.state}` +
      (t.weight ? `  weight ${t.weight}` : '') +
      `  enabled rules ${t.enabledRuleCount}, covered rules ${t.coveredRuleCount}` +
      (t.labelStale ? '  [stale retired label]' : ''),
    );
  }
  if (result.prioritizedGaps.length) {
    lines.push('', 'Prioritized gaps (not covered, threat weight first):');
    for (const g of result.prioritizedGaps) {
      lines.push(`  ${g.techniqueId}  ${g.state}  weight ${g.weight}`);
    }
  }
  if (result.duplicateCoverage.length) {
    lines.push('', 'Duplicate coverage (3+ covered rules on one technique):');
    for (const d of result.duplicateCoverage) {
      lines.push(`  ${d.techniqueId}: ${d.coveredRuleCount} covered rules (${d.ruleIds.join(', ')})`);
    }
  }
  if (result.staleTests.length) {
    lines.push('', 'Stale tests:');
    for (const st of result.staleTests) {
      lines.push(`  ${st.ruleId}: tested ${st.testedAt} (${st.ageDays} days ago) for ${st.techniqueIds.join(', ')}`);
    }
  }
  if (result.findings.length) {
    lines.push('', 'Findings:');
    for (const f of result.findings) lines.push(`  [${f.type}] ${f.message}`);
  }
  lines.push(
    '',
    'A label is not coverage: covered means enabled, log source fed, and tested recently.',
  );
  return lines.join('\n');
}
