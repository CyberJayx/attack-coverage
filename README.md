# Attack Coverage

Honest MITRE ATT&CK detection-coverage accounting in zero-dependency
Node.js (>= 20, built-in `node:test`). A technique label on a rule is not
coverage. This tool keeps three levels separate, labelled, fed, and
tested, so a coverage percentage cannot quietly inflate itself with rules
that cannot fire.

Most coverage maps count labels. A rule labelled `attack.t1055` whose EDR
feed never arrived still paints the Navigator cell green. Attack Coverage
only calls a technique **covered** when an enabled rule claims it, its log
source is actually fed, and the detection was tested within the freshness
window (180 days by default). Everything else gets its own honest state,
and the report prints the labelled percentage next to the honest one so
the inflation is visible.

## Coverage states

| State | Meaning |
|---|---|
| `covered` | Enabled rule, log source fed, tested within 180 days, not partial |
| `partial` | Enabled and fed, but the rule only covers part of the technique |
| `untested` | Enabled and fed, but no test, a stale test, or a future-dated test |
| `labeled-only` | Enabled, but the log source is not fed, so the rule cannot fire |
| `gap` | In your threat profile with no enabled rule at all |

Disabled rules never count. A technique that only appears on disabled
rules and is not in the threat profile is reported separately and kept
out of the denominator, so switching a rule off cannot move the score.

## Retired technique IDs (ATT&CK v19)

ATT&CK v19 (April 2026) retired the Defense Evasion tactic and revoked
T1562. Rules still carrying old labels are common. This tool applies a
crosswalk and flags the label as stale instead of silently counting or
silently dropping it:

| Retired label | Counted under |
|---|---|
| T1562, T1562.001 | T1685 |
| T1562.002 | T1685.001 |
| T1562.004 | T1686 |
| T1070.001 | T1685.005 |

Design decision: coverage counts under the replacement ID, because the
detection logic may still work, but the technique is marked
`labelStale: true` and a `retired-technique-id` finding tells you to
relabel. Invalid technique IDs are findings too, never crashes.

## Demo (real output, synthetic sample inventory)

The inventory in `samples/sample-inventory.json` is synthetic and labelled
as such. No live ATT&CK, SIEM, or threat feed is integrated.

```console
$ node examples/demo.mjs
Attack Coverage as of 2026-12-30 (test freshness window 180 days)
Rules: 10 (9 enabled, 1 disabled) | techniques in scope: 9
Honest coverage: 33.3% covered | labelled: 77.8% | threat-weighted covered: 13.5%
States: covered 3, partial 1, untested 2, labeled-only 1, gap 2

Techniques:
  T1048  gap  weight 9  enabled rules 0, covered rules 0
  T1055  labeled-only  weight 8  enabled rules 1, covered rules 0
  T1059.001  untested  weight 7  enabled rules 1, covered rules 0
  T1071.001  untested  weight 6  enabled rules 1, covered rules 0
  T1110.001  covered  enabled rules 1, covered rules 1
  T1110.003  covered  weight 4  enabled rules 3, covered rules 3
  T1110.004  partial  weight 10  enabled rules 1, covered rules 0
  T1566.001  gap  weight 5  enabled rules 0, covered rules 0
  T1685  covered  weight 3  enabled rules 1, covered rules 1  [stale retired label]

Prioritized gaps (not covered, threat weight first):
  T1110.004  partial  weight 10
  T1048  gap  weight 9
  T1055  labeled-only  weight 8
  T1059.001  untested  weight 7
  T1071.001  untested  weight 6
  T1566.001  gap  weight 5

Duplicate coverage (3+ covered rules on one technique):
  T1110.003: 3 covered rules (auth-brute-force, auth-spray-second, auth-spray-third)

Stale tests:
  c2-web-protocol-stale: tested 2026-03-01 (304 days ago) for T1071.001

Findings:
  [retired-technique-id] rule "impair-defenses-old-label" is labelled with retired T1562.001; counted under T1685 with labelStale set, relabel it
  [invalid-technique-id] rule "broken-labels" label "attack.t999" is not a valid ATT&CK technique ID; ignored
  [invalid-technique-id] rule "broken-labels" label "not-a-technique" is not a valid ATT&CK technique ID; ignored

A label is not coverage: covered means enabled, log source fed, and tested recently.

Navigator layer: Attack Coverage (honest states) | domain enterprise-attack | 9 techniques scored by honesty state (covered 100, partial 50, untested 25, labeled-only 10, gap 0).
```

That sample is the whole point in one screen: a label-counting map would
claim 77.8% coverage. Honestly tested coverage is 33.3%, and the
threat-weighted figure is 13.5% because the heaviest techniques are the
ones not actually covered.

## Usage

```js
import { analyzeCoverage, formatReport, toNavigatorLayer } from './src/index.js';

const result = analyzeCoverage({
  asOf: '2026-12-30',
  rules: [
    {
      id: 'auth-brute-force',
      techniques: ['T1110.001', 'attack.t1110.003'], // Sigma tags accepted
      enabled: true,
      logSource: 'idp-auth',
      logSourceFed: true,      // defaults to false: unproven is not fed
      testedAt: '2026-12-02',   // ISO date, or null if never tested
      partial: false,
    },
  ],
  threatProfile: { 'T1110.004': 10, T1048: 9 }, // techniqueId: weight
});

console.log(formatReport(result));
const layer = toNavigatorLayer(result); // ATT&CK Navigator layer JSON
```

The result carries per-technique states with the claiming rules,
`summary` counts with honest, labelled and threat-weighted percentages,
`prioritizedGaps` (every technique not covered, threat weight first),
`duplicateCoverage` (3 or more covered rules on one technique, a tuning
and cost smell), `staleTests`, `disabledOnlyTechniques`, and `findings`.

Navigator scores encode the honesty state, not detection quality:
covered 100, partial 50, untested 25, labeled-only 10, gap 0, with the
state in each technique comment. The layer shape is best-effort; verify
optional fields against your Navigator version.

## Why now

Exploited-vulnerability pressure is not slowing down: CISA KEV added
SonicWall SMA1000 (CVE-2026-152654), Movable Type (CVE-2026-139968) and
Rocket TE (CVE-2026-155261) on 2026-12-28 with a 2026-12-31 due date,
then four more entries on 2026-12-29 (including GLPI, CAREL boss and Nu
Html Checker) due 2027-01-01. When patching races a three-day clock,
knowing which techniques you can actually detect, rather than which ones
a rule is labelled with, is the difference between a coverage map and a
comfort blanket. This tool does not fetch KEV or any feed; it makes the
inventory you already have tell the truth.

## Framework mapping

| Framework | Mapping |
|---|---|
| MITRE ATT&CK | Enterprise techniques and sub-techniques, incl. the v19 retired-ID crosswalk above |
| ATT&CK Navigator | Layer export with state scores and comments (best-effort shape) |
| Sigma | `attack.tXXXX[.XXX]` tag normalization on rule labels |
| NIST CSF 2.0 | DE.CM (continuous monitoring) and ID.IM (improvement): measure detection honestly, then close the prioritized gaps |

## Tests

```bash
npm test   # 23 tests, node:test, no dependencies to install
npm run demo
```

CI runs the suite and the demo on Node 20 and 22
(`.github/workflows/tests.yml`).

## Limitations

- Offline by design: no ATT&CK, SIEM, KEV or threat feed is fetched. The
  inventory is only as truthful as the `logSourceFed` and `testedAt`
  values you supply. Garbage in, honest-looking garbage out.
- "Covered" means enabled, fed and recently tested per your inventory.
  It does not prove the detection logic is correct. Keep running atomic
  tests or purple-team exercises and record the dates.
- No parent/child rollup: T1110 and T1110.004 are counted separately.
  Label sub-techniques explicitly if that is what the rule detects.
- The retired-ID crosswalk covers the v19 changes listed above, not
  every historical ATT&CK revocation.
- Navigator layer export is best-effort. Scores are honesty states, not
  a quality grade for the underlying detections.
- Do not publish a real gap list where attackers can read it. Share
  aggregates externally, keep prioritized gaps internal.

## Sources

- ATT&CK v19 changes, retired Defense Evasion tactic and T1562 crosswalk:
  https://utmstack.com/siem-mitre-attack-coverage/
- Covered, partial, untested and gap coverage states:
  https://rumaiiis.github.io/blog/measuring-attack-coverage-gaps/
- CISA KEV additions, 2026-12-28 and 2026-12-29:
  https://carthageelectronics.com/december-29-2026-cve-threat-brief/

## Author

Cyberjay, blue-team portfolio. A label is not coverage. Prove it.
