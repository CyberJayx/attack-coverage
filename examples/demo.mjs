import { readFileSync } from 'node:fs';
import { analyzeCoverage, formatReport, toNavigatorLayer } from '../src/index.js';

// Synthetic sample inventory, labelled as such in the sample file.
// No live ATT&CK, SIEM or threat feed is integrated.
const inventory = JSON.parse(
  readFileSync(new URL('../samples/sample-inventory.json', import.meta.url), 'utf8'),
);
const result = analyzeCoverage(inventory);
console.log(formatReport(result));

const layer = toNavigatorLayer(result);
console.log(
  `\nNavigator layer: ${layer.name} | domain ${layer.domain} | ` +
  `${layer.techniques.length} techniques scored by honesty state ` +
  '(covered 100, partial 50, untested 25, labeled-only 10, gap 0).',
);
