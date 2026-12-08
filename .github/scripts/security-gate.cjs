// Check the pinned govulncheck text report against the recorded baseline.
// Unknown findings and scanner errors fail the job; known findings stay visible.
const fs = require('node:fs');
function parseReport(report) {
  const lines=report.split(/\r?\n/);
  const items=[];
  let current=null;
  for (const line of lines) {
    const header=line.match(/^\s*Vulnerability #\d+:\s*(GO-\d{4}-\d+)\s*$/);
    if(header) {
      if(current && !current.component) throw Error("Missing component for "+current.id);
      current={id:header[1],component:null}; items.push(current); continue;
    }
    const component=line.match(/^\s*Found in:\s*(\S+@\S+)\s*$/);
    if(component && current && !current.component) current.component=component[1];
  }
  if(items.some(i=>!i.component)) throw Error("Incomplete finding in scan output");
  const totals=[...report.matchAll(/Your code is affected by (\d+) vulnerabilit(?:y|ies)\b/g)].map(m=>Number(m[1]));
  return {items,totals};
}
function assess(report,status,baseline) {
  const {items,totals}=parseReport(report);
  const keys=items.map(i=>`${i.id}\t${i.component}`);
  const known=new Set(baseline);
  if(![0,3].includes(status)) throw Error(`Scanner failed with exit code ${status}`);
  if(status===0 && (items.length || totals.some(n=>n>0))) throw Error("Unexpected findings in successful scan");
  if(status===3 && (totals.length!==1 || totals[0]!==items.length || !items.length || new Set(keys).size!==keys.length)) throw Error("Unexpected or incomplete vulnerability report");
  const observed=new Set(keys);
  return {known:keys.filter(k=>known.has(k)),fresh:keys.filter(k=>!known.has(k)),absent:baseline.filter(k=>!observed.has(k))};
}
const assert = require('node:assert/strict');
if (process.argv[2] === '--self-test') {
  const report = 'Vulnerability #1: GO-2025-9999\n  Found in: example.org/lib@v1.0.0\nYour code is affected by 1 vulnerability from 1 module.';
  const key = 'GO-2025-9999\texample.org/lib@v1.0.0';
  assert.equal(assess(report, 3, [key]).known.length, 1);
  assert.equal(assess(report, 3, []).fresh.length, 1);
  assert.equal(assess(report, 3, ['GO-2025-9999\texample.org/lib@v0.9.0']).fresh.length, 1);
  assert.equal(assess('No vulnerabilities found.', 0, [key]).absent.length, 1);
  assert.throws(() => assess('invalid', 3, []));
  assert.throws(() => assess('', 1, []));
  assert.throws(() => assess(report, 0, []));
  assert.throws(() => assess(report.replace('Found in:', 'Missing:'), 3, []));
  console.log('Security gate self-tests passed.');
} else {
  try {
    const [, , reportPath, statusText, baselinePath] = process.argv;
    const baseline = fs.readFileSync(baselinePath, 'utf8').split(/\r?\n/).filter(l => l && !l.startsWith('#'));
    if (new Set(baseline).size !== baseline.length || baseline.some(l => !/^GO-\d{4}-\d+\t\S+@\S+$/.test(l))) throw Error('Invalid baseline');
    const result = assess(fs.readFileSync(reportPath, 'utf8'), Number(statusText), baseline);
    const summary = [
      '## Go vulnerability scan',
      '',
      'Known findings still present: ' + result.known.length,
      'New or changed findings: ' + result.fresh.length,
      'Baseline findings not reported in this scan: ' + result.absent.length,
      '',
      'Known findings are not fixed or approved by this check.',
      ...result.known.map(k => '- Known: ' + k),
      ...result.fresh.map(k => '- New: ' + k),
      ...result.absent.map(k => '- Not reported: ' + k),
      ''
    ].join('\n');
    console.log(summary);
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + '\n');
    if (result.known.length) console.log('::warning::Known Go vulnerability findings remain; see the security job summary.');
    if (result.fresh.length) { console.error('New vulnerability findings must be reviewed and resolved.'); process.exitCode = 1; }
  } catch (error) {
    console.error('Security check failed: ' + error.message);
    process.exitCode = 1;
  }
}
