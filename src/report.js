export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const WEIGHTS = { critical: 25, high: 10, medium: 4, low: 1, info: 0 };
const ICON = { critical: '[CRITICAL]', high: '[HIGH]    ', medium: '[MEDIUM]  ', low: '[LOW]     ', info: '[INFO]    ' };

export function summarize(findings) {
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0]));
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const penalty = findings.reduce((sum, f) => sum + (WEIGHTS[f.severity] || 0), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { counts, score, grade };
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

export function formatText(result) {
  const { counts, score, grade } = summarize(result.findings);
  const lines = [];
  lines.push('');
  lines.push(`storeguard report for ${result.target}`);
  lines.push(`Score: ${score}/100 (grade ${grade})   critical ${counts.critical} | high ${counts.high} | medium ${counts.medium} | low ${counts.low}`);
  lines.push('');
  if (!result.findings.length) lines.push('No issues found. Nice work.');
  for (const f of sortFindings(result.findings)) {
    lines.push(`${ICON[f.severity]} ${f.title}`);
    if (f.evidence) lines.push(`            evidence: ${f.evidence}`);
    if (f.location && !f.title.includes(f.location)) lines.push(`            where:    ${f.location}`);
    if (f.fix) lines.push(`            fix:      ${f.fix}`);
    lines.push('');
  }
  if (result.notes?.length) {
    lines.push('Notes:');
    for (const n of result.notes) lines.push(`  - ${n}`);
  }
  lines.push('');
  lines.push('Need help fixing these? https://www.ahmadzia.com/tools/storeguard');
  return lines.join('\n');
}

export function formatMarkdown(result) {
  const { counts, score, grade } = summarize(result.findings);
  const out = [];
  out.push(`# storeguard report: ${result.target}`);
  out.push('');
  out.push(`**Score:** ${score}/100 (grade ${grade})  `);
  out.push(`**Findings:** ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low`);
  out.push('');
  if (result.findings.length) {
    out.push('| Severity | Issue | Fix |');
    out.push('|---|---|---|');
    for (const f of sortFindings(result.findings)) {
      const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
      out.push(`| ${f.severity} | ${esc(f.title)}${f.evidence ? ` (${esc(f.evidence)})` : ''} | ${esc(f.fix)} |`);
    }
  } else {
    out.push('No issues found.');
  }
  if (result.notes?.length) {
    out.push('');
    out.push('## Notes');
    for (const n of result.notes) out.push(`- ${n}`);
  }
  return out.join('\n') + '\n';
}
