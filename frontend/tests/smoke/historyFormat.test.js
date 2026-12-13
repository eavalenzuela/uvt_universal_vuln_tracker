import test from 'node:test';
import assert from 'node:assert/strict';

// Dates render in local time; pin it so expectations hold on any machine.
process.env.TZ = 'UTC';

const { actionLabel, changesFromAudit, changesFromDiff, describeChange } =
  await import('../../src/features/vulnerabilities/view/historyFormat.js');

const names = new Map([[2, 'alice']]);
const userName = (id) => names.get(Number(id)) || null;

test('field diffs read as sentences, with user names and short dates', () => {
  const changes = changesFromDiff({
    severity: { before: 'High', after: 'Critical' },
    assigned_to: { before: null, after: 2 },
    sla_due_at: { before: '2026-01-01T00:00:00+00:00', after: '2026-02-01T00:00:00+00:00' },
  }, userName);
  assert.deepEqual(changes.map(describeChange), [
    'Severity: High → Critical',
    'Assignee: alice',
    'SLA due: 2026-01-01 → 2026-02-01',
  ]);
});

test('audit rows without a field_diff show only fields that changed', () => {
  const changes = changesFromAudit(
    { status: 'Open', title: 'Same', updated_at: 'x' },
    { status: 'Resolved', title: 'Same', updated_at: 'y' },
    userName,
  );
  assert.deepEqual(changes.map(describeChange), ['Status: Open → Resolved']);
});

test('risk acceptance and CRUD actions get readable labels', () => {
  assert.equal(actionLabel('vulnerability.risk_accepted'), 'Risk accepted');
  assert.equal(actionLabel('UPDATE', 'vulnerabilities'), 'Updated');
  assert.equal(actionLabel('CREATE', 'vulnerability_comments'), 'Created vulnerability comment');
  assert.equal(actionLabel('some.custom_event'), 'Some custom event');
});

test('long values are truncated', () => {
  const [c] = changesFromAudit({}, { reason: 'x'.repeat(200) }, userName);
  assert.ok(describeChange(c).length < 100);
});
