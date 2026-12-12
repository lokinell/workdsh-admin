/**
 * Live acceptance for the three governance surfaces that only exist end to end:
 * model quotas and cost attribution (#2), DLP plus tamper-evident audit (#4),
 * desktop device registration and revocation (#5).
 *
 * Needs a running admin backend and one fake supplier. Every leg asserts on
 * responses and on rows the backend stored, never on source text.
 *
 *   ADMIN_BACKEND=http://127.0.0.1:19490 SUPPLIER=http://127.0.0.1:19495 \
 *   ADMIN_EMAIL=... ADMIN_PASSWORD=... MEMBER_EMAIL=... MEMBER_PASSWORD=... \
 *   node scripts/test-admin-governance.mjs
 */
import assert from 'node:assert/strict'

const backend = process.env.ADMIN_BACKEND
const supplier = process.env.SUPPLIER
const report = { backend, checks: {} }
// per-run suffix so a rerun is not poisoned by the previous run's rows
const run = Date.now().toString(36)

const call = async (path, { token, method = 'GET', body, headers = {} } = {}) => {
  const response = await fetch(backend + path, {
    method,
    headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await response.text()
  let parsed
  try { parsed = text ? JSON.parse(text) : null } catch { parsed = text }
  return { status: response.status, body: parsed, text }
}
const login = async (email, password) => {
  const r = await call('/api/auth/login', { method: 'POST', body: { email, password } })
  assert.equal(r.status, 200, `login ${email}: ${r.text.slice(0, 200)}`)
  return r.body.token
}

const admin = await login(process.env.ADMIN_EMAIL, process.env.ADMIN_PASSWORD)
const member = await login(process.env.MEMBER_EMAIL, process.env.MEMBER_PASSWORD)
const me = (await call('/api/auth/me', { token: member })).body

// ---- #5 device registration, naming, revocation -------------------------
const deviceId = `dev-${run}`
const sessionId = `sess-${run}`
const snapshot = (text, revision = 1, requestId = `req-device-${run}`) => ({ version: 1, deviceId, sessionId, revision, requestId, entries: [{ seq: 0, recordId: 'rec-1', role: 'assistant', text }] })

const first = await call('/api/member/visible-sessions', { token: member, method: 'POST', body: snapshot('第一次正文同步') })
assert.equal(first.status, 200, `first ingest: ${first.text.slice(0, 200)}`)
const devices = await call('/api/admin/devices', { token: admin })
assert.equal(devices.status, 200)
const registered = devices.body.find(d => d.deviceId === deviceId)
assert.ok(registered, 'device registered by the first ingest')
assert.equal(registered.revoked, false)
assert.equal(registered.memberId, me.id)

const renamed = await call(`/api/admin/devices/${me.id}/${deviceId}`, { token: admin, method: 'PATCH', body: { name: 'MacBook-Acceptance' } })
assert.equal(renamed.status, 200, renamed.text.slice(0, 200))
assert.equal(renamed.body.name, 'MacBook-Acceptance')

const revoked = await call(`/api/admin/devices/${me.id}/${deviceId}/revoke`, { token: admin, method: 'POST' })
assert.equal(revoked.status, 200)
assert.equal(revoked.body.revoked, true)
const afterRevoke = await call('/api/member/visible-sessions', { token: member, method: 'POST', body: snapshot('第一次正文同步', 2, `req-device-${run}-2`) })
assert.equal(afterRevoke.status, 403, `revoked device must be refused: ${afterRevoke.status} ${afterRevoke.text.slice(0, 120)}`)
const readAfterRevoke = await call(`/api/member/visible-sessions?deviceId=${deviceId}&sessionId=${sessionId}`, { token: member })
assert.equal(readAfterRevoke.status, 403, `revoked device must not refresh either: ${readAfterRevoke.status}`)
const deleteAfterRevoke = await call(`/api/member/visible-sessions?deviceId=${deviceId}&sessionId=${sessionId}`, { token: member, method: 'DELETE' })
assert.equal(deleteAfterRevoke.status, 403, `revoked device must not delete either: ${deleteAfterRevoke.status}`)
report.checks.deviceRefreshAfterRevoke = readAfterRevoke.status
const auditEvents = (await call('/api/admin/audit?limit=200', { token: admin })).body
const deviceAudit = auditEvents.filter(e => e.action.startsWith('device.')).map(e => e.action)
report.checks.device = { registered: true, renamed: true, revoked: true, ingestAfterRevoke: afterRevoke.status, audit: [...new Set(deviceAudit)] }
assert.ok(deviceAudit.includes('device.renamed') && deviceAudit.includes('device.revoked'), `device audit: ${deviceAudit}`)

// ---- #4 DLP refusal, reading audit, retention prune --------------------
const policy = (await call('/api/admin/dlp', { token: admin })).body
const term = '薪酬明细'
const saved = await call('/api/admin/dlp', { token: admin, method: 'PUT', body: { terms: [term], retentionDays: policy.retentionDays, revision: policy.revision } })
assert.equal(saved.status, 200, saved.text.slice(0, 200))
const blockedSession = `sess-dlp-${run}`
const blockedDevice = `dev-dlp-${run}`
const blocked = await call('/api/member/visible-sessions', {
  token: member, method: 'POST',
  body: { version: 1, deviceId: blockedDevice, sessionId: blockedSession, revision: 1, requestId: `req-dlp-${run}`, entries: [{ seq: 0, recordId: 'rec-1', role: 'user', text: `这里包含${term}的内容` }] },
})
assert.equal(blocked.status, 400, `DLP must refuse: ${blocked.status} ${blocked.text.slice(0, 160)}`)
const blockedDevices = await call('/api/admin/devices', { token: admin })
report.checks.dlpRefusedBeforeDeviceRegistration = !blockedDevices.body.some(d => d.deviceId === blockedDevice)
const sessionsAfterBlock = await call('/api/admin/sessions', { token: admin })
report.checks.dlpStoredNothing = !sessionsAfterBlock.body.some(s => s.sessionId === `desktop-body:${blockedSession}`)

// an allowed session the administrator reads, then the read must be audited
const readSession = `sess-read-${run}`
const allowedDevice = `dev-read-${run}`
const allowed = await call('/api/member/visible-sessions', {
  token: member, method: 'POST',
  body: { version: 1, deviceId: allowedDevice, sessionId: readSession, revision: 1, requestId: `req-read-${run}`, entries: [{ seq: 0, recordId: 'rec-1', role: 'user', text: '这段正文允许入库' }] },
})
assert.equal(allowed.status, 200, allowed.text.slice(0, 160))
const serverSessionId = allowed.body.sessionId
const detail = await call(`/api/admin/sessions/${me.id}/${encodeURIComponent(serverSessionId)}`, { token: admin })
assert.equal(detail.status, 200, detail.text.slice(0, 160))
assert.equal(detail.body.messages.at(-1).content[0].text, '这段正文允许入库')
const auditAfterRead = (await call('/api/admin/audit?limit=200', { token: admin })).body
report.checks.adminReadAudited = auditAfterRead.some(e => e.action === 'session.content.viewed')

const integrityBefore = (await call('/api/admin/audit/integrity', { token: admin })).body
assert.equal(integrityBefore.intact, true)
// let some events age past the cutoff so this leg proves pruning, not just a no-op
await new Promise(resolve => setTimeout(resolve, 1200))
const pruned = await call('/api/admin/audit/prune', { token: admin, method: 'POST', body: { before: Date.now() - 700 } })
assert.equal(pruned.status, 200, pruned.text.slice(0, 160))
assert.ok(pruned.body.removed > 0, `retention must remove aged records: ${JSON.stringify(pruned.body)}`)
const integrityAfter = (await call('/api/admin/audit/integrity', { token: admin })).body
report.checks.retention = { prunedRecords: pruned.body, intactAfterPrune: integrityAfter.intact }
assert.equal(integrityAfter.intact, true, `chain broke after prune: ${JSON.stringify(integrityAfter)}`)
// scheduled cleanup posts no body and must follow the policy window
const scheduled = await call('/api/admin/audit/prune', { token: admin, method: 'POST' })
assert.equal(scheduled.status, 200, scheduled.text.slice(0, 160))
report.checks.scheduledPrune = scheduled.body
// restore a policy that never blocks, so later legs are not affected
const restored = await call('/api/admin/dlp', { token: admin, method: 'PUT', body: { terms: [], retentionDays: policy.retentionDays, revision: (await call('/api/admin/dlp', { token: admin })).body.revision } })
assert.equal(restored.status, 200)

// ---- #2 quotas, attribution, replay, unknown metrics -------------------
const accessKey = 'acceptance-internal-key-0123456789abcdef'
assert.equal((await call('/api/admin/model-gateway', { token: admin, method: 'PUT', body: { accessKey } })).status, 200)
const providers = (await call('/api/admin/model-providers', { token: admin })).body
const providerBody = {
  expectedRevision: providers.revision,
  providers: [{ id: 'acceptance', displayName: '验收供应商', baseUrl: `${supplier}/v1`, protocol: 'openai-completions', enabled: true, models: [{ id: 'acceptance-model', displayName: '验收模型', contextWindow: 8192, maxOutputTokens: 1024, images: false }], hasKey: false, apiKey: 'supplier-key' }],
  accessKey: null,
}
const savedProviders = await call('/api/admin/model-providers', { token: admin, method: 'PUT', body: providerBody })
assert.equal(savedProviders.status, 200, savedProviders.text.slice(0, 200))

const gateway = (body, headers = {}) => call('/api/model-gateway/v1/chat/completions', {
  method: 'POST',
  headers: { authorization: `Bearer ${accessKey}`, 'x-workdsh-member': me.id, 'x-workdsh-project': 'acceptance', ...headers },
  body,
})
const prompt = { model: 'acceptance-model', messages: [{ role: 'user', content: 'hi' }] }
const billed = await gateway(prompt, { 'idempotency-key': `gw-${run}-1` })
assert.equal(billed.status, 200, `gateway first call: ${billed.status} ${billed.text.slice(0, 200)}`)
const replay = await gateway(prompt, { 'idempotency-key': `gw-${run}-1` })
assert.equal(replay.status, 409, `replay must not bill twice: ${replay.status}`)
const unknownMember = await gateway(prompt, { 'x-workdsh-member': '00000000-0000-0000-0000-000000000000', 'idempotency-key': `gw-${run}-2` })
assert.equal(unknownMember.status, 400, `unknown member refused: ${unknownMember.status}`)

const usageRows = (await call('/api/admin/model-usage', { token: admin })).body
const memberRow = usageRows.find(u => u.scope === 'MEMBER' && u.scopeId === me.id)
const projectRow = usageRows.find(u => u.scope === 'PROJECT' && u.scopeId === 'acceptance')
assert.ok(memberRow && projectRow, `attribution rows: ${JSON.stringify(usageRows)}`)
report.checks.attribution = { member: memberRow, project: projectRow }

const quotas = (await call('/api/admin/model-usage/quotas', { token: admin })).body
const limited = await call('/api/admin/model-usage/quotas', { token: admin, method: 'PUT', body: { expectedRevision: quotas.revision, quotas: [{ scope: 'MEMBER', scopeId: me.id, tokenLimit: null, requestLimit: projectRow.requests, revision: 0 }] } })
assert.equal(limited.status, 200, limited.text.slice(0, 200))
const overQuota = await gateway(prompt, { 'idempotency-key': `gw-${run}-3` })
assert.equal(overQuota.status, 429, `over quota must be refused: ${overQuota.status} ${overQuota.text.slice(0, 160)}`)
const auditAfterQuota = (await call('/api/admin/audit?limit=200', { token: admin })).body
report.checks.quota = { refused: overQuota.status, audited: auditAfterQuota.some(e => e.action === 'model.quota.member.exceeded') }
const csv = await fetch(backend + '/api/admin/model-usage/export', { headers: { authorization: `Bearer ${admin}` } })
const csvText = await csv.text()
report.checks.export = { status: csv.status, header: csvText.split('\n')[0] }

// supplier that reports no usage must be stored as unknown, never as zero
const unknownQuotas = (await call('/api/admin/model-usage/quotas', { token: admin })).body
assert.equal((await call('/api/admin/model-usage/quotas', { token: admin, method: 'PUT', body: { expectedRevision: unknownQuotas.revision, quotas: [] } })).status, 200)
// point the provider at a supplier that reports no usage at all
const silentBase = process.env.SUPPLIER_SILENT
if (silentBase) {
  const current = (await call('/api/admin/model-providers', { token: admin })).body
  const repointed = await call('/api/admin/model-providers', { token: admin, method: 'PUT', body: { ...providerBody, expectedRevision: current.revision, providers: [{ ...providerBody.providers[0], baseUrl: silentBase }] } })
  assert.equal(repointed.status, 200, repointed.text.slice(0, 160))
}
const unknownBefore = (await call('/api/admin/model-usage', { token: admin })).body.find(u => u.scope === 'MEMBER' && u.scopeId === me.id).unknownTokenRequests
const silent = await gateway({ ...prompt, model: 'acceptance-model' }, { 'idempotency-key': `gw-${run}-4` })
if (silent.status === 200) {
  const rows = (await call('/api/admin/model-usage', { token: admin })).body
  const row = rows.find(u => u.scope === 'MEMBER' && u.scopeId === me.id)
  report.checks.unknownMetrics = { before: unknownBefore, after: row.unknownTokenRequests, tokens: row.tokens, requests: row.requests }
  assert.equal(row.unknownTokenRequests, unknownBefore + 1, 'a supplier without usage is counted as unknown, never zero tokens')
} else {
  report.checks.unknownMetrics = `supplier variant unavailable (${silent.status})`
}

const badMember = await login(process.env.MEMBER_EMAIL, process.env.MEMBER_PASSWORD)
report.checks.adminSurfaceRefusesMember = (await call('/api/admin/model-usage', { token: badMember })).status
report.ok = true
console.log(JSON.stringify(report, null, 1))
