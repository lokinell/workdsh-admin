# 审计链与数据丢失防护

## 审计链

`audit_events` 继续用于查询；`audit_chain` 是可验证的证据：每条事件把上一条的哈希、事件字段和时间一起做 SHA-256，按组织的 `sequence` 连成一条链。改写任意一条已存链接后，从它开始校验就会失败。

- `GET /api/admin/audit/integrity` → `{"events":12,"intact":true,"brokenAt":null}`，`brokenAt` 是第一条校验失败的 `sequence`。
- `GET /api/admin/audit/export` → `audit-chain.csv`（`sequence,occurred_at,actor_id,action,target_id,event_id,previous_hash,hash`），`Cache-Control: no-store`，可离线复算。
- `POST /api/admin/audit/prune` body `{"before":<毫秒时间戳>}`，仅 OWNER。删除该时间点之前的事件，并把被截断处的 `sequence`/`hash` 写入 `audit_retention_checkpoints`，随后记录一条 `audit.retention.pruned`。清理不会让校验失效，也不会无声消失。
- 不带 body（或 `before:0`）时按当前 DLP 策略的 `retentionDays` 计算截断点，因此到期清理只需定时 `POST /api/admin/audit/prune` 一次，不需要外部再算时间戳。

所有审计写入都经过 `AuditLog.record`。DLP 拒绝之类的“请求本身被回滚”的事件走 `recordRefused`（REQUIRES_NEW），否则回滚会把证据一起丢掉。

限制：链是单组织的，跨组织不串联；写入按 `max(sequence)+1` 追加，并发冲突重试 5 次后返回 503，因此并发极端时审计写入可能失败而不是静默跳过。

## 数据丢失防护

组织可以登记一批字面标记（如 `薪酬`、`patient record`），大小写不敏感：

- `GET /api/admin/dlp` → `{"terms":[...],"retentionDays":90,"revision":1}`
- `PUT /api/admin/dlp`（仅 OWNER）同样三个字段；`revision:0` 表示首次创建，之后是 CAS，过期 revision 返回 409。最多 200 条，每条 1–128 个字符、不含控制字符；`retentionDays` 1–3650。

命中任一标记的可见文字快照整包拒绝：`400 Visible text was refused by the organization data-loss policy`，不落库任何记录（连已通过的前缀也不写），并记录 `session.dlp.blocked`，target 是哈希后的组织/成员/会话/请求组合，所以审计里既没有原文也没有命中的词。

这是策略闸门，不是分类器：只拦组织自己写下来的标记，写漏的内容拦不住；也不检查附件、文件名或客户端本地内容。
