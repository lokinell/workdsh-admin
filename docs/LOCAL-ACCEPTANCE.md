# 企业 Desktop 与后台验收

企业 Agent、工具和文件操作只在 Desktop 本机执行。后台负责账号、组织、权限、协作数据、桌面正文审计与模型转发。

验收检查：成员登录/退出和停用、跨组织权限拒绝、协作发送接收与附件归属、桌面正文审计、内部模型 API、管理前端构建、封闭安装包校验。Desktop 的插件安装与真实登录需要候选安装包验收。公网 TLS、生产数据库与备份恢复须在目标部署环境验证。

构建与交付命令见 [README](../README.md) 和 [后台交付](../deploy/ADMIN-SERVER-CANDIDATE.md)。

## DSH 0.2.2-rc.5 真实安装包验收（#7）

产物：`WorkDSH.app` 3.0.0-alpha.4（`apps/desktop/dist/mac-smoke/arm64/mac-arm64`），内置 `dsh --version` = `0.2.2-rc.5`。三段验收都在客户端仓库 `apps/desktop/scripts/`，用 CDP 驱动已安装的应用，报告写在临时目录，`ok=false` 时非零退出。

| 段 | 脚本 | 环境变量 | 报告 |
| --- | --- | --- | --- |
| 安装/登录/协作/退出/重启 | `accept-enterprise-installation.mjs` | `WORKDSH_TEST_APP`、`WORKDSH_TEST_BACKEND`、`WORKDSH_TEST_ACCOUNTS`、`WORKDSH_TEST_ENTERPRISE_ARCHIVE`、`WORKDSH_TEST_USER_DATA`（空目录） | [`docs/evidence/e2e-dsh-0.2.2-rc.5/installation.json`](evidence/e2e-dsh-0.2.2-rc.5/installation.json)，22 项 |
| 停用后会话与协作立即失效 | `revoke-leg.mjs` | 同上（`WORKDSH_TEST_USER_DATA` 用上一段的目录）、`WORKDSH_TEST_ADMIN_EMAIL`、`WORKDSH_TEST_ADMIN_PASSWORD` | [`revocation.json`](evidence/e2e-dsh-0.2.2-rc.5/revocation.json) |
| 公司模型转发、正文同步入库、设备撤权 | `accept-enterprise-governance.mjs` | 同上、`WORKDSH_TEST_GATEWAY_URL`、`WORKDSH_TEST_GATEWAY_KEY` | [`governance.json`](evidence/e2e-dsh-0.2.2-rc.5/governance.json)，全部为 true |

运行顺序是安装 → 撤权 → 治理：撤权段会停用成员，治理段每次自行登记新设备。网关供应商须按 SSE 返回 `stream:true`，返回整段 JSON 时客户端会重试。

关键观测：治理段后台 `/api/admin/model-usage` 记到该成员的请求与 token；`/api/admin/sessions` 出现 `desktop-body:*` 会话且详情文本与桌面输入逐字一致（读一次留一条 `session.content.viewed`）；设备撤销后新正文快照被拒且不入库，成员会话与协作仍可用（设备级撤权不收窄成员级能力，成员级由撤权段覆盖）。

已知未覆盖：Windows/NSIS 安装包、公网 TLS、生产数据库与备份恢复，须在对应环境验证。
