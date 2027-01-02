# signet

## 定位

家族身份提供方（IdP）：原生说「账号 → 权利 → 设备 Key」的语言，对外挂 OIDC 门面（授权码 + PKCE 优先）。jose#1 决策的第三件——不自建协议，OIDC 语义严格照抄规范；家族新产品一律走 oidc-client 对接，禁止直连内部 API。替换 Casdoor 的迁移序列按 jose#1 执行（用户数≈0 窗口直迁、Casdoor 保留约 1 个月作回滚）。

## MVP 范围（第一生产切片）

1. **账号**：邮箱 + 密码 + 验证码注册（Resend 中继）、密码重置、账号锁定/防爆破、审计事件表。
2. **凭证**：PBKDF2-HMAC-SHA256（纯 Racket，jose 原语，OWASP 迭代量）密码哈希；常量时间比较。
3. **OIDC 门面**：discovery 文档、授权端点（登录页 + PKCE S256 强制）、token 端点（EdDSA 签发 ID token，jose ed25519）、JWKS 端点（kid 轮换窗口）、logout。
4. **存储**：SQLite（家族先例：casdoor/commerce 同款），schema 带版本表。
5. **运维**：单 systemd 服务、结构化日志、密钥从本地受控文件读（不进仓）。落地形态见 `deploy/`（unit、env 模板、`operations.md` 运维手册：备份恢复、密钥轮换窗口、审计查询、Casdoor 回滚演练）。管理动作的脚本化路径在 `examples/signetctl.rkt`，每个改动写 `admin-*` 审计；`/admin` 后台（密码 + 邮件码双因素、服务端会话、csrf）做账号禁用/启用/删除、客户端新增/轮换密钥/删除与只读审计列表，新密钥只在返回它的那一页显示一次、库里只留 sha256，删除客户端连带清掉它的授权码与访问令牌并撤销 refresh 族，`is_admin` 只由 CLI `set-admin` 授予。
6. **自助**：`/signup`（邮件码自助注册：地址先占位为无密码行，兑换码才落密码）、`/reset`（邮件码改密）与 `/account`（签名邮件链接看最近登录、所有设备退出登录）。都不需要登录，都拒绝已禁用账号；注册码不能改写已有密码。
7. **登出**：`/logout` 作为 OIDC `end_session_endpoint`（discovery 公布）——要求本签发方签出、且受众是已注册客户端的 `id_token_hint`，撤销该账号 bearer 令牌后才跳转；`post_logout_redirect_uri` 必须属于同一客户端，否则不跳转。
8. **长期会话**：`offline_access` 才发 `refresh_token`（30 天窗口、每次使用必轮换、只存哈希、按登录分组为 family）；已用过的值再出现按重放处理，整族撤销并写 `refresh-reuse` 审计；刷新只能收窄 scope，不能放大，且绑定原客户端；刷新响应不带 ID token；登出/改密/禁用账号连带撤销 refresh 族。
9. **令牌治理**：`/introspect`（RFC 7662）只有 confidential client 能问、只答自己签发的令牌，未知/过期/他人令牌一律 `{"active":false}` 且不带任何附加字段，`exp` 是真实到期时刻；`/revoke`（RFC 7009）幂等、恒 200，撤销 refresh 连带整族。两者都用 Basic 客户端认证，discovery 公布 `introspection_endpoint` / `revocation_endpoint` 与对应 `*_auth_methods_supported`；令牌类响应带 `Cache-Control: no-store`。
10. **机器调用者**：`client_credentials`（RFC 6749 §4.4）只对 confidential client 开放，scope 受客户端注册的 allowlist 约束（`signetctl add-client --scope=`），越界返回 `invalid_scope` 且不签发；不发 refresh token、不发 ID token；`introspect` 的 `sub` 为该 client_id（RFC 9068 §2.2），`userinfo` 对这类令牌不返回任何用户声明。schema v6：`access_token.account_id` 可空，`client.scope` 存 allowlist，旧库开库时重建表并保留原行。
11. **无浏览器设备**：`/device_authorization`（RFC 8628 §3.1）只认 client_id，scope 受 allowlist 约束；发长 `device_code` 与 8 位短 `user_code`（无元音、无易混字符、`XXXX-XXXX`，比对前去大小写与连字符），10 分钟有效、轮询间隔 5 秒。`/device` 是人脸侧：输码页与批准页，批准就是一次登录（同一密码/邮件码、同一节流窗口、同一审计词表），拒绝同样落库；已决的码不再接受第二次决定。token 端点按 §3.4/§3.5 回 `authorization_pending`/`slow_down`（同时把存下的 interval 加 5 秒）/`access_denied`/`expired_token`，`device_code` 只能消费一次（UPDATE 带状态与到期条件，竞态只有一个赢家，重放 `invalid_grant`）；签出的仍是普通用户令牌：`userinfo` 认人、scope 含 `openid` 发 ID token、含 `offline_access` 才发 refresh。schema v7：`device_code` 表（哈希主键、唯一短码哈希、状态、间隔、最后轮询时刻、到期）。

## 后置（不阻塞 casdoor 替换）

- passkey/WebAuthn（二期）
- PAT/设备 Key 全生命周期（家族模型核心，MVP 后紧随）
- 短信、微信（资质门控，jose#1 三期条款）

## 硬门禁（生产前不砍）

1. OpenID 认证测试套件全绿（对 OIDC 门面）
2. 侧信道清单进 CI（常量时间、时序、日志泄露）
3. 外部密码学审计至少一轮（含 jose）
4. 一致性不是自评：RFC 7636/7519/8032 向量复用 jose/oidc-client 的门禁

## 设计不变式（进 AGENTS.md）

- 验证路径零网络零隐式状态；网络只在显式操作（发码、token 端点）
- 密码哈希默认强参数，弱参数必须显式声明并留审计
- 令牌签名默认 EdDSA（Ed25519）；RS 系列按互操作需要加
- 错误一律结构化（problem symbol），认证失败对外统一口径（不泄露「邮箱已注册」）
- 防爆破：按账号 + 按 IP 双轨计数，锁定窗口与解锁走审计
