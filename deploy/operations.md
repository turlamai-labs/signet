# 运维手册

signet 是长驻服务，不是库调用：登录、授权码兑换、JWKS 都要随时在线。本文件是跑起来之后每天真正要用的部分——上线、账号操作、备份、密钥轮换、回滚。CI 策略见仓库根 `.github/workflows/`，安全门禁见 `AGENTS.md`「硬门禁」。

## 形态

一个 systemd 进程 + 一个 SQLite 文件 + 前面的 TLS 反向代理。没有第二个组件，没有 Redis、没有消息队列：

```
浏览器/客户端 → 反向代理 (TLS, signet.jrtx.site) → 127.0.0.1:8666 signet
                                                     └── /var/lib/signet/signet.db
                                                     └── Resend SMTP (发码)
```

## 依赖与安装

系统包：Racket 9.0+、SQLite、libcrypto（`libssl3` 或 `libcrypto.so.3`）。libcrypto 不是必需的，但有它 PBKDF2 走原生加速，没有就回退纯 Racket——见「容量」。

```bash
sudo useradd --system --home /var/lib/signet --shell /usr/sbin/nologin signet
sudo mkdir -p /opt/signet && cd /opt/signet
sudo -u signet git clone https://github.com/turlamai-labs/signet.git .
sudo -u signet raco pkg install --auto --link /opt/signet
sudo install -m 0644 deploy/signet.service /etc/systemd/system/signet.service
sudo install -m 0640 -o root -g signet deploy/env.example /etc/signet/env
sudo install -m 0600 -o signet -g signet /dev/null /etc/signet/smtp-pass   # 再写入 SMTP 密码
sudo systemctl daemon-reload && sudo systemctl enable --now signet
```

公开仓直接 `raco pkg install` 即可，不需要 token。装完先确认能跑：

```bash
curl -s https://signet.jrtx.site/.well-known/openid-configuration | head -c 300
curl -s https://signet.jrtx.site/jwks
```

## 反向代理

Caddy 最小配置（自动签发证书，`issuer` 必须与公开 URL 完全一致）：

```
signet.jrtx.site {
    reverse_proxy 127.0.0.1:8666
}
```

Nginx 版本记得 `proxy_set_header Host $host;` 与 `X-Forwarded-Proto https;`。服务本身只监听回环，不要把它直接暴露到公网端口。

## 首次上线

空库启动时服务会自建第一把 Ed25519 签名密钥（写进 `signing_key` 表），随后：

```bash
set -a; . /etc/signet/env; set +a          # signetctl 要读同样的环境变量（发码用）
sudo -u signet racket /opt/signet/examples/signetctl.rkt "$SIGNET_DB" list-keys
sudo -u signet racket /opt/signet/examples/signetctl.rkt "$SIGNET_DB" add-client taskly - https://taskly.jrtx.site/cb
sudo -u signet racket /opt/signet/examples/signetctl.rkt "$SIGNET_DB" add-account me@jrtx.site '<口令>' --verified
```

客户端用 `-` 注册为公开客户端（强制 PKCE）；需要 confidential 客户端就给一个高熵 secret。`add-client` 的每个 redirect URI 必须精确匹配，登录端点的重定向信任阶梯不会放行通配。

## 日常运维

所有操作走 `examples/signetctl.rkt <db> <action>`，它复用库的 store/password/code API——哈希参数、邮箱规范化、secret 哈希只有一处实现。

| 要做的事 | 命令 |
| --- | --- |
| 看全部账号 | `list-accounts` |
| 加账号（可无密码） | `add-account <email> <password>` / `--no-password` / `--verified` |
| 改口令 | `set-password <email> <password>` |
| 换邮箱 | `set-email <old> <new>` |
| 手动标记已验证 | `verify-email <email>` |
| 临时停用 | `disable <email>` / `enable <email>` |
| 删除账号 | `delete-account <email> --yes` |
| 给用户发登录码 | `issue-code <email> login`（`--print` 只打印不发信） |
| 看/加客户端 | `list-clients` / `add-client <id> <secret-or--> <uri> ...`（也可在 `/admin` 做增删与轮换） |
| 看/转签名密钥 | `list-keys` / `rotate-keyring` / `retire-key <kid> --yes` |
| 查审计 | `audit-query [--kind=K] [--email=E] [--limit=N]`（CSV） |

`delete-account` 会连带删掉该账号的活码、授权码和访问令牌，但**保留审计行**（审计里只留数字 id，不再回指）。`--yes` 是硬要求，不是可选项。

每个改动都会写一条 `admin-*` 审计（`admin-add-account`、`admin-delete-account`、`admin-rotate-key`……）。出事后第一件事是 `audit-query --limit=50`。

## 备份与恢复

SQLite 是唯一状态，备份就是复制一个文件——但不能 `cp`（WAL 还在写）：

```bash
sqlite3 /var/lib/signet/signet.db ".backup '/var/backups/signet/$(date +%F).db'"
```

每天一次，保留 30 天，异地放一份。恢复：

```bash
sudo systemctl stop signet
sudo -u signet cp /var/backups/signet/2027-01-01.db /var/lib/signet/signet.db
sudo rm -f /var/lib/signet/signet.db-wal /var/lib/signet/signet.db-shm
sudo systemctl start signet
curl -s https://signet.jrtx.site/jwks   # 旧 kid 回来了，令牌继续有效
```

备份里含密码哈希与签名种子，等同凭据：`chmod 0600`，不要丢进公开的备份桶。**恢复演练至少做一次**——没演练过的备份只是文件。

## 签名密钥轮换

kid 轮换窗口是 RFC 7517 4.1.4 的重叠期：新密钥签名，旧密钥继续验证。

1. `rotate-keyring`：写一条新种子，`list-keys` 里它排第一（此时它还没生效——进程启动时才加载密钥环）。
2. `systemctl restart signet`：新密钥开始签名，`/jwks` 同时给出新旧两把。
3. 观察至少 24 小时（ID token ttl 只有 300 秒，但要给依赖方 JWKS 缓存留余量）。
4. `retire-key <旧 kid> --yes`。

CLI 会拒绝 retire 当前签名密钥，也会拒绝 retire 最后一把——这两条是防止把自己锁在门外。轮换节奏建议一年一次，或任何一次怀疑种子外泄时立刻做。

## 封禁与删除

- 临时封禁（保留数据、可逆）：`disable <email>`。已签出的访问令牌仍会在过期前有效（最长 1 小时），这是可接受的窗口。
- 永久删除（数据出境/GDPR 式请求）：`delete-account <email> --yes`，再补一条说明性的审计记录。
- 大规模爆破：看 `audit-query --kind=login-throttled`，源头 IP 在 detail 里；限流是账号 + IP 双轨，账号锁定由服务自动完成。

## 审计

`audit` 表是唯一的行为账本，字段 `at, kind, account_id, detail`。常用查询：

```bash
racket examples/signetctl.rkt "$SIGNET_DB" audit-query --kind=token-pkce-fail --limit=100
racket examples/signetctl.rkt "$SIGNET_DB" audit-query --email=me@jrtx.site --limit=100 > me.csv
```

kind 的既有词表：`code-sent` `code-ok` `code-fail` `login-ok` `login-fail` `login-throttled` `token-issued` `token-bad-code` `token-pkce-fail` `token-redirect-mismatch` `token-unknown-client` `token-bad-client-auth` `token-gone-account`，以及 `admin-*`。新增 kind 时先改这里，再改代码。

表本身不会自动清理，一年几万行的量级不需要归档；真要切割，`audit-query` 导 CSV 后手动删旧行。

## 容量

PBKDF2 默认 600k 迭代。有 libcrypto 时走 `PKCS5_PBKDF2_HMAC`，一次校验在毫秒级，单核能扛住几十个并发登录；没有 libcrypto 就回退纯 Racket，按 jose issue #1 的实测约 13.5 秒一次——那是「一台机器每分钟 4 次登录」，不是能上线的配置。

上线前用这条命令确认走的是哪条路：

```bash
racket -e '(require signet/password) (displayln (libcrypto-pbkdf2-available?))'
```

`#t` 就是加速路径。`signetctl add-account` 也走同一后端，纯回退环境下批量建号会很慢，这是预期。

## Casdoor 回滚演练

迁移窗口按 `jose#1` 的序列：用户数≈0 时直迁，Casdoor 保活约一个月。回滚靠 DNS/反代切换，不需要改代码：

1. 维护窗内把 `signet.jrtx.site` 的反代指向 Casdoor 实例（或把客户端配置里的 issuer 改回 Casdoor）。
2. 确认依赖方的 `redirect_uri` 在 Casdoor 仍然注册着（迁移时不要删旧注册）。
3. 演练时用一个测试客户端走完整登录，确认回滚后能登进去，再切回来。

演练的意义在于：真出事那天，回滚是一条命令，不是一次考古。

## 故障对照

| 现象 | 判据 | 处理 |
| --- | --- | --- |
| 发码 500 / 页面提示发信失败 | `journalctl -u signet` 里 `code mail failed` | 多半是 envelope sender 不是已验证域名的裸地址（501），改 `SIGNET_SMTP_FROM` |
| 登录表单反复要求重试 | `audit-query --kind=code-send-throttled` 或 `code-fail` 密集 | 单账号每小时 3 条码，等窗口翻页；真被爆破就 `disable` |
| 令牌校验失败但账号正常 | `/jwks` 缺了刚 retire 的 kid | 轮换的 overlap 窗口没留够，`rotate-keyring` 后不要再 retire 早期密钥 |
| `database is locked` | 两个进程开着同一个 DB（比如 signetctl 和服务） | 只读类操作可以并存，写操作串行；不要跑第二个服务实例 |
| 服务起不来 | `journalctl -u signet` 首行 | 先看 `SIGNET_DB` 目录权限（systemd `StateDirectory` 0700，用户必须是 `signet`） |

## 设备授权（RFC 8628）

给没有浏览器、也没有安全存密钥的地方用：电视、机顶盒、无头机器。

- 设备打 `/device_authorization`（只带 `client_id`，不需要也不该有密钥），拿到 `device_code`（长、只存 sha256）、`user_code`（8 位、无元音、`XXXX-XXXX`）和 `verification_uri`。码 10 分钟有效。
- 人在任何一台已登录的机器上打开 `/device` 输短码、用密码或邮件码确认，页面只显示「哪个客户端想以你的账号登录」和「将获得的权限」，不显示账号本身。批准就是一次登录：同一节流窗口（每个邮箱 15 分钟 5 次）、同一套审计词（`device-requested` / `device-approved` / `device-denied` / `device-approve-closed` / `device-expired` / `device-replay` / `token-issued-device`）。
- 设备按拿到 `slow_down` 之后抬高的间隔轮询，直到 `authorization_pending` 变成令牌，或收到 `access_denied` / `expired_token` / `invalid_grant`（后两者含短码已被消费）。
- 排查：`audit-query --kind=device-requested --limit=50` 看设备端；`--kind=device-approved` 看是谁批准的；`device-replay` 密集意味着有客户端在重复使用同一个 `device_code`，应当换实现而不是放宽服务端。
- `device_code` 行不会自动删除，过期的行对每次读取都不可见；量级很小，跟着 `audit` 一样按需手动裁（`sqlite3 $SIGNET_DB "delete from device_code where expires_at < strftime('%s','now') - 86400"`）。不要在服务运行时做长事务。

## 自助页面与管理后台

两处页面的边界固定，改动前先读这一节。

**用户自助**（不需要登录）：

- `/reset`：邮件码 → 设置新密码。码即是邮箱持有证明；成功后该账号所有 bearer 令牌立即失效，旧密码的会话一起结束。长度下限 10 字符（`password-acceptable?`），不设字符种类规则。
- `/account`：向邮箱发一条 15 分钟有效的 EdDSA 签名链接（复用 token 签名密钥，`typ` 为 `account-link`，`kind` 为 `account`）。页面列出最近 20 次登录（User-Agent + client_id），一个按钮「所有设备退出登录」会删掉该账号全部 `access_token` 并写 `sessions-revoked` 审计。已签发的 ID token 仍按 5 分钟自然过期，这是无状态令牌的已知代价。

**管理后台**（`/admin`）：

- 登录要密码 + 邮件码两项，且账号必须 `is_admin`、未禁用；失败一律同形，只有审计行区分（`admin-login-ok` / `admin-login-fail` / `admin-login-throttled`）。
- 会话落在 `admin_session` 表（只存令牌的 sha256），12 小时绝对过期，Cookie `signet_admin` 限 `/admin`、`HttpOnly`、`SameSite=Strict`，issuer 为 https 时加 `Secure`。每次表单 POST 带会话内 `csrf`。
- 后台能做账号的禁用 / 启用 / 删除，和客户端的**新增 / 轮换密钥 / 删除**，连带审计 `admin-disable` / `admin-enable` / `admin-delete-account` / `admin-client-add` / `admin-client-rotate` / `admin-client-delete`；管理员不能禁用或删除自己。加账号、改邮箱、发码仍然只在 CLI。
- 新增或轮换出来的 client secret 只在**返回它的那一页显示一次**，库里只留 sha256；刷新后台页面也看不到明文。丢了就再轮换一次，别把来源不明的副本存到别处。
- 删除客户端会一并删掉它的授权码与访问令牌、撤销它的 refresh 族（行保留为已撤销，后续重放仍会触发族检测）。所以下线一个产品不需要等令牌自然过期。
- 后台可以在表单里改客户端的 scope allowlist：授权码流程只能申请其中的子集，`client_credentials` 不能超出它。空 allowlist 和「无 redirect_uri 的 public 客户端」会被表单直接拒掉，因为那样的客户端永远跑不完一轮。`is_admin` 只能由 CLI 设置：`set-admin <email> on|off`（审计 `admin-grant` / `admin-revoke`）。后台没有任何路径能授予该标记；把某人的 `is_admin` 撤掉或 `disable` 之后，其会话在下一次请求即失效。
- 后台没有单独的域名或端口；它与 OIDC 端点同源。若将来要放到单独子域，反向代理层加一条 host 规则即可，服务本身不需要改。

管理员锁死时（忘记密码 / 丢邮箱）的恢复路径：SSH 到机器，`signetctl <db> set-password <email> <新密码>`，再 `issue-code <email> login --print` 拿到验证码登录后台；`set-admin <email> off` 可随时收回后台权限。
