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
| 看/加客户端 | `list-clients` / `add-client <id> <secret-or--> <uri> ...` |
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

## 为什么没有 Web 管理后台

账号个位数、一个运维者的阶段，管理后台是认证服务器上风险最高的面（管理员会话、CSRF、越权、审计留痕都要重做一遍），换来的能力接近零。Casdoor 带后台是因为它要卖给一堆组织、让非技术管理员自助。

现在走 SSH + CLI。触发重估的条件只有两个：出现非技术运维者，或者账号数上到几十、需要有人看审计。那时候也只做「账号管理 + 审计只读」，管理员强制 passkey 二次认证，单独子域，后台每个动作写审计表。

比管理后台更早需要的是用户自助（改密、看登录设备）——那不需要管理员界面，登录页 + 邮件码就能闭环。
