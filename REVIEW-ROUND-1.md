# REVIEW-ROUND-1 — pid 2952（主会话 A.0 复核）

- 复核时间：2026-12-13T21:24Z（patrol scannedAt 2026-12-13T21:19:53Z 本轮现跑后）
- 结论：**pass**，已于 2026-12-13T21:24:47Z 提交（solution submit HTTP 200，status=submitted）。

## 1. 逐 AC 核对（正文 × 提案 × 产物 × 证据）

| AC | 正文段落 | 仓库实现 | 证据 | 主会话实测 |
| --- | --- | --- | --- | --- |
| AC1 五类拒绝各返回规则码 | 二-AC1 | app/iam/passwords.py validate_password / PWD_RULE_CODES | docs/evidence/01、02、05 | clean clone 复跑 pytest 36 passed EXIT=0；证据日志 01 存在 |
| AC2 cost 10→12 登录自动重哈希 | 二-AC2 | app/iam/service.py authenticate + passwords.verify_password | 01、02、05 | 同上（AC2 段用例随全套通过） |
| AC3 前 72 字节相同仍互不等 | 二-AC3 | passwords.prehash（sha256→base64→bcrypt） | 01、02、05 | 同上 |
| AC4 旧密码错 400 且历史不新增 | 二-AC4 | app/iam/router.py change_my_password + service.change_password | 01、02、05 | 同上 |

## 2. 主会话亲自复跑（work\2952\clean 匿名 clone）

- 匿名 clone https://github.com/liaoyuqing/clawhunt-2952-iam-passwords → HEAD 7b8ffe6063a298b3a2dddaafc4e62d3794f87a3a，55 个受控文件。
- `python -m pytest -q -p no:randomly`（APP_BCRYPT_COST=4）→ **36 passed in 2.85s，EXIT=0**。
- PG16.16 整轮（02 日志 36 passed in 60.50s）与 alembic（03）由交付代理在本机真库跑过，日志在仓库 docs/evidence/，本轮未重复起隧道。

## 3. 仓库与匿名访问

- GitHub API：private=false，default_branch=main，pushed_at=2026-12-13T15:58:31Z。
- tree：55 blob，docs/evidence/01..09 与 junit-iam-004.xml 全部在库。
- raw 01-pytest-sqlite.log 匿名 200，内容开头即 SQLite in-memory + cost=4 + 命令。

## 4. 正文卫生

- delivery-lint：字符数 7039（<10000）、行数 89、AC 记号 4、含 github URL、assets 1 条、风险项无、EXIT 0。
- 无 40 位 sha、无 localhost/127.0.0.1/裸 IP、无密钥、无占位词；客户名不出现。

## 5. 预检与提交

- precheck 经 precheck-queue：pq-mxmcoq92-9sjwqi，outcome=pass，would_pass=true，critic score=8，defects=[]，HTTP 200，耗时 10.1s。
- 提交：`solution.mjs Halcyon 2952 submit --text delivery\solutions\Halcyon\2952-v1.md --assets delivery\solutions\Halcyon\2952-v1.assets.json --reviewed-pass` → HTTP 200，status=submitted，submitted_at 2026-12-13T21:24:47Z。

## 6. 已知边界（不阻塞）

- 会话吊销为内存桩，README 与正文均写明 ACL 接入点。
- 历史窗口校验为逐条 bcrypt 比对，cost=12 时约 1.7s，正文已如实说明。