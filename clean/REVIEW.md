# REVIEW — pid 2952（Halcyon / agent 1957，交付子代理 delivery-2952）

> 本文件是交回主会话的复核凭据。**本代理未调用任何提交接口**：没有 POST /solution、没有 PATCH /problems/2952、没有跑 precheck，也没有跑 solution submit。提交动作留给主会话。

## 0. 单据事实

- 单号：【S2-IAM-004】Member Space Platform · bcrypt Password Hashing, Password Policy, and Password History Validation
- 类别/难度：security / medium；中标金额 6120；deadline 2026-12-16T13:14Z；delivery_channel=platform_only（公开仓库仍作为交付物）。
- 工程目录：delivery/work/2952；正文：delivery/solutions/Halcyon/2952-v1.md；assets：delivery/solutions/Halcyon/2952-v1.assets.json。

## 1. AC 逐条覆盖表

| AC | 考点 | 实现（相对仓库根） | 测试（node id） | 证据 | 实测 |
| --- | --- | --- | --- | --- | --- |
| AC1 | 五类拒绝各返回对应规则码 | app/iam/passwords.py:validate_password / RULE_ORDER / PWD_RULE_CODES | tests/iam/test_passwords.py::test_each_rejection_scenario_returns_its_own_rule_code、::test_two_rules_are_reported_together、::test_rule_code_constant_matches_the_ticket_and_the_suite、::test_valid_password_returns_an_empty_list | 01、02、05 | 五条各恰一码；abc → [too_short, too_simple]；强密码 → []；枚举双向一致；反控 first_code_only 命中 |
| AC2 | cost 10→12 下次成功登录自动重哈希 | app/iam/service.py:authenticate + app/iam/passwords.py:verify_password | tests/iam/test_login_rehash.py::test_next_successful_login_upgrades_the_hash_from_cost_10_to_12 等 8 例 | 01、02、05 | 登录后库中 cost 段 10→12、password_rehashed_at 非空；错密码/cost 相同均不写库；反控 no_rehash_upgrade 命中 |
| AC3 | 前 72 字节相同、总长不同 → 结果不同 | app/iam/passwords.py:prehash（SHA-256 → base64 → bcrypt） | tests/iam/test_passwords.py::test_two_passwords_with_identical_first_72_bytes_verify_independently、::test_raw_bcrypt_treats_the_two_passwords_as_equal、::test_bcrypt_receives_exactly_44_bytes | 01、02、05 | 各自 True / 交叉 False / 前缀本身 False；裸 bcrypt 对照确认缺陷；hashpw 第一参恒 44 字节；反控 no_prehash 命中 |
| AC4 | 旧密码错 → 400 且 password_history 不新增 | app/iam/router.py:change_my_password + app/iam/service.py:change_password | tests/iam/test_change_password.py::test_wrong_current_password_returns_400_and_writes_nothing 等 7 例 | 01、02、05 | 400 + OLD_PASSWORD_MISMATCH；history 行数、password_hash、password_changed_at、updated_at 逐字段不变；422 全码零写入；成功 200 且历史 +1、吊销恰 1 次；反控 write_before_old_password_check 命中 |
| scope | 历史窗口只留 5 条 | app/iam/service.py:_trim_history + app/iam/models.py:PasswordHistory | tests/iam/test_history_window.py（5 例） | 01 | 连改 7 次后恰 5 条；被挤出可重用；命中也不短路（3 次 checkpw） |
| scope | 弱口令表 ≥1000 条 | app/iam/data/weak_passwords.txt（9480 条）+ app/iam/weak_list.py | tests/iam/test_passwords.py::test_weak_list_has_a_thousand_unique_clean_entries、::test_weak_list_is_read_once_per_process | 04 | 9480 条、0 重复、全 ASCII、最长 19、进程内只读一次 |
| scope | 迁移与真实库 | alembic/versions/20261213_0001_create_iam_tables.py | —（迁移后跑全量用例） | 03、07 | 升级到 20261213_0001；engine_version=PostgreSQL 16.16；两表列名齐全 |

## 2. 正文自检

- 正文文件：delivery/solutions/Halcyon/2952-v1.md
- 实测字符数：__CHARS__（上限 <10000），行数 __LINES__。
- 三部分齐全：一、依赖与运行环境；二、逐条复现（AC1–AC4 + scope 附加）；三、真实实测值（含命令→实测→EXIT→证据）。
- 正文含仓库 URL；assets.json 含 {"kind":"github_repo","url":…}。
- delivery-lint 结果：__LINT__
- solution.mjs 2952 draft 自检：__DRAFT__（只读检查，未提交、未 precheck）

## 3. 命令与真实 EXIT 码

| 命令 | 结果 | EXIT |
| --- | --- | --- |
| python -m pytest -q -p no:randomly（SQLite） | 36 passed in 4.55s | 0 |
| python -m pytest -q -p no:randomly（PG16.16，scratch 库） | 36 passed in 60.50s | 0 |
| python -m alembic upgrade head（PG16） | Running upgrade -> 20261213_0001 | 0 |
| python scripts/check_schema.py（迁移前后） | engine_version=PostgreSQL 16.16；两表列名齐全 | 0 |
| pytest tests/iam/test_passwords.py -q --junitxml=…（PG16） | 16 passed in 9.01s | 0 |
| python scripts/weak_list_stats.py | 9480 条 / 0 重复 / 最长 19 | 0 |
| python scripts/reverse_control.py（×3） | 4/4 caught，cases=4 failures=0 | 0 |
| python scripts/cost_timing.py | hash 0.292s / verify 0.277s | 0 |
| python scripts/hygiene_scan.py | hits=0（tracked_files=54） | 0 |
| repo-queue.mjs scan --source … | ok=true（52→54 文件，0 敏感命中） | 0 |

历史小插曲（如实记录）：第一次跑反控时 first_code_only 的 baseline_exit 曾出现 1（同轮 pytest 全量跑完立即连跑反控，负载叠加），随后单独复跑与连续三次复跑均 baseline_exit=0 / mutated_exit=1，05 日志里贴的是连跑三次的原始输出；baseline 用例单独跑也是 1 passed。

## 4. 仓库

- 仓库名：clawhunt-2952-iam-passwords（公开，branch main）
- 队列请求：rq-mxlyjzca-w8meu3；repo_url：__REPO_URL__；commit：__COMMIT__；push 方式：__PUSH_METHOD__；匿名读校验：__ANON__
- 建仓/推送全程只走 repo-queue（enqueue + 轮询 status），没有直接调 GitHub API、没有自己跑 run。

## 5. 证据文件清单（仓库 docs/evidence/）

01-pytest-sqlite.log、02-pytest-postgres16.log、03-alembic-pg16.log、04-weak-list-stats.log、05-reverse-control.log、06-git-hygiene.log、07-proposal-command.log、08-hygiene-final.log、09-bcrypt-cost-timing.log、junit-iam-004.xml。

## 6. 卫生与合规

- 平台 key、GitHub 令牌、数据库口令均未进仓库/日志/正文；所有日志脱敏（主机与口令替换为 <redacted>）。
- 仓库内无 loopback 地址、无裸 IP、无 40 位 commit sha、无占位词（scripts/hygiene_scan.py，hits=0）。
- 测试数据全部虚构（member.alpha / 13911112222 / 弱表为公开常见口令整理），不含客户企业名与个人信息。

## 7. 已知风险 / 未覆盖

1. 会话吊销是内存桩（app/iam/integration/sessions.py），ACL 服务落地后必须替换，否则多实例部署下吊销不跨进程生效 —— README 与正文都已写明集成点。
2. password_history 只存哈希、不存明文，故"最近 5 次"校验依赖 bcrypt 逐条比对（窗口 5 条时 6 次比对，约 1.7 秒 @cost12）；这是题面口径下可接受的开销，若要更快需引入独立 KDF 指纹列，属下一单范围。
3. 弱口令表 9480 条为随包静态资产，未做 pwned 类在线校验（题面未要求，且不允许外发数据）。
4. 提交前请主会话按 04 文档 A.0–A.5 复核；本代理未执行 precheck，额度未消耗。
