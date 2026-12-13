# REQUIREMENT — 2952 【S2-IAM-004】bcrypt Password Hashing, Password Policy, and Password History Validation

- pid: 2952
- 标题: Member Space Platform · bcrypt Password Hashing, Password Policy, and Password History Validation
- 类别 / 难度: security / medium
- 中标金额: 6120（cents 口径见平台; reference_price 见 problem.json）
- assignment_deadline: 2026-12-16T13:14Z
- delivery_channel: platform_only（公开仓库仍作为交付物，URL 写入正文与 assets）
- 技术约定: Python 3.11+ / FastAPI / SQLAlchemy 2 / Alembic / PostgreSQL 16 / Redis；配置只从环境变量读；测试数据全部虚构；交付物不得出现客户名称。

## AC 快照（problem.json 原文）

1. pytest covers 5 types of rejection scenarios and returns the corresponding rule codes
2. After cost is adjusted from 10 to 12, the hash is automatically upgraded on the employee's next successful login (test assertion)
3. Two passwords with identical first 72 bytes but different total lengths yield different verification results (test assertion)
4. When changing the password, an incorrect old password returns 400, and no new record is added to password_history

## Scope 原文要点（description 摘录，逐条实现）

- 实现 `app/iam/passwords.py`。
- `hash_password()`：bcrypt，cost 由环境变量 `APP_BCRYPT_COST`（默认 12，测试环境可设 4）。
- `verify_password()`：恒定时间比较；存量哈希 cost 低于当前配置时返回 `needs_rehash=True`，登录成功后自动升级哈希。
- bcrypt 只取前 72 字节 → 先 SHA-256 再 base64 后哈希；README 说明原因。
- `validate_password(user, new_password)`：长度 10–64；大写/小写/数字/符号四类至少 3 类；不得含登录名或手机号后 6 位；不得命中随包弱口令表（≥1000 条）；不得与最近 5 次历史密码相同（新表 `password_history`: user_id, password_hash, created_at，只保留最近 5 条）；返回全部违反规则码（too_short, too_simple, contains_identity, weak_list, reused）供前端展示。
- `POST /api/iam/me/password`：必须提供旧密码；成功后更新 `password_changed_at`、清除 `must_change_password`、调用会话吊销函数使本人其他会话失效（未合并时用桩）。
- Deliverables: passwords.py、弱口令表、password_history 迁移、改密接口、pytest 测试、README。

## AC → 实现映射

| AC | 实现位置 | 测试 | 证据 |
| --- | --- | --- | --- |
| AC1 五类拒绝 + 规则码 | `app/iam/passwords.py: validate_password` / `RULE_ORDER` / `PWD_RULE_CODES` | `tests/iam/test_passwords.py::test_each_rejection_scenario_returns_its_own_rule_code`、`::test_two_rules_are_reported_together`、`::test_rule_code_constant_matches_the_ticket_and_the_suite` | `docs/evidence/01-pytest-sqlite.log`、`docs/evidence/05-reverse-control.log`（first_code_only） |
| AC2 cost 10→12 登录自动重哈希 | `app/iam/passwords.py: verify_password` + `app/iam/service.py: authenticate` | `tests/iam/test_login_rehash.py::test_next_successful_login_upgrades_the_hash_from_cost_10_to_12`（含错密码不升级、同 cost 不写库） | `docs/evidence/01-pytest-sqlite.log`、`docs/evidence/02-pytest-postgres16.log`、`docs/evidence/05-reverse-control.log`（no_rehash_upgrade） |
| AC3 前 72 字节相同仍不同结果 | `app/iam/passwords.py: prehash`（SHA-256 → base64） | `tests/iam/test_passwords.py::test_two_passwords_with_identical_first_72_bytes_verify_independently` + `::test_raw_bcrypt_treats_the_two_passwords_as_equal`（原始 bcrypt 反向对照） | `docs/evidence/01-pytest-sqlite.log`、`docs/evidence/05-reverse-control.log`（no_prehash） |
| AC4 旧密码错 400 且历史不新增 | `app/iam/router.py: change_my_password` + `app/iam/service.py: change_password` | `tests/iam/test_change_password.py::test_wrong_current_password_returns_400_and_writes_nothing`（逐字段零写入） | `docs/evidence/01-pytest-sqlite.log`、`docs/evidence/05-reverse-control.log`（write_before_old_password_check） |
| 历史窗口只留 5 条（scope 要求，自检补强） | `app/iam/service.py: _trim_history` + `app/iam/models.py: PasswordHistory` | `tests/iam/test_history_window.py`（7 次改后恰 5 条、被挤出可重用） | `docs/evidence/01-pytest-sqlite.log` |
| 弱口令表 ≥1000 条（scope 要求） | `app/iam/data/weak_passwords.txt` + `app/iam/weak_list.py` | `tests/iam/test_passwords.py::test_weak_list_has_a_thousand_unique_clean_entries` | `docs/evidence/04-weak-list-stats.log` |
| 迁移与真实库 | `alembic/versions/20261213_0001_create_iam_tables.py` | 迁移后跑全量用例 | `docs/evidence/03-alembic-pg16.log`、`docs/evidence/07-proposal-command.log` |

## 交付约定自查

- 正文 < 10000 字符（硬上限）。
- 三条命令必须真实跑并贴原始输出：pytest、alembic upgrade head、弱口令表行数。
- 不提交：本代理只交回 REVIEW.md，由主会话复核后提交。
- 凭据与口令不进仓库、日志、正文；仓库用 git grep 复核常见凭据前缀，命中数为 0（见 docs/evidence/06-git-hygiene.log）。