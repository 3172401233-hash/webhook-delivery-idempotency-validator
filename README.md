# webhook-delivery-idempotency-validator

Webhook 投递幂等状态机（Python 3.8.2，仅标准库）。

解决的事故：同一事件被多次投递，签名始终有效，但重试时 envelope 里的
`timestamp` 被重新生成，签名随之变化；接收端如果**按签名去重**，每次重试
都会被当成新投递，于是同一笔业务操作被执行多次。

本仓库实现一个确定性的投递状态机：签名只作为**认证闸门**，去重身份使用稳定的
`(event_id, idempotency_key)` 与业务 `payload_digest`，并配合持久化风格的
效果台账（effect ledger）和幂等副作用执行器，正确处理时钟窗口、签名轮换、
部分 ACK 与超时，输出三类结果：**重复副作用**、**非法签名**、**恢复动作**。

> 声明：本仓库不包含任何 HTTP 客户端 / socket / webhook 发送逻辑，`demo` 与
> 全部 unittest 都在进程内运行，`IdempotentSideEffectExecutor` 只是内存替身。
> 运行演示不会向任何真实地址发送 webhook。

## 核心设计

- **签名不是去重键**：签名覆盖
  `wsv1\n{key_id}\n{timestamp}\n{event_id}\n{idempotency_key}\n{payload_digest}`
  （HMAC-SHA256，十六进制，`hmac.compare_digest` 常量时间比较）。重试重新生成
  `timestamp` 后签名必然不同，但 `event_id`、`idempotency_key` 和业务
  `payload_digest` 保持不变，去重按稳定身份进行。
- **三道安全/一致性闸门**（按顺序）：
  1. `key_id` 必须在可信密钥环中（支持多密钥与轮换/退役宽限）；
  2. HMAC 签名必须匹配；
  3. `receiver_now - timestamp` 必须落在 `clock_skew_seconds` 窗口内（前后越界
     都拒绝）。
- **载荷冲突检测**：同一 `(event_id, idempotency_key)` 若出现不同
  `payload_digest`，不执行，标记 `PAYLOAD_DIVERGENCE_BLOCKED` 并要求人工对账。
  注意 `payload_digest` 应覆盖**稳定业务体**，不要包含每次重试变化的 envelope
  时间戳（或先做规范化剔除）。
- **效果台账 + 幂等执行器**：一个操作可由多个稳定 `effect_id` 组成（如
  `reserve` / `charge` / `receipt`）。效果状态为
  `PLANNED → DISPATCHED → ACKED`，超时后未 ACK 的 `DISPATCHED` 变为
  `IN_DOUBT`。重试只驱动未 ACK 的效果；执行器按 `effect_id` 保证真实副作用
  只发生一次，重复驱动会被抑制并记录 `EFFECT_REPLAY_SUPPRESSED`。
- **投递尝试生命周期**：每个 `attempt` 独立记录 `RECEIVED/VERIFIED/PROCESSED/
  ACKED/TIMED_OUT`。上一个已执行尝试未被 ACK/超时终结时，新来的更高 attempt
  会被 `WAIT_IN_FLIGHT` 延后，避免并行重复执行；超时后允许 `RESUME_EFFECTS`。
- **输出可审计**：每个事件返回 `ProcessResult`，整段流可聚合为 `MachineReport`，
  三类输出记录同时挂在单次结果和机器级列表上，可 `to_dict()` / `to_json()`。

## 目录结构

```
webhook_idempotency/
  models.py      # 事件/状态/输出记录的数据模型与 event_from_dict
  security.py    # 规范化签名串、HMAC 校验、SHA-256 摘要、KeyRing 轮换
  executor.py    # EffectSpec 与幂等内存副作用执行器（真实副作用边界的替身）
  machine.py     # DeliveryStateMachine / ProcessResult / MachineReport / FixedClock
  demo.py        # 三个脚本化场景（头条事故、安全拒绝、部分 ACK），不发网络
  __main__.py    # python -m webhook_idempotency
tests/
  test_delivery_machine.py  # 23 个状态机/安全/并发/冲突用例
  test_demo.py              # 演示脚本冒烟测试
run_tests.py     # 一键 unittest 入口
requirements.txt # 无第三方依赖（仅标准库）
```

## 运行测试与演示

要求 Python 3.8.2+（已在精确的 CPython 3.8.2 与 3.14 上验证全部用例通过）：

```bash
python3.8 run_tests.py
# 或
python3.8 -m unittest discover -s tests -p 'test_*.py' -v

# 运行内置场景演示（纯进程内，不发送真实 webhook）
python3.8 -m webhook_idempotency.demo
python3.8 -m webhook_idempotency.demo --json
```

## 快速上手

```python
from webhook_idempotency import (
    DeliveryStateMachine, KeyRing, signed_delivery, digest_payload,
    Ack, DeliveryTimeout, KeyRotationEvent,
)

ring = KeyRing({"key-v1": "secret-v1"})          # 可信密钥环
machine = DeliveryStateMachine(keyring=ring, clock_skew_seconds=300)

ts = 1_700_000_000
digest = digest_payload({"order_id": "o-1", "amount_cents": 100})

# 第 1 次投递：时间戳 ts，key-v1 签名
d1 = signed_delivery(
    ring.get("key-v1"), "evt-1", "order-o-1:charge",
    attempt=1, timestamp=ts, payload_digest=digest,
)
r1 = machine.process(d1, now=ts + 1)
print(r1.action)                  # EXECUTE

# 尝试 1 超时（发送端未收到 ACK）
machine.process(
    DeliveryTimeout("evt-1", "order-o-1:charge", attempt=1, timeout_at=ts + 30),
    now=ts + 31,
)

# 签名轮换到 key-v2（旧 key 保留宽限）
machine.process(KeyRotationEvent("key-v2", "secret-v2"), now=ts + 40)

# 第 2 次投递：时间戳重新生成、签名换成 key-v2，但身份与摘要不变
d2 = signed_delivery(
    ring.get("key-v2"), "evt-1", "order-o-1:charge",
    attempt=2, timestamp=ts + 45, payload_digest=digest, key_id="key-v2",
)
r2 = machine.process(d2, now=ts + 46)
print(r2.action)                  # RESUME_EFFECTS
print(r2.replayed_effects)        # ['order-o-1:charge']（重复被幂等抑制）

# 下游确认效果
machine.process(
    Ack("evt-1", "order-o-1:charge", acked_effects=("order-o-1:charge",)),
    now=ts + 60,
)

# 第 3 次投递：已完成 -> 直接复用缓存结果，零新副作用
d3 = signed_delivery(
    ring.get("key-v2"), "evt-1", "order-o-1:charge",
    attempt=3, timestamp=ts + 70, payload_digest=digest, key_id="key-v2",
)
r3 = machine.process(d3, now=ts + 71)
print(r3.action)                  # REUSE_RESULT
print(machine.executor.real_execution_count())  # 1（三次投递只产生一次真实副作用）

report = machine.report()
print(report.summary)
print(report.to_json())           # 含三类输出的完整审计报告
```

也可以用 `event_from_dict({...})` 从 JSON/消息队列映射构造事件，字段名与
下面的输入表一致。

## 输入事件

| 事件 | 关键字段 | 含义 |
| --- | --- | --- |
| `Delivery` | `event_id`, `idempotency_key`, `signature`, `attempt`, `timestamp`, `payload_digest`, `key_id`, `delivery_id?` | 一次 webhook 投递尝试 |
| `Ack` | `event_id`, `idempotency_key`, `acked_effects: tuple[str]`, `full`, `attempt?`, `acked_at?`, `result?` | 效果确认；空列表或 `full=True` 表示全部 ACK，非空列表为部分 ACK |
| `DeliveryTimeout` | `event_id`, `idempotency_key`, `attempt`, `timeout_at?`, `reason?` | 某尝试的 ACK/处理超时 |
| `KeyRotationEvent` | `new_key_id`, `secret`, `retire_key_id?`, `rotated_at?` | 运行时轮换可信签名密钥 |

`process(event, now=None)` 的 `now` 是接收端时钟（Unix 秒）；不传则使用机器
注入的 clock（默认 `time.time`）。测试用 `FixedClock` 或显式 `now=` 保证确定性。

## 决策表

| 场景 | `action` | 是否执行新副作用 | 关键输出 / 恢复动作 |
| --- | --- | --- | --- |
| 首次合法投递 | `EXECUTE` | 是，执行计划效果 | — |
| 操作已 `COMPLETED` 的重复投递（摘要一致） | `REUSE_RESULT` | 否 | `DUPLICATE_DELIVERY_BLOCKED` + `RETURN_CACHED_RESULT` |
| 同一 `attempt` 已处理后重投 | `REUSE_RESULT` (`SAME_ATTEMPT_ALREADY_PROCESSED`) | 否 | 复用当前台账结果 |
| 超时后的新 attempt 重试 | `RESUME_EFFECTS` | 仅驱动未 ACK 效果 | `EFFECT_REPLAY_SUPPRESSED`；`RETRY_WITH_STABLE_IDENTITY`、`RECONCILE_IN_DOUBT_EFFECTS` |
| 上一已执行尝试未终结又来新 attempt | `WAIT_IN_FLIGHT` | 否 | `CONCURRENT_ATTEMPT_BLOCKED` + `WAIT_FOR_ACK` |
| 未知 `key_id` | `REJECT_INVALID_SIGNATURE` (`UNKNOWN_KEY_ID`) | 否 | `INVALID_SIGNATURE` + `REGISTER_TRUSTED_KEY` |
| 签名不匹配 | `REJECT_INVALID_SIGNATURE` (`BAD_SIGNATURE`) | 否 | `INVALID_SIGNATURE` + `USE_CURRENT_SIGNING_KEY` |
| 时间戳超出时钟窗口 | `REJECT_TIMESTAMP` (`TIMESTAMP_OUT_OF_WINDOW`) | 否 | `INVALID_SIGNATURE` + `RESEND_WITH_FRESH_TIMESTAMP` |
| 同身份但 `payload_digest` 不同 | `REJECT_PAYLOAD_CONFLICT` | 否 | `PAYLOAD_DIVERGENCE_BLOCKED` + `RECONCILE_PAYLOAD_CONFLICT` |
| ACK / 超时事件 | `ACK_RECORDED` / `TIMEOUT_RECORDED` | — | 部分 ACK 推进 `PARTIALLY_ACKED`；迟到超时 `IGNORE_LATE_TIMEOUT` |

## 输出的三类记录

- `DuplicateSideEffectRecord`：`kind` 包括 `DUPLICATE_DELIVERY_BLOCKED`、
  `CONCURRENT_ATTEMPT_BLOCKED`、`EFFECT_REPLAY_SUPPRESSED`、
  `PAYLOAD_DIVERGENCE_BLOCKED`、`SINK_DUPLICATE_DETECTED`；`prevented=True`
  表示被状态机/幂等层拦截，未产生重复真实副作用。
- `InvalidSignatureRecord`：`kind` 包括 `UNKNOWN_KEY_ID`、`BAD_SIGNATURE`、
  `TIMESTAMP_OUT_OF_WINDOW`、`MALFORMED_SIGNATURE`，附带序号、时间、身份与
  详情。
- `RecoveryAction`：`target`（`sender` / `receiver` / `operator`）、
  `code` 与可执行的人类可读建议，例如要求发送方用稳定身份重发并刷新时间戳、
  接收方复用缓存结果、运维对账冲突载荷或存疑效果、注册/轮换密钥。

聚合入口：`machine.report()` 返回 `MachineReport`，含 `results`、
`duplicate_side_effects`、`invalid_signatures`、`recovery_actions` 和
`summary` 计数；`machine.snapshot()` 可查看每个操作的状态/尝试/效果台账。

## 测试覆盖

24 个 unittest 用例，覆盖：

- 头条事故复现：attempt 1 执行一次 → 超时 → key-v1 轮换到 key-v2 →
  重试时间戳/签名全变但被去重与幂等抑制 → ACK 完成 → 第三次投递 `REUSE_RESULT`，
  断言三次投递只有 **1 次真实副作用**、零非法签名。
- 干净路径：首次执行 → 全 ACK → 新时间戳重试直接复用缓存结果；迟到超时被忽略。
- 安全：篡改签名、未知 key、过期/未来时间戳、窗口边界、轮换后旧 key 退役被拒。
- 部分 ACK：3 个效果中先 ACK 前 2 个 → 超时使第 3 个 `IN_DOUBT` → 重试只跳过
  已 ACK 效果、对存疑效果走幂等重放（apply 2 次但真实执行 1 次）→ 全部 ACK 后
  重复投递复用；未知效果 ACK 给出恢复动作。
- 并发与冲突：重叠 attempt 被 `WAIT_IN_FLIGHT` 延后；同 attempt 重投复用；
  `payload_digest` 冲突进入 `CONFLICT` 并要求对账；未知身份的 ACK/超时处理。
- 报告 JSON 序列化、事件字典解析、`run(events)` 批量流、demo 冒烟。

## 生产落地提示

- 本包的状态保存在内存字典中，用于定义和验证状态机语义；生产部署应把
  `OperationRecord` / `AttemptRecord` / `EffectRecord` 与结果**原子持久化**
  （数据库唯一约束 `(event_id, idempotency_key)`、效果表唯一键 `effect_id`），
  并在多实例间用事务/行锁实现这里的串行化判定。
- 把 `IdempotentSideEffectExecutor` 替换为真实业务适配器，调用下游时继续携带
  稳定幂等键/效果键，形成“状态机闸门 + 下游幂等”双保险。
- 密钥通过 KMS/配置中心管理，轮换时保留旧密钥宽限窗口；时钟同步 NTP，
  `clock_skew_seconds` 按部署网络设置。
- 发送方重试策略应保持 `event_id` / `idempotency_key` / 业务载荷摘要不变，
  仅刷新 envelope `timestamp` 与签名；这正是本状态机支持的重试模型。
- 本仓库刻意不实现任何真实 webhook 发送或 HTTP 服务；接入真实传输层时请在
  状态机之外完成收发与 ACK 响应。
