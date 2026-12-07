# sec16-amqp-tls 连接层条款固化（设计评审记录）

- 任务：`sec16-amqp-tls`（AMQP 0-9-1 连接准入：TLS 之上的 SASL、信道、帧、心跳与消费绑定）
- 评审主题：连接层检查与协商结果多处对不上，先固化条款，再按条款对齐实现
- 范围：`src/amqptls/channel0.py` 全部六个阶段；公开测试 `tests/test_public.py`；新增条款回归 `tests/test_clause_frozen.py`
- 验证：`python3 -m pytest tests/ -q` → **138 passed**（公开 5 + 条款回归 133）；另用仓库外 210 条逐条核验脚本 → **210 checks, 0 failed**；将源文件回退到初始故障版本时 **40 failed / 98 passed**，证明回归套件对这些偏差有检出力。

---

## 0. 阶段模型与结果契约（总口径）

六个有序阶段固定为：

```python
STAGES = ("config", "header", "sasl", "channel", "frame", "consume")
```

| 序号 | 阶段名 | 入口函数 | 成功状态 | 业务停止（`state="skipped"`） | `stages` 前缀长度 |
| --- | --- | --- | --- | --- | --- |
| 1 | `config` | `compile_connection` | `configured` | 文档非法直接抛 `ValueError`，由 `run_connection` 映射为 `rejected / malformed_broker` | 1 |
| 2 | `header` | `check_header` | `headed` | `reason="protocol"` | 2 |
| 3 | `sasl` | `authenticate` | `authed` | `mechanism` / `identity` / `domain` | 3 |
| 4 | `channel` | `open_channel` | `channelled` | `reason="ceiling"` | 4 |
| 5 | `frame` | `check_frame` / `settle_heartbeat` | `framed` / `beating` | 帧：`type` / `channel` / `size`；心跳输入越界映射 `rejected / malformed_heartbeat` | 5 |
| 6 | `consume` | `consume` | `consumed` | `reason="vhost"`；队列形态非法映射 `rejected / malformed_consume` | 6 |

统一契约：

1. **阶段号与停止位置一致**：每条结果的 `stage` 必须是 `STAGES` 中真实阶段名，且 `stages == list(STAGES[:STAGES.index(stage)+1])`；成功推进时各阶段写入对应前缀，最终 `consume` 写入完整六段。
2. **两层失败语义**：结构性/取值域错误（类型不对、整数越过硬域、正则形态不符）在叶子校验处抛 `ValueError`；`run_connection` 捕获后返回 `state="rejected"` 与 `reason="malformed_<stage>"`。策略性不满足（未启用机制、域不符、超代理上限、帧/信道/vhost 不匹配）由阶段函数直接返回 `state="skipped"` 与具名 `reason`。
3. **被拒绝的结果不得携带句柄与摘要**：所有 `skipped` / `rejected` 记录均不含 `handle`、`digest` 键；只有走到 `consumed` 才生成二者。
4. 上游阶段返回非预期状态时，下游函数原样透传，不重复判定、不伪造推进。

## 1. 连接文档（config）：六项齐备，越界即整份作废

`compile_connection(document)` 要求文档**恰好**含六个键（多键、缺键、非 mapping 一律 `ValueError`，整份作废，不产出 `configured`）：

| 字段 | 固化口径 | 边界与形态 |
| --- | --- | --- |
| `broker` 代理名 | 全小写点分名 | ASCII；`^[a-z0-9][a-z0-9.-]*[a-z0-9]$` 且逐字符全小写；长度 ≤ 128。任何大写（如 `MQ.Example`）、空格、非法标点、非字符串均作废 |
| `mechanisms` 机制表 | 一到三条，取自登记全集且互不重复 | 必须是 list 且长度 1–3；每条必须 ∈ 登记全集 `MECHANISMS = ("external","plain","scram-sha-256","scram-sha-512")`；重复项（含 `["plain","plain"]`）、未知机制、非字符串项作废 |
| `frame_max` 帧上限 | 闭区间 **[4096, 131072]** | 必须是 int 且排除 bool；`4095` / `131073` / 字符串 / 布尔作废；两端点允许 |
| `channel_max` 信道上限 | 闭区间 **[1, 8]** | int（排除 bool）；`0` / `9` 作废；两端点允许 |
| `heartbeat` 心跳 | 闭区间 **[0, 300]**（秒） | int（排除 bool）；`-1` / `301` 作废；`0` 与 `300` 允许 |
| `vhosts` 虚拟主机 | 一到三个，全小写且不重名 | list 长度 1–3；每项 ≤16 字符且符合小写形态 `^[a-z][a-z0-9._-]{1,15}$`；重复、大写（`Prod`/`PrOd`）、第四个主机均作废 |

`profile()` 是登记形态的只读出口：`stages` 六段、`header="AMQP0-9-1"`、`mechanisms` 为登记全集、`frame=[4096,131072]`、`channel=[1,8]`、`heartbeat=[0,300]`。

## 2. 头部段（header）：逐字符等于登记形态

- 登记协议头为常量 `HEADER = "AMQP0-9-1"`，与 `profile()["header"]` 同源。
- `check_header` 必须做**逐字符相等**判定（`header == HEADER`）。
- 以下一律判不符，返回 `skipped / protocol`，`stages` 止于 `["config","header"]`：
  - 仅前缀相同：`AMQP`、`AMQP0`、`AMQP0-9`、`AMQP0-9-`、`AMQP0-9-1X`；
  - 大小写不同：`amqp0-9-1`、`Amqp0-9-1`；
  - 其他不等：`AMQPXYZ`、前后空白（`"AMQP0-9-1 "`、`" AMQP0-9-1"`）、`AMQP0-9_1`。
- 非字符串或长度 > 16 属结构错误，抛 `ValueError`，由 runner 映射 `rejected / malformed_header`。

## 3. 认证段（sasl）：本代理启用、身份与口令各有形态

请求体必须恰好含八键：`mechanism, user, password, identity, channel, vhost, queue, heartbeat`。

1. **机制必须是本代理启用的机制**：判定集合是连接文档冻结的 `configured["mechanisms"]`，不是全局登记全集 `MECHANISMS`。机制虽在全局表登记、但不在本代理机制表内（如代理仅启用 `["external"]` 而请求 `plain`；仅启用 `["plain"]` 而请求 `scram-sha-256`）→ `skipped / mechanism`，阶段止于 sasl。
2. **用户** `user` 须符合小写形态 `^[a-z][a-z0-9._-]{2,31}$`（≤32）；不符抛 `ValueError`。
3. **外部机制 `external` 必须携带身份**：
   - `identity` 为 `None`（未携带）→ `skipped / identity`（公开测试锁定）。
   - 身份结构 = 信任前缀 `spiffe://` + 代理域 + `/` + 工作负载名，正则 `^spiffe://[a-z0-9][a-z0-9.-]*[a-z0-9]/[a-z0-9-]{1,32}$`；形态不符（错误前缀、大写域/工作负载、空工作负载、多余路径段、非字符串）抛 `ValueError`。
   - 身份中的代理域（`value.split("/")[2]`）必须与文档 `broker` **逐字符相等**；域不符（如 `spiffe://other.example/workload-a` 对代理 `mq.example`）→ `skipped / domain`，不得放行。同域不同工作负载允许。
4. **口令类机制**（`plain`、`scram-sha-256`、`scram-sha-512`）必须携带口令，且口令匹配 `^pw_[0-9a-f]{16}$`：固定前缀 `pw_` + **恰好 16 位小写十六进制**。大写十六进制、15/17 位、错误前缀（`px_…`、无前缀）、含 `g` 等非法字符、空值均抛 `ValueError`。`external` 不走口令校验，口令机制不校验 SPIFFE 身份域。

## 4. 信道段（channel / frame）：硬域 + 代理上限双层约束

1. **信道号**：先过全局硬域 `_int(channel, 1, 8)`——`0`、`9`、负数、字符串、bool、`None` 抛 `ValueError`（公开测试锁定 0/9）。
2. **代理上限**：再与文档 `channel_max` 比较——`channel > channel_max` → `skipped / ceiling`；**`channel == channel_max` 允许打开**（闭区间，如上限 2 开 2、上限 8 开 8）。
3. **帧类型**：`type` 过硬域 1–8 后，必须取集合 **`{1, 2, 3, 8}`** 内值；集合外的 4/5/6/7 → `skipped / type`；0/9 等硬域越界抛 `ValueError`。
4. **帧信道一致性**：帧的 `channel` 必须与已开信道（`channelled["channel"]`）逐值相等；不等 → `skipped / channel`。
5. **帧长度**：硬域 `[0, 131072]`；业务上限为协商值 `frame_max`：
   - `0 ≤ size ≤ frame_max` 放行，**恰好等于 `frame_max` 允许通过**（如上限 8192 时 `size=8192` → `framed`）；
   - 仅当 `size > frame_max` 才 `skipped / size`（`8193` 拒收）；
   - `size > 131072` 或负数/非整数/bool 属硬域错误，抛 `ValueError`。

## 5. 心跳段（heartbeat）：取双方较小值，客户端给零即零

- 协商值 `agreed = min(client_heartbeat, document.heartbeat)`，双方取值域均为闭区间 `[0, 300]`。
- 客户端 `10` / 代理 `60` → `10`；客户端 `120` / 代理 `60` → `60`；**客户端给 `0` → 协商为 `0`**（即使代理为 60 或 300）；代理给 `0` 时无论客户端何值均协商 `0`。
- 客户端心跳越界（`-1`/`301`/非整数/bool）抛 `ValueError`，runner 返回 `rejected / malformed_heartbeat`，阶段记录仍为第五阶段 `frame`（六阶段模型未单设心跳阶段，`beating` 是 frame 之后、consume 之前的中间状态，`stages` 保持前五段）。

## 6. 消费段（consume）：主机逐字符、队列小写、五要素摘要、确定性句柄

1. **虚拟主机**：请求 `vhost` 必须与文档登记的 `vhosts` 中某值**逐字符相等**（集合成员判定，大小写不通用）。`Prod`/`PROD`/`PrOd`、未登记名、带空白均 → `skipped / vhost`，`stages` 为完整六段，且结果无 `handle`/`digest`。与登记值完全相同的 `beta` 等正常放行。
2. **队列名** `queue` 须符合小写形态 `^[a-z][a-z0-9._-]{1,63}$`（总长度 2–64，首字符小写字母）；`Orders`、`1orders`、`orders!`、单字符、超长等抛 `ValueError`，runner 映射 `rejected / malformed_consume`。
3. **摘要覆盖五要素**，顺序固定为：代理名、用户、虚拟主机、队列、信道号：

   ```python
   material = "|".join([broker, user, vhost, queue, str(channel)])
   digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
   ```

   - 摘要为 **20 位小写十六进制**（`^[0-9a-f]{20}$`）；
   - 五要素中任一不同（换代理域需同时换匹配身份）摘要即不同——已用六个单变量向量验证两两不同；
   - **句柄** = 固定前缀 `"amqp_" + digest`；
   - **重复执行结果一致**：同文档/请求/帧/`now` 多次执行，`handle`、`digest` 乃至整条结果完全相等；`now` 只写入 `started_at`，不参与摘要；
   - 被拒绝（skip/reject）的结果不得携带 `handle` 与 `digest`；
   - 成功结果 `stage="consume"`、`stages=list(STAGES)`，与停止/完成位置一致。

---

## 7. 评审发现的“对不上”清单与修复对照

初始 `channel0.py`（提交 `84ed930`）中共有 10 处与上述条款相悖的实现，均已修复：

| # | 位置 | 原实现（偏差） | 固化条款 | 修复 |
| --- | --- | --- | --- | --- |
| 1 | `compile_connection` 机制表长度 | `_items(..., 1, MAX_MECHANISMS + 1)` 允许 4 条 | 机制表 1–3 条 | 上界改为 `MAX_MECHANISMS`（=3） |
| 2 | `compile_connection` 机制去重 | 重复检查被改成 `if False: _fail()`，去重失效 | 机制互不重复 | 恢复 `if item in mechanisms: _fail()`，并显式拒绝非字符串条目 |
| 3 | `check_header` 头部判定 | `value.startswith("AMQP")`，前缀相同即放行（`AMQPXYZ` 也通过） | 逐字符等于 `AMQP0-9-1` | 改为 `value != HEADER` → `protocol` skip |
| 4 | `authenticate` 机制闸门 | `mechanism not in MECHANISMS`（只查全局登记全集） | 必须是本代理启用机制 | 改为 `mechanism not in headed["mechanisms"]` |
| 5 | `authenticate` 外部身份 | 整个身份校验块被 `if False:` 旁路（缺身份、畸形、域不符均放行） | 必带身份；前缀+域+负载；域不符拒绝 | 恢复 `None → identity skip`、`IDENTITY` 正则、`split("/")[2] != broker → domain skip` |
| 6 | `open_channel` 代理上限 | `if channel > MAX_CHANNEL`（全局常量 8；且 `_int` 已限 1–8，该分支永不可达） | 不超代理 `channel_max`，等于上限可开 | 改为 `channel > authed["channel_max"] → ceiling skip` |
| 7 | `check_frame` 长度边界 | `if size >= frame_max`，恰好等于上限被误拒 | 零到上限，等于上限通过，超过才拒收 | 改为 `if size > channelled["frame_max"]` |
| 8 | `settle_heartbeat` 协商 | `agreed = max(client, heartbeat)` 取大 | 取双方较小值，客户端零即零 | 改为 `min(client, framed["heartbeat"])` |
| 9 | `consume` 虚拟主机 | `vhost.lower() not in vhosts`，大小写不敏感（`Prod` 被当 `prod` 放行） | 与登记值逐字符相等，大小写不通用 | 改为 `vhost not in beating["vhosts"]` |
| 10 | `consume` 摘要材料 | 材料为 `broker|user|queue|channel`，**漏掉虚拟主机** | 摘要覆盖代理名、用户、虚拟主机、队列、信道号 | 材料改为 `broker|user|vhost|queue|channel` |

修复均为最小外科改动，未改变公开 API 名称、状态名、原因码与响应骨架；`profile()` 与六阶段 `STAGES` 契约保持不变。

## 8. 复现实验

```bash
# 仓库根目录
python3 -m pytest tests/ -q          # 138 passed
# 独立条款核验（210 条边界/向量，脚本在仓库外 scratch 目录）
python3 -I /home/zq/feedback/_scratch-sec16-amqp-fix-reczz28iXmTpUiNs/verify_clauses.py
```

变异回归：`git stash push -- src/amqptls/channel0.py` 后运行全套测试为 `40 failed, 98 passed`（含公开 5 项全红）；`git stash pop` 恢复后 `138 passed`。
