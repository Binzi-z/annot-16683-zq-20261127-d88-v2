# 数据安全标签合并与最小降密证明 — 设计说明

本目录实现一个**离线核验内核**（Go 标准库，无第三方依赖），用于：

1. 把多份带安全标签的合成片段按**抽象密级偏序**与**类别蕴含关系**正确合并；
2. 对混合段落**逐段**核对按内容范围审批的降密授权；
3. 输出一份可由**独立验证器**仅凭关系表与少量见证重放判定的报告。

事故背景：某个流水线用「最新标签覆盖旧标签」，并把两个不同保密类别一起发给了只能看一个类别的接收方。内核必须能证明这种覆盖会**丢失信息**，并把违规定位到具体成分、具体类别。

---

## 1. 模型

### 1.1 密级偏序（`LevelHierarchy`）

- 输入是一张有向图：边 `a -> b` 表示 **a ≤ b**（a 不比 b 更机密）。
- 内核取**自反传递闭包**，即偏序关系；同一对密级的合并结果取其**最小合法上界**（join / least upper bound）。
- 偏序**不必是格**。当两个密级有 **多于一个不可比的最小上界** 时，不存在唯一最小上界，内核**暴露歧义**（`ambiguous`），绝不擅自挑一个候选。
- 若两个密级**没有共同上界**，结果是 `incompatible`。
- 若偏序含环（`a ≤ b ≤ a`），这是致命配置错误，结果是 `cycle`，并给出见证环路径。

### 1.2 类别蕴含（`CategoryHierarchy`）

- 类别由 **(domain, name)** 二元组唯一确定。同名不同域是**不同概念**：`hr:manager` 与 `fin:manager` 互不蕴含。
- 每个域内部有一张蕴含关系图，取其传递闭包。类别**只在同域内**互相蕴含。
- 每个域必须无环；出现循环蕴含同样是致命的 `cycle`，与密级环分别解释。

### 1.3 标签（`Label`）

`Label = (level, categories)`。标签序是**积序**：

```
A ≤ B  ⇔  A.level ≤ B.level  且  对 A 的每个类别 c，B 的类别集合蕴含 c
```

合并两个标签时：

- 密级取最小上界（见 1.1）；
- 类别取两者的并集，再取蕴含闭包。

### 1.4 上界排除（`Exclusion`）

对一对密级，内核枚举**全部共同上界**，保留其中的**极小结**（minimal upper bounds）。被极小上界严格支配的更大上界被**排除**，报告给出：

- `excluded`：被排除的上界；
- `by`：支配它的极小上界；
- `path`：从 `by` 到 `excluded` 的一条**声明边路径**（见证）。

独立验证器据此确认「为什么某个上界不是最小」。

---

## 2. 跨批次合并（`Engine`）

- 导入批次按声明顺序应用；同一片段可被多个批次反复导入。
- 每个片段保留**所有版本**。正确合并是对**全部版本**做 join（幂等、交换、结合），因此合并结果与批次顺序无关。
- 同时计算一个**朴素「最新覆盖」**结果（只保留每片段最后一个版本），与正确结果对比：
  - `overwriteDetected`：当最新覆盖丢失了密级或类别；
  - 组件级同样计算 `latestOnly`，并与正确 base 标签对比。

这直接对应事故：最新版本把 `fin:ledger` 类别删掉，最新覆盖因此「看起来」可以投递，但正确合并仍带着该类别。

---

## 3. 逐段降密核对（`delivery`）

每个段落由若干 `Segment` 组成，绑定到组件、可选的审批、可选的摘要。逐段：

1. **组件基标签**：由该组件所有片段的全部版本 join 得到；组件无法解析则整段失败。
2. **审批绑定**：审批项必须**同时**满足：
   - `component` 一致；
   - `digest` 命中（段摘要或组件任一版本摘要）；
   - `receiverDomain` 一致；
   - `from` 与组件基标签**按闭包等价**；
   - 未过期（相对 `asOf`）；
   - `to ≤ from`（必须是真正的降密）。
   任一不符即 **unauthorized**，并给出具体原因（`expired` / `from-mismatch` / `domain-mismatch` / `digest-mismatch` / `not-a-downgrade` …）。
3. **审批只影响自己绑定的成分**：审批作用于**该段**的有效标签，不会外溢到兄弟段、别的组件或别的接收域（有专门测试覆盖）。
4. **接收域核对**：有效标签必须 ≤ 接收方 clearance（密级 ≤，且每个类别被接收方类别蕴含）。不满足即 **unauthorized**，给出缺失类别与见证路径。
5. 段落级状态按**致命性优先级**归并：`inconsistent` > `unknown`（无一致证据）> `cycle` > `incompatible` > `ambiguous` > `unauthorized` > `ok`。

### 三种必须分别解释的失败

| 解释 | 触发 |
|------|------|
| `cycle` | 密级或类别蕴含成环（附见证环路径） |
| `unauthorized` | 审批过期/越权/绑定不符，或标签不满足接收方 clearance |
| `inconsistent`（segment 为 `unknown`） | 引用了未声明的类别/域/组件，即**没有一致证据**能证明该标签的含义 |

这三者是**不同的判定**，互不冒充。

---

## 4. 可重放报告（`Report` + `Replay`）

报告包含：

- **关系表**：密级与每个类别域的闭包矩阵（`0/1` 行）+ 声明边 + 环见证；
- **合并声明**（`SetMergeClaim`）：输入密级/类别、最小上界集合、全部上界、被排除上界及其见证、每个极小结「上方」的见证路径；
- **组件/片段**：正确合并结果、最新覆盖结果、覆盖检测；
- **审批**：静态有效性判定；
- **投递**：逐段基标签、有效标签、降密状态、投递状态、缺失类别、见证路径；
- **签名**：对除签名与重放结果外全部字段的 SHA-256。

独立验证器 `Replay(report)` **只使用报告本身**（关系表 + 见证 + 签名），不接触原始模型或输入，重新推导：

- 每个关系表仍是自反、反对称（环外）、传递的偏序，且声明边都在闭包内；
- 每个合并声明的状态（`ok`/`ambiguous`/`incompatible`/`cycle`/`unknown`）可由关系表复算；
- 每个极小结确实是所有输入的上界，每个被排除上界确实被某个极小结经**声明边**支配；
- 每段的投递判定可由有效标签与 clearance 复算；
- 签名一致。

任何一处对不上都会报出问题。`TestReplayRejectsTamperedReport` 证明篡改会被抓出。

---

## 5. 增量更新（`IncrementalUpdater`）

- 边 `From -> To` 只可能改变**能到达 From 的那些行**。增量更新只重算这些祖先行，复用其余行。
- 报告给出：
  - `affectedPairs`：MUB 集合真正发生变化的密级对；
  - `rebuiltNodes`：闭包行发生变化的节点；
  - `fullRows`（全量重建代价 n²）对比 `incrementalRows`（祖先行数 × n）；
  - `correct`：与全量重建逐行一致。
- 最坏情况（从链顶加边，所有节点都是祖先）会被如实报告为「增量代价 = 全量代价」。

---

## 6. 测试覆盖

| 测试 | 要求 |
|------|------|
| `TestExhaustiveSmallPosets` | 对 n≤4 的**所有**偏序逐一穷举，MUB 与暴力解一致 |
| `TestExhaustiveMergeLabels` | 小偏序上的合并状态精确（含歧义、排除上界、闭包） |
| `TestIncidentOverwriteMasksViolation` | 跨批次覆盖导致**掩盖违规**的主线回归 |
| `TestCrossBatchRepeatedComposition` | 跨导入批次反复组合，结果与批次顺序无关 |
| `TestCrossDomainSameWord` | 相同词不同分类域互不冒充 |
| `TestExpiredApprovalDenied` | 过期授权被拒 |
| `TestApprovalOnlyAffectsItsBinding` | 审批只影响绑定成分/摘要/接收域 |
| `TestCycleEntailmentExplained` / `TestCategoryCycleExplained` | 密级环、类别环分别解释 |
| `TestUnauthorizedVsInconsistent` | 未授权与无一致证据分别解释 |
| `TestIncrementalSingleAncestorUpdate` / `TestIncrementalOnlyOneAncestorChanged` | 只改一个祖先的增量更新，与全量重建一致 |
| `TestScaleMultiSublatticeSparseEdges` | 多子格 + 稀疏补边，报告受影响标签对与重建开销 |
| `TestScaleWorstCaseRebuildCost` | 最坏重建开销 |
| `TestReplay*` | 独立验证器接受诚实报告、拒绝篡改、支持 JSON 往返 |

规模测试用**多个布尔子格（每个都是真格）+ 稀疏补边**构造：补边把格中的唯一 join 拆成两个不可比极小结，从而造出真实的**非格歧义**；未补边的子格之间保持 `incompatible`。报告实际受影响标签对与最坏重建开销。

---

## 7. 运行

```sh
go test ./...
go run ./cmd/verifykernel -in examples/incident.json -out report.json
go run ./cmd/verifykernel -in examples/ambiguous.json -out amb.json
```

退出码：`0` 全部投递通过；`2` 存在策略失败（这是发现，不是工具错误）；`1` 输入非法或重放拒绝报告。
