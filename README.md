# 供热通信边界审查台

运营组在调整换热站与调度区之间的访问规则前，可以核对必要通信、强制隔离、实际采集和放行依据。工具读取维护人员提供的文档，只在本地保留已批准基准。它不主动访问网络设备，也不应用防火墙配置。使用本机文件权限限制对数据库、原始观察和签发密钥的访问。

## 运行

环境为 Node.js 22.23.4 和 npm 10.9.9，使用内置 SQLite 与 Ed25519。SQLite 文件的目录须事先存在。

```sh
npm test
npm run build
npm run acceptance
npm run acceptance:permits
npm start -- --help
```

`npm run acceptance` 依次运行基线审查演练 `cmd/acceptance.js` 与两条独立临时检修路径的演练 `cmd/permit-acceptance.js`（后者用固定 `--now` 时钟实办发起、审批、临近截止、收尾批准和退出）。所有库命令都接受可选 `--now <UTC毫秒>` 以确定性地演练时间相关流程；生产运行不传该参数，使用系统时钟，事件时间仍须单调不减。

## 网络、规则和采集文件

`init --database <库> --network <说明> --baseline <策略>` 登记资产范围与已批准的基准。网络文件含 `version`（1）、`site`、`zones`、`collectors`、`contracts`。分区含 `id` 及互不重叠的规范 IPv4 网段数组 `networks`。采集器含 `id`、代表的源 `zone`、Ed25519 SPKI DER 的标准 base64 `publicKey`。基线每个有采集的源分区只有一台已登记采集器。

业务约束含 `id`、`kind`（`required` 或 `forbidden`）、`path`、`minimum`。路径含打开连接的 `source`、`target` 分区、`protocol`（`tcp` 或 `udp`）和目的端口闭区间 `ports`。强制禁止的 `minimum` 为 0。必要通信可以指定最低实际通过次数。正数最低值要求在对应的一个源采集器上有可信观察。路径方向由文档指定，反向不会自动取得正向的权限。

策略含 `version`（1）、`site`、`id` 和有序的 `rules`。每条的 `id` 在策略内唯一，`action` 为 `allow` 或 `deny`，`path` 与上面同形。对每个方向和协议使用第一条匹配规则。未匹配、相同分区或无法归属的查询都不获得跨区允许。规则分析按真实端口区间边缘分割，同一细分区间沿用同一获胜规则。禁止区间只要有一个端口被显式打开就会阻止通过，无需先观测相关通信。

观察文件格式为 1，含 `site`、`collector`、`slot`（每分钟整点的 UTC 毫秒）、`status`（`complete` 或 `partial`）及 `flows`。每条观察有源与目的 IPv4 地址 `source`、`target`、`protocol`、目的 `port`、`result`（`passed` 或 `dropped`）和正整数 `count`。只有署名采集器所负责源分区内的地址可以登记。目的地无法归属或位于本区的行只进汇总计数。

```sh
node cmd/main.js sign --input minute.json --private-key local-ed25519.pem > observation.json
node cmd/main.js submit --database review.sqlite --input observation.json
```

采集范围是 `slot` 到下一分钟整点。只接收已结束分钟。同签入内容可重复提交，之前的部分记录可由包含其原有统计的完整记录补齐。完整分钟不接受替换。空的完整采集证明该采集器声明这分钟覆盖完整，仍须独立验证必要通信出现次数。未知或部分采集都不会据此解释为零流量。

## 审查、批准和交接

- `stage --input <策略>` 预置候选，不改批准基准。同一策略编号不能换文档。
- `precheck [--rule <规则>]` 静态列出区间收缩和扩大、强制合约问题，以及各规则哪些端口被先出现的规则盖住。即使还没有采集也可查看。
- `inventory --from <UTC毫秒> --through <UTC毫秒> [--collector <编号>]` 列出范围内缺失和已有采集。 `observation --collector <编号> --slot <UTC毫秒>` 查单个分钟补齐过程。
- `review --from <UTC毫秒> --through <UTC毫秒>` 以最多 120 个已关闭分钟对照候选和批准基准。窗口结束不能超过当前时间 15 分钟。所有设定采集器都须逐分钟覆盖。规则违反必要或禁止区间、已看到的可用流失、实测与基准不符、覆盖不足或必要通信次数不足都会阻止批准。规则扩大范围会单列提醒，之前被丢弃而新规则将放行的已观察路径也会列出。
- `approval --digest <审查摘要> --expects <原基准编号> --operator <本地记录标识>` 在同一数据库事务重新验证此前审查，再改批准基准。扩大范围还要明确传入 `--allow-expansion`。已审核窗口里的完整度、策略或输入发生变化时要取得新审查。过期窗口不能用于首次批准。已办成的同一批准可原样重取，既有批准事实从审查日志可查。
- `handover --expects <当前基准>` 复核当前批准后，生成带策略、边界、摘要与批准依据的移交单。初次安装的基准须额外使用 `--bootstrap`，其事实和审查后批准有不同标注。移交单不含采集原件，不能凭这份单据判断生产设备已生效。

以上命令都需要 `--database <库>`。时间参数均为十进制 UTC 毫秒，区间是左闭右开。较密集窗口超过容量时可缩短窗口重新审查。运维应通过所管理的系统时间保证事件排序。

## 临时检修许可

抢修诊断只需在短时间、确切方向与设备范围内读取特定端口。临时检修许可是带确切范围和期限的**独立时间叠加授权**：它不写入策略表、不改变当前批准基准，到期、撤回或关闭后不产生任何永久放行。每条许可必须对应发起时当前有效的计划（`plan` 为当前基准编号，服务端同时绑定其摘要），方向、协议、端口闭区间与设备范围都按网络文档校验，反向不自动授权。

许可申请文档格式为 1，含 `site`、`id`（小写连字符标识，库内唯一）、`plan`、`applicant`（本地记录标识）、`scope`（与策略路径同形：`source`/`target` 分区、`protocol`、`ports`）、`validFrom`/`validThrough`（对齐到整点分钟的 UTC 毫秒，左闭右开，跨度不超过 30 天）；可选 `reason`、`order`（业务工单/批准依据编号）与 `devices`（`{ "source": [IPv4...], "target": [IPv4...] }`，地址必须分别落在路径两端分区的登记网段内，用于把设备范围钉到具体地址；缺省表示该方向分区内全部已登记地址）。

生命周期命令（均需 `--database`，除 `sign`/`verify` 外都支持可选 `--now`）：

- `permit-request --input <许可文档>`：发起登记，状态 `requested`，返回请求摘要与服务端预检结论 `boundaryCompliant`/`boundaryViolations`、`check` 摘要。请求即使触及隔离边界也可留痕，但不能进入审批。
- `permit-check [--id <许可编号>] [--input <许可文档>]`：独立静态核验。列出与 `forbidden` 强制隔离合约的区间冲突、相对当前有效计划在许可端口区间上的逐段获胜规则与“新打开”端口，并给出可用于审批绑定的 `digest`。
- `permit-approve --id <编号> --operator <审批人> --basis <明确业务批准依据> [--check <预检摘要>] [--expects <计划编号>]`：审批。在同一事务内重新读取当前计划、重算边界与摘要；许可范围与任何强制禁止区间相交即拒绝（`permit_boundary`），绑定计划已不是当前有效基准即拒绝（`plan_changed`），许可在审批时已过截止即拒绝（`permit_expired`）。审批不能只凭申请人声明：审批人标识、业务依据与服务端重算的 `check`/决策摘要一并落事件。同一批准事实重复提交返回 `duplicate: true`；不同审批事实报 `approval_conflict`。
- `permit-extension --id <编号> --through <新最后截止毫秒> --applicant <申请人> --reason <收尾原因> [--order <工单>]`：临近截止时发起延时/收尾请求，状态 `requested`；已有待批延期或新截止不晚于当前最后截止时拒绝。
- `permit-wrap-approve --id <编号> --seq <序号> --operator <审批人> --basis <收尾批准依据>`（别名 `permit-extension-approve`、`permit-extend-approve`）：批准有条件收尾，写入明确的最后截止 `finalThrough` 与业务批准依据，许可进入 `wrap-up` 收尾相位；范围不变且再次过隔离边界。同一批准事实可原样重取。
- `permit-withdraw --id <编号> --operator <操作人> [--reason <原因>]`：撤回。对 `requested` 许可是撤销尚未兑现的申请；对 `approved` 许可是提前撤回，撤回时刻之后的分钟不再归属该许可，撤回前的证据保留。
- `permit-close --id <编号> [--operator <操作人>] [--note <备注>]`：维修路径退出登记，状态 `closed`；关闭不追溯否定有效期内的通信。
- `permit-list [--status requested|approved|withdrawn|closed] [--phase pending-approval|not-started|active|wrap-up|expired|withdrawn|closed]` 与别名 `permits`：按当前时钟计算相位。
- `permit-show --id <编号>` 与别名 `permit-audit`：重算许可文档、延期文档、绑定计划的摘要一致性，返回全部 `permit-*` 事件与延期审批事实；旧收尾证据长期可核对。
- `permit-briefing`（别名 `permit-handover`）：仅返回移交用分类简报。
- 也可用子命令形式：`permit <request|check|approve|extension|extension-approve|withdraw|close|list|show|briefing> ...`，参数与上面的扁平命令一致。

相位与交接区分：`requested` 是尚未兑现的新请求（含待批延期）；`approved` 但 `validFrom` 未到为 `not-started`（已获准但当前不授权）；当前时间在原窗口内为 `active`；存在已批准延期且时间进入原截止之后的尾部为 `wrap-up`（有条件收尾，最后截止与批准依据见 `phases`）；过了最后截止为 `expired`；`withdrawn`/`closed` 为已退出事项。`handover --expects <当前基准> [--bootstrap]` 的移交单新增 `temporaryPermits` 段：`pendingRequests`（未兑现的许可申请与延期申请）、`upcoming`（已获准未开始）、`authorized`（当前有效与有条件收尾，含最后截止和批准依据）、`settled`（撤回/关闭/过期，附 `permit-audit` 核对入口）、完整 `permits` 记录（每条含 `phases` 有效阶段区间与依据）以及中文 `phaseNotes`，说明每条放行规则仅在哪一阶段有效。每条许可是独立记录，关闭或撤回其中一条不会改动另一条授权；移交单仍不含采集原件或签发密钥。

审查如何对待临时通信：`review` 按每个观察分钟的时刻判定哪些已批准许可对该分钟有效，再按方向、协议、端口闭区间与可选设备地址匹配。被有效许可覆盖的基线拒绝流量计入报告 `observed.permitTraffic`（含许可编号、请求摘要、相位与分相位计数、当时基线获胜决策），不再计入 `active-policy-drift` 阻断；未被任何有效许可覆盖的越界通过流量仍照常阻断。报告固定写入 `permitGrants`（本次使用的许可上下文快照），`audit --digest` 与 `pack`/`verify` 用同一快照重算，因此许可事后撤回、关闭或计划变更都不能改写当时结论，离线复核包也能核验临时出处。临时观察不会被重算成永久基准的正常放行：审查中的 `active` 永远是已批准基准，必要合约次数仍只按合约路径统计；要把诊断端口并入永久策略，必须另行 `stage` 候选、`review`、并在 `approval` 时显式 `--allow-expansion`，与临时许可的批准事实完全分开。

`tests/permit.test.js` 用可控时钟覆盖上述规则与两条路径的完整叙事；`cmd/permit-acceptance.js` 通过真实命令入口（含子命令与别名、`--now`）演练两条独立路径的发起、审批、临近截止、收尾批准、退出、变更审查出处核对与移交分类。

## 查证

`trace --source <IP> --target <IP> --protocol <协议> --port <端口>` 查当前基准和候选的实际获胜规则、匹配次序和业务约束。`slice --digest <审查摘要> --source <分区> --target <分区> --protocol <协议> [--port <端口>]` 查历史审查的影响区间。

`history` 按事件顺序查询。`ledger` 检查初始登记、候选、审批与当前指针的一致性。 `audit --digest <审查摘要>` 重取当时采集的签名原件、两套策略和批准依据，历史缺口补齐后仍可以解释最初结论。

`pack --digest <审查摘要>` 生成含原始签名观察、分区和策略的离线复核包。该包包含原始地址，仅交给有资格的复核人。独立复核人持有原网络摘要与审查摘要后，用 `verify --input <复核包> --network-digest <可信网络摘要> --review-digest <可信审查摘要>` 验证内容与重新计算的审查符合指定摘要。复核包不包含批准行为，审批与当前状态可通过控制台对账。
