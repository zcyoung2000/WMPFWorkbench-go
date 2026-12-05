# 有界 Core 观测记录

当前累计三次真实 Core 调用。第三次是另行明确授权的最后一次受控标量观测，已取到 `BOOTSTRAP_NOT_PRIVILEGED (1100)`；未调用第四次，保持 `probe_only`。下文前两次记录保留当时的证据与限制，不能用第三次的值补写第二次历史。

## Attempt 1：2026-12-05 09:40:55 +0800

自有 arm64 helper；WeChat 4.2.1 / AppEx 2.5.9.26333（9.26333）。公开 Resources 引擎 SHA-256：`c59e0b786d935aa1efeb3c0c9b1d051018af328236a3c279ba01ce80cdf35736`，arm64 LC_UUID：`4C4C448E-5555-3144-A1BD-FA2EB09CE762`，Universal slice offset：215711744，`__TEXT vmaddr/fileoff=0/0`。

调用前已通过相同窄 profile 的外读 canary、HOME、外写、网络、未知执行、fork 拒绝、自有六槽 observer 与 exact Core supervisor returned/blocked/fault/early-exit 夹具。目标版本、摘要、签名、双 address point、版本 leaf、QI 空输出拒绝、activity 和 Core 入口指纹均通过。

实际阶段顺序：

```text
factory_call=returned; result=non_null
activity_snapshot: attempt=2 elapsed_ms=10
activity_probe_result=observed
preflight_passed; reject_only=1; target_call_count_max=1
parent_core_deadline_armed monotonic_ms=2134561434
core_call_begin monotonic_ns=2134561434239000
target_exit_or_signal signal=5
parent_reaped=1
```

没有记录到 wrapper 返回、handler 通知或事件。父进程在调用前已启动绝对五秒计时；helper 在 deadline 前异常退出，自有进程组被回收。这不是 `core_not_attempted`，也不是超时或 ready。

只检查了本轮自有 `engine-host` 崩溃报告，没有检查微信进程或用户会话。Apple `.ips` bug_type `309`，SHA-256 `e9a7db9c73f2b52f8dfa7626f28026a52d303bc95f235a1a3973e180d025fd50`；REA Evidence `ev_7ecc2dd2319df5944a88a0f535b3213ca50d5b8d4a5f8ae70b64b68e0947b6bd`。报告全部 6 个线程、32 个帧、13 个 image、216 个寄存器已解析；未提交完整 `.ips`（其中包含本机诊断元数据）。

异常是主线程 `EXC_BREAKPOINT / SIGTRAP`，engine image offset `0x1b94f24`；该 image UUID 与上述 arm64 LC_UUID 匹配。报告内最近导出名与大偏移不能用作函数名。引擎帧顺序（栈顶到调用方）：

```text
0x1b94f24 (faulting instruction)
0x1b94f04
0x945e440
0x9746f30
0x974bc70
0x974bd04
own observe_core_once → own main
```

有界静态对照确认 PC 对应 `brk 0`；附近字符串为 `MapFileRegionToMemory`、`../../base/files/memory_mapped_file_posix.cc`。该路径以常数 29 查询并缓存一个值，再做范围检查，崩溃寄存器中缓存相关值为 `-1`。目前这支持“页大小检查路径触发 trap”的定位；**仅靠这些信息尚不能认定具体 sysctl、沙箱拒绝原因或可用的修复**，必须先用自有夹具验证。

静态 Evidence：`ev_541299c9512f16fe6a10a76a6d9003d178ffb239a3ff8633d46a764226180193`、`ev_821336d2f73d66bb91b68478b78b6166d01f8732976097b54f50d6d218674889`、`ev_f90c720bdac7d9d380d08f0fd59c02914a9fd65abf34205138b65ff721c1b568`。Rizin 以 raw container 映射观察有限指令，文本地址需减去 215711744 才是本轮选定 arm64 `__TEXT` RVA。未进行运行中微信附加、注入、修改签名或目标 patch。

后续只允许在自有夹具证实公开页大小数值查询的具体 operation/name 与因果关系后，对这一个只读标量作精确 allowlist；不能扩大用户目录、网络、任意执行或 IPC。若通过全部同策略边界回归，可在独立新 helper 中另做一次相同语义观测；不授权连续试探权限或未知接口。

## 页大小因果对照

2026-12-05，自有 `core-observation-fixture` 经实际 Core 的沙箱、Begin/Go 握手、监督者及独立进程组运行，未加载引擎：

| 策略 | `sysconf(29)` | MIB `{6,7}` | 兼容名称查询 |
|---|---:|---:|---:|
| 原窄 profile，无 sysctl 例外 | -1 / EPERM | -1 / EPERM | -1 / EPERM |
| 仅现代 `hw.pagesize`（已弃用的自有 fixture 诊断规则） | -1 / EPERM | -1 / EPERM | 未用于修复 |
| 仅精确 `hw.pagesize_compat` | 16384 | 16384 | 16384 |
| 无沙箱的自有数值参考 | 16384 | 16384 | 16384 |

无沙箱 fixture 的 `sysctlnametomib("hw.pagesize_compat")` 明确返回两个元素 `6,7`。Apple 公开 [XNU kern_mib.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_mib.c) 将 `HW_PAGESIZE` 注册为 `pagesize_compat`，类型 INT；现代 `hw.pagesize` 是不同 QUAD 节点。不能把两个名称当作同一个 Seatbelt 规则。

最终唯一权限差异为 `(allow sysctl-read (sysctl-name "hw.pagesize_compat"))`。删掉这一行即复现拒绝；添加后各路径恢复正数，无关 `hw.ncpu` 和现代 `hw.pagesize` 仍 `EPERM`。未开放任何 sysctl 写、整个 hw/kern namespace、额外文件/网络/执行/IPC 权限，未 patch 引擎或替换返回值。

相同新 profile 的 canary、HOME、外写、loopback、未知 exec、fork 拒绝与 observer ABI 均通过。旧根读取规则的自有对照能读取 scratch 外 sibling canary；新规则拒绝同一文件。实际 Core 监督/外层启动分支验证 returned、blocked、fault、early-exit、监督者 TERM 中断和 cleanup；前两例在绝对窗口后 5–6 秒内 KILL，全部 wait/reap，父/子 PGID 不同，回收后无所持子 PID 残留。这些是夹具事实，第二次目标结果单独记录。

## Attempt 2：2026-12-05 13:44:32 +0800

基于提交 `4920f5f`，新建 helper、新建 scratch/core-state；仅在上述页大小因果及全部边界/observer/实际监督分支夹具通过后执行。相同固定公开引擎，唯一权限差异是精确 `hw.pagesize_compat` 读取，未允许官方 AppEx 执行或任何新增文件/网络/IPC。机器可读的脱敏摘要见 [core-attempt-2.json](evidence/core-attempt-2.json)。

真实 loader、factory、版本 leaf 1667/26333、QI 空输出 `-1`、activity 和入口指纹检查均通过。activity 第 2 次快照约 10 ms：helper 主线程 ID `106108095`，task/mojo 分别为 `106108193` / `106108194`；绑定字节为 1，root/controller/handle runner 匹配。

阶段顺序为：

```text
owned_processes supervisor_pid=14396 supervisor_pgid=14396 child_pid=14400 child_pgid=14400
preflight_passed; reject_only=1; target_call_count_max=1
parent_core_deadline_armed monotonic_ms=2149209737
core_call_begin monotonic_ns=2149209737420000
core_wrapper_return_raw32=0 signed32=0 monotonic_ns=2149209739754000; submission_only=1
target_exit_or_signal signal=5
parent_reaped=1
```

**Core 已实际调用一次，包装器约 2.334 ms 后返回 0；随后 helper 在 deadline 前 SIGTRAP。** 这一次不是 `core_not_attempted`，也不是超时；shell 返回 0 表示监督/观测流程完成，不能将其当成目标成功。未进行第三次调用或额外权限试探。

本轮自有 `engine-host` `.ips` SHA-256 `d9484897b3ce58955e4dd21e6a913d176de213b6b59fe716a1577cbd30f6a2c7`；REA Evidence `ev_3b47b2e43e470c93a2251cb26e95e1b099bc02649b09286de2884c593148be85`。完整解析 9 个线程、66 帧、14 个 image、324 个寄存器。故障线程为 **task_thread，ID 106108193**，与前置快照的 task ID 一致；PC 为 engine RVA **`0x6433c28`**，image UUID 与固定 arm64 映像相同。主线程栈当时为自有 `wmpf_core_observation_wait → pause`，表明输入/receiver/代码仍随 helper 存活。

关键引擎帧（栈顶起）：

```text
0x6433c28 ← 0x23c9b0c ← 0x64656b8 ← 0x64656d0
← 0x2bb7580 ← 0x2bb71c4 ← 0x2444acc
← 0x9757d70 ← 0x974b8e0 ← 0x974d4c4
```

有限静态读取确认新 PC 也是 `brk 0`。附近有 `string_view::substr` 错误字符串，但同一 trap 也有来自较早条件比较的直接分支，**不能据此认定是 substr 越界，更不能从 SIGTRAP 推定某条 OS 权限被拒**。当前可确认的下一阻塞是公开包装器提交后的异步 task 初始化 fatal 路径，底层触发条件仍未闭合；它与首轮主线程 `0x1b94f24` 页大小检查不同。

静态 Evidence：`ev_85d8773a535a9752fd1ed83804770d4baaafa7e30362a15d0796ee8913ef1aa7`、`ev_bc060e0eeb1f5f17b8ef39eac368b9c63129e8104817cf692d7a66a0bc4e29f2`、`ev_97cde2e95c8e7dd106aab0cbf2bca351271052201460b8db2152365d32d9a3db`。仅读取三个有限指令窗口，共 216 条指令及一个字符串；无全量分析、目标调试/附加或 patch。REA 的可选 Mach-O join 预算上限小于 Universal 文件大小，因此未声称完成该工具的 join；地址使用报告内 image offset，并对照已有精确映像 UUID/架构和选定 arm64 slice。未提交专有指令列表或完整私人诊断。

**回调可见性限制：** recorder 在 helper 内预分配，正常 deadline 的 TERM 阶段才打印快照；本次提前 fatal，未导出通知、事件或计数。不能把“日志没有 callback”当成“从未发生 callback”，也不能把它当成 channel-connected、业务 ready 或首屏。现有夹具证明有界记录/拒绝及截止导出行为，不保证提前崩溃时记录可恢复。

本阶段保持 `probe_only`。可用宿主仍缺异步 fatal 原因、ready/error 业务判据、成功启动的资源与授权、接受事件的结果 schema 及正常停机生命周期。此次观测不因失败自动扩大这些权限或重试。

后续离线核对已将原始失败条件定位为 **`bootstrap_check_in` 非 `KERN_SUCCESS`**；最后 trap 位于 fatal 日志处理链，不能将邻近 substr 字符串当作原始失败。相同策略的自有命名 fixture 返回 `BOOTSTRAP_NOT_PRIVILEGED (1100)`，但目标历史 kr 仍未知。新实现可由父进程在回收后恢复固定映射中的已发布 callback；只用自有 fixture 验证，未第三次运行真实引擎，不能补回本次历史记录。见 [Mach bootstrap 定位与崩溃后遥测](async-bootstrap-failure.md)。

## Attempt 3：2026-12-05，受控返回码观测

本次续接从 `c5ab485` 和前线程未提交的四个修改文件、两个新源文件开始；本地与远端目标分支均为该提交，保留原实现后完成接入及验证。用户只授权这一次第三次真实初始化，未授权第四次或权限扩展。脱敏机器证据见 [core-attempt-3.json](evidence/core-attempt-3.json)。

### 自有转发层与运行前门槛

`bootstrap_capture.c` 编译为本轮 helper 启动时链接的自有 dylib，通过 `__DATA,__interpose` 转发系统 `bootstrap_check_in`。没有 `DYLD_*` 注入，不启动、附加、注入或改签微信/官方 AppEx；不修改引擎指令、服务名、bootstrap port 或输出指针。转发函数只调用原函数一次，保留 ABI 定义的 32 位结果，保存系统调用后的 errno，采样后恢复 errno 并返回原值。自有 dylib 反汇编确认原参数寄存器重载后直接调用、16 字节栈对齐、保存/恢复 x29/x30，没有使用 x18。

先前将 interpose 放在主可执行文件的草稿没有捕获到自有匹配调用，夹具正确失败，当时未运行真实 Core。改为启动链接的自有 dylib 后，通过另一个自有 dylib 的汇编调用桩验证。该调用者按与引擎相同的 `dlopen(RTLD_LAZY|RTLD_LOCAL)` 加载；匹配调用记录 1100，结果/输出/参数内容/errno 与基准一致，错误调用点仍转发但不记录。

固定 journal 升级为 v2、283224 字节，仍经父进程创建并立即 unlink 的 MAP_SHARED 文件及 FD 102 传递，没有新增沙箱权限。运行前以原映像基址和执行区域校验 `0x2bb73a8` 调用/返回指纹，只给私有原子变量配置 `base+0x2bb73ac`。仅精确返回地址能 CAS 预留唯一槽；复制低 32 位及单调时间后 release 发布。服务名和运行时指针不进入记录，重复/并发写入不能覆盖第一条。父进程 acquire 后校验来源/常量 RVA；缺失、未发布和损坏状态均明确输出 unavailable。

同策略自有夹具覆盖：转发与 errno、精确点/错误点、未采集、仅预留、坏来源、首次值保留、4 线程各 32 次标量发布及 SIGTRAP 后恢复；原 callback 的 SIGTRAP/SIGKILL/并发/损坏记录、header、FD 缺失、六槽 ABI、内存边界、所有拒绝检查也通过。新增 synthetic engine-schema 夹具证明父进程看到标量后立即开始 TERM，在本次 523 ms 完成 KILL/reap；returned/blocked 的绝对截止分别为 5508/5516 ms，grace 507/509 ms，仍不因返回或回调延长。中断和 cleanup 均回收，父/子进程组不同。

运行前重新核对完整 SHA、版本、严格签名及 arm64 UUID。REA 精确窗口确认 `0x2bb73a8` 调用、`0x2bb73ac` 保存结果；导入桩尾跳转 `br x16` 保留 x30，连接到此前已验证的 bootstrap_check_in GOT 槽。新 Evidence：`ev_3c7baffbc8cf8b3b402a6f8fc608afae27de015e02f27a26007466a8a8f3d782`、`ev_6d538006b15b11edabce4ca728f8a12d34265792d5115379b5d5901d1f94b3d5`。第一次以格式加载后的 container 地址读取失败，未当作证据；改用明确 raw 文件映射、arm64、64 位和正确 slice 地址后读取成功。

### 真实结果

```text
parent_core_deadline_armed monotonic_ms=2156974769
core_call_begin monotonic_ns=2156974769851000
bootstrap_capture_armed=1; source=verified_engine_return_site; rva=0x2bb73ac; forward_unchanged=1
core_wrapper_return_raw32=0 signed32=0 monotonic_ns=2156974772900000; submission_only=1
target_exit_or_signal signal=5
parent_reaped=1
parent_journal source=post_reap bytes=283224 attached=1 call_began=1 wrapper_returned=1
parent_bootstrap_sample status=published source=engine_return_site caller_rva=0x2bb73ac raw32=1100 signed32=1100 monotonic_ns=2156974774562000; scalar_only=1
observer_record_summary reserved=0 published=0 overflow=0 payload_bytes_disclosed=0
```

公开 wrapper 在 begin 后 **3.049 ms 返回 0**，bootstrap 标量在 **4.711 ms** 发布，随后 helper **SIGTRAP**；它在父进程下一次标量轮询前已经退出，父进程完成组回收及 wait/reap。监督者 PID 50674、自有子 PID 50678 均已不存在。没有等待 ready、继续试权限或再调用。shell 返回 0 只表示观测流程完成。本次未读取新的 `.ips`，不把第二次的确切 fault PC/thread 冒充第三次的已解析现场。

本次没有已发布 callback，记录为 reserved/published/overflow 均 0；这仅限定该次固定 journal 的发布记录，不补回第二次，也不证明全历史没有回调或业务状态。

### 最小静态诊断与剩余阻塞

本机 SDK `servers/bootstrap_defs.h` 明确定义 `BOOTSTRAP_NOT_PRIVILEGED=1100`，而 unknown-service/active-service 分别有其他值。现在能确认的是**本次真实引擎在已核验的 bootstrap check-in 点返回权限类错误 1100**，不再只是同策略自有 fixture 的旁证。它与既有 `w20 != 0 → CHECK → fatal` 静态路径一致。

未采集实际服务名、覆盖状态、bootstrap 域/端口所有权或 launchd 拒绝记录，因此不能细分为某条 Seatbelt 规则、错误继承域、注册来源或进程身份问题；不能据此伪装 bundle ID、替换参数、按候选名试 IPC，或声称只需增加一条权限。第二次的历史 raw32 仍未恢复。

继续推进仍需自有 Mach rendezvous 命名、域和端口注册/所有权契约的独立设计与审阅，以及业务 ready/error、成功资源/身份、事件结果和停机生命周期验证。首屏没有通过，保持 `probe_only`。脚本发现已提交的本次 receipt 后，在创建 scratch/运行夹具/加载引擎前拒绝 `--engine-core-observe`，防止第四次调用；本次授权到此用尽。
