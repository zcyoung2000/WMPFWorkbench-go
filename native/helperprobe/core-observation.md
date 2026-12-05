# 有界 Core 观测记录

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
