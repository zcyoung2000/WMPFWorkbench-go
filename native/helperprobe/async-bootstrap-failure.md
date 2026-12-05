# 第二次 Core 异步 fatal：Mach bootstrap 前置条件

> 历史阶段记录：下文保留第三次授权之前的证据和限制。后续另行授权的最后一次受控观测已在精确 engine 返回点取得 `kr=1100 / BOOTSTRAP_NOT_PRIVILEGED`，累计三次，未进行第四次。见 [最新 Core 记录](core-observation.md#attempt-32026-12-05受控返回码观测) 和 [第三次机器摘要](evidence/core-attempt-3.json)。该新值不补写第二次历史，实际服务名/域/端口所有权和独立宿主 ready 仍未解决。

本轮仅复盘已提交的两次真实运行、精确引擎静态窗口和自有 fixture。未再次运行真实引擎，Core 累计仍为两次，未修改沙箱 profile。观察与推断分别记录在 [机器摘要](evidence/bootstrap-failure-follow-up.json)。

## 从终端 trap 回溯到实际失败检查

第二次自有 `engine-host` `.ips` SHA-256 为 `d9484897b3ce58955e4dd21e6a913d176de213b6b59fe716a1577cbd30f6a2c7`。faulting `task_thread` 的栈包含 `0x2bb7580`、`0x2bb71c4`、`0x2444acc`、`0x9757d70`，最终 PC 为 `0x6433c28`。引擎固定 SHA-256、arm64 UUID 与 [原观测](core-observation.md) 一致。

沿这些确切帧的有限指令窗口恢复出：

1. `0x2bb7164` 的单例路径进入构造 `0x2bb7264`，生成格式为 `%s.MachPortRendezvousServer.%d` 的服务名。
2. `0x2bb73a8` 调用经 GOT 导入的 **`_bootstrap_check_in`**；首参来自 **`_bootstrap_port`**，后续为服务名和接收端口输出。
3. 返回值保存在 `w20`。`0x2bb73fc` 的 **`cbnz w20`** 跳到 `0x2bb7538`，构造 **`Check failed: kr == KERN_SUCCESS`**、**`bootstrap_check_in `** 及服务名的 fatal 报告。
4. `0x2bb757c` 调入 fatal 日志路径，返回地址正是 `.ips` 中的 `0x2bb7580`。该路径经 `0x64656d0 → 0x64656b8 → 0x23c9b0c`，最终在 `0x6433c28` 执行 trap。

两个 GOT 原始字分别是 `0x8010000000000c97` / `0x8010000000000c98`；按该映像 chained-fixup bind 的 import ordinal 3223 / 3224 解码，名称为 `_bootstrap_check_in` / `_bootstrap_port`。该核对只读两个指定导入，不依赖 `.ips` 的最近导出名猜测函数。

**现在可以确定的失败前置条件是 `bootstrap_check_in` 未返回 `KERN_SUCCESS`。** 最后 trap 附近的 `string_view::substr` 是 fatal 日志处理路径内的邻近字符串，不能把它当作原始业务失败。首次 `0x1b94f24` 则发生在主线程页大小检查，尚未正常提交；两个阶段明确不同。

静态 REA Evidence：`ev_82f3f2141119fe942a923239022e0deb9736436697532d62512f695c1635fe4e`、`ev_16b09d6aa2f1c6ef5bc346c9c53b489e96256b9f635d4fb7c030e9ca05d32404`、`ev_edd4332bd01c511f10a3b5e4c92d9510ab655c4b21b6095f59941b542fc855bd`、`ev_ccc539e268db8915a40cbaee7c0f55426066e8525d54108501d2b1a1bda97362`。raw container 文本地址减去 215711744 才是选定 arm64 `__TEXT` RVA；GOT 单独按 segment VM/file 映射核对。无全量反编译、目标附加、patch 或执行。

## 服务名的条件前缀与直接 trap 分支

沿已保存构造窗口中的两个确切调用继续核对，未重新执行引擎：

- `%d` 参数来自 `0x2bb7300` 的调用，stub GOT `0xb0e0218` 属于已验证 chained-fixup 页，import ordinal 327 是 `_getpid`。
- `%s` 的 pointer/length pair 来自 `0x1ffbd3c` 获取器。它检查 `__DATA,__common` 的覆盖值存在标记 `0xb95f7a0`；存在时返回缓存字符串 `0xb95f788` 的内容，否则 `0x1ffbe20` 返回 `0xad59193` 的字面值 **`org.chromium.Chromium`**，长度 21。
- 因而静态上已恢复默认候选 `org.chromium.Chromium.MachPortRendezvousServer.<本进程PID>`，但第二次运行的覆盖标记未被观测。不能把该条件默认值写成实际服务名，更不能据此添加匹配规则。

本地第二次 `.ips` 还保留 `x8=0`、`x9=0`、`CPSR=0x60001000`（Z=1）。日志函数在 `0x6433b68` 比较来自 `0xb89af30` 的两个字段，`0x6433b6c` 可直接跳到 `0x6433c28`；该路径与这些寄存器吻合，无需经过后面的 substr 边界错误分支。寄存器与窗口只能支持这条路径关系，不会恢复先前 `bootstrap_check_in` 的返回值。

新增静态 Evidence：`ev_abda6f91ac82c99bc2c886cb84022d738fbe48d8ccbbd398f851c3228183d254`、`ev_9f0439bbdb62dd95ab673540de4b3e34fae0f3c9d41a7c3028ec0ea0f19ac8db`。导入名及字面值另用已有只读 Mach-O reader 复核 SHA、slice、segment 映射和 fixup 页成员。原调研线程恢复失败且未产出新报告；本次全部基于本地已存基线和这些定向窗口，没有新建研究线程。

## 同策略自有 fixture 与尚未恢复的值

`--core-fixture-only` 经同一父进程、Begin/Go、继承 FD 和沙箱执行自有 `bootstrap-denied` fixture。它只尝试自己生成的 `org.wmpfworkbench.owned-probe.<本轮PID>`，不 lookup/访问已有服务，不使用引擎的真实服务名。实际结果：

```text
owned_bootstrap_check_in kr=1100 not_privileged=1 receive_is_null=1
parent_reaped=1
```

SDK `servers/bootstrap.h` 将 1100 定义为 `BOOTSTRAP_NOT_PRIVILEGED`。策略保持默认拒绝，未加 mach-register、mach-lookup、任何服务名规则或其他 IPC 权限。这证明同策略下自有注册请求被拒，与目标已恢复的非零返回检查相符。

**目标原始 kr、运行时服务名前缀和具体 launchd/sandbox 拒绝记录尚未恢复。** fatal 日志执行期间会覆盖临时寄存器；不能拿报错时寄存器或 fixture 的 1100 冒充目标历史返回码，也不能由此声称“只要增加一条权限就能完成宿主”。

后续已定位 `kr` 曾以 32 位值写入日志对象 `+0x12c`，并交给 `_bootstrap_strerror`。当前 `.ips`、历史父进程记录和现行 journal 均没有该字段的内容；保存点、覆盖路径、限定的 dump 检查及最小缺失观测见 [返回码的可恢复范围](bootstrap-kr-recovery.md)。这一区分保留了“值曾存在于内存”与“现有材料可读到它”的边界。

后续真正推进 Core 需要明确 Mach rendezvous 的自有命名、bootstrap 域、端口所有权和最小 IPC 权限设计；这超出当前“维持默认 IPC 拒绝”的实验条件。本轮保持拒绝，没有为继续启动而自动允许注册、启动 AppEx、联网或读取私有目录。厂商授权、业务 ready 和其他启动资源也尚未验收，不能宣称只剩厂商条件。

## 崩溃后可恢复的自有记录

此前 callback 只在 helper 内存中保存，提前 fatal 后无法导出。本轮增加 `core_telemetry.{c,h}`：父进程在本轮 scratch 创建 283192 字节固定映射文件，立即 unlink，保留父/子的映射和继承 FD 102。子进程必须成功附加后才允许 Begin/Go；descriptor 缺失时 `core_not_attempted`。无新命名 IPC、外部服务或沙箱规则。

observer 的 64 个固定槽、名字 256 字节、payload 前缀 4096 字节存入该映射；回调仍只做有界安全复制和 release 发布，不写日志、不分配、不等待父进程。包装器 raw32 和单调时钟另用发布字标记。无需安装新的 fatal 信号 handler，不修改目标异常行为。

父进程在 KILL/wait/reap 完成后读取自己的映射，因此无需访问存活目标、扫描内存或等目标退出清理。它校验固定 magic/version/size，限制槽数和名字/数据长度，仅打印已发布的有效记录；未完成或损坏槽明确跳过，payload 字节不输出。所有原始引擎指针都不进入记录。共享映射是已打开的单一自有 FD 能力，不代表目标可以访问任意父进程内存或 IPC 名称。

相同窄 profile 下的夹具结果：

| 自有场景 | 实测结果 |
|---|---|
| 两条回调、wrapper 标记后 SIGTRAP | 父进程回收后恢复 2 条及 raw32=0 |
| 第三槽仅预留后 SIGKILL | 保留前两条；第三槽明确 unavailable |
| 损坏名称长度 / 头部大小 | 跳过坏槽 / 拒绝解释整份映射，无越界输出 |
| 4 线程各发 8 条再 SIGABRT | 回收后 32 条均已发布 |
| FD 102 缺失 | 未开始握手，`core_not_attempted` |
| returned / blocked | begin 后 5512 ms 强制 KILL/reap |
| supervisor 中断 / shell cleanup | 固定 grace 后 KILL/reap，无残留自有子进程 |

canary、HOME、外写、网络、未知 exec、fork、两项无关 sysctl 拒绝及原 observer ABI 继续通过。记录布局变化后，夹具发现直接向自有 store 做 Mach 安全复制会返回区域错误；现改为先安全复制到固定自有临时缓冲，再拷入已知固定可写 store，避免将 store 的 VM 区域划分当作借用数据无效。截断/无效指针夹具通过。

此实现仅恢复**已发布**记录，不能恢复在复制中途死亡的槽，也无法追溯第二次真实运行中已消失的数据。尚未用新遥测运行第三次真实 Core；历史 callback 缺失限制保留。无论记录数量、wrapper raw32=0 或通知到达，都不等于 ready。
