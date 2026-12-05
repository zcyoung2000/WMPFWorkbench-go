# bootstrap 工程问题收敛（2026-12-05）

本轮从固定 AppEx `2.5.9.26333` 恢复了导出 factory 到前缀写入者的选定静态调用链，并增加一个真实调用 Darwin API 的自有夹具。当前实际 helper profile 拒绝夹具的 PID 服务名并返回 `1100`；引擎第三次 `1100` 的具体拒绝分支仍未确诊。缺少官方 SDK 不是停止恢复最小宿主的技术依据。

Core 本轮 **0 次**，累计仍为 **3 次**。没有加载或执行厂商映像，没有改变 `worker.sb.template`，没有使用 VM、厂商服务名、LaunchServices、launchd job、签名或账户数据。实际新增的 bootstrap 调用只有自有夹具的一次 check-in。

## 本机自有实验

运行：

```bash
bash native/helperprobe/run-macos-fixture.sh --mach-registration-fixture-only
```

该模式只编译 `mach_registration_fixture.c`，复用现有 profile 的自有可执行文件位置、依赖枚举和进程组监督器。`otool -L` 对公开载荷只读取依赖元数据；夹具的运行时依赖只有 `libSystem.B.dylib`。不构建、不加载引擎宿主。

夹具先生成 `com.wmpfworkbench.helperprobe.MachPortRendezvousServer.<自身PID>`，通过 `execv(sandbox-exec)` 保持 PID，把精确名字作为 profile 参数传入；进入沙箱后重新生成并核对名字。它只调用一次普通 `bootstrap_check_in`，没有 lookup、`bootstrap_register`、预登记或 fallback。未来成功分支会核对 receive right 并通过 `mach_port_mod_refs(..., MACH_PORT_RIGHT_RECEIVE, -1)` 释放；该分支本轮没有执行。

实际结果：

```text
fixture_pid=75236
check_in_calls=1 bootstrap_kr=1100 receive_valid=0 receive_right=0 receive_drop_kr=0 core_calls=0
```

`receive_drop_kr=0` 在本次拒绝结果中只是默认值，**没有实际获得或释放端口**。夹具进程及自有 watchdog 已回收。

已确认现行 profile 是 `deny default`，没有任何 `mach-register` 放行。Chromium 的对应构造器同样使用 `<prefix>.MachPortRendezvousServer.<pid>` 和普通 check-in。Apple `launchd-842.92.1` 的非 strict 分支允许不存在的服务在 check-in 时创建；创建前的 `mach-register` 拒绝和服务属于其他 job 均可能返回 `1100`。这解释了明确可实验的机制，但旧公开源码并非本机 launchd 源码。

这份夹具只建立了**本机同一策略下的自有失败基线**。它尚未隔离权限变量，也没有读取目标真实名字，不能把自有 `1100` 直接归因给引擎。当前最有价值的下一步是下面的单规则自有对照。

## 已恢复的前缀初始化链

以下均为 arm64 slice RVA。固定 framework SHA-256：`c59e0b786d935aa1efeb3c0c9b1d051018af328236a3c279ba01ce80cdf35736`。Rizin 原始地址为容器偏移；本表统一减去 slice offset `0xcdb8000`。

| 位置 | 新确认的行为 |
| --- | --- |
| `GetBrowsingService` `0x364d324` | 在单例尚未创建时，从 `0x364d344` 调用主服务构造器 `0x9742cd4`。导出名由本机 `nm -arch arm64 -gU` 核对。 |
| 构造器 `0x9742cd4` | 写入已确认的主表 `0xb4aedf8`，准备全局配置对象，随后在 `0x9742e78` 以 `w0=1` 调用前缀初始化器 `0x5767b00`。这一步位于 Core 入口之前，不需要先调用 AppShim。 |
| 初始化器 `0x5767b00` | 检查全局配置中的 `bundle-id`；存在时在 `0x5767d0c` 将取得的字符串传给 setter。尚未证明 Core JSON 可以设置该全局项。 |
| bundle 分支 | 通过 bundle 来源函数 `0x27da5f8` 取得对象，检查 `bundlePath` 后缀 `.xpc` 或 `.app`；读取 `TeamIdentifier` 和 `bundleIdentifier`，经字符串转换/组合后在 `0x5767c94` 调用 setter。来源函数优先使用缓存 bundle，否则读取 `NSBundle.mainBundle`。这里不声明完整拼接公式、分隔符或签名校验语义。 |
| 无 bundle 且输入 `w0!=0` 的分支 | 在 `0x5767b68` 将公开映像内置的 42 字节字符串 `3963N3U9JV.com.tencent.xinWeChat.WeChatApp` 传给 setter。这是读取到的常量，未用于任何 IPC，也不是第三次实际值的观测。 |
| setter `0x3178aac` | 接收 `x0=数据指针`、`x1=长度`，构造自持字符串，将 24 字节字符串布局写入 `0xb95f788`，设置 `0xb95f7a0=1`；已有字符串有相应替换分支。 |
| 既有 getter `0x1ffbd3c` | 消费同一缓存；没有覆盖时才返回 `org.chromium.Chromium`。新恢复的初始化链表明，不能继续把该默认值当成目标运行时已知前缀。 |

完整 `__TEXT,__text` 的直接 B/BL 编码扫描找到 setter 的三个直接引用，都在此初始化器中；初始化器的两个直接引用在主服务构造器和另一路启动逻辑。扫描排除了间接引用和其他映像，不能据此断言唯一写入者或全局最终时序。缓存页候选扫描还包含寄存器复用误报，已逐条区分关键 setter；没有把候选清单当成已证明的写入清单。

这条链已经解释“谁写、何时有一条写入路径、从哪里取初始值”。尚未恢复 Core JSON 到这份全局配置的可控入口、后续覆盖及第三次实际取值。无需猜 `bundle-id` 配置或改 Bundle ID；也没有证据要求冒用内置身份。

## AppShim 的三个 trap 槽是否阻断最小宿主

主 service 的成功 QI 在 `0x974b364` 调用 getter `0x63ff618`，返回静态存储地址 `0xb95d418`；随后走公共成功尾部，把指针写入输出并返回 0。该 getter 使用初始化 guard，设置虚表并返回相同静态地址。选定成功路径没有调用 AppShim 的 QI、AddRef 或 Release。

因此，固定版本上可以采用**以厂商映像驻留期为界的借用指针**，避开这三个 trap 槽；不能使用会自动 AddRef/Release/delete 的通用 COM/智能指针封装。这里证明的是获取与保持借用引用的选定路径，不是所有权转移、可重初始化或正常 teardown。额外槽和完整析构未知不应被升级为一次性 helper 最小初始化不可行的证据。

AppShim Initialize 的主线程和资源路径要求仍成立；本轮没有建立它与 `1100` 修复的因果关系，也没有为了试顺序运行 AppShim。

## 下一实验：只给自有名字增加一条规则

待审阅补丁保存在：

```text
.git/task-evidence/bootstrap-engineering-20261205/owned-mach-register-only.patch
```

补丁**未应用，放行分支未运行**。它给脚本新增 `--mach-registration-fixture-pair`，先运行现有拒绝基线，再复制本轮 profile，并仅追加：

```scheme
(allow mach-register (global-name (param "OWNED_MACH_SERVICE")))
```

`OWNED_MACH_SERVICE` 只由自有夹具根据自身 PID 生成，并在沙箱内重新核对。没有前缀/正则放行，没有 lookup、文件、网络、其他进程、厂商服务或 Core 权限变化。现行 engine 模式不使用该新 profile。两臂分别使用自身 PID，名字属于相同的自有命名公式；不是对同一进程重复 check-in。

准备阶段已经通过 proposed script 的 `bash -n` 和 `git apply --check`。这不验证 Seatbelt 新规则在本机被接受，也不验证成功分支。后续只有主会话完成本轮要求的审阅后才应用并运行此补丁；本轮不发许可卡、不执行放行实验。

| 后续结果 | 可以缩小的问题 |
| --- | --- |
| 拒绝臂 `1100`，精确放行臂 `0` 且拥有 receive right、释放成功 | 证明本机当前 bootstrap 上，自有匿名 helper 不用 job 预登记或厂商身份就能完成这个动态 check-in；对自有场景建立权限变量的因果对照。仍不直接归因引擎。 |
| 放行臂仍为 `1100` | 精确规则不足；需区分规则是否匹配、本机实现、域和 job 归属。不能直接推断必须腾讯签名。 |
| 放行臂 `1102` 等其他状态 | 已得到不同失败层；下一步定向恢复该返回分支，不能自动添加注册/fallback。 |
| profile 解析失败或进程超时 | 实验基础设施失败，不支持引擎结论；保留日志后停下，不拓宽规则。 |

实验不安装 job。成功时释放自有 receive right，退出时回收自身进程组并删除 scratch；回滚为反向应用待审补丁。即使本实验成功，第四次 Core 仍需另行形成目标实验补丁并审阅，本轮 receipt 保护不变。

## 验证与仍未解决的问题

夹具用系统 clang 的 C11 / `-Wall -Wextra -Werror` 编译并在现行 profile 下 exit 0。初次编译使用的已弃用 `mach_port_destroy` 在 Werror 下失败，现已换为针对 receive right 的 `mach_port_mod_refs`；没有为此关闭警告。脚本语法、diff 空白检查、待审补丁适用性检查通过。第三次 receipt 对应入口仍在任何 scratch、编译或加载前 exit 3。

尚未完成目标服务名/域/job 的动态观测、AppKit/Core 正常启动与 ready。没有已证实的“第三方 macOS 原生宿主技术上不可能”硬障碍；有一个已实测的现行自有策略失败，以及可以继续恢复和对照的目标前置条件。完整 SDK/teardown 缺项不再作为继续做最小初始化工作的前置门槛。

原始反汇编、12 份 REA 记录、选定 chained-fixup 解码、扫描脚本、实际生成 profile、运行日志、待审 patch 和哈希账本位于 `.git/task-evidence/bootstrap-engineering-20261205/`。这些只读分析和自有实验没有产生引擎 ready 结果；运行状态仍为 `probe_only`。
