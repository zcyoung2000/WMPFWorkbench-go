# 自有隔离 helper 实验（macOS arm64）

构建仓库自己的 C helper、dylib 和回调接收器，使用 `sandbox-exec` 把被观察代码限制到独立子进程。本机公开 WeChat.app 仅作为只读载荷来源；不附加、注入或改签微信，不读取会话/账号文件，不启动真实小程序，不分发闭源映像。

```bash
bash native/helperprobe/run-macos-fixture.sh --core-fixture-only
# 仅自有 PID 服务名的一次 check-in；使用现行权限，预期 1100，不加载引擎：
bash native/helperprobe/run-macos-fixture.sh --mach-registration-fixture-only
bash native/helperprobe/run-macos-fixture.sh --engine-dlopen-symbol-probe
bash native/helperprobe/run-macos-fixture.sh --engine-factory-probe
bash native/helperprobe/run-macos-fixture.sh --engine-contract-probe
bash native/helperprobe/run-macos-fixture.sh --engine-activity-probe
# 第三次受控 Core 观测已完成；以下历史入口现在在启动前拒绝，禁止第四次调用：
# bash native/helperprobe/run-macos-fixture.sh --engine-core-observe
```

无参数运行原有自有夹具集合，不加载引擎；新增的 Mach check-in 夹具只通过专用参数运行。`--supervisor-fixture-only` 只验证旧进程组监督器，不经过 Seatbelt，不能用它宣称沙箱通过。前缀真实写入链、AppShim 借用单例和下一精确权限对照见 [bootstrap 工程收敛](bootstrap-engineering.md)；自有 `1100` 不直接归因引擎。

## 身份和入口校验

真实引擎模式绑定 WeChat 4.2.1 / AppEx 2.5.9.26333（build 9.26333），Resources Universal 映像 SHA-256 `c59e0b786d935aa1efeb3c0c9b1d051018af328236a3c279ba01ce80cdf35736`。脚本要求摘要/版本匹配、`codesign --verify --strict` 成功、identifier `com.tencent.flue.framework` 和 Team ID `5A4RE8SF68` 匹配。版本变化时拒绝使用旧接口证据。Resources 大映像与 Frameworks 同名小壳分别处理；ProtobufLite 等依赖位于后者的 Frameworks 目录，不借助 `DYLD_*` 或修改官方 bundle 解决加载路径。

- loader：`dlopen(RTLD_LAZY|RTLD_LOCAL)` 后检查 `GetBrowsingService`、`FlueMain` 导出存在。加载会运行 Mach-O 初始化器，属于动态执行。
- factory：调用静态确认的无参 `GetBrowsingService` 一次。受控读取两个只读 address point：主 RVA `0xb4aedf8`、次 `0xb4aeef0`，间隔 `0xf8`；只读取主表前 8 项并校验指针所属 image 与执行权限。
- contract：按指令指纹调用无状态版本 leaf（1667/26333）；只调用主表 `QueryInterface` 的 `x2=NULL` 拒绝分支，验收低 32 位 `-1`。不调用成功 QI。
- activity：最多 5 秒只读 task/mojo 线程、delegate→manager→controller 有限链、runner/句柄一致性和绑定标记；快照非原子，不代表 Core ready。
- core：上述所有检查及 activity 必须通过；实际重定位主表第 5 项必须匹配 `InitilizeBrowsingCore` RVA `0x974bcd8` 和入口指纹。只调用一次：原服务 receiver、有效 JSON（`wmpf_root_dir` 指向本轮 scratch/core-state）、公开 runtime 父路径、稳定自有 observer。所有数据活到进程终止。不调用内部入口、FlueMain、结果回复、析构或 dlclose。

静态证据完整覆盖 185 个 arm64 `__init_offsets` 和 1 个 `__mod_term_func`。数量本身不证明是否能隔离。Windows typedef 也不作为 Mac ABI 的依据。

## 限制和自有夹具

`worker.sb.template` 为默认拒绝策略。文件内容读取限于本轮 0700 worker、指定公开引擎/依赖目录、由 `otool -L` 枚举的系统 framework/dylib、逐文件列出的 dyld shared-cache 分片。根目录只开放 `(literal "/")` 的目录读取以满足 dyld，不开放递归读取。仅 worker 可写；仅本轮指定的自有二进制可 exec。HOME 环境变量不变，网络、其他进程执行、fork、未列明 IPC 默认拒绝。

同一实际 profile 下的自有构造器验证：worker 标记成功，已知 C ABI 返回 42；同级外读 canary、HOME、外写、loopback socket、未知 exec、fork 均被拒。另以 `b5fd99c` 的旧读取规则运行相同自有 fixture，确认同一个 canary 内容可以读到，复现旧规则过宽；该对照不加载引擎，也不读取真实私人文件。内存夹具覆盖空指针、溢出、对齐、源/目标区域跨度和权限。双 address point、版本 leaf、QI 返回位宽与 activity 缺字段/边界均用自有对象验证。

唯一新增的 sysctl 读取权限是精确的 `hw.pagesize_compat`，即旧式 `{CTL_HW, HW_PAGESIZE} = {6,7}`。自有夹具经实际 Core 监督/握手分支验证：删除该规则时 `sysconf(_SC_PAGESIZE)`、MIB、兼容名称均 `EPERM`；添加后均为 `16384`，等于无沙箱自有夹具参考值。现代 `hw.pagesize` 是不同节点，仅允许它不能修复旧式调用；最终策略仍拒绝它及 `hw.ncpu`，没有 hw/kern 前缀、任意 sysctl-read 或写权限。详情见 [页大小因果对照](core-observation.md#页大小因果对照)。

observer 使用六个自有 arm64 trampoline，保留帧/链接寄存器和 16 字节栈对齐，不用 x18。槽 0 精确返回 `w0=0xffffffff`（x0 零扩展），槽 1/2 返回 x0=0；槽 3/4 记录连接/断开通知；槽 5 有界复制事件并总是 `w0=0` 拒绝。最多 64 条记录、名字 256 字节、payload 4096 字节；原始计数、已复制计数、截断和读取错误分别记录。过长 C 名称的长度只是已观察下界，不扫描无界字符串。回调只使用预分配存储与原子发布，不向日志管道写入，不解析业务 payload，不保留引擎借用指针。输出不披露 payload 字节。由父进程在本轮 scratch 创建、立即取消路径的固定大小共享映射保存发布记录；`core_telemetry.c` 仅通过继承 FD 102 传入 helper，开始握手前必须成功附加，未增加沙箱规则。父进程在 wait/reap 后读取已发布槽并检查所有长度，因此 SIGTRAP/SIGKILL 前已完成的回调也可恢复；未发布/损坏记录被跳过，payload 字节仍不输出。该能力已用自有 fixture 的 trap、kill、并发、部分写入、损坏数据和 descriptor 缺失验证；第三次真实观测已恢复本次 wrapper 和 bootstrap 标量，本次没有已发布 observer 记录。它不能恢复历史第二次观测的数据，也不证明回调从未发生。

`bootstrap_capture.c` 是 helper 启动时链接的自有 dylib，只把 `bootstrap_check_in` 原参数传给系统实现一次，保存原 32 位返回值和系统调用后的 errno，发布后恢复 errno。只有运行前核验过的 engine 返回点 `base+0x2bb73ac` 能占用唯一标量槽；不读取服务名、不改引擎指令、不使用 DYLD 环境注入。匹配 ABI 的自有汇编调用者通过与引擎相同的后续 `dlopen(RTLD_LAZY|RTLD_LOCAL)` 加载，转发、errno、错误点、缺失/部分/损坏记录、并发及 SIGTRAP 后恢复均已验证。journal v2 固定 283224 字节，传输和沙箱策略不变。

`core_supervisor.c` 在 Seatbelt 外监督自己 spawn 的子进程组。父进程先收到 begin，通过独立 ACK 管道确认已启动绝对五秒计时，子进程才调用 Core。收到已发布的精确 engine 标量后立即开始回收，否则五秒后 TERM；只给固定 500 ms 打印有界快照，再 KILL 整个自有组并 wait/reap；事件或 wrapper 返回均不续期。加载/前置阶段另有 60 秒上限。进程在发完组信号前不被 reap（waitid WNOWAIT），因此 PID 不会被其他进程复用。相同父进程/沙箱/管道及外层 shell 启动分支已用自有 fixture 验证 wrapper 返回、wrapper 阻塞、SIGABRT、begin 前退出、监督者中断和 shell cleanup；返回与阻塞案例实际 KILL 在 begin 后 5–6 秒之间。日志列出父/子 PID、PGID 并断言监督者不在被杀组内，每例回收后按所持 PID 验证无残留。外层 shell 对自有 Core 监督者另有 70 秒 watchdog，信号/EXIT cleanup 通知并回收它；精确的子进程截止仍由 C 父进程执行。旧监督器的正常、信号、忽略 TERM 和 cleanup 另有回归夹具，身份获取失败不再无界 wait，watchdog 异常退出或逾期由 shell 兜底升级。

退出时清理自己的进程与临时目录。`WMPF_PROBE_DEBUG=1` 打印 profile；仅为排查自有夹具可用 `WMPF_PROBE_KEEP=1` 保留临时产物，使用后应清理。不复制用户私有文件或闭源载荷到仓库。

## 真实结果

已完成三次受限 Core 观测，尚无可用独立宿主。首轮在主线程页大小检查触发 SIGTRAP；自有因果夹具确认唯一 `hw.pagesize_compat` 只读例外后，第二轮公开 wrapper 返回 0，随后 task_thread 在 RVA `0x6433c28` 触发 SIGTRAP。第二轮 callback 和原始 kr 的历史缺失限制保留。第三次是另行授权的最后一次标量观测：wrapper 3.049 ms 返回 0，精确 engine 返回点在 4.711 ms 发布 `kr=1100 / BOOTSTRAP_NOT_PRIVILEGED`，helper 随后 SIGTRAP，父进程回收；没有已发布 callback。本次没有增加沙箱/IPC/网络/文件权限，没有读取服务名。累计次数已用尽，receipt 令脚本在启动前拒绝第四次调用。阶段、证据及剩余 bootstrap 域/端口所有权阻塞见 [Core 观测记录](core-observation.md)、[第三次机器摘要](evidence/core-attempt-3.json)、[历史 bootstrap 定位](async-bootstrap-failure.md) 与 [身份及公开诊断边界](bootstrap-identity-diagnostics.md)。loader、非空 factory、版本数值、活性、Core 提交返回或连接通知均不等于登录、业务 ready、小程序运行或首屏；继续保持 `probe_only`。
