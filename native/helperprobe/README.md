# 自有隔离 helper 实验

此实验只构建并运行仓库自己的 C dylib 与 helper。可选的 engine 阶段会在独立、自限时的子进程里加载**本机已经安装的公开 WeChat.app bundle 文件**；factory 模式只调用一次经过 arm64 反汇编核对的 `GetBrowsingService` 无参入口。返回对象只按目标版本契约读取两个 vtable address point 和有限方法前缀；contract 模式另核验两个无状态版本导出，并只调用主表 `QueryInterface` 的已验证 `x2=NULL` 拒绝路径。不调用未知 C++ 方法/析构对象、不启动小程序。不会复制其闭源二进制，不附加或注入正在运行的微信进程。

## 可复现实验

```bash
bash native/helperprobe/run-macos-fixture.sh
bash native/helperprobe/run-macos-fixture.sh --engine-dlopen-symbol-probe
bash native/helperprobe/run-macos-fixture.sh --engine-factory-probe
bash native/helperprobe/run-macos-fixture.sh --engine-contract-probe
bash native/helperprobe/run-macos-fixture.sh --engine-activity-probe
```

这些模式都先做自建 fixture，再核对本机 app 与引擎身份：WeChat 4.2.1、AppEx `CFBundleShortVersionString=2.5.9.26333`、`CFBundleVersion=9.26333`、资源映像 SHA-256 `c59e0b786d935aa1efeb3c0c9b1d051018af328236a3c279ba01ce80cdf35736`，并要求 Apple `codesign --verify --strict` 通过、签名 identifier `com.tencent.flue.framework` 与 Team ID `5A4RE8SF68` 匹配。身份不符时拒绝加载。目标来自公开 Resources 路径，而不是 Frameworks 下的同名小壳。`--engine-dlopen-symbol-probe` 只检查加载和导出；`--engine-factory-probe` 另多调用一次 `GetBrowsingService`，读取版本固定的双 address point 及主表前 8 项，但不调用未知槽；`--engine-contract-probe` 在同一校验后调用两个无状态版本导出，并只执行主表首项 `QueryInterface` 的固定名称、空输出拒绝路径，期望 32 位 `-1`；`--engine-activity-probe` 先完成上述最小查询，再在最多 5 秒内只读快照 factory 对象图的已确认线程/runner 字段，不调用 Core、成功 QI、FlueMain、私有方法、handler 或 TLS bootstrap。

## 沙箱边界

`worker.sb.template` 是版本控制内可审查的 Seatbelt 策略；每次运行将仅本轮自建的两个 helper 路径与随机 scratch 路径代入实际 profile。策略 `deny default`，只许可执行这两个 helper；允许读取系统/公开应用文件，但显式拒绝读取 `/Users`、`/Volumes`、`/private/var/folders`、`/private/tmp`；只许可写入 0700 随机 worker 目录；拒绝网络。HOME 环境变量不变，fixture 验证读取 HOME、写 worker 外文件和创建 loopback 网络 socket 均被拒绝。Mach 服务访问、fork 与其他未列明能力在默认拒绝之下。

探针最多等待 fixture 15 秒、引擎加载/工厂 60 秒；trap 清理自己的 watchdog/helper 并删除整个临时目录。`WMPF_PROBE_DEBUG=1` 会打印渲染后的实际 profile，但正常结果不保留临时日志或 profile。实验结果应记在受信任的开发记录中，不把私有环境绝对路径、微信用户数据或引擎副本输出到仓库。

## 已观察结果和边界

- 自建 dylib 的构造器在 worker 内成功写入标记；明确定义的 C ABI `int(int,int)` 调用返回 42。
- 同一构造器尝试在 worker 外创建文件、读取 `$HOME` 和创建 loopback UDP socket，均收到拒绝；fixture 进程退出后标记、报告、二进制、profile、父目录与子进程一并清理。
- 自建 fixture 还验证探针拒绝空/零长度输入、地址溢出、源/目标未对齐、超出 16 项上限的读取、`PROT_NONE` 源区域、只读输出缓冲区，以及源或目标跨度跨 Mach VM region；只有源和目标跨度都各自完全处于单个适当权限的区域内才会使用 `mach_vm_read_overwrite`。
- 自建 fixture 还以一个小型自有 vtable group 验证主/次 address point 的字段布局、次表前置 `-8/0` 元数据、只读权限、版本 leaf 和 `QueryInterface` 空输出拒绝的 32 位返回宽度；这只是自有 ABI 夹具，不是官方引擎的接口实现。
- 版本匹配的公开 AppEx Resources 映像在同一 profile 中 `dlopen(RTLD_LAZY|RTLD_LOCAL)` 成功，`GetBrowsingService` / `FlueMain` 两个导出通过 `dlsym` 确认为存在，helper 正常退出。
- arm64 静态反汇编显示 `GetBrowsingService` 不读取调用方参数；若内部单例为空，它为一个 `0x1f0` 字节对象分配空间并调用内部初始化，再将全局指针经 `x0` 返回。按这一最小 C ABI 观测，在同一限制 profile 内调用一次后，helper 报告 `factory_call=returned; result=non_null` 并在 60 秒内退出。随后只读对象的两个 vtable address point：主表 RVA `0xb4aedf8`、次表 RVA `0xb4aeef0`，次表为主 address point `+0xf8`；校验两个 address point 只读、同属目标 image，并读取主表前 8 项。主表第 0 项精确匹配已核实的 `QueryInterface` RVA `0x974b1d0`，其余项只记录 image-relative RVA，不调用未知槽、不析构对象。
- `--engine-contract-probe` 在同一版本、摘要、签名、沙箱校验后，先以指令指纹核验并调用无状态 `GetAppletPublicLibVersion`（返回 `1667`）和 `GetXwebVersion`（返回 `26333`）；再核验 `QueryInterface` 首项及 `0x974b354` 的空输出拒绝分支，只以有效固定名称 `IAppletManagerV3`、`x2=NULL` 调用，按 `int32_t` 验收 `-1`。这些数字是最小契约指纹，不是应用 ready、SDK ready、登录成功或首屏成功证明；成功 QI 分支、其他名称、其他槽、初始化、析构和业务接口均未调用。
- `--engine-activity-probe` 在完成版本 leaf 与 `QueryInterface` 空输出拒绝验证后，最多观察 5 秒，只通过受控 `mach_vm_read_overwrite` 读取 factory 对象图的明确字段：`root+0x20` task thread ID、`thread+0xc8 → delegate+8 → manager+0x30 → controller` 有限链、`controller+0x210 == root+0x28`、`controller+0x180` 的绑定字节、`controller+0x1a0` 句柄首字段，以及 `root+0x30` mojo thread ID 和 `root+0x38` 非空标记。每个字段先做边界/权限检查；线程对象、delegate、manager、controller、runner 和 mojo 对象的 vtable 只验证属于同一引擎 image 且只读，不调用任何方法。当前公开版本第 2 次快照、约 15 ms 观察到全部标记：task/mojo thread ID 分别为 `105360886` / `105360887`，均不同于 helper 主线程 `105360879`；绑定字节为 `1`，两个 runner 一致，句柄首字段匹配 runner，`root+0x38` 非空。快照非原子，超时会报告 `unobserved`；活性标记不等于任务 return、Core/Mojo ready、TLS 已直接读取或业务首屏。
- **`dlopen`、工厂和活性快照都是动态执行/观察行为**：会运行 dyld / 映像初始化及工厂初始化代码；受限加载不是纯静态分析，也不证明这些代码的全部副作用都已穷尽。没有观察登录、IPC、目标页面或生命周期。非空不透明指针与活性标记均不等于宿主可用。线程不在 helper 内析构或 `dlclose`，由隔离父进程统一回收。

静态分析的初始化计数另由 REA Evidence 记录为 185 个 arm64 `__TEXT,__init_offsets` 项加 1 个 `__DATA_CONST,__mod_term_func` 项，完整分页覆盖；数量本身不是停工依据，也不替代动态副作用/ABI 证据。Windows `hostcpp/main.cpp` 的 typedef `void* (*)()` 只描述 Windows host 对其引擎版本的假设，**不能证明 macOS 同名符号的 ABI**。这次调用由该 Mac 二进制自己的 arm64 函数体与本地 ABI 约定支持，不从 Windows 声明推断。未确认返回对象的接口、生命周期与初始化副作用之前，只读取上述经范围/权限/image 验证的少量元数据，不访问其余对象字段、不调用任何方法或析构对象，也不调其他未知接口。
