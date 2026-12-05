# Bootstrap 输入、bundle 身份与公开诊断的边界

> 历史阶段记录：下文保留第三次授权之前的证据和限制。后续另行授权的最后一次受控观测已在精确 engine 返回点取得 `kr=1100 / BOOTSTRAP_NOT_PRIVILEGED`，累计三次，未进行第四次。见 [最新 Core 记录](core-observation.md#attempt-32026-12-05受控返回码观测) 和 [第三次机器摘要](evidence/core-attempt-3.json)。该新值不补写第二次历史，实际服务名/域/端口所有权和独立宿主 ready 仍未解决。

接续 [返回码保存点](bootstrap-kr-recovery.md)。本轮复用原任务、同一精确映像和 REA bundle；未再次运行引擎、未改变权限、未查询或注册候选服务。只读公开 bundle plist、静态窗口和仓库源码，并改进独立的元数据诊断及 HTTPS helper 字段保留。

## 调用前输入和覆盖设置路径

已核实的 `bootstrap_check_in` 三个输入是：`x0` 从导入 `_bootstrap_port` 所指全局读取，`x1` 指向已经格式化的本进程服务名，`x2` 是构造器中的本地接收端口输出。

服务名链为 `0x2bb72f8 → 0x1ffbd3c` 返回 pointer/length pair，`0x2bb7300 → _getpid` 提供本进程 PID，格式化调用使用 `%s.MachPortRendezvousServer.%d`，短字符串／堆缓冲选择后传入 `0x2bb73a8`。这里没有将三者与某个 plist 字符串直接比较。

完整获取器的已保存窗口只检查缓存覆盖状态，返回覆盖字符串或默认 `org.chromium.Chromium`，没有直接调用 Foundation/CoreFoundation 的 bundle identifier 查询。在明确限定的 `0x1ff0000–0x2000000` 64 KiB 文本范围内，对覆盖数据页 `0xb95f000` 的 ADRP 及后续地址／load-store 模式检查只命中已知获取器、初始化和守卫状态；**没有定位设置非空覆盖值的写入器**。这是局部模式搜索结果，不是全库无写入器证明；其他地址形成方式、间接写入及范围外路径仍未知。符号表中的目标名称筛选也没有恢复 `SetBaseBundleID` 等可调用定义，仅命中 `_kCFBundleIdentifierKey` 导入。未从“没有符号名”推断实现不存在。

自有 helper 是脚本在 scratch 中用 clang 生成的独立可执行文件；构建没有嵌入 `__info_plist`，源码不设置 bundle ID 覆盖值。传给公共 Core 的 JSON 仅有自有 `wmpf_root_dir`，第二个路径参数是 `/Applications/WeChat.app/Contents/MacOS`。读取这个目录参数不能把 helper 自动变成 AppEx 的 bundle 或获得同样 bootstrap 权限。

可提出的候选是：正常宿主可能在尚未恢复的路径中设置覆盖值、建立合适 bootstrap 域或具备不同注册条件。**目前没有代码证据把 helper process identity 不匹配确认为失败根因。** 不应给 helper 伪装腾讯 bundle ID、增加猜测配置键、调用未知 setter 或按候选服务名试 IPC。

## 公开 bundle 元数据

仅从三个指定公开 plist 读取，未运行对应程序：

| bundle | `CFBundleIdentifier` | `CFBundleExecutable` | `MachServices` |
|---|---|---|---|
| WeChat.app | `com.tencent.xinWeChat` | `WeChat` | 本 plist 无该键 |
| WeChatAppEx.app | `com.tencent.flue.WeChatAppEx` | `WeChatAppEx` | 本 plist 无该键 |
| Resources framework | `com.tencent.flue.framework` | `WeChatAppEx Framework` | 本 plist 无该键 |

标识来自 [机器摘要](evidence/bootstrap-identity-diagnostics.json) 所列路径和 SHA。缺少 `MachServices` 键不排除程序化注册、其他公开配置或不同 bootstrap 域；它也不是沙箱拒绝的直接记录。候选服务名前缀与 bundle ID 不同这一事实本身不构成错误。

Mac `DiscoverAt` / `MacEnvironment` 现在附带 `appex_bundle_id`、`appex_executable`，各明确 framework 候选附带自己相邻版本 plist 的 `bundle_id`、`executable`；GUI 展示这些静态标识。缺失 plist 保持空值，不继承其他 bundle 身份。能力文案修正为当前 `probe_only` 和已知 bootstrap fatal 阶段，不再保留早期“只读前八个未知候选”的过时表述。此功能不加载引擎、不接入微信进程，也不将 metadata 称为运行时服务身份。

## 已有公开诊断机制

已保存的官方 PC OpenSDK 指南（“返回值格式定义”）将 `actionId` 定义为当次操作 ID，可辅助定位问题。当前 HTTPS helper 原先只保留 `errcode`，丢失该 ID；现增加可选 `sdk_action_id`，在 Promise resolved／rejected 对象中保留文档支持的字段。错误码只接受安全整数；关联 ID 限定 1–256 可打印 ASCII 字符，含本次 ticket／CSRF 值时丢弃。原始 `errmsg` 和未知嵌套数据不输出。代码与边界测试均用 `.test` 域名及 stub，未访问真实 SDK、微信或业务服务。它帮助将来获权网站的支持定位，**不提供独立宿主的内部 bootstrap 返回码**。

现有只读环境发现、显式 loopback CDP 和版本 leaf 提供各自范围的诊断；已选择的引擎导出清单不包含经确认的内部错误读取接口，但清单本身并不穷尽。Windows `hostcpp` 与桌面“导出诊断”走独立的 runtime/sidecar 会话、进程／账号汇总，并非当前 Mac helper 的公开错误接口；本轮没有调用它，也没有读取相应会话、账户或 profile。

因此，本轮没有发现一条已确认、受支持、可在不运行真实引擎的条件下取回历史 `kr` 的接口。不能因 OpenSDK 有 `actionId` 就拼接成引擎日志合同，也不能直接尝试未知导出、vtable slot 或 `FlueMain`。

## 下一次真实观测所需的唯一新增信息

本轮不执行下一次真实调用。若以后另行明确批准受限观测，**唯一需要增加的信息是同次失败的原始 `kr` 低 32 位**；已有日志／快照若补齐它则不需要新运行。

准确观测点有两个等价选择：`0x2bb73ac` 返回值保存处的低 32 位，或经调用链和映像验证的日志对象 `+0x12c` 四字节。后者在已匹配 fatal 路径中可由 `0x6433c28` 的上下文对象寄存器定位，但原始上下文及内存必须真实采集，地址推算不代替内容。

所需变化是**自有 helper 的定点标量采集合同**，不是放开 `mach-register`、切换 bundle ID 或修改 JSON。任何实现都须先用自有 fixture 证明地址验证、仅四字节安全读取、有限发布及失败关闭，并明确是否需要改变自有异常处理；不能假设 Mach 读取或日志函数在信号处理器中天然安全。现行 journal 只提供传输存储，没有这个内部采样入口。当前没有批准第三次 Core、hook/patch 或附加，因此本轮未写入、安装或执行这类采集器。

在该数值和 bootstrap 域／注册来源尚未恢复前，证实的技术门槛仍是 `bootstrap_check_in != KERN_SUCCESS`；实际服务名、具体返回码与失败根因保持未知。公开身份诊断和 SDK 关联 ID 的改进可以独立交付，均不代表独立宿主 ready 或小程序可运行。

新增 REA Evidence：`ev_5ea637256e44bdfdb7e75110805eef847a6b9521b6c5278a19e29066caa52010`、`ev_be486645ed6a2667fc46c0ba5a5362c4aa88cd74196e27a2e194663c7a478a5a`。有限 `FlueMain` 入口窗口仅作为静态比较，没有调用；未据入口片段宣称恢复完整初始化。完整指令和私人诊断不提交。
