# macOS 原生版（实验预览）

本分支保留 Go core、MCP 与 Wails 前端，并新增一个真正的 Darwin 桌面构建。它**不是** Windows 版经虚拟机、Wine 或远程 Windows 转接的方案；当前采用依托本机正常安装的 WeChat.app 的原生工作台路径。

## 构建与启动

要求 macOS、Go 1.24+、Xcode / Command Line Tools（Cocoa、WebKit、CGO）。项目已用本机 Apple Silicon arm64 工具链验证；x86_64 为可选构建目标，须另行在 Intel 设备或兼容工具链上验收。

```bash
cd native
./build-macos.sh arm64
open build/macos/WMPFWorkbench.app
```

产物位于 `native/build/macos/WMPFWorkbench.app`，该目录被 Git 忽略。构建脚本拒绝覆盖既有 app bundle；要重建时，先人工确认并移走该输出目录。脚本创建未签名的本地 `.app`，没有 Developer ID 公证，不适合作为可直接分发的发行包。

自检窗口可用：

```bash
open -W "$PWD/build/macos/WMPFWorkbench.app" --args -selfcheck
```

构建/测试：

```bash
cd native
go test ./...
```

`build-macos.sh` performs the production-tagged Darwin build and adds Wails' required `UniformTypeIdentifiers` framework link flag.

## macOS 当前实际能力

| 能力 | 状态 | 说明 |
|---|---|---|
| 原生窗口 | 可用 | Wails v2 / Cocoa / WebKit，不依赖 Windows runtime、PE `.syso` 或 `.exe` bundle |
| 本机环境发现 | 可用 | 只读已知 WeChat.app 路径和公开 Info.plist；显示 WeChat / AppEx 版本、架构与 Framework 文件候选。不会扫描聊天、登录数据库、缓存或运行进程 |
| 打开正常微信 | 可用 | 用户点击后由 `/usr/bin/open -a` 激活已发现的 WeChat.app；工作台不退出微信、不注入、不改签 |
| 手动小程序启动 | 外部操作 | 在微信里由用户自己打开有权测试的目标；工作台不把“请求打开”冒充“窗口/首屏 ready” |
| DevTools/LanDebug 连接 | 有条件 | 连接用户显式输入的 `127.0.0.1` / `[::1]` HTTP(S) 或 WebSocket endpoint；不扫描端口，只管理工作台建立的 CDP socket。真实 Mac 微信调试端点未验收 |
| PC OpenSDK 自动拉起 | 未配置 | 官方能力要求获权网站应用、登记 HTTPS origin、一次性 ticket、目标原始 ID 及受接受的签名进程。没有这些配置时不调用、不伪造 `wails://` origin |
| 独立 WMPF 宿主 | 未验证/不可用 | 本机引擎导出仅为静态证据；Mac ABI、工厂初始化、登录/IPC 与业务首屏均未验证，不加载腾讯闭源引擎 |
| 登录、在线搜索/导出 | macOS 工具不暴露 | 沿用 Windows Rust sidecar/登录身份链尚无本机验收；不会后台启动 PE sidecar |
| 离线包解密、缓存索引 | 暂不可用 | 现有解密器是 Windows exe 且会扫工作台 runtime-profile；Mac 明确禁用，待实现只接收用户显式包副本的原生解析流程 |
| MCP | 可用（loopback） | MCP 服务仅在现有配置绑定 `127.0.0.1` 时自动启动；启动时不会接受/启用局域网监听。仅发布当前平台允许的离线搜索、状态与 CDP 工具 |

### 显式调试连接

在「macOS 原生」页面先使用系统按钮打开微信，再由用户手动打开目标。若用户已通过合法且受支持的方式获得本机调试 endpoint，可填入 HTTP 发现地址（例如 `http://127.0.0.1:9222`）或 WebSocket 地址。请求会先检查 loopback，再连接；来自 HTTP `/json/list` 的 WebSocket 地址也会二次校验。任何 DNS 名称、公网/局域网地址、凭据 URL 都拒绝。

连接 `Runtime.evaluate` 成功仅代表 CDP 协议可响应，不代表目标身份正确、业务 ready、Network 请求体可读、插件/worker 可调试。断开按钮只关闭此工作台创建的 socket，**不结束微信或小程序进程**。

CLI/MCP 的 `cdp_connect` 接受同样的 loopback 限制。Mac 上不提供 launch、登录服务、下载、账号操作、`taskkill` 或 Windows 进程树管理。

## 数据与安全边界

默认工作数据存放在 `~/Library/Application Support/WMPFWorkbench`，不写进只读 app bundle。可用 `WMPF_HOME` 或 `-root` 显式选择开发目录。`WMPF_WECHAT_APP` 可指定一个 WeChat.app 路径；发现只读取该 app 的公开 Info.plist 与静态文件元数据。不遍历 `~/Library/Containers`、`~/Library/Application Support/com.tencent.xinWeChat` 或微信账号/聊天数据库。

本实现不关闭 SIP、不附加或注入微信、不读取微信进程内存/凭据、不改签官方 app，也不下载或分发官方闭源引擎。CDP 目标只应是用户有权测试的本机目标。

## 下一步需要的验证

1. 网站应用开通 PC OpenSDK 权限后，验证官方 HTTPS 页面、服务端一次性 ticket、目标原始 ID、进程签名和实际 Mac 客户端行为；通过前不启用自动拉起。
2. 获得一个合法、可重复的本机 DevTools/LanDebug 测试端点后，用真实 fixture-like target 验收 `Runtime.evaluate`、console、脚本与 Network 各自能力；不把一个能力推及其他能力。
3. 对独立宿主先另做授权的自有 helper ABI/工厂实验；不对 WeChat.app `dlopen`、附加或注入。
4. 实现显式文件输入的原生离线 wxapkg 工具，替代现有 Windows helper/runtime-profile 扫描路径。
5. 在 Intel Mac 单独构建并运行 x86_64 `.app`；签名、公证和正式分发需要用户自己的 Developer ID 团队及权限。
