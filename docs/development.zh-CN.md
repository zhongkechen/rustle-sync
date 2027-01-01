# 本地开发与测试

[English](development.md) | 简体中文

## 开发入口

在仓库根目录创建并激活 Python 虚拟环境，以可编辑模式安装命令行程序。需要测试 Rust 时再执行最后一条构建命令。

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e ./python
cargo build --locked --manifest-path rust/Cargo.toml
```

在 Apple Silicon Mac 上从源码构建本地 macOS 安装包时，安装 OpenSSL 3 并在仓库根目录运行打包脚本：

```sh
brew install openssl@3
bash packaging/macos/build-dmg.sh
```

构建会生成 `dist/rustle-sync-<版本>-macos-arm64.dmg` 和 `.sha256` 校验文件。从源码构建 Linux 独立二进制请参见 [Linux 打包指南](../packaging/linux/README.md)。开发构建不是发布包；安装已发布版本参见[安装与运行模式](installation.zh-CN.md)。

共用打包资源统一在仓库根目录的 [`resources/`](../resources/) 中维护：[`assets/`](../resources/assets/) 保存 Web 界面资源，[`sql/`](../resources/sql/) 保存唯一的 SQLite 建表脚本。Python 和 Rust 的源码目录通过符号链接引用这些资源，发布包各自包含所需文件；位于 [`packaging/containers/`](../packaging/containers/) 的容器构建直接从该目录复制。在 Windows 上从源码开发时，请启用 Git 的符号链接支持。

| 功能 | 入口 |
| --- | --- |
| 目录清单、下载和续传 | [manifest.py](../python/rustle_sync/manifest.py)、[download.py](../python/rustle_sync/download.py)、[resume.py](../python/rustle_sync/resume.py) |
| 发布、落盘和本地过滤 | [publish.py](../python/rustle_sync/publish.py)、[filesystem.py](../python/rustle_sync/filesystem.py)、[ignore.py](../python/rustle_sync/ignore.py) |
| 守护进程、管理接口和界面 | [daemon.py](../python/rustle_sync/daemon.py)、[http_api.py](../python/rustle_sync/http_api.py)、[webui.py](../python/rustle_sync/webui.py) |
| 本地状态和索引 | [store.py](../python/rustle_sync/store.py)、[index.py](../python/rustle_sync/index.py)、[sqlite_store.rs](../rust/src/daemon/sqlite_store.rs) |

## Windows 启动基础验证（仅开发）

当前尚不支持 Windows 原生同步。作为
[#110](https://github.com/zhongkechen/rustle-sync/issues/110) 的首个打包步骤，
Windows x64 runner 在全新环境中构建并安装 Python wheel。使用 PowerShell 7
和 Python 3.13 或 3.14（x64），在仓库根目录执行：

```powershell
./packaging/windows/test_python_wheel.ps1
```

即使 Git 将符号链接检出为普通文件，该脚本也会从 `resources/` 复制唯一的
Web UI 资源、SQLite 建表脚本以及 TLS 参数。脚本在临时目录中构建 wheel，
在源码目录之外安装，并验证可执行文件的版本、帮助、子命令发现、配置检查以及
打包资源的完整字节内容，并实际验证已安装的 cryptography/SQLite 认证及建表和重新打开。已安装 wheel 还运行
签名清单、分片元数据、目录分页、忽略规则、版本顺序和共享状态记录的可移植实现测试。
后者在内存数据库中使用实际 SQL 记录方法和规范 schema（不启用原生磁盘初始化器），
验证签名索引、选择路径、扩展字段保留和根目录身份记录。POSIX 所有者同步、原生分片缓存、
磁盘守护进程状态及 POSIX 根目录观测不可用时明确拒绝，并未启用 Windows 同步。运行时操作在访问状态目录或启动网络监听之前明确拒绝执行。
Windows 基础验证工作流不替代现有的 Linux/macOS 必需检查，也不发布版本。

Windows MSVC Rust **配置检查基础版** 与 Unix 守护进程共用命令行参数定义及启动配置
校验器。在 Windows x64 上安装 PowerShell 7、Python 3.13、rustup、MSVC 构建工具及 Perl 后执行：

```powershell
./packaging/windows/test_rust_cli.ps1
```

脚本复制规范 Rust 前端资源、SQL 建表脚本、TLS 参数及测试向量，使用锁定依赖和
`x86_64-pc-windows-msvc` 工具链构建及测试，在 Windows 运行共享 bencode、标准共享密钥、哈希/AES 和签名清单
测试（含篡改拒绝），验证源码包资源与 PE 架构，并在源码
目录之外运行实际 Release 模式可执行文件。使用目标级 `-C target-feature=+crt-static`
静态链接 MSVC C 运行库，并校验两个可执行文件变体的普通及延迟加载 PE 导入表，仅允许
明确列出的 Windows 系统库。支持帮助、版本、五个子命令的帮助和启动配置检查；同步
操作在读取状态、密钥或绑定端口前明确拒绝执行。脚本另行使用
`--features windows-native-deps-probe` 构建实际可执行文件的开发验证版本，
采用锁定的 OpenSSL 绑定和 vendored 源码（Cargo.lock 新增的 `openssl-src` crate），
以及 Unix 同款的 bundled SQLite。锁定的 Windows OpenSSL 源码版本独立于
系统版本，并不确定发布版本依赖或代表 TLS 互操作性已验证。编译使用 MSVC
及 Perl，验证版本不使用 NASM，避免额外构建依赖。将仅有可执行文件的副本移至空目录，
使用只包含系统路径的 PATH 运行，检查依赖符号实际属于该可执行文件、AES-GCM
及篡改拒绝、验证过的本地 TLS 连接、规范 SQLite schema 建表和重新打开，并清理临时
数据库。两个可执行文件均拒绝直接或延迟加载额外 MSVC 运行库、OpenSSL 及 SQLite DLL，
并以系统 PATH 运行；ZIP 仍为开发版，不安装或发布正式版本。这是更强的依赖证据，
并不等同于全新 Windows 虚拟机安装验收；完整运行及干净机器的验收仍需单独进行。
完整 Windows 同步后端、文件系统与网络操作和原生互操作验证仍由
[#109](https://github.com/zhongkechen/rustle-sync/issues/109) 跟进。

### Windows 开发版 CLI ZIP（不是安装包或正式版本）

作为 [#121](https://github.com/zhongkechen/rustle-sync/issues/121) 的初始打包验证，
使用前述工作流实际生成的 MSVC 配置检查可执行文件，可在临时目录内构建和验证
开发版独立 CLI ZIP：

```powershell
./packaging/windows/test_rust_cli.ps1 -ValidateDevelopmentZip
```

PR CI 自动执行此可选检查。它校验源码和可执行文件版本、AMD64 PE32+ 架构，并
打包程序、MPL-2.0 许可证、开发版说明以及文件摘要清单。验证 SHA-256 校验文件、
ZIP 文件集合与全部内容，并在全新目录中运行解压的可执行文件。对于相同的输入
字节，ZIP 字节可重复，不代表 Rust 编译产物本身可重复。此基础版无需前端资源、
SQL 建表脚本或 TLS 参数，这些规范资源仍在源码包中单独验证。任务清理阶段删除
临时 ZIP；不会签名、安装、上传 GitHub、发布或修改 PATH。

仅用于本地开发，可检查已构建的 MSVC 基础可执行文件，并将临时 ZIP 保存在新目录：

```powershell
python packaging/windows/cli_bootstrap_zip.py ./rustle-sync.exe ./development-output
```

可选的 `--tag vX.Y.Z --ref refs/tags/vX.Y.Z` 参数只校验预期标签与源码版本是否
一致，不会发布任何版本。生成的压缩包始终标记为开发版；脚本拒绝在实际标签工作流
中运行，也拒绝已启用同步功能的可执行文件。SHA-256 只能校验完整性，不是可信发布者
签名。正式 Windows 版本仍需经验证的完整守护进程和 CLI、托盘应用与每用户安装包、
可信 Authenticode 签名及时间戳、签名及最终校验和验证，以及干净 Windows 虚拟机的
安装、同步、升级和卸载实测。WinGet 另行评估，须在首个直接下载版本行为验证之后。

## GitHub issue 和 PR 标签

参见 [GitHub issue 和 PR 标签](../CONTRIBUTING.zh-CN.md#github-issue-和-pr-标签)。

## 测试组织

- **共用黑盒测试：** 仓库只有一套共用的 E2E 黑盒测试集，位于 [`e2e/`](../e2e/)，从程序外部验证可观察的行为。新增测试优先写成黑盒测试。所有黑盒用例必须加入当前测试集，本地和 CI 均通过同一个入口 [`e2e/run.py`](../e2e/run.py) 运行。通过入口参数筛选用例和端点组合，不另建测试集、独立脚本或测试入口。
- **实现专属白盒测试：** 必须直接访问内部函数、状态，或需要公开接口无法覆盖的故障注入时，将用例加入该实现现有的 Python 或 Rust 白盒测试集，不另建测试集或入口。夹具和辅助代码可以服务于现有用例，但不能作为独立的测试入口。

## 运行实现测试

在仓库根目录分别运行 Python 和 Rust 测试。

```sh
python3 -m unittest discover -s python/tests -v
cargo test --locked --manifest-path rust/Cargo.toml
```

Python 测试不需要第三方同步客户端。请留意结果中是否有平台相关用例被跳过。

[ADR 0005 写授权截止点测试向量](../resources/vectors/adr0005-cutoff.json)用同一份已验证的历史数据检查两种实现。匹配仅表示可接受历史证据；历史缺失或超出处理上限时，推迟判定。这些是组件测试，不验证凭据、实际连接的授权或文件落盘。[ACL 历史向量](../resources/vectors/adr0005-acl.json)检查缺失修订时推迟判定、重放不回滚、分叉须显式解决。测试只对已认证的输入分类，不验证签名或实际应用 ACL 变更。[邀请向量](../resources/vectors/adr0005-invitation.json)检查认证后的首次预留、绑定重试和终止拒绝。独立的 SQLite 组件测试让两个邀请记录更新同时竞争同一份磁盘记录，并检查事务回滚和重新打开后的结果。它使用 v1 的现有表和合成数据，并验证普通高级共享的记录不受影响；不验证保护卷入组、签名决定或网络认证。未来从 advanced 切换到 advanced-pq 仍使用存储 v1；这些向量不验证该切换，也不验证从已停机的 Resilio 节点导入。

[写授权连续性向量](../resources/vectors/adr0005-grant-continuity.json)使用已认证的 ACL 摘要检查从快照引用的修订到已接受的最新修订之间的同一授权。修订形状不合法（根修订含前驱、非根修订缺少前驱、自引用或不同 epoch 重用同一摘要）时拒绝。历史缺失或超出处理上限时推迟判定；已关闭的授权仅可提供历史证据，且不得用同一 ID 重新开启。这些测试不验证摘要的签名、初始授权 ID 的唯一性，不在实际会话中执行撤销，也不授权快照落盘。

[入组决定策略向量](../resources/vectors/adr0005-enrollment-decisions.json)要求请求仍有效且匹配，并且两项签名验证均通过，才可准备保存拒绝或检查审批凭据。向量只测试决定策略，不测试密码学验签、持久化或实际入组。

[已关闭写授权的本地分支审查向量](../resources/vectors/adr0005-closed-heads.json)检查同一已关闭授权的全部保留本地分支头，使用一次有界的签名截止点祖先搜索。撤销必须已经生效。若所有分支头均已证明属于历史记录，则没有被排除的本地分支；若完整搜索后发现被排除的分支，必须保留编辑和检查点，暂停自动发布和有争议的安装。若历史缺失或超出处理限额，则推迟审查并同样保留数据。这只是对已认证摘要的组件判定，不实际应用撤销、持久化冲突或授权安装。

[签名原语向量](../resources/vectors/adr0005-signature-primitives.json)使用同一组任意测试字节验证独立的真实 Ed25519 和纯 ML-DSA-65 签名（FIPS 204 ML-DSA，空上下文）。两端都检查有效签名、缺失或错误长度、消息或签名被篡改、固定公钥被替换，以及两份签名针对不同消息的情况。ML-DSA 密码库不支持时不得产生接受结果，旧构建无需为运行组件测试增加依赖。Rust 测试通过 RFC 9881 规定的不带参数的 SubjectPublicKeyInfo 对象标识符导入原始公钥。这些字节不是应用层规范消息或协议域分隔编码。该原语探测不足以证明密码库适用于入组，特别是 Ed25519 点和签名的严格验证：接受简单单位元公钥及 R 为单位元、S 为零的签名的密码库不能视为满足要求。协议构造、严格验证、独立审查和实际连接认证的验收条件仍未满足。两种守护进程均不开放 advanced-pq。

[入组决定绑定草案向量](../resources/vectors/adr0005-enrollment-binding-draft.json)从本地待审批请求构造有界的规范消息，包含草案专用的入组决定域、协议与版本、固定算法套件、共享与邀请标识、决定值、两种访问公钥及可选的完整文件公钥对。组件采用规范 bencode 和消息字节精确匹配；任何绑定字段改变都会改变待签名字节。草案将套件名称与邀请标识限制在 64 字节以内，并检查公钥长度。这些是待审查的组件编码，不是已经批准的网络或磁盘契约。仍须独立验证公钥有效性、待审批请求身份与两份签名；字节匹配不授予访问权限，也不消耗邀请密钥。 本地测试中 Python cryptography 50.0.0 密码库接受了单位元公钥及 R 为单位元、S 为零的 Ed25519 签名，因此此组件不把匹配结果视为签名验证，也不开放授权。

### Windows 传输桥接和监听套接字基础

Rust 的 uTP 和 Relay 内部字节流使用同一个桥接抽象。Unix 仍使用匿名套接字对。
Windows 使用仅绑定 IPv4 回环地址的临时监听器（绑定前启用
`SO_EXCLUSIVEADDRUSE`），只接受与仍保持打开的主动连接在内核报告的两端地址上
完全匹配的连接，丢弃其他连接，限制建立连接的时间，并在返回套接字对之前关闭监听器。
这不改变远端对端地址，也不将远端传输方式切换为 TCP。Python 已使用可移植的
`socket.socketpair()` 接口，无需改变网络协议。

Windows 上，两种实现的普通对等端及 Hub 监听器均使用独占 TCP、UDP 套接字。
普通竞争绑定以及 WinSock 的 `SO_REUSEADDR` 均不能夺取已占用端口。
明确请求双栈的 IPv6 通配地址在绑定前清除 `IPV6_V6ONLY`，启用失败时返回错误。
显式地址保持原地址族；启用 IPv6 时，对等端的 IPv4 通配地址可尝试双栈，失败后退回原 IPv4
通配地址。在 Windows 上禁用 IPv6 且指定 IPv6 通配地址时，TCP 和 UDP 均限制为 IPv6。
Unix 保留原监听选项，LAN 组播及广播套接字仍使用独立复用策略。
同一数字端口的 TCP 和 UDP 可以同时由对等端持有；uTP UDP 端口被占用时可退回同地址族的自动分配端口。
Windows 上 Tracker 在发布前必须同时保留实际 TCP/UDP 端口（没有独立公布的 UDP 回退端口）。
省略 `dht_port` 或指定实际 uTP 端口时，DHT 和 uTP 复用同一套接字；指定 0 或其他可用端口时使用独立套接字。
uTP 在窗口关闭时通过平台桥接探测 EOF，不消费待处理的字节。

发生端口冲突时，应核对实际占用进程、地址族以及 TCP/UDP 绑定（例如 Windows 的
`Get-NetTCPConnection` 和 `Get-NetUDPEndpoint` 中的 `LocalPort`；不要终止不属于自己的进程）。
双栈通配地址同时保留两个地址族；两个限定地址族的套接字可在相同数字端口共存。
查看启动日志与 `/sync.conf`，不要把配置值或请求的 0 当成实际绑定端口。
独立 DHT 端口不可用或两次 uTP 绑定均失败时，现有守护进程的失败策略存在差异
（Rust 返回错误，Python 记录监听不可用）；原生启动/关闭的协调及失败策略一致仍属 #557 待办。

在完整 Windows 后端可构建和运行之前，可以用临时的独立 manifest 在原生 Windows
编译并执行**相同的生产 Rust 模块及单元测试**：

```powershell
cargo test --locked --manifest-path rust/platform-tests/bridge/Cargo.toml --target x86_64-pc-windows-msvc
python -m unittest discover -s python/tests -p test_socket_binding.py -v
```

[Windows 传输桥接检查](../.github/workflows/windows-ci.yml)运行这些单元测试，
覆盖独占绑定、拒绝错误连接、建立连接的截止时间、非阻塞读取、大数据传输和半关闭。
UDP 测试在同一通配监听套接字上使用真实的 IPv4、IPv6 回环数据报进行双向通信，通过克隆的句柄
核对源端口不变，并测试显式地址族绑定；没有其他监听器作为回退，也不跳过任一地址族。
两种语言的 TCP/UDP 绑定测试覆盖实际跨地址族端口竞争、限定地址族共存、回环数据、UDP 回退/复用/独立端口选择，
以及没有活跃连接时释放并重新绑定监听器。Rust 还检查 Tracker 组合分配失败后释放其 TCP 套接字。
独立测试集还编译原生 Rust uTP 生产端点模块（原有 Unix 调用方共享可移植的系统随机数及映射地址规范化）。
测试启动使用本项目绑定及 uTP 模块的真实 Python 端点，只运行 Rust→Python、Python→Rust 两个方向。
每个发起方在同一个双栈通配 UDP 套接字上通过 IPv4、IPv6 连接，UDP 使用实际 TCP 监听端口；
两端核对识别的对端端口和地址族，双向传递并核对完整的 128 KiB+17 字节载荷及 FIN/半关闭。
需要 Python 3.13（如有需要设置 `RUSTLE_TEST_PYTHON`）。该传输测试不运行 Tracker/DHT 协议发现、TLS、守护进程或共享同步。
这些是生产模块测试，不是运行中的 Windows 守护进程或已安装 Hub；#557 与 #116 仍须完成原生已安装客户端/Hub E2E、
活跃连接关闭并重新绑定、公布端口和失败策略验收、网络接口与路由发现及网络变化。
正常 Rust 测试集可在 Windows 运行后，即可直接通过该测试集执行这些用例。


### Windows 已连接套接字等待

两个实现均使用有截止时间的套接字等待，以及仅查询状态的 Relay 注册归属检查。
Windows 后端使用 Winsock `WSAPoll`，而非 POSIX 文件描述符。就绪信号包括终止事件：
实际拥有套接字的读取方仍通过正常 I/O 区分数据、半关闭和连接重置。Relay 注册查询
不读取记录，也不改变共享套接字的模式或超时；不确定的查询结果不得作为替换仍在线
注册的依据。Rust 的 uTP 桥接端在*已设为非阻塞*的单读取方端点上使用单字节
MSG_PEEK，以免在拥塞窗口关闭时误将待发送数据判断为 FIN。Rust 标准 TLS 握手的
等待使用统一的单调时钟截止时间；入站握手在空闲期间每隔至多 250 毫秒检查暂停或停止。

[原生套接字等待检查](../.github/workflows/windows-ci.yml)使用真实套接字
测试生产模块，覆盖截止时间、取消、未读数据、异常关闭、半关闭、反复连接/断开，
以及受限缓冲区和慢速读取下的双向 2 MiB 数据传输。在原生 Windows 运行：

```powershell
cargo test --locked --manifest-path rust/platform-tests/socket-wait/Cargo.toml --target x86_64-pc-windows-msvc
python -m unittest discover -s python/tests -p test_socket_wait.py -v
```

以上检查不会启动 Windows 守护进程或 Hub。#558 仍需两个已安装的后端及 Hub 通过
共享 TCP、uTP、Tracker 和强制 Relay 测试（包含实际传输路径验证、停滞对端下的
停止与资源清理）。Docker 子进程管道和监听端口绑定/公布策略由其他问题跟踪。

### Direct CLI Docker 进程桥接基础

Rust Direct CLI 的 `--docker-network` 中继通过同一私有字节流抽象连接 Docker
子进程的标准输入输出。Python 也使用套接字对转发子进程管道，不再把管道句柄
传给 Windows 上仅接受套接字的 `select()`。两者均保留内部网络检查、
`ubuntu:24.04` 和 `--pull=never` 策略；普通 Direct CLI 命令无需 Docker。
关闭桥接会关闭套接字、必要时终止并回收直接子进程，且限定转发线程的清理等待时间。
Docker 引擎的容器清理以及外部后代进程继承的句柄属于独立生命周期问题。

Windows 原生桥接工作流还会使用真实子进程验证两种实现的生产模块：
超过 1 MiB 的二进制回显、标准输入半关闭、提前退出、输出未读时取消以及可执行文件缺失。
Linux CLI 命令替身用例通过真实对端验证签名清单与二进制传输，但不代表真实 Docker 网络。
完整 Windows 已安装客户端验收需要 Windows Docker CLI、Linux 容器引擎、本地中继镜像、
内部桥接网络及隔离对端（参见 #234/#537）。子进程夹具和命令替身均不能证明 Windows 同步支持。

### 同根选择性同步对账

普通 A/B 会话分别记录两个方向的可用性：响应的 `prev_hash` 是该签名根下
上次验证过的对端摘要，而非回显请求。即使对端省略未变的位图，本端可用性
变化时仍反向上报。只缓存根、摘要、记录顺序及分片数完整校验的位图（每共享
至多 64 个对端，每个最大 128 KiB）。仅含摘要的响应只能复用该对端同根的
已验证位图，不能产生新计数；缺失或不支持的位图仍走原有签名清单回退。

标准 B 只读选择性共享在签名根相同时，不再请求目录或文件清单；无未满足的
本地下载需求时，不复制、重复应用历史签名记录。实际供片仍走原传输路径。
新选择、并发目录根变化保留原安装及签名校验；仅当已对账的选择性共享的签名根、
对端缓存摘要和本地可用性均未变化时才忽略重复通知，未知或变化的通知仍唤醒同步。
标准 B 只读端未选择任何路径时，通过共享级元数据导入锁避免多个已认证会话同时
重建同一新签名根的完整清单。锁忙时结束该轮状态交换并正常重试，不记录已完成对账；
获取锁后复核此前的本地根，导入或失败时释放锁。已有选择及正常分片传输不受影响。
此优化针对空闲重复分配与并发元数据峰值，不代表分配器保留页全部释放。
其他共享类型保留既有对账路径；分配器与长时间空闲测量见 #517。

## 端到端测试

管理文件列表使用原始字节路径标识文件并合并分片进度。JSON 的 `name` 和 `path` 字段中，每个无效 UTF-8 字节表示为 `\xNN`（小写十六进制）；有效 UTF-8 字符不变。索引文件名不允许反斜杠，因此这些显示名称互不冲突。文件 ID 仍根据原始字节路径计算哈希。该显示编码不改变网络路径。两种守护进程都按 ADR 0001，将选择和排除路径的完整本地相对路径字节持久化为 v1 目录配置中的小写十六进制，独立于显示名称。必需的凭据类型字段 `format` 区分新记录和仍以普通文件系统字符串存放路径的预发布记录。守护进程在验证现有注册后升级无格式字段的列表，不猜测文件名是否为十六进制。旧版 Python 存储卷中若含用代理转义表示的无效 UTF-8 选中路径，需先用新版 Python 启动并停止，再切换至 Rust，因为旧 JSON 可能含孤立代理码位。不要用旧开发版打开已升级的卷。回归测试覆盖原始字节和有效 Unicode 文件名同时存在时的选择下载、本地驱逐、准确持久化字节路径及重启。 真实对端测试覆盖有效 UTF-8 Unicode 文件名及看似十六进制的字面文件名；[Resilio 文件名编码说明](https://help.resilio.com/hc/en-us/articles/205450355-My-files-don-t-sync) 要求 UTF-8。独立的 Python 守护进程子进程夹具覆盖全部原始字节路径的目标端选择、驱逐、重启及由目标端发布精确字节的反向传输。协议夹具与真实对端互操作结果分开报告。

**Windows 文件名策略基础（仅开发）。**

[#111](https://github.com/zhongkechen/rustle-sync/issues/111) 的普通文件命名空间策略只接受
可以在常规 Win32 路径中无损表示的 UTF-8 字节组件，不重写 Unicode 拼写。策略拒绝设备名
（包括带扩展名的 DOS 设备名以及 COM/LPT 的上标数字）、备用数据流冒号、非法标点和控制字符、
末尾空格或点，以及超过保守 NTFS 上限 255 个 UTF-16 代码单元（或显式指定的更小卷限制）的组件。
该策略不将 Windows 限制施加到 Linux 或 macOS，也不更改协议名称或 Unicode 规范化规则。
内部元数据的别名仍由目录实测的名称等价规则保护。Rust 和 Python 共同使用
[`windows-names.json`](../resources/test-vectors/windows-names.json) 中的有效及无效协议字节向量。

当 daemon 的卷行为选择 Windows 命名策略时，不可表示的普通文件会在路径 I/O 之前被隔离：
保留原始字节和签名记录，允许更新为更新的已签名版本，远端已签名删除仅清除冲突而不删除本地别名。
扫描不能因该不兼容名称推断删除；重启后从索引重建警告。测试在临时宿主文件系统目录中验证策略，
不是 Windows 文件系统行为测试。Windows 原生支持仍需要基于文件句柄的目录遍历、卷和长度查询、
每目录大小写敏感性查询、短名称与重解析点别名检查（#112），命名数据流的独立安全命名空间（#114），
以及直接 CLI、迁移和离线解密的同等检查。不能以这些策略测试证明支持 NTFS 或 Windows peer。
参见 Microsoft 的 [Win32 命名规则](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)
和 [路径长度限制](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation)。

**Windows 服务端路径策略基础（仅开发）。** [#118](https://github.com/zhongkechen/rustle-sync/issues/118)
构建在上述普通文件名组件策略之上。共享向量
[`windows-server-paths.json`](../resources/test-vectors/windows-server-paths.json)
覆盖盘符绝对路径（`C:\Reports`）、同时含服务器和共享名的 UNC 路径
（`\\server\share\Reports`）、空格、Unicode 及 UTF-16 组件长度限制。
词法解析允许正斜杠分隔符和末尾分隔符，但拒绝盘符相对路径（`C:Reports`）、
根相对路径、不完整 UNC 路径、设备命名空间、显式扩展路径前缀、内部空组件、
点路径段和无法表示的名称。显示辅助函数仅在确认普通路径的名称可表示时，
才从原生规范化后的盘符或 UNC 路径中去除内部扩展前缀。这两个辅助函数均
不能证明物理目录归属、大小写/短名称标识或重解析点安全性，仍需基于原生句柄
的文件系统检查（#112/#113）。不能以词法测试证明原生 Windows/UNC 支持，
也不能因此启用 Windows daemon。

旧版目录操作对显式 Windows 输入和显示路径应用上述词法策略；服务端继续限制
配置的目录根。添加共享的路径提示和重新连接对话框现在请求
`/api/v2/client/suggestedfolderpath`，不再由浏览器拼接路径分隔符。
默认目录缺失或不适用时提示为空。创建建议路径会避开已有目录；带 `existing: true`
的重新连接建议只选择存在的普通子目录，且不与其他已挂载共享或 daemon 存储重叠。
建议路径仅供参考，不会创建目录或授权文件系统操作；用户仍可明确选择其他已有目录。
真实浏览器流程验证默认位置已被占用时
返回不同建议路径、手动重新连接原目录，以及重启后数据保留。
Windows 原生访问权限和容量指标、盘符选择、UNC 可用性、通过 junction 检测
重叠目录、所有 REST/CLI/配置入口以及真实 NTFS/SMB I/O 仍是 #118 的后续工作。

标准共享的 REST 注册和偏好更新使用相同的偏好解析规则：开关使用 JSON 布尔值，`transferpriority` 使用 0 到 4 的整数。发现相关的规范字段 `searchlan`、`searchdht`、`usetracker` 和 `relay` 优先于别名 `search_lan`、`use_dht`、`use_tracker` 和 `use_relay_server`。初始暂停的共享在恢复前不得扫描或同步。管理回归用例验证无效注册、偏好优先级、重启后的持久化，以及恢复后才收到完整文件。

签名清单回归由同一测试入口运行，使用 `--case test_large_signed_manifest_pages` 单独选中。即使接收端是 Rust，也请在安装了 `./python` 的 Python 环境中运行，以启动发送端测试夹具。夹具仅调整发送端的每页条目数（256、512 或 513），并在 JSON 报告和 CI Summary 中明确标注。只选中该用例时，不启动或初始化指定的对端。其结果只验证被测接收端处理分页边界的行为，不证明与指定对端互通；`test_large_standard_share_index_from_peer` 则使用指定的对端。单条网络记录仍受 16 MiB 限制，两种接收端还将一次清单拉取限制为 256 MiB 的规范编码元数据和 2,097,152 条记录。该总量上限可能使极大的索引暂缓同步，但不限制文件内容的大小。

状态子流使用最近一次 `get_root` 公布的目录树回答文件、节点与可用分片查询。另一条子流可以公布更新的快照。守护进程回归用例在同一隧道上打开两条子流，在两次请求之间修改共享目录，分别核对签名清单及其对应的根哈希。

选择性同步通过 v4 可用性状态字节区分非空活动文件：未选中且没有公布可用分片为 `08`，已选中但尚无分片为 `02`，完整可用为 `01`。选择与本地清理改变可用性摘要而不改变签名清单根，重启后根据持久化的选择重建相同状态。接收 `08` 表示零个可用分片，而不是删除文件。网络回归用例同时检查这些状态、签名保持、摘要匹配时省略位图、实际下载及仅限本地的文件清理。

对于签名根相同的只读选择性同步对端，接收方可以不请求发送方提供的分片。完整的可用性通告仅记录已观察到的签名根、对端可用性摘要和本地实际通告的可用性摘要，并不表示已完成文件交付。只有本地已选文件均完整且这些摘要保持不变时，后续轮询才跳过清单。可用性变化、签名根变化或本地已选文件缺失会重新触发同步。命中已通告的缓存时，发起端短暂保留隧道供对端主动拉取，即使只有一端知道另一端的地址也能下载。空闲等待为两秒，并受现有操作截止时间约束；普通未通告的空闲轮询不增加等待。当同一共享的另一对端在有限的健康窗口内成功完成同步核对时，瞬时对端套接字错误和冗余已知地址的连接失败仅保留在端点或详细诊断中。该窗口为三次最大空闲轮询间隔加套接字超时（51 秒）；已认证会话仍在进行时则加操作超时（216 秒）。仅发现对端不代表其健康。证据过期后，持续连接故障不能再被抑制；本地文件系统错误和协议错误仍按现有规则处理。

CLI 批量发布用例核对完整目录和每个文件的内容。`test_cli_bulk_publish_to_peer_daemon` 发布 300 个文件。`test_cli_publish_payload_after_full_manifest_page` 将唯一的非空文件排在一个目录和 127 个空文件之后。Rust CLI 每页最多发布 128 条，每页新开状态子流，核对签名快照后再继续。该页大小由发送端选择，协议允许使用其他大小。

在 Linux 或 macOS（Apple Silicon）上使用 Python 3.13 或更高版本，从仓库根目录运行以下命令；完整 E2E 套件还要求 Python 的 OpenSSL 构建启用 `ssl.HAS_PSK`。[测试入口](../e2e/run.py)只依赖 Python 标准库。请先安装待测的命令行程序。界面和链接相关测试还需要 Chromium（或 Google Chrome）和 Node.js。高级共享和 A/B 签名历史的磁盘契约还需要 OpenSSL 3 命令行工具（macOS 可通过 `brew install openssl@3` 安装）。

| 测试目标 | 入口 |
| --- | --- |
| 用同一个程序启动两端 | [查找和运行用例](#查找和运行用例) |
| 按功能选择被测端与对端组合 | [选择测试范围](#选择测试范围) |
| 接入使用不同管理接口的客户端 | [外部适配器](#外部适配器) |
| 核对功能的磁盘格式契约 | [验证本地存储](#验证本地存储) |

### Windows 控制台关闭基础

共享运行器明确区分正常关闭与进程崩溃。Linux 和 macOS 使用
`SIGTERM`；Windows 启动独立的受控控制台进程组，并发送
`CTRL_BREAK_EVENT`，因为 Windows 的 `Popen.terminate()` 和 `kill()`
都会强制终止进程。管理接口关闭测试仍要求退出码为零，不能以强制终止
代替正常关闭。Windows 端点若需要强制退出，运行器会报告该情况并使
正常关闭检查失败。

原生 **Windows shutdown primitives** CI 使用 CPython 3.13/3.14
及 MSVC 编译的 Rust 控制台处理器夹具，验证真实子进程、监听端口、
正常关闭完成标记和强制退出。它只验证处理器与运行器的进程生命周期；
Windows 完整守护进程、启动器进程树管理、注销/关闭时限、磁盘指标及
同步恢复尚未验收。普通 E2E 测试仍需要 Linux 或 macOS。

### Windows 启动器所有权基础

[packaging/windows](../packaging/windows) 中的原生启动器组件在独立的
每用户状态目录内持有实例锁文件的独占句柄，不与守护进程的数据目录
混用。它仅启动指定的可执行程序，并明确传递配置、状态目录及 IPv4
回环管理端口；不会附加或停止独立启动的守护进程。端口已被占用时返回错误。
只有 Windows TCP 表确认监听器属于其子进程后，才提供自定义 HTTP 或
HTTPS URL；这不等于 HTTP/TLS 已可用。

Windows CI 使用采用守护进程控制台处理器的一次性原生可执行程序，
验证所有权、正常退出、端口与实例锁释放，而非安装或运行完整 Windows
守护进程或托盘界面。配置解析、私有 ACL 配置、日志清理、HTTP/TLS
就绪检测、托盘操作、登录启动、子进程树及注销/崩溃恢复仍待实现。

### 查找和运行用例

使用共用入口列出用例、运行整个测试集或选择单个用例。列出用例不需要端点；运行测试时必须显式传入两个适配器。

请使用非特权用户运行后台进程 E2E 测试。不可读源文件用例必须在启动被测端前确认读取非空、权限为 000 的测试文件时实际收到权限拒绝。若特权运行环境仍能读取文件，用例会在 JSON 报告中标明缺失的前置条件，且本次选择执行失败，不算覆盖通过。在确认其他文件正常发布而不可读文件未发布后，用例恢复权限并验证原始字节正常发布。

运行 E2E 用例时不要启用 `-O` 或 `PYTHONOPTIMIZE`。Python 优化模式会移除部分断言，运行器会拒绝执行用例；`--list` 仍可使用。

```sh
python3 e2e/run.py --list
python3 e2e/run.py --case def-read-only-peer-creates --list
```

共用黑盒测试运行器及适配器不导入守护进程实现。目录查询、交错状态子流和选择性同步可用性的协议探测均在独立的 Python 子进程中执行；运行器仍负责管理真实目标守护进程，并观察其文件及公共 API。选择性同步可用性用例也使用配置的配合测试对端。即使测试 Rust 目标，也需要安装 `./python` 以运行这些协议探测。探测失败时对应的用例失败，不会过滤用例。

离线分离索引恢复用例同样使用独立的 Python 子进程，生成合成签名 D/E/F 副本及密钥文件。用例通过指定的被测端 CLI 执行 `decrypt`，不初始化网络对端，验证恢复结果、拒绝错误密钥和损坏密文，以及输入文件保持不变。使用 `--profile v2 --feature encrypted-replicas --case '*split_index*'` 选择这些用例，在通用 JSON 报告或 CI Summary 查看结果。这验证的是索引格式契约，并不代表已经验证与运行中的 Resilio 客户端或真实 Resilio 快照的互操作性。

CLI 快照变化用例会在列目录期间故意将已通告的签名根切换到最新扫描的签名树，覆盖新增文件和删除墓碑。客户端必须拒绝不一致的快照且不输出 stdout；只有只读 list 就绪轮询可在原期限内重新获取并完整校验列表。签名失败、部分 stdout 与持续不一致仍须失败；非轮询操作及失败的写入不会被重试。此夹具验证客户端与测试框架，不代表第三方对端的互操作结果。

现有的测试框架单元测试用于白盒验证运行器及其适配器，不是另一套黑盒测试：

```sh
python3 -m unittest discover -s e2e/tests -v
```

### 选择测试范围

矩阵有两个维度：**功能**（例如同步、高级共享、归档、恢复、元数据、设备关联、诊断）和**有序客户端组合**（`--target-adapter` 为被测实现，`--peer-adapter` 为配合测试的实现）。各档位是累加的能力筛选器，不代表某种实现或一套独立用例。公开 CI 在 Linux 上运行 Python 与 Rust 的四种组合，在 macOS 上只运行 Rust → Python 和 Python → Rust 两组；macOS 上仍运行各实现的测试并构建 DMG。Windows #120 在两个原生运行时可用后同样仅运行这两个混合方向，不要求 Windows 上两种同实现端到端组合；原生模块测试仍独立运行。拒绝非法卷等只操作目标端的测试不受对端选择影响。

Windows runner 基础检查实际内核端口租约（包括独立进程及异常退出）、IPv4/IPv6 TCP/UDP 动态端口范围、Chromium/Chrome/Edge 和 Node，并成功列出共享用例，不运行尚不支持的守护进程。两个真正安装的 x64 运行时可用后，在 PowerShell 中执行：

```powershell
python e2e/windows_mixed_run.py --rust-exe "C:\fixture\Rustle Rust\rustle-sync.exe" --python-venv "C:\fixture\Rustle Python" --report-dir "C:\fixture\mixed-results"
```

入口分别执行两个方向的完整档位并写出独立报告；任一方向失败或报告缺失均返回失败。不把仅供检查的可执行文件算作通过的端到端测试。POSIX 专用夹具仍需 Windows 原生等价测试才能关闭 #120。

用例只按指定的档位、功能和名称筛选，不能因选择某个端点命令而被移除。不要用 `supported_peers` 或实现名称隐藏失败。只需要 target 的用例可以不启动 peer。已选用例需要的操作如果不受支持，该用例须失败并保留在报告中。

两个 `test_non_utf8_filename_*` 用例要求能够保留任意非法 UTF-8 文件名原始字节的 Linux 文件系统。分别将所选被测端作为发送方和接收方，检查实际文件系统上的文件名及内容的精确字节，并验证删除一个非法名称时不会影响另一个非法名称或包含 Unicode 替换字符的真实名称。若 Linux 文件系统无法表示测试样本，则用例失败，不用 UTF-8 替代样本算作通过。其他宿主平台上仍列出这两个用例并报告为 `not-applicable`（不适用），不算通过。完整档位/功能执行仍要求所有适用用例通过；显式 `--case` 选择包含不适用用例时返回非零退出码。四种公开 Linux target/peer 组合均使用真实后台进程传输，不代表已验证第三方客户端支持原始字节文件名。

按节点角色选择命令。命令行用例用 `--target-adapter` 执行 CLI，用 `--peer-adapter` 启动服务端。关联设备和密文副本的重启用例用 `--target-adapter` 启动需要重启的节点，所有者和额外的只读节点都用 `--peer-adapter`。局域网和 TCP Tracker 发现用例以 `--peer-adapter` 发送、`--target-adapter` 接收。REST 和旧版 API 文件传输用例以 `--target-adapter` 发送、`--peer-adapter` 接收。

在 Linux 上，`test_lan_discovery_syncs_without_known_hosts` 使用 IPv4 广播（模式 2），`test_ipv4_multicast_lan_discovery_syncs_without_known_hosts` 使用 IPv4 组播（模式 1）。macOS 上原有 LAN 用例仍使用组播。两个用例均使用全新只读共享、IPv4 回环绑定和双方协商的 LAN 端口，不使用已知对端、DHT、Tracker 或 Relay。

普通共享的出站连接保持正常轮询，直到经过认证且无变化的协调持续至少六秒，随后对同一联系地址的空闲间隔逐步延长至 6 秒、12 秒。连续发布中的单次无变化快照不足以进入退避。索引、选择、配置或对端状态通知变化，以及非空闲协调，都会重置安静期；失败重试仍独立处理。持续的入站会话保留自适应轮询，每隔至多 500 毫秒检查本地版本及通知提示。没有打开的隧道且远端未发送通知时，纯远端变化仍需等待下一次有界轮询（最多 12 秒加上调度与传输延迟）。近期经过认证的直连观察在空闲期间仍有效，防止误切换到中继；该路由宽限期与对端列表原有的五秒近期联系窗口分离，空闲对端在认证轮询间隙可能显示离线。共享测试测量 25 秒内完成的直连和出站中继隧道，并验证实际文件同步；保留原有中继升级为直连回归测试。高级共享和内部服务共享保持原轮询策略。

Tracker、LAN 和 DHT 对已发现路由的周期性刷新不会重置其连接失败退避。新发现或重新出现的路由可以独立尝试，网络变化使旧的直连重试状态失效。同一共享中属于同一已知对端的出站候选路由不会同时启动多个直连拨号工作线程；独立的对端 ID 和匿名或手动配置的路由不会被全局抑制。中继回退保留独立的会话租约，认证仍须核对实际对端身份。共享 Tracker 回归用例在反复公告期间计数实际被拒绝的 TCP 连接，在认证前阻塞两条新公告的转发路由，要求只有一个活动拨号，随后解除阻塞并验证所选对端的文件完整送达。

直连与中继分别记账：直连尝试失败后，从该次尝试完成时起按 2、4、8、16、32、64、128、256、300 秒退避，不因中继租约占用、延迟、失败或成功而重置。未实际拨号的跳过保留此前直连失败与空闲记录；只有直连实际协调成功才清除失败历史。中继使用独立的对端级租约、冷却时间及版本感知空闲轮询，不依赖直连是否可立即尝试。Rust 将两类工作线程纳入相同的出站并发限制。新发现的可达路由和网络变化仍可触发尝试。认证后的 `GET /api/v2/client/session` 中 `outbound_contacts` 聚合计数区分已完成的直连路由尝试（非单个 TCP SYN）、失败、协调成功及跳过，中继开始与符合回退条件但受租约/冷却/容量限制的延迟，以及新建的出站工作线程（Rust 联系工作线程、Python 并行 TCP 对端线程池）；不记录地址或对端身份，随会话统计一同重置。共享 v2 回归使用两条拒绝连接的环回路由及真实中继上的辅助对端，再通告有效直连地址，只断言被测端的拨号与接收文件完整内容。

IPv6 回环 LAN 用例以两种启动顺序使用全新对端，要求观察到经过认证且在线的 IPv6 TCP 对端及完全一致的文件内容，不使用已知对端地址、DHT、Tracker 或 Relay。监听地址与 LAN 发现均绑定 `::1`，因此 IPv4 公告不能提供对端地址。两种实现均尝试组播；仅当显式选择回环接口时，无论组播发送成功与否，也尝试向 `::1` 单播。每次回环单播尝试分配临时 UDP 源端口，让多轮公告有机会到达复用发现端口的不同监听者。绑定失败时仍使用原套接字。公告内的 TCP 端口保持不变。发送成功不代表组播已送达，复用端口的单播套接字也可能只有一个监听者收到报文；任一对端均可发起经过认证的双向会话。详细日志分别报告组播加入或发送结果与回环单播回退，不据此宣称报文已送达或实现双向发现。用例将发现目的地址、IPv6 对端地址、连接方向和文件结果分开记录。对照运行保持相同的 `::1` 监听与共享设置，但把 LAN 发现绑定到 `127.0.0.1`，从而关闭 IPv6 LAN 套接字；该对照不得传输文件或建立经过认证的对端。Python 在 TCP 会话完成认证后立即记录出站对端，与入站会话及 Rust 对端列表一致，因此传输完成后即可同时看到该 IPv6 联系人。

对于由新鲜 LAN 公告触发的普通 A/B 共享出站 TCP 连接，远端 Peer ID 首字节的高四位为 0–1 时选择 SRP，为 2–15 时选择 TLS 1.2 DHE-PSK AES-GCM。选择与本地 ID 无关；同步前核对隧道远端 ID 与公告一致，认证失败不改用 SRP 重试 TCP。没有 LAN ID 的已知地址、仅 Tracker/DHT 发现的对端、其他共享类型、高级共享证书 TLS、uTP 与 Relay 保留原分流。`test_outbound_lan_selects_handshake_from_remote_peer_id` 使用只发送 LAN 公告的被动监听夹具，覆盖边界、两种 PSK 套件、保留的旧本地 ID、错误凭据和远端 ID 不一致，验证守护进程主动建立的连接上签名文件的完整内容。

`test_inbound_standard_tls_psk_authenticates_share_and_transfers_file` 使用独立的 TLS-PSK 协议夹具，而非指定的对端。使用 A/B 共享的二进制凭据和规范 Base32 共享标识认证，验证两个 DHE-PSK AES-GCM 套件、分段 ClientHello、未知或错误凭据、暂停共享及其他共享凭据，随后发送签名文件并验证只读被测端落盘及共享隔离。签名及密钥生成在夹具子进程中执行，通过私有管道传递参数，黑盒运行器不导入实现。新建守护进程和直连客户端的 Peer ID 为 20 字节，首字节固定 `0x20`，其余 19 字节来自操作系统随机源。已有、迁移导入及显式指定的 20 字节身份不改写，即使首字节不同；此规则仅用于生成，不用于拒绝来访节点。DHT 节点 ID 和共享凭据不变。原版 LAN 互操作测试独立运行。SRP 与高级共享证书 TLS 保留原有分流。Python 守护进程直接 TLS-PSK 需要 Python 3.13+ 及启用 PSK 的 OpenSSL 构建。不支持 `ssl.HAS_PSK` 时，守护进程在打开存储或广播 Peer ID 前即停止启动，并给出明确的修复提示。原生 Rust 守护进程不依赖 Python。

`test_inbound_tunnel_heartbeat_does_not_delay_first_sync` 使用独立 TLS-PSK 夹具子进程和真实签名文件源。分别发送零次、一次和三次早期心跳，被测端必须在四秒内主动打开首个状态子流；夹具不主动打开应用子流，也不重连。随后夹具应答并在该连接上提供数据，测试验证落盘文件的确切内容。空闲接收在完整心跳后返回调度循环，活动请求保留原有截止时间、连续心跳上限和部分压缩帧缓冲。

用例断言只验证 `--target-adapter`（被测端）的行为，`--peer-adapter` 仅用于配合测试，不应添加判断对端是否行为正确的断言。可以通过检查对端共享目录中的文件变化（或未被改写）来观察被测端的出站协议效果，但不要断言对端的管理 HTTP 响应与错误码、重启对端验证其自身持久化、在对端制造本地故障来测试其容错，或校验对端的 Web UI。若协议的双向角色都需要验证（例如拥有者与成员、发送端与接收端），应分别通过由 `--target-adapter` 扮演对应角色的用例覆盖。

档位以**个人版授权**为基准：用例用到的共享和协议能力都须在所选基线版本的个人版授权下可用，再选最早满足要求的档位。只有 2.x 付费 Pro 或试用版提供的功能不计入 `v2`。这是授权差异，不表示 2.x 协议无法实现该功能。检查本地存储、管理 HTTP API、命令行或 Web UI 本身不会提高档位。本地契约用例要求被测端提供规定的 Rustle Sync 存储或管理接口，不因档位而改变。端点选择独立于能力档位。

| 级别 | 本级新增覆盖的能力 |
| --- | --- |
| `v2` | Resilio Sync 2.8.1 Personal/Free（个人免费版）授权下可用的功能（例如标准共享 A/B、G/H 和加密共享 D/E/F、传输、局域网与 Tracker 发现、元数据、归档、恢复、迁移及对应的本地管理与存储校验）。 |
| `v3` | Resilio Sync 3.1.3 Personal（个人版）授权下可用、但 `v2` 基线不可用的功能，例如个人版可用的高级共享、设备关联（M）和选择性同步。基础 G/G、G/H 同步归入 `v2`。一次性链接等流程按所需能力另行分档。组合用例按全部能力都可用的最早档位归类。外部适配器的覆盖情况需单独验证。选择 `v3` 也会同时运行全部 `v2` 用例。 |
| `rustle` 或 `all`（默认） | Rustle Sync 扩展功能，包括通过 DHT 发现对端，以及验证通过新邀请子流送达的签名拒绝。选择 `rustle` 或 `all` 仍包含 `v2` 和 `v3` 的用例。 |

使用 `--profile rustle --feature discovery --case '*dht*'` 运行 [DHT 发现用例](adr/0007-dht-peer-discovery.zh-CN.md#验证)。这些用例使用隔离的 BEP 5 节点，验证仅靠 DHT 发现对端时的文件传输和本机地址过滤。另有一个用例启用本地 Tracker，识别先前发现的本机地址。本机 HTTP 设置用例保留在 `v3`，它只检查被测端的 DHT 设置，包括关联设备身份的偏好，无需连接对端。

先列出可选用例。以下示例使用[开发入口](#开发入口)中安装的 Rust 和 Python 程序。交换两端的适配器类及对应选项可切换被测端。同一程序可用于冒烟测试，不同构建可用于回归测试。

```sh
python3 e2e/run.py --profile all --feature recovery --list
adapter=rustle_adapter:RustleAdapter
py="$PWD/.venv/bin/rustle-sync"
rs="$PWD/rust/target/debug/rustle-sync"
python3 e2e/run.py --profile v2 --case def-read-only-peer-creates --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$rs" --peer-command "$py"
python3 e2e/run.py --profile v3 --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$py" --peer-command "$rs"
python3 e2e/run.py --feature advanced --feature recovery --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$rs" --peer-command "$py"
```

加上 `--jobs 2` 可同时运行最多两个用例。Linux 和 macOS CI 都在现有 E2E 作业内使用这个设置。默认值为 `--jobs 1`，即串行执行。每个工作进程使用独立的 Python 解释器，进入一次各自的适配器上下文，空闲时领取下一个用例。各进程协调分配动态端口，使用常规临时客户端端口范围以外的显式监听端口，并同时探测 TCP 和 UDP。适配器需要固定 LAN 端口或其他独占资源时，请使用 `--jobs 1`。父进程按 `--list` 的顺序写出一份报告。工作进程异常退出、结果缺失、用例跳过或失败都会使命令失败。

使用 `-v` 或 `--verbose` 可在标准错误中查看用例起止、节点启停和等待进度。并行运行时，跟踪日志会标明工作进程名。耗时从当前用例开始计算。单个用例每运行 90 秒就会打印一次 Python 线程栈，测试继续执行。

可用 `--report-json /path/to/results.json` 记录选中的用例名、功能、耗时和实际结果。未执行的用例（例如 fixture 启动失败）标为 `not-run`。报告不包含端点命令或原始诊断；逐条断言的进度仍以控制台日志为准。
Python 和 Rust CI 的 **Summary** 页面会为每个端到端任务展示此表；只要生成了报告，失败和未运行的用例也会列出。

已安装 CLI 的恢复用例（`--feature recovery --case 'test_cli_resume_*'`）通过设置了累计下行流量上限的临时 TCP 代理传输真实数据。用例在首次中断后验证缓存中的完整分片，再将第二次调用的流量上限设为小于整份文件的大小。独立的 `--fallback-peer` 用例由持有同一签名版本的两个真实对端进程提供数据，任一对端的流量上限都不足以独立下载完整文件；并且要求备用对端在主对端被截断后才开始传输，此时目标路径尚无未完成文件。两个用例均验证最终摘要及分片缓存状态已清理。

可重复传入 `--feature` 选择多个功能，再用 `--case` 匹配 `--list` 列出的名称。用引号包住通配符，例如 `--case 'advanced-*'`。模式无匹配、测试失败或选中用例被跳过时，执行结果均为失败。显式指定 `--timeout` 时，会设置目录用例的每次就绪或同步轮询等待时长，并作为工作流等待时长下限，保留用例中更长的时限；`--quiet-time` 同样覆盖检查意外传输时的观察时长。未传入参数时，目录用例默认分别为 60 秒和 5 秒，工作流保留各用例默认值。这些参数不会更改协议计时器、套接字 I/O 时限、子进程时限或整个 CI 作业的上限。所有浏览器用例共用 Chromium 或 Google Chrome 的查找逻辑（包括 macOS 的标准应用包），并要求 Node.js。

随仓库提供的 RustleAdapter使用公开的 `serve` 参数和 REST 接口检查就绪状态、创建或加入共享、配置已知主机。子进程在临时目录中运行，请使用绝对路径。命令前缀可以包含多个参数，执行时不经过 shell。只运行可信的客户端和适配器。

### 测试覆盖范围

标准共享用例在回环地址启动两个真实守护进程，分别使用独立的状态目录、共享目录和端口。被测端与对端的身份固定，轮流创建共享。读写用例通过 SHA-256 校验嵌套目录中的多分片文件，并检查反向写入、替换、重启后补同步和删除。只读用例使用 B、H 或 E 密钥分别验证两个角色。被测端是所有者时，验证只读对端收到文件、更新和删除，不据此判断所有者是否拒绝写请求。被测端只读时，验证它能接收更新，同时不传播本地新增、覆盖或删除。高级共享还检查只读成员无法发布修改。

测试直接授权的高级共享时，让双方轮流担任拥有者，依次验证批准、升权、降权和撤销。重启后成员应继续报告撤销，保留已收到的文件，且无法取得新文件。Rust 和 Python 单元测试共用[合成的申请记录](../resources/test-vectors/advanced-records.json)。这些十六进制样本不含四字节长度前缀，覆盖未压缩和 zlib 压缩的负载、截断的压缩流以及尾随数据。

独立的 `state_notify` 可早于合并子流的 `id` 到达，通知本身不授予访问权。高级共享的 `id` 可以省略 `pk`，仍须按隧道核对 `peer` 和 `share`，用已签名的 ACL 验证文件签名和写授权。普通共享必须有已验证的写入端公钥。新加入的只读端首次请求时可能省略 `pk`，仅当本地已有与共享匹配的公钥时才可接受。两个方向都须核对隧道身份与清单签名。

声明 `tunnel_revocation=1` 的成员可以在 TLS 内接收隧道拒绝应答。对其他成员，拥有者在验证客户端证书时通知撤销。只有验证了根拥有者的身份并收到明确的撤销错误码或 TLS `certificate_revoked` 告警，才可依据远端拒绝持久化撤销状态。单独断线无法证明撤销。

同一份用例清单也包括所选级别的守护进程工作流与本地契约测试。本地合约测试通过命令行、HTTP 接口和文件系统验证公开行为，无需导入客户端代码。CI 也会针对已安装的 wheel 运行这些用例。

- **管理** 验证 API 密钥的拒绝与接受、共享登记、断开后本地文件保留，以及身份、暂停状态和已知主机的持久化。
- **本地文件** 验证 `.sync/IgnoreList`，在重启前后对照 HTTP 列表和 `.sync/Archive` 的实际内容，恢复历史版本并确认版本同步回对端。
- **选择性同步** 验证按需启用 `.rsls` 占位符、重启后重建、下载、移除本地副本而不传播删除、远端删除、本地同名冲突和清理。某些对端保留 `.rsls` 后缀，因此以该后缀传输普通文件（含与占位符同名的情况）归入 `rustle` 档。 `v2` 的命令行用例仍拒绝发布托管占位符，并把本地普通 `.rsls` 文件发布为不带保留后缀的远端文件。
- **链接托管** 启动独立 Hub，检查嵌套路径、静态资源、落地页和 URL 片段隐私，核对 JSON 与命令行返回的完整链接。通过托管的只读链接加入共享，并在 Hub 停止后通过 P2P 接收一次性文件。

验证发现、中继或恢复时，应确认实际使用的传输路径。广域网、NAT 和第三方客户端的兼容性需要单独测试。

### 选择用例

运行器默认包含所选协议档位的全部用例。诊断时可用 `--feature` 或 `--case` 缩小范围；同时指定时取交集。用例选择不受适配器影响。

### 适配器类

用 `--target-adapter module:Class` 和 `--peer-adapter module:Class`
选择可信的适配器类。适配器需要可执行文件时，用 `--target-command` 和
`--peer-command` 指定路径。`rustle_adapter:RustleAdapter` 必须指定 Rustle Sync
可执行文件。路径如含空格需加引号，不会被解析为 shell 命令。外部模块可通过 `PYTHONPATH` 加载；只加载可信代码。

对端适配器继承 `client_adapters.PeerAdapter`。目标端继承 `TargetAdapter`，在对端能力的基础上增加原生 HTTP、CLI、启动参数和持久化状态访问。只有目标端向用例开放这些接口。即使两端使用同一个适配器类，运行器也会限制配合端可访问的接口。

适配器收到角色、用例目录、分配的端口和独立配置。对端提供生命周期操作，并通过 `control(action, **fields)` 暴露创建和加入共享、生成链接、重扫、发布就绪、设备关联、文件任务和高级共享等语义动作，由适配器转换为实际客户端操作。不得模拟目标端的 API、编造结果，或在请求归属不明确时执行操作。所选操作不受支持时，用例报错，不从列表中移除。

| 动作 | 附加输入 | 结果 |
| --- | --- | --- |
| `create` | `share_format`（`ab`、`def` 或 `gh`） | 在 `share_dir` 创建共享并返回 `{"id":"local-folder-id","key":"read-write-key","read_key":"read-only-key"}`。只有只读用例要求返回 `read_key`。 |
| `join` | `share_format`、`key` | 在 `share_dir` 使用给定密钥加入共享，返回 `{"id":"local-folder-id"}`。 |
| `connect` | 本地 `id`、`peer_host`、`remote_port` | 持久化该共享的对端地址后返回 `{}`。 |
| `rescan_read_only` | 本地 `id` | 验证共享登记为只读，触发重扫并返回 `{}`。 |
| `http`（仅目标端） | `method`、相对于 `/api/v2/` 的管理 `path`、可选 `payload` | 返回 `{"data": ...}` 或 `{"http_error": 400–599 的整数状态码}`。对于后者，`TargetAdapter.http()` 抛出带 `.status` 的 `AdapterHTTPError`。原始 HTTP 和浏览器用例仍直接验证实际端点。 |


使用临时身份和测试密钥，不要记录密钥或邀请链接。使用 `--logs /private/directory` 检查本地守护进程日志。

适配器可用 `suite_context(options)` 管理整套测试的资源，或用
`after_approval(timeout)` 在共用角色与文件断言之前处理客户端的生命周期动作。
ACL 持久化用例先检查所有者重启后待审批请求仍在，再批准写入，等成员确认写权限后才创建文件。
成员可以通过该钩子沿用原有状态重连，因此本用例无法单独证明自动重连成功。
可选的 `mark_case_failed()` 可在目录用例失败后的清理阶段保留本地诊断信息。

#### 高级共享成员操作

`v3` 的所有者和成员使用同一个适配器命令。仅在回环地址上使用合成邀请，不使用外部发现或邀请服务。内置驱动也执行相同流程。两端轮流担任所有者，每轮重启前后角色保持不变，以验证只读权限和撤销状态的持久化。

| 动作 | 附加输入 | JSON 结果 |
| --- | --- | --- |
| `advanced_create` | 无 | `{"id":"local share ID"}` |
| `advanced_invite` | `id`、`role: "read"`、`require_approval: true` | `{"invite":"opaque invitation"}` |
| `advanced_join` | `invite`、`peer_host`、`remote_port` | `{"id":"local share ID"}`。只提交加入请求，由所有者审批。 |
| `advanced_pending` | 所有者的共享 `id` | `{"requests":[{"id":"opaque request ID"}]}` |
| `advanced_state` | 成员的共享 `id` | 返回形如 `{"role":"read"}` 的对象。角色可为 `pending`、`read`、`write`、`revoked`，或表示请求已明确被拒绝的 `denied`。超时或没有在线对端不能作为拒绝或撤销的依据。 |
| `advanced_set_member` | 所有者的共享 `id`、`member`（请求或成员 ID）、`action`（`approve`、`role`、`revoke` 或用于待审批请求的 `deny`），审批或变更角色时还需 `role` | 审批返回 `{"member":"opaque approved member ID"}`，其他操作可返回 `{}`。 |

### 目录及清单查询限制

两个后端的每个 `get_nodes` 或 `get_files` 请求最多接受 1,000 条路径。目录查询至少需要一条不重复的路径；整数 `from` 偏移量的范围为 0 至 1,048,576（含边界）。每次响应在所有请求路径中合计最多返回 1,000 个子项；空目录及已查询完毕的路径不占用子项额度。每个尚有子项的路径至少推进一项，客户端应按该路径返回的 `offset`、实际子项数及 `more` 继续查询。
清单响应每页最多返回 256 条记录；使用 `get_files_next` 查询至 `more` 为零后，再发送下一批查询。空清单查询返回零条记录。Python 列表客户端将更多路径拆成每批不超过 1,000 条路径的请求，并在所有批次间共享快照预算；Rust 客户端用一条根路径查询完整快照。这些是 Rustle 的限制，不代表第三方对端的限制。

普通共享的守护进程在本地已有清单且对端根哈希不同时，两个客户端都会通过
`get_nodes` 验证目录摘要，复用匹配的本地签名子树，只请求不同的路径前缀。
目录自身记录变化时需要一次递归子树查询。重建的对端快照不含本地独有路径，
并且必须在安装前匹配对端公布的根哈希。Merkle 哈希不含分片可用性，因此通过
校验摘要的 `get_have_pieces` 位表获取对端计数（包括部分可用的分片），并核对
所拉取记录中的计数。如果对端不提供摘要、返回不一致数据或超过 128 页目录遍历
预算，则重新打开状态子流，按原有完整清单流程验证根哈希及签名。
首次空目录同步、高级共享和严格 CLI 快照仍使用完整拉取。无需扩展协议或修改持久化索引。

### 高级共享拒绝的互操作

只有传统 `advanced` 申请端会在当前待审批邀请的已认证子流上接受恰含两个字段的
`access/rejected` 应答。申请端保存 `denied` 并清除邀请，离线重启后仍可看到状态。
邀请的 SRP 会话只能证明对端持有邀请密钥，不能证明对端是所有者；无签名拒绝可以终止
申请，但不独立证明所有者的决定，也不能授予访问权或改变已登记成员的权限。

Rustle 所有者仍发送签名拒绝，包括兼容应答格式。签名应答必须验证固定的所有者证书，
并绑定共享、邀请及申请者；证明不完整或无效时不得回退。超时、断开、过期、
找不到待审批请求及撤销都不等于拒绝。此例外不适用于 `advanced-pq`，后者须按
[ADR 0005](adr/0005-post-quantum-advanced-sharing.zh-CN.md) 验证两种所有者签名。

`v3` 验证双方轮流担任所有者、离线状态和浏览器显示。无签名应答和替换子流场景
明确标记为回环 Python 协议夹具，不代表与指定对端互通。即使被测端是 Rust，也须安装
`./python`。签名专属重试断言留在 `rustle`，不作为后量子测试。其中
`test_owner_redelivers_signed_denial_on_new_substream` 在 JSON 报告和 CI Summary
中标注 `signed denial verifier` 协议夹具及测试范围。仅选择夹具用例时，不初始化指定的
对端；混合选择时，仍为适配器驱动的用例初始化指定对端。

### 在其他测试框架中复用用例

[profiles.py](../e2e/profiles.py) 为每个通用场景标记功能和档位。通过 `@requires_version(tier, feature=...)` 为命令行工作流标记。举例来说，A/B 的传输和文件元数据用例归 `v2`；需要创建 G/H 共享的用例即使主要验证节点发现，也归 `v3`。输入和断言留在通用场景，适配器只改变客户端的启动方式和操作接口，不按客户端名称另写断言。

请把仓库外的 `--fixture-module` 钩子迁移到适配器类。runner 按角色创建端点，
包括续传的两个来源。若只验证对端创建的共享，可用 `--case "*-peer-creates"`。
所有者侧拒绝仍归 `v3`：验证待审批请求被清除且未授予访问权限。`v3` 的申请方流程
覆盖审批、角色变更、撤销和传统拒绝；签名专属断言留在 `rustle` 档位。不要把私有客户端、适配器实现、
调用方式或日志放进公共仓库。

## 对比大型已签名历史的导入性能

用同一个 Rust release 可执行文件、不同的实际对端及导入后的空闲采样比较 glibc 和
jemalloc，参见[分配器内存保留基准](../benchmarks/allocator.zh-CN.md)。

这个按需基准使用回环网络和临时文件，先由真实发送端创建并删除文件，再让启用选择性同步及占位符的空接收端导入。使用 release 构建，前后两轮保持发送端和文件系统相同：

```sh
python3 benchmarks/measure_tombstone_import.py --sender /absolute/path/to/sender \
  --receiver /absolute/path/to/baseline --work-dir /absolute/path/on/test-disk
python3 benchmarks/measure_tombstone_import.py --sender /absolute/path/to/sender \
  --receiver /absolute/path/to/candidate --work-dir /absolute/path/on/test-disk
```

默认测 1,000、5,000 和 20,000 条删除记录。每行 JSON 包含观察到首行和导入完成的耗时、可获得的 Linux 进程峰值内存与存储写入量，以及健康检查和文件列表请求的延迟及错误数。测试会在发送端离线时重启接收端，比较签名条目，并验证按需下载。写入量不是 SQLite 事务次数；脚本也不统计全索引扫描次数。`--entries 32` 仅用于冒烟验证，不能作为性能结论。
要更贴近 #103 的删除记录密集场景，两轮都加上 `--live-entries 66`。
Rust 导入磁盘上已不存在的删除记录及未选中文件的元数据时，每批最多处理 128 条候选记录，
批次之间释放目录索引锁。占位符在一轮接收更新后集中校对，不逐条重扫。


停机签名历史的清单服务分页游标单独评估见[基准与实测结果](../benchmarks/tombstone_manifest.zh-CN.md)。

## 验证本地存储

只检查或预置使用 target 实现的节点的内部存储。对 peer 使用公开接口和可观察行为进行验证。显式的停机后卷交接测试检查的是 target 的卷，不是独立 peer 的内部存储。

存储检查是功能用例中的断言，不是独立测试集，也不让一个客户端的输出为另一个客户端定义正确格式。对每个被测实现，统一按 [v1 设计文档](adr/0001-local-storage-format.zh-CN.md)和 [SQL 定义](../resources/sql/storage-v1.sql)验收。先通过网络、命令行或 API 触发行为，再通过 SQLite、文件系统和独立解码器检查磁盘结果，不依赖被测实现的存储代码判断自己的输出。

| 功能 | 磁盘契约示例 |
| --- | --- |
| 同步、元数据、恢复 | 原始字节路径、签名删除记录、扩展属性指纹、分片命名和哈希、坏分片反例和续传 |
| 归档、选择性同步 | 归档内容和指纹、过期清理后保留签名删除记录和旧文件、已拥有占位符的持久化和安全清理 |
| 高级共享、设备、任务、诊断 | ACL、PKCS#8 身份、设备关联、任务记录与服务目录的一致性、传输暂存及交付、诊断历史 |
| 迁移和管理 | 已保存的设备 ID、数据卷锁、保留未知文件夹字段、拒绝改写无效或不受支持的卷 |

选择性 A/B 历史用例独立解码每条预期文件及墓碑记录，核验经过共享授权的签名，再对比同一卷重启前后的结果。SQLite 故障注入回滚和扩展字段保留由各实现测试覆盖；端到端任务用例检查正常 API 与重启流程。

同步用例在守护进程运行时修改 `.sync/IgnoreList`，确认对端更新和删除不会破坏本地已忽略的文件，同时验证普通文件的更新和删除仍能正常同步。

顺序互补分片恢复用例使用真实下载中断后保存的签名元数据。在两个停机来源上分别准备偶数片和奇数片，并确认不再读取旧分片缓存。保持原始发布端离线：被测端收到一半后重启，仅从另一个来源补齐文件，再次重启后仍应报告 100%。

并发互补分片用例是**基于被测实现的夹具**，不计为混合实现互通覆盖：发布端、两个临时来源缓存和接收端都使用所选被测端的可执行文件。停止发布端，同时添加两个来源地址，以 `max_parallel_peers=2` 建立两路 TCP 传输。每个来源的字节预算都小于其持有的一半分片；只有接收端完成奇偶两类分片的验证，且两路传输到达预算后均未断开，才允许继续传输。检查完整内容、提交的签名、暂存清理和重启结果。顺序用例仍独立保留。

三个文件替换安全用例在原始文件提交后限制实际 TCP 下行字节数。接收端暂存已验证的新版本分片时必须保持原路径的旧文件完整。分别测试不中断的替换、接收端异常终止并在发布端离线时重启，以及远端版本被阻塞时出现独立的更新本地编辑。检查归档内容、续传流量，以及本地编辑向辅助对端的传播。

两种守护进程的本地状态数据库都使用 SQLite WAL 和 `synchronous=FULL`。持有独占卷锁期间持续保持连接，避免每次持久提交都立即检查点写回。数据库应放在支持 SQLite 本地共享内存锁的文件系统上；备份时复制已停止的完整存储卷（包括可能存在的恢复辅助文件），而不是只复制 SQLite 主文件。不要直接复制正在运行的数据库文件。

守护进程在共享的 `.sync/<路径 SHA-1 大写十六进制>.!sync` 中按最终偏移保存下载字节。哈希输入是共享相对路径的原始字节分量，每项末尾加 NUL（含最后一项）。文件是无头的稀疏文件，签名与已持久化前缀长度存于 Rustle SQLite。旧开发版的 `storage/pieces/` 和 `.sync/Parts/` 不会被读取；只有旧格式里存在的未完成进度需重新下载，已同步的正式文件不受影响。最终安装先在目标文件的父目录组装并校验临时文件，再原子替换目标。

例如 `python3 e2e/run.py --feature recovery --feature metadata --target-adapter "$adapter" --peer-adapter "$adapter" --target-command "$rs" --peer-command "$py"` 同时检查网络行为和适用的磁盘格式。持久化需要重启时，重启同一个被测端，不逐功能交换守护进程。只使用可丢弃的数据。

停机迁移将 Resilio 的共享索引转换为 Rustle SQLite。对支持的共享，`migrate` 按最终偏移读取 `.!sync` 的完整分片，仅复用与签名版本摘要吻合的数据。位图滞后不会阻止校验后的复用；报告中的 `recovered_unmarked_pieces` 已包含在 `verified_pieces` 内。未收完或无法校验的分片仍需下载。迁移命令不改写原版索引和已有暂存文件。恢复运行后，Rustle 接管共享的暂存文件；下载并安装成功后清理暂存文件。

迁移选择性同步共享时，已下载的普通文件和原索引记录有分片或实际校验出暂存分片的条目保持选中；其余尚未下载的签名文件保留在索引中，但没有本地观测记录，也不会作为零进度的传输缓存（`indexed_unhydrated_files`）。旧版 `.rsls` 占位文件不会被当作普通文件。选择状态是根据停机索引推断的，并不保证完全复原原客户端的选择意图；恢复同步前应检查 `selective_folders_need_review`，尤其是 `selective_pending_without_verified_pieces`（保持选中但无可复用的已校验分片的条目数）。F 密文副本不支持选择性同步；不兼容的源设置计入 `ciphertext_selective_folders_unsupported`，导入的 F 共享仍为完整密文副本。共享测试 `test_migration_preserves_encrypted_selective_state` 生成带有已下载、部分暂存、无缓存的待下载、占位和缺失文件的合成签名 D/E/F 停机索引，检查预览与导入报告、v1 SQLite 状态及暂停状态下重启后的守护进程。这是停机索引测试夹具，不代表已验证真实 Resilio 快照的互操作性。

导入共享时，启动配置中显式的 `shared_folders[].use_tracker` 和 `use_relay_server` 优先于停机状态的相应逐共享偏好（`sett.folder_defaults.use_tracker` 和 `sett.folder_defaults.use_relay`）。缺失值保持关闭；迁移不会推断厂商默认值或导入外部服务地址。目标启动时仍保持暂停。无效的显式持久化值会导致迁移失败，而不是被静默丢弃。

### 双向切换验收清单

这是对实际待部署构建执行的手动验收，不是独立的自动化测试集。

1. 记录两个构建的提交版本、操作系统、文件系统和共享类型。切换前，先分别检查两端写入的数据。
2. 分别用新建的测试卷执行 Python → Rust → Python 和 Rust → Python → Rust。每次切换前先停止当前守护进程。同一轮内保持状态目录、共享挂载路径和对端地址不变。
3. 每一步都要读写数据，对照持久化记录、API 返回值和实际文件内容。验证变更传播时，保持一个独立的测试对端在线。

逐项记录适用的验收结果和未覆盖的场景。自动化功能测试不担保任意两个构建都可互换。

- [ ] 每次切换后，设备 ID、DHT 节点 ID、本地共享登记、设置、暂停状态、已知主机和诊断历史均保留。
- [ ] 第二个守护进程拒绝占用正在使用的数据卷。遇到旧格式、未知格式或更高版本时拒绝打开，原状态不被改写。
- [ ] 重启后保留签名条目和删除记录。真实的删除与重建会同步到对端，断开或重新挂载目录不会传播误删。
- [ ] 切换后，选择性下载、排除规则和占位符清理仍然有效。移除本地副本不影响对端文件。
- [ ] 两端都能列出和恢复归档版本，保留归档 ID、文件内容、权限及保留策略。
- [ ] 中断多分片传输，在发送端离线时确认已校验的进度，恢复后检查分片复用情况和最终文件内容。
- [ ] 高级共享的身份、所有者审批、待审批请求、拒绝、角色变更和撤销状态在重启后保留。已断开的共享仍保持断开。
- [ ] 保留关联设备的身份、共享公告和移除记录。一次性任务恢复后不会重复交付。
- [ ] 所有者离线时，纯密文副本仍可提供原始密文。
- [ ] 从 Resilio Sync 导入后，另一实现能首先打开新卷，并保留设备 ID。

遇到失败时，记录切换方向、首次出现差异的步骤、预期和实际结果，并用合成数据提供最小复现步骤。报告中不要包含密钥、完整分享链接或真实状态库。

### 本地保护检查

以下是 v1 草案的验收要求，当前脚本尚未覆盖。使用合成数据执行两个方向的往返切换。

- [ ] 两种守护进程均可打开同一受保护卷，包括无人值守启动。检查底层存储、数据库日志、临时文件、缓存、归档、备份和运行日志中是否泄露已知的明文标记和测试密钥。
- [ ] 拒绝缺失或错误的密钥、被替换的卷头、损坏的数据库页、乱序或截断的数据块及未知套件。保留源数据和已有输出。不得把明文开发卷当作受保护卷打开。
- [ ] 分别中断密钥轮换和快照提交。验证能恢复上一个完整状态并复用已校验分片。在全新主机上使用离线恢复密钥还原备份。
- [ ] 拒绝缺字段、方向不符或状态为 13 的任务，验证数据库、登记和暂存内容不变。分别在首个文件的交付记录提交前后中断，由另一实现接手，确认没有重复文件或丢失的本地编辑。
- [ ] 往返切换含 UTF-8、原始字节 `ff` 和字面文本 `ff` 的选择项及排除项。比较路径字节和实际下载选择。
- [ ] 在切换恢复世代指针前后分别中断发布，覆盖同名更新、删除和磁盘写满。验证只能恢复出同一完整世代。加入同卷共存 F 和高级共享的场景，分别用 D 和 E 恢复。
- [ ] 停止所有守护进程。仅凭只读密钥从完整密文副本恢复，无需卷凭据。仅持有副本密钥或副本卷凭据时，验证恢复不会产生明文。
- [ ] 交接后重放 [ADR 0004 的历史样例](adr/0004-snapshot-replay-and-rollback-protection.zh-CN.md#共用判断向量)。旧删除不得影响重建的文件。保留两个并发分支头，直到签名合并快照覆盖两者。执行含本地文件重建的安装中断样例，核对已应用 ID、逐路径进度和发布清单。
- [ ] 恢复旧卷并提供更新的独立检查点，协调历史前不得应用变更。分别中断检查点更新和文件安装，换用另一实现接手恢复。导出历史快照不得改动当前检查点和文件。

## 发布版本和发布流程

首次上传前，为 `rustle-sync` 添加 [PyPI Pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)。填写所有者 `zhongkechen`、仓库 `rustle-sync`、工作流 `release.yml`、环境 `pypi`。如果项目已存在且由你管理，请在该 PyPI 项目设置中添加发布者。无需在 GitHub 保存 PyPI Token。建议先建立 GitHub 的 `pypi` 环境，若仓库套餐支持，可设置审批人。

所有 GitHub Release 统一使用 SemVer 标签：`vX.Y.Z`、`vX.Y.Z-alpha.N`、`vX.Y.Z-beta.N` 或 `vX.Y.Z-rc.N`。`rust/Cargo.toml` 中去掉开头的 `v`，`python/pyproject.toml` 和 `python/rustle_sync/__init__.py` 则使用对应的 PEP 440 版本（例如 `v0.5.0-alpha.2` 分别对应 `0.5.0-alpha.2` 和 `0.5.0a2`）。Beta 映射为 `bN`，候选版映射为 `rcN`。稳定版不得标记为预发布，alpha、beta 和 rc 必须标记为预发布。

[Release 工作流](../.github/workflows/release.yml) 统一校验三处源码版本、标签、ref 和 GitHub 预发布标志。Linux 和 macOS 任务在同一发布提交上复用 CI 测试步骤，包含 Rust 格式检查及混合实现端到端测试。

| 发布渠道 | 必须通过的发布检查 |
| --- | --- |
| Linux 独立二进制包 | Linux Python 与 Rust CI，以及 x86_64 和 ARM64 原生打包和冒烟测试 |
| PyPI 和 crates.io | Linux Python 与 Rust CI，以及包检查或 crate 预发布检查 |
| GHCR Python 和 Rust 镜像 | Linux Python 与 Rust CI，以及 amd64 和 arm64 原生镜像冒烟测试 |
| macOS Apple Silicon DMG | macOS Python 实现测试和两个 Rust/Python 混合端到端测试组合（含 Rust 单测），以及 DMG 构建和验证 |
| Homebrew tap（仅稳定版） | Homebrew 离线检查、自建 Apple Silicon macOS 的 cask/formula/服务验证、Linux formula 验证，以及通过 `homebrew-tap` 环境自动提交 tap 更新 PR |

在 `master` 的仓库规则中，将 **Rust CI Gate**、**Python CI Gate**、**macOS CI Gate** 和 **Packaging CI Gate** 设为必需状态检查。新 Gate 首次成功运行后再加入规则，避免尚未提供该检查的 PR 一直等待，待 **Packaging CI Gate** 生效后移除已退役的 **Homebrew CI Gate**。CodeQL 单独使用 **Require code scanning results** 规则，普通告警阈值为 Error，安全告警阈值为 High 及以上。

[Packaging CI](../.github/workflows/packaging-ci.yml) 统一处理 PR 打包门禁、`master` 推送后的打包检查（含滚动 `master` Python/Rust GHCR 镜像发布）以及全部六项打包任务（Linux 独立包、Python 和 Rust 容器镜像、PyPI 构建、crates.io 发布预检和 Homebrew 离线检查）的手动只读预检。Linux 独立包和镜像均在两种架构上验证。PR 和手动运行绝不发布任何制品；只有 `master` 推送后的容器发布任务拥有 `packages: write` 权限。

四个 Gate 根据[完整变更列表](../.github/ci/required.py)逐项核对结果。选中的任务必须成功，其余任务必须跳过。仅改 Python 测试会运行 Python 单测和 macOS 验证，跳过 Linux 端到端测试、DMG 和镜像构建。仅改 Homebrew 公式模板只需在 Packaging CI 运行离线测试，修改 DMG 验证脚本还会在 macOS CI 运行原生验证。涉及多个路径时取并集。用 `python3 -m unittest discover -s .github/ci` 验证选择规则和依赖关系。

push 工作流保留路径过滤，发布检查独立于 PR 的测试选择。检查失败仅阻止依赖该检查的发布渠道；macOS 排队或测试失败不会阻止 Linux 安装包和软件包仓库的发布。若某个渠道已经成功发布，其他渠道失败不会自动撤回已发布版本。发布工作流按标签对应的源码运行，master 上的修改不会追溯改变已有标签的工作流。

| 渠道 | 稳定版 | 预发布版 |
| --- | --- | --- |
| PyPI | 发布 | 发布（使用 `pip install --pre rustle-sync` 或指定版本安装） |
| crates.io | 发布 | 发布（需显式选择预发布版本） |
| GHCR | 发布带 SemVer 标签的 Python 和 Rust 镜像 | 发布带 SemVer 标签的 Python 和 Rust 镜像 |
| GitHub Release | 附加经过验证的 Linux 二进制包、Apple Silicon DMG 和校验文件 | 附加经过验证的 Linux 二进制包、Apple Silicon DMG 和校验文件 |
| Homebrew tap | 在 macOS 和 Linux 完成验证后，通过 `homebrew-tap` 环境自动提出 tap 更新 PR | 跳过 |

实验性功能和预发布安装包不代表稳定版本兼容承诺。已有的 GHCR master 镜像构建不受发布检查影响。

发布前可在本地验证拟发布版本，不创建标签或上传：

```bash
python3 packaging/check_release_version.py
python3 packaging/check_release_version.py --tag v0.6.1 --ref refs/tags/v0.6.1 --prerelease false
python3 -m unittest discover -s e2e/tests -p test_release_version.py
```

进行只读打包预检或手动获取 Linux 独立构建产物时，在 **Actions → Packaging CI → Run workflow** 选择目标分支（构建并检查 Linux 独立包、不推送的容器镜像、Python 分发包及 Twine 严格检查、`cargo publish --locked --registry crates-io --dry-run` 和 Homebrew 离线测试，绝不发布）。普通推送不会发布 PyPI 或 crates.io 包；改动容器输入的 `master` 推送会更新滚动 `master` GHCR 镜像。修改发布工作流或版本元数据的 PR 也会按路径运行对应打包检查且不会发包，兼容性测试由现有 PR CI 执行。仅在确实准备发布时才创建 GitHub Release。确认 PyPI Trusted Publisher 与实际上传工作流 `release.yml` 一致。

## macOS runner 调度

原生 macOS E2E 可在隔离的 Apple Silicon 自建 runner 上运行，自动模式下独立的 DMG 构建继续使用 GitHub 托管 macOS。显式 self-hosted 模式也会将仓库所有者发起的 CI DMG 构建分配给隔离 runner；E2E 和 DMG 任务可能在同一台机器上排队。仅修改 Homebrew 的 PR 在 [macOS CI](../.github/workflows/macos-ci.yml) 中只运行原生 DMG fixture 验证，并可使用同一自建 runner；若同时选中了 macOS E2E，自动模式下 fixture 仍使用托管机器，优先让较长的 E2E 使用自建机器；显式 self-hosted 模式下 fixture 也可在自建 runner 上排队。

发布事件中的 macOS 兼容性测试、DMG 构建和稳定版 Homebrew 验证固定使用带有 `self-hosted`、`macOS`、`ARM64` 及可选 `MACOS_RUNNER_LABEL` 标签的自建机器。没有空闲机器时会排队。发布任务不受普通 CI 的 `MACOS_RUNNER_MODE` 影响。写权限只授予负责上传 DMG 或提交 Homebrew tap 更新 PR 的 Ubuntu 任务。请在隔离的 Mac 上安装 GitHub CLI，并为 [Homebrew 验证](../packaging/homebrew/README.zh-CN.md) 保留干净环境。

每个 PR 都执行全部五种语言的 CodeQL 扫描。Actions、JavaScript/TypeScript、Python 和 Rust 在托管 Ubuntu 上运行。Swift 使用 `autobuild`。仓库所有者在 `master` 上触发的推送、手动和定时扫描，以及由所有者创建并触发的同仓库 PR，按下文的 macOS runner 模式调度。其他情况下，Swift 使用 GitHub 托管的 `macos-15` 和 Xcode 26.3。

每台参与扫描的自建 Mac 都需要安装 Rosetta 2，并将兼容的 Xcode 26 安装到 `/Applications/Xcode.app`。Swift CodeQL 只为当前任务设置 `DEVELOPER_DIR`，其他任务可以继续使用新版独立命令行工具。当前固定的 CodeQL 版本不支持在 macOS 27 上跟踪构建，也不支持 SDK 27 或 Swift 6.4。提取失败时，请查看工具链选择步骤中的 SDK 版本和 Intel 兼容性检查结果。

自建 CI 会复用已有的 Rust stable 工具链及 rustfmt。若缺少 rustup，则使用已安装的 Homebrew rustup keg 或安装该公式，并在需要时安装 stable 和 rustfmt。工作流显式选择工具链，不解除独立 Homebrew Rust 的链接，也不修改用户默认工具链。测试和打包均要求原生 arm64。

普通 CI 的默认调度模式为 `auto`。自动选择需要创建仅限当前仓库、权限为 **Administration: Read-only** 的细粒度 token，将其保存为仓库 Actions secret `MACOS_RUNNER_READ_TOKEN`。Ubuntu 选择任务仅用它读取 runner 列表，不把凭据传给 Mac。没有凭据、读取列表失败、runner 离线或繁忙、或找不到匹配的 Apple Silicon runner 时，选择 `macos-15`。空闲自建 runner 必须具有默认标签 `self-hosted`、`macOS` 和 `ARM64`。可选设置仓库变量 `MACOS_RUNNER_LABEL` 来指定额外标签，例如 `rustle-macos`。设置 `MACOS_RUNNER_MODE=hosted` 可关闭自建调度；设置 `MACOS_RUNNER_MODE=self-hosted` 可不使用查询凭据而显式选择隔离 Mac（离线或繁忙时可能排队）。自动选择只是某一时刻的快照，不是预留；其他工作流可能抢先占用 runner。必要时切换到 hosted 模式重跑，取消或失败的测试绝不会被算作成功。

仅使用可清理或隔离的 Mac/VM，不保留个人数据、长期凭据、敏感内网访问权限或签名密钥；公开仓库的工作流可能尝试使用已注册的自建 runner。选择器中的仓库所有者、同仓库及事件检查属于纵深防御，而非对恶意工作流变更的隔离边界。GitHub [建议仅为私有仓库使用自建 runner](https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners)。当前工作流中外部 fork PR 走 GitHub 托管 runner。预装 Xcode Command Line Tools、Homebrew 的 OpenSSL 3、Rust stable 和 rustfmt、Python 3.13（`brew install python@3.13`）、Node 和 Chrome 或 Chromium。自建 E2E 使用 runner 用户 PATH 或 Homebrew 中的 Python 3.13，缺少时安装对应 Homebrew formula，并为 launchd 服务补充标准 Apple Silicon Homebrew 和 rustup 路径，创建任务独立的 venv。仅 GitHub 托管机器运行 `actions/setup-python`；不要在自建 Mac 上创建 `/Users/runner` 或修改其权限。确保 runner 用户的临时目录可写并使用一次性测试数据。仅 GitHub 托管的 macOS E2E 和 DMG 任务使用远程 Rust cache action。自建任务复用本地持久化 Cargo registry，跳过远程缓存恢复和保存，避免任务结束时缓存上传超时；编译、测试和产物验证仍为必需。

跨主机互操作、已安装 DMG 和最低 macOS 支持版本的实机验收请使用 [macOS / Linux 手工清单](macos-linux-acceptance.zh-CN.md)。同主机 CI 不能替代这些测试结果。

Windows 已发布客户端互操作的可重复**手工**验收矩阵（不是通过报告）见 [Windows 互操作验收清单](windows-released-client-acceptance.zh-CN.md)。

[返回文档目录](../README.zh-CN.md#更多详细文档)
