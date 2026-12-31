# Windows 已发布客户端互操作验收

[English](windows-released-client-acceptance.md) | 简体中文

这是一份**手工验收流程，不是通过报告**。`0.7` 里程碑仅包含现有 runner 上的单机原生测试（含 [#120](https://github.com/zhongkechen/rustle-sync/issues/120) 中的 Rust/Python 配对）。跨系统对端测试（`linux-windows` 与 `macos-windows`）已推迟到 `0.7` 之后，在 [#563](https://github.com/zhongkechen/rustle-sync/issues/563) 跟踪；需要多主机或额外基础设施的实验环境在 [#566](https://github.com/zhongkechen/rustle-sync/issues/566) 跟踪。Rustle Sync 尚不支持完整 Windows 原生同步。只能查看帮助/配置并拒绝 `serve` 的程序表示**前置条件阻塞**，不能当作成功运行的对等端。

使用独立安装且有合法授权的受支持 Resilio Sync 已发布版本。记录实际版本、构建及版本权益；不要将二进制、凭据或许可材料放入仓库。`v2`、`v3` 仅代表[能力基线](development.zh-CN.md#端到端测试)，不代表实际安装的客户端、权益或真实端点参与证据。

## 1. 准备隔离主机并记录端点

在可信、隔离的实验网络使用两台独立主机或隔离虚拟机。Windows 上运行已发布客户端，分别以 Rustle Python 与 Rust 为被测端：

| Rustle 被测端 | 已发布客户端 | 用途与范围 |
| --- | --- | --- |
| Windows x64，本地 NTFS | 独立 Windows 主机，NTFS | Windows-to-Windows 验收，单独报告（多主机实验环境见 [#566](https://github.com/zhongkechen/rustle-sync/issues/566)） |
| Linux，记录文件系统 | Windows，NTFS | 跨系统协议验证，已推迟至 `0.7` 之后（[#563](https://github.com/zhongkechen/rustle-sync/issues/563)） |
| macOS，记录 APFS 行为 | Windows，NTFS | 跨系统协议及名称行为，已推迟至 `0.7` 之后（[#563](https://github.com/zhongkechen/rustle-sync/issues/563)） |

每个组合对两种 Rustle 实现及所宣称支持的每个已发布版本/权益分别测试。其他 OS 构建及文件系统单独重复。记录实际程序版本、Windows 构建、架构、文件系统和权益；每个守护进程使用独立本地账户及状态卷。不得使用生产共享、真实用户资料、公共 Wi-Fi、在线状态卷切换或带第三方授权的公开 runner。跨主机拓扑与 Mac/Linux 设置见[实机验收清单](macos-linux-acceptance.zh-CN.md)。

以普通 Windows 账户新建可丢弃的独立目录和空测试共享（两个端点分别建立）：

```powershell
$Lab = Join-Path $env:TEMP ("rustle-interop-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Lab | Out-Null
$Share = Join-Path $Lab "share"
New-Item -ItemType Directory -Path $Share | Out-Null
$State = Join-Path $Lab "state"
New-Item -ItemType Directory -Path $State | Out-Null
$Cli = "C:\path\to\installed\rustle-sync.exe" # 替换为实际绝对路径
& $Cli --version
```

在已发布客户端的常规界面创建/加入可丢弃的共享，只使用该版本支持的能力。原生 Rustle 运行时可用后，使用该端点自己的绝对路径、未占用回环管理端口与实验 LAN 同步地址前台启动。以下 IP 仅供文档说明，请替换为实际隔离接口：

```powershell
& $Cli serve --storage $State --listen 192.0.2.10:36481 --http 127.0.0.1:19190
```

管理界面保持本地并按需启用认证。不向对端暴露管理界面，也不关闭安全软件。对等端口仅限实验网络，结束后关闭。明确配置被测发现机制。双方支持时先测试已知主机 TCP，关闭其他发现途径。针对支持的 LAN、Tracker、Relay、uTP 分别隔离测试并记录 Rustle 端实际传输方式。经后备连接收到文件不证明指定方式成功。

## 2. 执行矩阵

每个用例、角色新建密钥、空共享及状态卷。仅经获得授权的私有本地渠道交换密钥。独立计算哈希检验实际字节，不依赖进度显示；哈希和原始本地状态保留在本地，只记录检验是否成功。例如以 PowerShell 创建测试 Unicode 文件并在另一端校验：

```powershell
$Name = "test-" + [char]0x6587 + "-" + [char]::ConvertFromUtf32(0x1F680) + ".txt"
$File = Join-Path $Share $Name
[IO.File]::WriteAllBytes($File, [Text.Encoding]::UTF8.GetBytes("synthetic test data"))
Get-FileHash -Path $File -Algorithm SHA256
```

各用例按指定方向记录正向结果**以及**应不存在/不得修改的行为。“双向”表示同一角色配置双向操作一次，或用新共享分别切换角色。

| 用例 | 操作及证据 |
| --- | --- |
| A/B 读写 | 双方创建/更新，检验对端准确内容；各删除一个可丢弃文件，确认对应删除及无关文件保留。 |
| A/B 只读，Rustle 接收 | 已发布客户端所有者发布及删除；Rustle 正确接收，Rustle 上本地修改/删除不能改变所有者文件，重启再次验证。 |
| A/B 只读，已发布客户端接收 | 交换角色；验证 Rustle 所有者状态及磁盘未被只读端改动。 |
| Unicode、重命名及删除 | 创建可表示的非 ASCII/BMP/非 BMP、组合/分解名称；观察实际目标卷行为，不假设大小写敏感；必要时经临时中间名称完成仅大小写重命名，逐项删除并核验无关文件和字节保留。不支持的名称明确记录，不静默规范化。 |
| 中断及续传 | 使用确定性多分片大文件；双向传输分别在完成前中断，检查原有目标字节或目标尚不存在；重启续传，验证准确哈希及已验证分片复用的持久证据，不只检查最终下载。 |
| D/E 加密（支持时） | 交换所有者/只读角色；验证授权明文、只读不发布、名称及重启。 |
| F 副本，Rustle 接收或已发布客户端接收（支持时） | 每一角色分别运行；F 仅存密文，F 密钥不能恢复明文。在可信 D/E 节点从一致停止副本进行授权恢复。不得将 D/E 凭据放在 F 存储机。 |
| 选择性同步（支持时） | 双方适用接收端启用选择、下载和逐出；验证局部可用性与所有者字节，逐出不得变成共享删除。 |
| 高级共享（支持时） | 交换所有者/成员角色，批准读写、改为只读及撤销，重启检查授权；拒绝操作不得授予权限。 |
| 关联设备（支持时） | 使用正式设备关联能力，验证文件夹列表收敛和本地断开不影响对端数据。 |
| 一次性传输（支持时） | 双向发送多文件测试任务、检验哈希、有效期及未经授权无法获取。 |

**每个**用例均检查实际端点在运行、实际传输方式、受影响及未受影响的磁盘条目、Rustle 索引和重启后收敛。使用 Rustle 自身管理/API 及[共享 v1 状态设计](adr/0001-local-storage-format.zh-CN.md) 验证本地索引，不假设已发布对端具有 Rustle API 或格式。先停止守护进程，再检查一致状态副本，独立核验预期签名记录/墓碑。不得修改运行客户端的数据库。

## 3. 记录经过脱敏的实际声明结果

报告辅助脚本生成固定的 72 行矩阵并校验结构。它**不会**启动、观察或认证端点，也不会运行用例或证明结果真实。所有记录初始为 `not-run`。

```powershell
python e2e/windows_interop_acceptance.py --template > windows-interop.json
# 实际运行用例后编辑可丢弃的报告。
python e2e/windows_interop_acceptance.py --check windows-interop.json
python e2e/windows_interop_acceptance.py --check windows-interop.json --scope windows-windows --require-complete
python e2e/windows_interop_acceptance.py --check windows-interop.json --scope cross-os --require-complete
```

使用 PowerShell 7 的 UTF-8 重定向，或明确将报告保存为不带 BOM 的 UTF-8。第一个校验只检查声明数据；使用 `--scope windows-windows --require-complete` 单独校验 Windows-to-Windows 行（24 行，10 项必需），使用 `--scope cross-os --require-complete` 校验 `#563` 下已推迟的跨系统行（48 行，20 项必需）。省略 `--scope` 会同时校验全部 72 行。各范围的完成校验在该范围所有必需用例通过、可选用例通过或由实际构建/权益确认不支持之前返回非零。原生运行时或实验环境不可用时，报告不完整是正常结果。

- **passed**：记录实际端点类别 `both-real`、Rustle 和已发布客户端版本/构建、权益、OS 构建、架构、文件系统、实际路线及该行要求的所有观察项。独立观察前不得勾选。
- 实际失败使用 **failed**；缺少前置条件用 **blocked**；尚未执行用 **not-run**。
- 可选项只有在记录实际版本/权益、确认官方支持范围后才可用 **unsupported** 排除。本应支持的普通共享不可标为不支持。
- **fixture-only** 或 **rustle-only** 分别标记协议模拟或仅 Rustle 检查，均不得算作已发布端点互操作成功。工具无法判定声明是否真实。

本地详细记录保持私密，对外仅发布脱敏版本、角色、OS/文件系统、路线、结果和限制。禁止包含二进制、许可数据、设备/共享 ID、凭据、真实共享路径、完整链接、端点命令、原始捕获或未脱敏日志。不得提交从空模板捏造的报告。当前模板有 **零个实际已发布客户端原生成功结果**；在 [#563](https://github.com/zhongkechen/rustle-sync/issues/563) 执行前，请保持已推迟的跨系统行标记为 `not-run`。
