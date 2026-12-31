# Windows 停机快照输入预检（仅开发验证）

[English](windows-stopped-snapshot.md) | 简体中文

这是 [#532](https://github.com/zhongkechen/rustle-sync/issues/532) 的独立后续组件，
不是已支持的 Windows 迁移或离线解密运行时。请使用一次性停机快照。

Windows SQLite 只读打开器仅支持普通的绝对本地盘符路径。拒绝 UNC、映射网络盘、
设备或 verbatim 路径、相对路径、点路径组件、含 `~` 的短路径、保留名称、流、
重解析点及末尾点号或空格别名。支持空格、Unicode 和字面 `#`、`%`；
SQLite URI 转义保持其含义。预检必须包含主数据库与所需的所有配套索引，
并分别检查 WAL 与回滚日志。

未来整合 CLI 时，必须先检查源目录、映射后的共享目录及新建或空输出目录，
再创建暂存与输出。新预检比较现有条目及祖先的完整原生卷序列号与 FILE_ID_INFO
身份（输出不存在时比较其父目录），拒绝源和输出重叠、主数据库和配套文件别名、
不区分大小写的重复 `--map OLD=NEW` 源及重叠映射目标。旧路径无需存在，
新目标必须是现有目录；两者均须使用普通绝对本地盘符路径。
PowerShell 映射参数和输出路径示例：

```powershell
$mapping = 'D:\Old Shares\Pictures=E:\Pictures # % 雪'
$output = 'C:\Rustle import\new state'
```

调用方仍须验证 OLD 在停机状态中存在、提供发现的全部源及数据库路径，
并在暂存或输出创建前执行预检。这只是语法示例，**不是**当前可执行的 Windows 迁移说明。
预检不创建目录、不以写模式打开 SQLite，也不长期保留路径句柄。
仅适用于已停止且可信的快照，不防御并发路径替换。

现有 Windows 原生快照探针还测试真实 SQLite 主库与配套索引、大小写别名、
重复映射、数据库硬链接、配套 WAL 未提交数据、原文件内容不变和预检/只读打开
返回后立即移动目录。Windows 已安装 CLI 的 dry-run、import、decrypt，
暂停状态、选择性共享、可复用暂存分片及 UNC 支持仍待实现和验收。
