# 命令行用法

[English](cli.md) | 简体中文

`cli`、`decrypt` 和 `migrate` 子命令在 Linux 和 Apple Silicon macOS 的 Rust 与 Python 可执行文件中行为一致。可通过[安装与运行模式](../../docs/installation.zh-CN.md)中的任一渠道安装已发布版本，或在仓库根目录使用 Python 3.13 或以上版本从源码安装：

```sh
python3 -m pip install ./python
```

`rustle-sync cli` 执行一次性操作；需要持续同步时使用 `rustle-sync serve`。也可通过 `python3 -m rustle_sync cli ...` 调用。CLI 接受 `IPv4:port` 或 `[IPv6]:port`。以下是文档保留地址，运行前请换成你有权访问的节点与密钥文件：

```sh
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./share-key list --all
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./share-key pull ./download --cache ./.pieces
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./share-key resume nested/demo.bin ./download ./.pieces --fallback-peer 192.0.2.11:36481
rustle-sync cli --peer 192.0.2.10:36481 --key-file ./write-key --peer-id-file ./peer.id publish ./demo.bin --remote-path nested/demo.bin
```

| 命令 | 行为 |
| --- | --- |
| `list [--all]` | 列举并校验共享清单。`--all` 包含非普通文件条目和删除记录。 |
| `pull OUTPUT [--cache CACHE] [--delete]` | 拉取目录快照。分片缓存可供后续运行复用；只有显式使用 `--delete` 才按远端删除记录清理本地条目。 |
| `resume PATH OUTPUT CACHE [--fallback-peer HOST:PORT]` | 续传单个共享内相对路径。可重复指定备用来源。 |
| `publish SOURCE [--remote-path PATH] [--replace]` | 发布文件或目录树。不允许直接发布受管理的选择性同步占位文件，发布目录时也会跳过它们。只有明确允许覆盖时才使用 `--replace`。 |
| `delete PATH [--recursive]` | 向共享发布删除记录；删除非空目录需要 `--recursive`。 |

两种实现的标准输出使用相同的制表符分隔格式，不包含连接诊断信息。
`list` 仅列出有效普通文件，列为 `PATH	SIZE	HAVE/PIECES`（大小单位为字节，
可用分片数／总分片数）。`list --all` 的列为 `TYPE	STATE	PATH	SIZE	HAVE/PIECES`，
类型为 `file`、`dir`、`symlink` 或 `xattr`，状态为 `live` 或 `deleted`。
符号链接行末追加制表符和 `-> TARGET`。按完整逻辑字节路径排序。路径与目标使用 Python 风格的
UTF-8 引号字符串：可打印的 Unicode 字符保留原样；制表符、换行符、引号、控制及方向字符、
部分不可见空白和无效 UTF-8 字节（后者表示为 `\udcXX`）均转义，避免不同路径折叠，且每条记录只占一行。例如：

```text
symlink	live	'alias'	0	0/0	-> 'note.txt'
```

如果对端在回复前关闭了 v2 文件子流，`pull` 会在同一隧道内另开子流，重试该文件请求一次。
收到部分回复或无效回复时仍按校验失败处理。此重试不会重放发布或删除操作。

标准共享为 `A/B`、`G/H`，加密共享为 `D/E/F`，设备关联使用 `M`。发布和删除要求读写密钥；`F` 是不能解密的密文副本。请把密钥文件和持久化对端 ID 存放在共享目录之外，不要把读写密钥贴到日志或 Issue。首次操作请使用测试目录和独立副本。


## 从加密副本离线恢复

先正常停止客户端，再使用同一时间点的密文目录和数据库副本。请在可信设备上运行，
不要把 D／E 密钥或导出的明文留在不可信的存储节点上。

```sh
rustle-sync decrypt --key-file ./recovery-key ./state/rustle-sync.sqlite3 ./ciphertext ./recovered
```

对于拆分数据库格式，请传入共享的主 `.db`，同目录保留对应的 `.files.db`，
密文目录中保留 `.sync/ID`。输出目录的父目录必须存在，输出目录本身必须不存在或为空。
命令只读取本地状态，不修改副本，恢复全部成功后才交付输出目录。它恢复仍有效的文件和目录
（包括空文件），以及指向输出目录内部的相对符号链接，不恢复已删除版本或不完整文件。
使用 Rustle Sync v1 SQLite 数据库离线恢复时，还会在支持扩展属性的目标文件系统上恢复受支持的扩展属性（若目标文件系统不支持，则报告跳过的属性）；拆分数据库恢复和 `.sync/Recovery` 可移植恢复会跳过扩展属性。
仅持有 F 密钥不能解密。

恢复拆分数据库时，命令会验证每条索引记录的 Ed25519 清单签名。D 密钥可推导签名公钥。
使用 E 密钥恢复拆分数据库时，请传入 `--public-key-file ./signing-public.hex`，文件内容是
该共享的 32 字节 Ed25519 签名公钥（64 个十六进制字符），且必须与 E 密钥匹配。
对于 v1 数据库，仍可使用其设置中存储的公钥。不支持恢复未签名的拆分索引。
签名有效不代表快照完整或最新。

### 无需守护进程状态的 F 副本可移植恢复

两种实现会在完成本地扫描时，将 F 副本已提交的密文和带签名的记录发布至
`.sync/Recovery/`。停止副本前，请在同步后完成全量扫描，并确认
`.sync/Recovery/CURRENT` 选中所需世代。发布失败不会覆盖此前选中的世代。
将完整的 `.sync/Recovery/` 目录复制到可信设备（保持其在副本目录中的相对位置），
无需守护进程数据库、卷解锁密钥或可变的在线密文文件：

```sh
rustle-sync decrypt --key-file ./recovery-key ./ciphertext/.sync/Recovery ./ciphertext ./recovered
```

必须使用 D 或 E 密钥，索引公钥须与共享绑定。命令检查签名、密文分块签名摘要、
本地块摘要及解密后的明文摘要；拒绝无效选择器、签名、缺失块或损坏数据，不交付部分输出。
可移植恢复会跳过扩展属性；如需恢复扩展属性，请保留 Rustle Sync 状态数据库并使用上方的数据库离线恢复。
F 只能认证单条签名记录，不能证明全局清单完整或最新；不可信副本可能省略记录、
重放旧签名记录或旧世代。请另行保留可信恢复备份。索引当前受 16 MiB 和 bencode
节点数量限制；副本未完成或发布失败时保留上一世代（若存在）。至少需要一条签名记录。
保留历史世代的密文块，尚无自动垃圾回收机制，请预留磁盘空间。

## 迁移已停止客户端的状态

先正常停止原客户端，保留同一时间点的状态目录和共享目录快照，包括共享目录内的隐藏
元数据目录。迁移只读原数据库，不联网，也不读取尚未检查点合并的 SQLite WAL。
不要同时用两个客户端同步同一份目录。

```sh
rustle-sync migrate ./original-state ./new-state --dry-run
rustle-sync migrate ./original-state ./new-state
rustle-sync serve --storage ./new-state
```

输出目录的父目录须存在，输出目录须为空或还不存在。可多次使用
`--map /原共享路径=/快照路径` 指向共享快照；可指定 `--config ./original.json`
读取启动配置中支持的已知对端和限速等设置。两种实现都会保留有效的源设备 ID；
如果 ID 缺失或无效，则生成新 ID，并在交付状态目录前保存。新状态默认暂停，
启动后请先在管理界面核对共享，再手动恢复同步。

迁移支持兼容的标准共享和加密共享。文件索引须通过签名校验；未完成传输只保留经重新
校验的完整分片，不会仅凭原版进度标记采信数据。输出 JSON 会统计跳过的共享、未能
验证的索引、复用及拒绝的分片。只读共享如果缺少可核验的公钥，只导入配置。
选择性共享需要复核，只会自动勾选已验证的本地文件及已有下载进度的条目。旧版
`.rsls` 占位文件不会作为普通文件发布。不迁移
高级 ACL 共享、设备身份共享、扩展属性、原版归档索引、发送任务、密码或许可证。
请保留原快照以便回退。

[返回文档目录](../../README.zh-CN.md#更多详细文档)
