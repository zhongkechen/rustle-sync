# Windows 存储基础组件（仅开发验证）

[English](windows-storage-primitives.md) | 简体中文

这是 [#113](https://github.com/zhongkechen/rustle-sync/issues/113) 的第一阶段，
**不是** Windows 守护进程、状态卷交接验收或受支持的 Windows 运行时。
不要用尚未完成的 Windows 移植打开真实同步数据库；使用一次性的本地 NTFS 数据。

## 锁文件与私有存储

保留[现有 v1 布局](adr/0001-local-storage-format.zh-CN.md)及相同的
`daemon.lock` 文件名。Unix 守护进程使用各自的平台锁辅助函数，
普通 Unix `flock` 仍可互操作。Windows 两端都打开或创建末端锁文件且不截断，
拒绝非普通文件及重解析点；允许竞争进程打开同一原始文件，但不允许删除或重命名。
两端都使用 `LockFileEx`，从偏移 0 起获取长度为
`0xffffffffffffffff` 字节的非阻塞独占锁（Rust 使用 `File::try_lock`）。
子进程不继承句柄，关闭句柄即释放所有权。锁竞争错误不能作为删除或重建锁文件的理由。

未来 Windows 守护进程还须先建立当前用户所有的私有状态目录（包括 DACL），
遵守显式存储位置与配置优先级，并保护 SQLite 辅助文件、缓存和凭据，
才能使用此辅助函数。本组件不验证父目录遍历、不设置 ACL，
不实现 Windows SQLite、归档、密钥存储或守护进程交接。
本测试不将网络共享作为 NTFS 基准。

## 普通文件身份观测

Windows 原型查询的是*已固定的文件句柄*，不是路径字符串。
拒绝非磁盘文件、目录、重解析点、待删除或不稳定的观测。
保留完整 FILE_ID_INFO 卷序列号、16 字节文件 ID、大小、最后写入时间及实际变更时间；
创建时间（部分 Windows Python 版本中的 `st_ctime`）并非变更时间。

仅当各字段可以无损表示时，两种实现才能将观测转换为现有 v1
`[device, inode, size, mtime_ns, ctime_ns]` 列表：统一按小端解释文件 ID 字节，
卷序列号和文件 ID 必须是非零正有符号 64 位整数，大小为非负有符号 64 位整数，
两个以 100 ns 为单位的时间值均须进行带范围检查的 Unix 纳秒转换。
不截断、不散列、不用盘符替代身份，也不伪造时间戳。
超宽身份标记为不可表示。调用者必须将缺失或变化的观测视为需要重新验证，
而非授权重签名、删除或覆盖文件。

启用 Windows 扫描前，后续修改还须独立于盘符验证稳定卷 GUID、完整根目录 ID
及注册的精确 `.sync/ID` 连续性，拒绝缺失或被替换的根目录及未知身份，
并定义不可由 v1 表示的完整文件 ID 的持久化方式，不能混淆已有签名记录。
序列号本身不是经过认证的卷身份。当前探针刻意不写入指纹，
也不启用 Windows 根目录自动重新验证。Windows 目录、符号链接及重解析点语义、
元数据、暂存和基于句柄的写入属于后续工作。

## 验证基础组件

```powershell
rustup run stable rustc --edition=2021 --target x86_64-pc-windows-msvc e2e/platform/windows_storage_probe.rs -o "$env:TEMP/storage-probe.exe"
python e2e/platform/test_storage_primitives.py --rust-probe "$env:TEMP/storage-probe.exe"
```

在一次性的本地 NTFS 目录中执行。独立探针直接编译产品辅助函数源码，
不假装完整 Windows crate 已可构建。测试真实独立进程间两个方向及同实现的锁竞争、
正常和强制退出后的释放、拒绝目录和联接点替换、活动锁文件的重命名与删除拒绝、
共用转换向量，以及真实文件修改及替换后的两端原生身份观测一致性。
实际 NTFS 文件可能具有超宽身份；测试比较完整的原始身份，
且要求两种实现一致拒绝不可表示的指纹。在 Unix 上独立测试器明确跳过 Windows
原生观测场景。Windows CI 要求七项全部通过。这些结果不算同步、跨系统互操作
或状态卷兼容性验收。
