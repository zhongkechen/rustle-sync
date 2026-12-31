# Rust Windows 递归通知后端

[English](windows-rust-notifications.md) | 简体中文

这是 #519 中 Windows Python 通知基础的 Rust 对应实现，也是 #555 / #115
的一步。它并不意味着完整 Rust 守护进程已经可以在 Windows 上运行；存储、
原生文件操作、对等传输、打包和完整共享 E2E 验收仍需后续工作。

`rust/src/daemon/watch/windows.rs` 中的 Windows 实现接入现有
`daemon/watch.rs` 接口。它以目录枚举和读取属性权限打开固定 NTFS 驱动器上的
共享根目录，允许其他进程读写、重命名和删除共享。它拒绝最终路径为重解析点的
根目录，检查已打开目录的卷号和文件身份，并定期通过注册路径重新打开目录，
检测根目录消失或被替换。

扫描线程为每个活动共享根目录持有一个 DWORD 对齐的 64 KiB 缓冲区和一项
异步递归 `ReadDirectoryChangesW` 请求（最多 128 个，超出的根目录继续周期扫描）。
每次完成后，在提交根级扫描提示前重新挂起请求。调度器合并受影响的根目录，
保留 `.sync/IgnoreList` 和 `.sync/StreamsList` 的修改，并过滤已知的
`.sync/Archive`、`.rustle-sync-*` 内部活动。零长度、溢出或不完整的通知均
请求重新扫描。监听丢失后取消并清理挂起请求，采用有界指数退避（200 ms 至 5 s）
重新打开；恢复监听后再次请求扫描，覆盖内核无法重放的注册空窗。移除根目录
或销毁监听器时，先取消并等待请求完成，再释放内存和句柄。

这些事件**仅为扫描提示**。此处的句柄身份用于通知恢复，不是持久化同步身份。
不得根据监听事件推断文件删除、授权替换目录或绕过扫描器安全检查。首个后端
支持固定驱动器上的盘符 NTFS 路径；UNC/设备命名空间、网络和可移动介质、祖先
路径中的重解析点以及睡眠/唤醒仍需集成验收。周期扫描依然必要。

解析器测试由普通 Rust 测试套件执行。原生 Windows CI 单独编译实际生产模块，
因为完整 Windows 守护进程尚不能构建；没有替代的模拟实现。在实际 NTFS 卷
上的 Windows x64 主机中，使用稳定版 MSVC 工具链运行相同的白盒测试：

```powershell
rustup run stable-x86_64-pc-windows-msvc rustc --edition=2021 --test rust/src/daemon/watch/windows.rs -o "$env:TEMP/rustle-watch-tests.exe"
& "$env:TEMP/rustle-watch-tests.exe" --test-threads=1
```

这些测试覆盖两个真实独立的 NTFS 根目录、递归通知、非 ASCII 文件名、原子保存、
属性变化、重命名、删除、规则修改、替换根目录后恢复及后续通知、小测试缓冲区
触发的内核溢出，以及带进程句柄计数检查的多次挂起请求取消。格式异常的记录链
单独测试，不作为真实通知的证据。完整 Windows 守护进程扫描、持久化、互通及
物理卷重新挂载和睡眠/唤醒仍需后续验收。
