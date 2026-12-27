# Apple Silicon 发布签名

[English](README.md) | 简体中文

日常 [macOS CI](../../.github/workflows/macos-ci.yml) 与本地
`build-dmg.sh` 只生成临时签名的开发产物，不需要发布凭据。
先前公开的 Alpha 产物也可能仅有临时签名。不得将其视为已公证的
安装包，也不得绕过 Gatekeeper。

**所有新公开发布**（包括预发布）执行[发布工作流](../../.github/workflows/macos-dmg.yml)：
先通过兼容性发布门控，构建开发 DMG 并运行烟雾测试，再将附有校验和的产物传入
独立的受保护 Apple Silicon 运行环境。只有受保护任务能访问签名凭据。

## 配置受保护任务

拥有 Apple Developer Program 和 App Store Connect 权限的维护者须在本仓库
创建 GitHub environment **macos-release**，限制为计划发布的受保护标签并配置
审批要求。将以下值保存为 **environment secrets**，不要使用仓库全局 secrets，
也不要写入工作流、提交、issue 或聊天：

| Secret | 内容 |
| --- | --- |
| `APPLE_DEVELOPER_ID_P12_BASE64` | Developer ID **Application** 证书与对应私钥导出的 PKCS#12（.p12）的 Base64，包含有效证书链。 |
| `APPLE_DEVELOPER_ID_P12_PASSWORD` | 导出密码。 |
| `APPLE_DEVELOPER_TEAM_ID` | 十字符 Apple Developer 团队 ID。 |
| `APPLE_NOTARY_KEY_P8_BASE64` | 有公证权限的 App Store Connect 团队 API 私钥（.p8）的 Base64。 |
| `APPLE_NOTARY_KEY_ID` | App Store Connect API 密钥 ID。 |
| `APPLE_NOTARY_ISSUER_ID` | App Store Connect 团队 API issuer UUID。 |

使用本仓库专用、最小权限的凭据；泄露或过期时轮换或撤销。不提交私钥、不输出
凭据日志。缺失或无效凭据必须使公开 macOS 产物任务失败，不能回退到临时签名。

受保护 runner 验证标签与原开发 DMG，从隔离目录复制应用，将 Developer ID
Application 证书导入随机密码保护的临时钥匙串，使用 Hardened Runtime 和安全
时间戳由内到外签署守护进程和应用，再生成并签署 DMG。`notarytool` 必须明确返回
`Accepted` 且提交日志可读，随后附加并验证公证票据。启动已签名应用前删除临时
钥匙串与凭据文件。最终 DMG 和应用须通过签名、架构、包信息、Gatekeeper 与
开发构建相同的独立 HTTPS 启动/退出烟雾测试。仅在所有检查完成后从已附加公证
票据的最终字节计算 SHA-256。签名任务不会发布 GitHub release；独立上传任务
验证完整文件对后再附加，并拒绝覆盖已有 DMG 或校验文件。若曾发生部分上传，须
人工检查和修复，不应自动覆盖已经固定的发布产物。

参考 [Apple 公证指南](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
及 [GitHub runner 证书指南](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications)。

## 验收

离线策略回归测试（无需真实 Apple 凭据）：

```sh
python3 -m unittest discover -s packaging/macos -p 'test_*.py'
bash -n packaging/macos/build-dmg.sh
bash -n packaging/macos/smoke-app.sh
```

测试覆盖失败传播、凭据检查、公证响应、校验和生成顺序、保留已有产物。
离线测试不能替代真实签名或公证。

配置真实凭据并明确发布符合条件的版本后，检查受保护任务的 Apple 公证日志，
在另一台干净的 Apple Silicon Mac 上保持正常安全设置，通过浏览器重新下载
DMG，校验 SHA-256 与 `xcrun stapler validate <下载的-dmg>`，打开 DMG 后拖入
「应用程序」，使用临时状态确认首次启动、菜单栏、Web UI 及退出，使用测试卷
验收升级后再依赖生产状态。完成 #85 仍须真实凭据与这些验收。
