# 疾风反病毒 · jifeng-antivirus

<p align="center">免 Root · 纯本地 · 数据不出设备</p>

疾风反病毒是一款面向 Android 的本地反病毒 / 反锁机工具。它不依赖云端查杀，评分、签名比对与处置全部在设备本地完成；在无 Root 环境下，通过内置特权栈、设备所有者（Device Owner）与 Shizuku 通道完成冻结、断权、强制卸载等操作。

> 本项目仅供自有设备的安全防护、学习与授权测试使用。请勿用于任何未经授权的设备或非法用途。

## 下载

- 官网：[https://jifeng-av.cc.cd/](https://jifeng-av.cc.cd/)
- GitHub Pages：[https://gfsoftware-sys.github.io/jifeng-antivirus/](https://gfsoftware-sys.github.io/jifeng-antivirus/)
- 最新版本：[GitHub Releases](https://github.com/GFsoftware-sys/jifeng-antivirus/releases)
- QQ 交流群：**1129514367**

当前发布包为 `arm64-v8a`，使用 debug 签名（便于直接覆盖安装与测试）。正式分发前请自行生成 release keystore 并重新签名。

## 主要功能

- **实时巡检与加权评分**：30 秒一轮巡检，综合权限、设备管理员、无障碍、行为链等信号评分，越过阈值触发处置。
- **签名库 + 安装即深度分析**：安装时拆包比对签名基线，支持开关；库内签名仅作为加权信号，不单独决定处置。
- **锁机识别与紧急介入**：OCR 识别勒索话术；检测到锁机界面时，紧急介入面板可悬浮于病毒界面之上，无需解锁即可处置。
- **处置链**：冻结 → 断权 → 强制卸载；优先走内置 Device Owner，通道受限时自动降级到 Shizuku / shell。
- **命令拦截**：拦截 `pm disable-user`、`pm uninstall` 等针对系统应用与自身的高危命令。
- **扩展模式（AxManager 插件）**：`guard.sh` 提供持久压制、开机恢复、进程保活、无障碍守护与系统核心应用恢复；默认开启「高级打断」与「10 次处置升级」。
- **增强防护**：文件蜜罐、壁纸防护、音量键紧急触发、新装应用首启检测等，均可单独开关。
- **纯本地**：无云端上传，病毒样本与检测结果不出设备。

## 防护模式

- **基础模式（默认）**：主程序本地评分与处置；判定阈值在「阈值管理」中选择（日常 7 / 严格 4）。
- **扩展模式**：在基础模式之上启用 AxManager 插件。插件开启高级打断后按自启次数封堵疾风判定的可疑应用；同一应用被拦截后仍自启达到 10 次时，插件冻结并循环强停，主程序执行强制卸载。

## 构建

### 环境

| 组件 | 版本 |
| --- | --- |
| JDK | 21 |
| Android SDK Platform | 36 |
| Android Build-Tools | 34+ |
| NDK | 29.x |
| CMake | 3.22.1 |

### 步骤

1. 在 `local.properties` 中写入 SDK 路径：

   ```properties
   sdk.dir=/path/to/Android/Sdk
   ```

2. 构建：

   ```bash
   ./gradlew assembleRelease
   ```

3. 产物位于 `app/build/outputs/apk/release/app-release.apk`。

> **Windows 中文用户名提示**：AGP 在 Windows 上会生成 `prefab_command.bat`。如果用户名包含中文且 Gradle 缓存/临时目录位于该路径下，cmd 可能按 GBK 解析 UTF-8 脚本导致 `CXX1429`。可将 `GRADLE_USER_HOME`、`TMP`、`TEMP` 指向纯 ASCII 路径后重试。

### 插件

- 打包好的插件位于 `app/src/main/assets/jifeng_guard.zip`，安装扩展模式时由应用导出。
- 插件源码位于 `plugin/`（`guard.sh`、`service.sh`、`module.prop` 等），可自行打包为 AxManager / Magisk 模块。

## 目录结构

```
app/            疾风反病毒主程序（Java + XML）
embedded/       内置 Stellar 特权栈（MPL-2.0）
guardxposed/    Xposed 防护模块
plugin/         AxManager / Magisk 插件源码
vendor/         第三方源码（Shizuku / Dhizuku）
docs/           GitHub Pages 官网
```

## 权限与风险说明

- 应用会请求无障碍、悬浮窗、通知、设备管理员等权限；设备所有者与 Shizuku 通道用于系统级处置，请仅在自有设备上启用。
- 强制卸载、断权等操作不可逆，可能影响被处置应用的数据，请确认目标后再执行。
- 本项目不保证对所有恶意软件有效；评分与签名库都存在误报、漏报可能。

## 许可证

本项目以 **GNU General Public License v3.0** 发布，完整文本见 [LICENSE](LICENSE)。

第三方组件遵循其各自许可证，主要包括：

- `embedded/`（Stellar）：Mozilla Public License 2.0，见 [embedded/LICENSE](embedded/LICENSE)
- `vendor/Shizuku-*`：Apache License 2.0
- `vendor/Dhizuku-*`：GNU GPL v3.0

## 致谢

感谢 Shizuku、Dhizuku、Stellar、libsu、ML Kit 等开源项目与工具链的作者。
