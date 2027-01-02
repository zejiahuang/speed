# 第三方许可与来源说明

本项目自有代码按 **GPL-3.0-only** 发布，完整条款见根目录的 [LICENSE](LICENSE)。GPL 不改变下列第三方文档、数据或项目各自的许可；本项目也不代表其作者。

## 规则数据

| 来源 | 用途 | 许可与使用注意 |
| --- | --- | --- |
| [`maxiaof/github-hosts`](https://github.com/maxiaof/github-hosts) | VPN / 代理模式的默认规则源 | [Mulan PSL v2](https://github.com/maxiaof/github-hosts/blob/master/LICENSE)（木兰宽松许可证第 2 版）。本项目不把它的 `hosts` 数据复制进仓库或 APK，只在设备上按 URL 获取。若你另行复制、修改或分发该数据，须遵守其条款：分发时提供许可证副本，保留版权、专利、商标及免责声明；该许可不授予商标使用权。 |
| [`521xueweihan/GitHub520`](https://github.com/521xueweihan/GitHub520) | 可选的 HelloGitHub 规则源 | [CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/)：禁止商业使用，禁止分发演绎作品。本项目不把它设为默认，不把其 hosts 数据并入仓库或 APK，只在运行时按 URL 引用。其服务器计划于 **2026-12-31** 到期；第三方镜像不保证长期可用。 |
| [`BeyondDimension/SteamTools`](https://github.com/BeyondDimension/SteamTools)（Watt Toolkit） | Root 模式固定使用的 `rules/watt.txt` 快照 | 快照由 `tools/make-watt-rules.py` 从 Watt Toolkit 的公开匿名接口 `https://api.steampp.net/accelerator/projectgroups` 读取加速项后转换；上游仓库的 [LICENSE](https://github.com/BeyondDimension/SteamTools/blob/develop/LICENSE) 为 GPLv3。接口数据的许可未在响应中单独声明；本项目只保留达成互操作所需的域名映射，以及明确标记、仅在 Root 模式命中的路径/TLS 兼容策略，不包含上游客户端源码，也不声称获得额外授权。该快照是本项目仓库中的衍生数据，仍保留上游署名，不表示上游为本项目的修改或可用性背书；再分发前请自行核对上游最新条款。 |

三个来源的上游域名、条目和可用地址可能变化。选择某个来源不会改变其许可；不要混用不同来源的镜像列表，也不要因为本项目采用 GPL 就推定第三方规则数据可商用或可改编。

## 传输、依赖与商标

- 规则更新、应用更新和部分下载会经过 `gh-proxy.com`、jsDelivr 等第三方中转，对方可能看到 IP 地址、时间、请求地址和 User-Agent。中转可用性、内容完整性与隐私政策不受本项目控制；敏感网络请自行从可信渠道获取或从源码构建。
- Rust crate、Android / Gradle 依赖和构建工具各有自己的许可。`core-rs/deny.toml` 与 CI 中的 `cargo-deny` 是依赖准入检查，不是完整的法律意见或安装包内的第三方声明集合。再分发安装包前，请按实际依赖版本生成并随附相应的许可文本与声明。
- Watt Toolkit、SteamTools、GitHub、HelloGitHub 等名称仅用于说明来源或兼容对象，相关商标归各自权利人所有。

本说明不是法律意见；如有商业分发、修改规则数据或合规疑问，请核对各上游的原始许可证并咨询专业人士。
