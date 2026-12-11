# miyu-plugin-review

Miyu 的社区软件包安全审查插件，用于在安装前检查是否存在恶意或可疑行为。审查分工为 AI 读证据、报信号，脚本按固定规则计算风险级别，不让模型自行定级。

仓库：https://github.com/yuanjingINT/miyu-plugin-review

## 安装

软件源收录后：

```bash
miyu pkg update && miyu pkg install miyu-plugin-review
```

本地开发：

```bash
miyu pkg install ./miyu-plugin-review
```

## 使用

支持审查三种对象：软件源里的包编号（如 `github-bot`）、本机包目录、单独的 `.miyu` 文件（zstd 压缩的 tar）。按编号取包时，会按软件源签名索引里的 sha256 校验，本机已下载过则同样先校验再复用；对不上就停下并建议别装。

直接对 AI 说「我要装 xxx，先看看安不安全」即可触发审查，或在 shell 里调用 `plugin_review`：

```bash
miyu call plugin_review --action collect --target github-bot
miyu call plugin_review --action score --target github-bot --json '{"findings": [], "intent": "…"}'
```

- `collect` 摊开的证据包括：索引元数据、信任背景（发布时间、下载量、是否官方包）、`package.toml` 全文、文件树、每个文本文件的完整内容，以及脚本算出的事实（声明的能力、出现的主机、`sudo`/`subprocess`/`urllib`/`eval`/`base64` 的位置、碰到 `~/.ssh` 之类敏感路径的地方）。上游在 GitHub 时尽力查一次仓库信息和最近 5 个提交，8 秒超时，查不到不影响审查。
- `score` 接收 AI 报的信号，每条 `evidence` 必须与证据逐字对上（空白归一化）；恶意类找不到降为可疑，其他类丢弃，再按规则定级。

## 侧边栏与每日扫描

- **侧边栏「插件安全」**：列出软件源里全部社区包，状态分为安全（绿）、谨慎（橙）、风险（红）、待审；每项显示版本和一句话结论，超过 24 个只列前面一部分。数据来自扩展的本地记录。
- **扩展工具**：`plugin_review_status` 用于读取待审列表、统计与已有结论；`plugin_review_record` 用于写入某个包对应版本的级别和一句话小结，界面随后更新。
- **每日自动扫描**：让 AI 设一个每日的定时任务，任务在会话里运行，用轻量模型池的子智能体审查，每次最多 8 个待审包，剩下的留到第二天；审完调用 `plugin_review_record` 记录，并在汇报里列出有谨慎或风险的包，同时报出安全包个数。

## 定级规则

信任判定：发布不到 30 天算弱；官方包、满 180 天、下载超 200 次算强；其余一般。

| 风险级别 | 判定条件 |
| --- | --- |
| 高风险 | 有核实过的恶意信号，或 2 个以上可疑类别，或 1 个可疑且信任弱 |
| 中风险 | 1 个可疑，或只有卫生问题且信任弱 |
| 低风险 | 其余情况 |

## 信号类别

- **恶意**：`remote_code_exec`、`obfuscated_exec`、`credential_access`、`data_exfiltration`、`persistence`、`prompt_injection`、`privilege_abuse`、`backdoor_other`
- **可疑**：`impersonation`、`upstream_mismatch`、`integrity_mismatch`、`suspicious_host`、`risky_recent_change`、`reviewer_manipulation`、`hidden_logic`、`capability_overreach`
- **卫生**：`binary_repack`、`unpinned_install`、`remote_assets`、`system_change`、`review_limited`

## 限制

- 每个包最多看 200 个文件、单文件 64 KB、文本合计 256 KB，超出会列出并标 `review_limited`。
- 二进制、图片、压缩包只记大小和 sha256。
- GitHub 查询为匿名请求，每小时 60 次限流。
- 审查只读，不装、不跑被审的包，装不装由人决定。

## 发布

改版本号后执行 `miyu pkg pack . --out /tmp/out` 得到 `miyu-plugin-review-<版本>.miyu`，打 `v<版本>` 标签并通过 `gh release create` 上传；软件源每天按 `miyu-package` 话题收一次。

## 许可

MIT
