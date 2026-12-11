# Miyu 插件审查

装 Miyu 社区软件包之前的安检：把包摊开看清楚，再照固定规则给一个风险级别。

分工和 AUR 审查包一样：**AI 负责找证据、报信号；级别由脚本按固定规则算**。让模型自己拍风险等级时，正常包被误判成高风险的概率很高；规则定级两边都稳一些。

## 它能做什么

- **审三种对象**：软件源里的包编号（`github-bot`）、本机包目录（`./my-ext`）、单独的 `.miyu` 文件。
- **按签名索引校验**：从编号取包时，用软件源索引里的 sha256 核对下载到的 `.miyu`；本机已经下过就直接复用（同样先核对），对不上就停下并告诉你别装。
- **摊开证据**：索引元数据、信任背景（发布多久、下载量、是不是官方包）、`package.toml` 全文、文件树、每个文本文件的完整内容、脚本机械算出的事实（声明的能力、出现的每个主机、`sudo`/`subprocess`/`urllib`/`eval`/`base64` 出现在第几行、碰到 `~/.ssh` 这类路径的地方）。
- **尽力查一次上游**：上游在 GitHub 上时，问一次 `api.github.com`（8 秒超时）：仓库在不在、什么时候建的、最后推送、有没有归档、star、许可证、最近 5 个提交。查不到就写查不到，不影响审查。
- **规则定级**：你报的每条信号，`evidence` 必须能在证据里逐字找到（空白归一化后）；找不到的，恶意类降为可疑类，其他类直接丢弃。

## 怎么装

软件源收录以后（编号 `miyu-plugin-review`）：

```sh
miyu pkg update
miyu pkg install miyu-plugin-review
```

从仓库本地装：

```sh
miyu pkg install ./miyu-plugin-review
```

或者先打包再装：

```sh
miyu pkg pack ./miyu-plugin-review
miyu pkg install ./miyu-plugin-review-0.1.0.miyu
```

装完以后，工具 `plugin_review` 和技能 `plugin-review` 从下一轮开始可用。包里只有一个脚本和一个技能，不声明任何能力，不联网（只在审查时访问软件源索引和 `api.github.com`），不带常驻程序。

## 怎么用

直接跟 AI 说：

> 我要装 github-bot，先看看安不安全

> 审查一下 /home/yuanjing/miyu-ext/dito-memes

> 这个 .miyu 能不能装：~/Downloads/foo-0.1.0.miyu

AI 会先 `collect` 收证据，读完再 `score` 报信号，最后用中文告诉你级别、原因和具体哪几行。想自己看原始证据，可以在 `shell` 里：

```sh
miyu call plugin_review --action collect --target github-bot
miyu call plugin_review --action score --target github-bot --json '{"findings": [], "intent": "…"}'
```

`format=json` 给脚本用，`md`（默认）给人读。

## 定级规则

| 级别 | 什么时候 |
|---|---|
| 🔴 高风险（建议取消安装） | 有任何核实过的恶意信号；或 2 个以上可疑类别；或 1 个可疑信号且信任弱 |
| 🟡 中风险（建议谨慎安装） | 1 个可疑信号；或只有卫生问题且信任弱 |
| 🟢 低风险（建议可继续安装） | 其余 |

信任来自软件源索引：发布不到 30 天算**弱**；官方包、发布满 180 天、下载超过 200 次算**强**；其余算**一般**。本地目录或 `.miyu` 文件没有索引记录时算一般。

## 信号类别

- **恶意**：`remote_code_exec`、`obfuscated_exec`、`credential_access`、`data_exfiltration`、`persistence`、`prompt_injection`、`privilege_abuse`、`backdoor_other`
- **可疑**：`impersonation`、`upstream_mismatch`、`integrity_mismatch`、`suspicious_host`、`risky_recent_change`、`reviewer_manipulation`、`hidden_logic`、`capability_overreach`
- **卫生**：`binary_repack`、`unpinned_install`、`remote_assets`、`system_change`、`review_limited`

每一类在做什么、什么不算问题（技能正文本来就是给模型的指令、`start = "always"` 的常驻扩展、用 `MIYU_STATE_DIR` 存数据库、按 sha256 下载数据文件……），写在 `skills/plugin-review/SKILL.md` 里。

## 限制

- 每个包最多看 200 个文件、每个文本文件最多 64 KB、文本合计最多 256 KB。超出的会列出来并标上 `review_limited`，不会假装看过。
- 二进制、图片、压缩包只记大小和 sha256，不展开（`bin/` 里的预编译程序会记一条 `binary_repack`）。
- 上游查询只查 GitHub，而且是尽力而为：限流、私有仓库、网络不通都会写「查不到」。
- 它只读，不装、不跑、不打包被审的包。装不装最后由你决定；安装时 Miyu 自己还会列出这个包要的能力，并标上「这是社区软件包，未经官方审核，可能存在风险」。

## 缓存

证据存在 `MIYU_CACHE_DIR/plugin-review/<key>.json`（脚本工具的缓存目录，一般在 `~/.miyu/var/cache/scripts/` 下这个包自己的目录里），`score` 读回它做核实。缓存目录 30 天没动会被清掉，删了重新 `collect` 一次即可。

## 发布

软件源每天收一次打了 `miyu-package` 话题的仓库里最新 Release 的 `.miyu`。改完版本号以后：

```sh
miyu pkg pack . --out /tmp/out          # 产出 miyu-plugin-review-<版本>.miyu
git tag v<版本> && git push origin v<版本>
gh release create v<版本> /tmp/out/miyu-plugin-review-<版本>.miyu --title v<版本>
```

tag 去掉 `v` 必须和 `package.toml` 里的 `version` 一样；文件名不要改。

## 许可

MIT。见 `LICENSE`。
