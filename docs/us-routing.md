# 在 Stash 配置国际服务和中国大陆分流

从 [stash.yaml](../stash.yaml) 复制同一版本的 `rule-providers` 和 `rules`，保留主配置中的订阅、DNS、节点与策略组设置。按 [策略组指南](policy-groups.md) 建立 14 个业务策略组。Stash 内置 `DIRECT` 和 `REJECT`。

## 国际 AI、Google 和视频

- `AI` 可选择适合 OpenAI、Claude、Gemini、Colab、Grok、Meta AI、Copilot、Perplexity 和 Cursor 的出口。个人优先项由 `priority-ai-domain` 直接引用 `AI`。
- `Google` 用于 Google 搜索、Gmail、Drive、Play、FCM 等国际核心服务。Gemini、AI Studio 等专用子域名先匹配 `AI`，共享的 `storage.googleapis.com` 使用 `Google`。
- `Video` 可选择符合订阅地区的机房出口。YouTube、Netflix、Disney+、Prime Video、Hulu 美国站、HBO Max、Paramount+、Peacock、Twitch、Vimeo 和 Dailymotion 都使用此组。视频域名规则先匹配 `youtubei.googleapis.com` 等 YouTube 专用 API。
- `Apple`、`Microsoft`、`Meta` 和 `X` 分别用于对应国际服务。普通社交流量使用 `Meta` 或 `X`，而 `ai.meta.com`、`ai.facebook.com` 和 `grok.x.com` 先匹配 `AI`。其他国际流量使用 `Proxy`。

## 大陆站点与国内服务

`AppleCN`、`MicrosoftCN`、`GoogleCN`、`GameCN` 和 `ForeignCN` 分别承接经审核的外企大陆站点，可选择直接连接或大陆出口。国内企业、DeepSeek、通义、豆包和大陆 IP 使用 `China`。普通 `.cn`、`.中国` 和 `.中國` 域名在 `china-domain-*` 兜底，位置在各业务域名规则之后。

`ChinaDNS` 和 Apple 校时端点使用内置 `DIRECT`。特定大陆广告与跟踪域名仍可先匹配 `REJECT`。

本地配置可由 `scripts/build_stash_rules.py` 生成。将配置引用的文件放到 Stash 资源目录的 `rules/stash-optimized/` 中。更换旧规则或更新分片时，请参阅 [升级说明](upgrading.md)。
