# IPv6Lab — private offline CLI and JSON report

这不是参赛申报书或可直接投稿的成品。它是一份由 AI 协助编写的 MoonBit 小型学习材料；公开发布或用于参赛前，必须由实际参与者审查、开发和负责。

## 安装与验证

安装 MoonBit 官方 VS Code 扩展，或从 [官方安装说明](https://docs.moonbitlang.com/zh-cn/latest/tutorial/tour.html) 安装工具链（只从官方网站下载）。本次云端验证使用 `moon 0.1.20261218`、`moonc v1.0.0-rc3+59b6157b9`，默认 Wasm 后端；新文件 CLI 明确使用 Native 后端的官方 `core/async/fs` 与 `core/encoding/utf8`。无第三方包依赖。

解压后在本文件所在目录执行：

```sh
moon version --all
moon check --deny-warn
moon build
moon test
moon run cmd/main
```

最后一条命令使用完全虚构的输入，不访问网络、无需管理员权限、不会读取真实网络数据，也不需要 API Key。原来的演示仍使用内置虚构文本。新 CLI 可在 Linux Native 环境读取本地日志文件，不进行实机采集。

## 本地日志 CLI（Linux Native 已验证）

在已具备官方 MoonBit 工具链的项目目录：

```sh
moon check --target native --deny-warn
moon build --target native
moon test --target native
moon run --target native cmd/logcheck -- --help
moon run --target native cmd/logcheck -- --version
moon run --target native cmd/logcheck -- examples/synthetic-capture.log --address present --route absent
```

合成文件预期输出 `RS=1 RA=1 malformed=1 ignored=1`，提示畸形候选不计入、RA 不证明连通、没有默认路由。请勿把示例结论当作你的真实网络状态。地址和路由选项可分别选择 `present`、`absent`、`unknown`；省略等同于未知，并非自动检测。

- 只识别本地普通 UTF-8 文本文件，最大 1 MiB；只读，不修改原件、不回显原始行、IP 或路径，不收集或主动联网。
- 空文件和不支持的摘要会给出“没有识别到受支持记录”的警告。格式异常的候选跳过且单独计数，不能当作真实观测。
- 缺失/不可读路径、目录、直接符号链接/特殊文件、非法 UTF-8、超过大小限制均报错。常规只读稳定文件是支持范围，不能提供对不受信任目录或并发路径替换攻击的强安全保证。读取时检查文件大小，无法保证同大小并发改写是一致快照；建议使用静态副本。
- 退出码 0=报告/帮助/版本查询成功（不代表网络可达）；2=参数错误；3=文件或编码错误。
- 如果路径含空格请加引号。命令的参数顺序为先文件路径，后可选快照标记，两项均不可重复设置。

可选独立黑盒测试（需 Python 3，仅用于开发测试，不是运行依赖）：

```sh
python3 tests/test_cli.py _build/native/debug/build/cmd/logcheck/logcheck.exe
```

合成数据在 Linux x86-64 本地已验证：Native 单元测试 24/24，Wasm 和 Wasm-GC 各 19/19，Native 命令行黑盒 17/17（调试构建和发布构建各跑一轮，含已安装的可选 JSON Schema 校验器；只用 Python 标准库时为 16 项通过、1 项明确跳过）。Windows/macOS 原生及 CI 远程运行未验证。CLI 入口故意只声明 Native 支持，不承诺 Wasm/JS 文件系统可用；原纯文本解析与演示仍保留 Wasm 后端。

### 版本及复现

`logcheck --version` 单独运行时输出一行 `IPv6Lab 0.1.0 (JSON schema v1)`、退出码 0。它无需工作目录文件、源码、Git、权限或网络，并且不会分析日志。前面的 0.1.0 是当前私有模块版本（不是已发布的产品版本）；后面的 v1 是成功 JSON 报告的独立结构版本。普通分析与版本输出共享 JSON schema 版本常量。更新模块版本时同步代码中的 `TOOL_VERSION`；黑盒测试直接比对 `moon.mod`、受支持 schema 及实际可执行文件输出，以检测版本漂移。

相同模块版本的私有开发构建可能不是同一个二进制文件。报告问题时同时记录所用源码 Git HEAD 或 ZIP 的 SHA-256、可执行文件散列和 `moon version --all`；不能把工具版本当作 Git 提交号、唯一二进制标识或 SDK 记录。

## 机器可读报告（JSON v1）

```sh
moon run --target native cmd/logcheck -- examples/synthetic-capture.log --json --route absent
```

增加 `--json` 后，成功时标准输出只含一个 JSON 对象，不包含原始日志或本地路径；它适合脚本处理、保存结构化结果或将来集成界面。默认文本输出不变。错误仍使用 stderr 与退出码 2/3，失败时不输出 JSON 对象；`--help` 与 `--version` 仅可独立使用，输出文本。

字段约定：

| 字段 | 类型与含义 |
| --- | --- |
| `schema_version` | 整数，当前为 1 |
| `sample_kind` | 固定 `offline_text` |
| `reachability_tested` | 固定 `false`，明确未测试网络连通性 |
| `counts` | 四个非负整数：`router_solicitations`、`router_advertisements`、`malformed_candidates`、`ignored_nonblank_lines` |
| `snapshots` | `non_link_local_address` 与 `default_route`，值为 true、false 或 null（未知） |
| `finding_records` | 数组，每项含稳定 `code` 和供人阅读的 `message` |
| `warning_codes` | 字符串数组；`no_supported_summary` 表示没有受支持记录，`malformed_candidate_lines` 表示有被拒绝的候选行 |

编程时请使用当前版本定义的 `code`（`Finding::code`），而不是匹配英文 `message`。此次预发布纠错将三个捕获语义标识替换为 `no_supported_summary_recognized`、`solicitation_summary_without_advertisement_summary`、`advertisement_summary_recognized`；旧版私有 JSON 原型尚未公开发布。JSON 结构本身不表示网络故障根因，计数也仅是支持范围内的文本观测。

### 供脚本和其他工具校验

- [JSON Schema v1](schemas/report-v1.schema.json) 是独立可读取的 [Draft 2020-12](https://json-schema.org/draft/2020-12/json-schema-validation) 结构契约。它限定成功报告的字段、类型、取值范围及当前稳定标识符；未知结构字段必须由新版契约明确引入。失败时仍使用原退出码 2/3 和 stderr，不返回该结构；解析 JSON 前须检查退出码。
- [示例 JSON](examples/synthetic-report-v1.json) 由合成日志运行 `moon run --target native cmd/logcheck -- examples/synthetic-capture.log --json --address present --route absent` 生成，比较时忽略 JSON 对象字段顺序。消费者以 `schema_version` 及 `code` 为准，不依赖本地语言或英文消息。
- Schema 仅检查数据形状，无法验证抓包真实性、数据来源、观察结论的语义一致性或真实网络可达性。独立黑盒测试覆盖 4 种捕获形状 × 2 种畸形候选状态 × 3 种地址状态 × 3 种路由状态（72 个组合），验证计数、未知值、提示和警告相符，并检查不回显原始地址、原始日志或路径。
- MoonBit 项目与 CLI 无任何新增依赖。Python 3 标准库即可复跑全部必需黑盒测试；如果本机开发环境已经安装 Python 的 `jsonschema`，黑盒套件会额外使用它实际校验 schema、生成报告和应拒绝的结构，未安装时明确跳过这项可选测试。无需下载校验器才能编译或运行 IPv6Lab。

## 源代码导览

- `ipv6lab.mbt`：`Evidence` 是输入观察值，`analyze` 根据输入生成数组 `Array[Finding]`，`Finding::message` 将发现转换为提示字符串。`None` 表示没有采集对应数据，而 `Some(false)` 表示明确采集后没有发现对应事实。
- `ipv6lab_test.mbt`：四个独立测试分别覆盖仅识别到 RS、识别到 RA、地址和路由都有、未获得地址快照而已知路由缺失等情况；另有诊断标识映射测试。它们是合成案例。
- `capture_parser.mbt`：解析合成文本，返回 RS、RA、畸形候选行和无关非空行四类计数，并保留地址、路由快照的未知状态。
- `capture_parser_test.mbt`：合成解析测试，含伪前缀、异常地址、坏校验和、跨行摘要和不应推断缺失的回归测试。
- `cmd/main/main.mbt`：原演示入口，用虚构文本演示解析及诊断。
- `cmd/logcheck/main.mbt`：本地文件 CLI；参数校验、文件读取、编码检查和报告。
- `cmd/logcheck/options_wbtest.mbt`：5 项参数测试；`tests/test_cli.py`：黑盒测试，包括 JSON 可解析性、结构契约、隐私、未知状态和错误退出。
- `examples/synthetic-capture.log`：完全虚构的文本样例。

RS（Router Solicitation）是路由器请求，RA（Router Advertisement）是路由器通告。只识别到文本摘要，不代表验证或捕获了真实数据包；未识别到 RA 摘要不等于没有 RA；有非链路本地地址和默认路由也不等于已能访问公网。这是程序要始终保持的证据边界。IPv6 地址作用域与路由器发现可参考 IETF 的 [RFC 4291](https://www.rfc-editor.org/rfc/rfc4291.html) 和 [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html)。

## 可验证的输入约定

只接受类似以下虚构的 tcpdump 英文单行摘要。前缀必须是 `IP6` 或严格 `HH:MM:SS[.fraction]` 后接 `IP6`；支持的 verbose 头部按字段顺序为可选 `class 0x…`（1–2 位十六进制）、可选 `flowlabel 0x…`（1–5 位）、必需 `hlim N`（1–3 位十进制，0–255）和必需 `next-header ICMPv6 (58)`；末尾可接受两种精确版本格式：[tcpdump 4.99.4](https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.4/print-ip6.c) 的 ` payload length: N` 或 [4.99.6](https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.6/print-ip6.c) 的 `, payload length N`（N 为 0–65535），也支持 `[icmp6 sum ok]` 文本注记。未知字段、相似字段名或无效值不作为受支持摘要。合法的非 255 跳限仍可被当作文本摘要识别，不代表数据包符合邻居发现协议。源/目标必须匹配十六进制 IPv6 地址组形状，允许一次 `::` 和简单 `%zone`；IPv4 嵌入形式、主机名、日期型时间戳、跨行或坏校验和候选暂不支持。

```
00:00:00 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 8
00:00:01 IP6 fe80::a > ff02::1: ICMP6, router advertisement, length 16
```

结果应为 RS=1、RA=1。解析器检查摘要结构、地址字面量形状（不校验地址用途、可达性）以及十进制长度（RS 至少 8、RA 至少 16，保守上限为 65535）。它不验证实际地址归属、包校验和、抓包真实性或原始 ICMPv6 字节，也不支持多行/截断/本地化/pcap 原始文件或所有 tcpdump 输出变体；不应将计数当作链路真实状态。任意文本拼接或人为仿造即使符合支持形状，也不能证明真实数据包；无关文本和畸形候选分别计数，空白行忽略；CRLF 和 LF 都可处理；UTF-8 文本开头允许一个 BOM，其他位置或重复的 BOM 视为内容，不会被全局移除。每行至多给一个分类。实际网络数据不要直接公开，先制作去标识化的合成样本。

## 下一步由参与者亲自审查与实现

- [ ] 跑通编译、测试、演示；逐个解释 `Evidence` 与 `CaptureCounts` 的字段及 `analyze` 的判断。
- [ ] 自己检查长度判定、未识别行计数和诊断边界；决定是否继续使用此局部解析思路。
- [ ] 审查新 CLI，自己复测不同操作系统的原生运行，决定文件大小策略和未知/错误状态的交互；可继续开发结构化报告或支持额外日志格式并补测试。平台兼容性须由参与者自行确认。
- [ ] 只有在确认全部实现和授权范围之后，才决定哪些内容公开；保留真实开发记录、真实 AI 辅助来源，不为达到提交次数而拆分/空提交。
- [ ] 若用于赛事，参赛者本人撰写全部要求个人作者身份的申报材料并对技术和质量负责。本材料不构成申报书，不是参赛成品。

## 协作来源与变更记录

本版本基于此前 AI 协助的私有学习 starter 与解析器。用户亲自选择下一步做本地文件输入和 CLI；Dr. Apple（AI）协助实现 Native CLI、参数与黑盒测试、样例及本页技术说明；此前局部解析器及其测试也由 AI 协助。本轮新增 JSON 输出及稳定诊断标识、测试和说明也由 AI 协助；未虚构任何用户本人编写、审核或提交的内容。原始 starter 未被修改；旧版四项测试保留。早期 ZIP 迭代没有 Git 历史；现已从验证过的 CLI ZIP 建立真实私有 Git 基线，AI 协助的工程修改使用明确 AI 作者身份记录，不倒填时间、不重构历史、不拆分凑数。未创建公开仓库、包发布或参赛申报材料。工具链由官网提供；许可证仍需用户审阅确认。详细文件级变更见 CHANGELOG.md。

GitHub Actions 配置为 Linux、macOS、Windows 分别编译 Native 并启动真实 CLI 运行合成黑盒测试（含 UTF-8 BOM、中文路径）；对无权限创建的符号链接会记为跳过。当前只是已配置，不是三平台已通过；只有在授权推送并看到对应平台的 CI 结果后才能声明。依赖仅为随 SDK 分发的官方核心库，CI 不刷新包注册表。 已固定 [setup-moonbit action 的实现版本](https://github.com/moonbit-community/setup-moonbit/blob/04293a8a813bfd4b6c2fce22701b52ae1050d100/src/main.ts)，但该实现接受的是 latest/nightly/pre-release 发布通道（含别名），不是任意 SDK 版本号；默认 latest 会滚动。本地记录的 moon/moonc 版本是复测依据，不保证以后远程 CI 下载相同 SDK 或构建字节完全一致。包名 `local/ipv6lab` 是占位名，未发布；私有 Git 历史可以审阅，但未创建公网仓库或代写申报材料。许可证由官方模板生成，实际发布前请由你确认授权范围。
