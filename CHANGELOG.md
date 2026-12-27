# 私有学习迭代变更记录（非 Git 历史）

本次工作为 AI 协助技术验证，未创建任何 Git 提交、公开发布或参赛申报文本。

- 新增 `capture_parser.mbt`：有限格式逐行分类，区分 RS、RA、畸形候选、忽略的非空行；将计数转换为带可选快照的 Evidence。
- 新增 `capture_parser_test.mbt`：七项合成测试，包括 RS/RA 单独及混合、CRLF、空白/无关行、无效长度、最小/最大边界、verbose 单行、截断及相似词。
- 修改 `cmd/main/main.mbt`：从完全虚构的单行摘要文本生成计数并打印原有诊断；畸形/忽略计数一并输出。
- 更新 `pkg.generated.mbti`：导出新增 API；按官方工具 `moon fmt` 格式化。
- 更新两份 README，增补输入约定、局限、AI 协助来源、审阅事项。
- `ipv6lab.mbt` 的诊断逻辑、原四项测试、官方模板 CI、许可证和模块配置均未作实质变更。仍是 `local/ipv6lab` 私有占位包，未发布。

验证以官方工具链 moon 0.1.20261218 / moonc v1.0.0-rc3，Linux 云端默认 Wasm 后端为准。Mac/Windows、外部真实抓包、其他日志格式未测试。

## 私有 CLI 迭代（用户选定方向，AI 协助实现）

- 新增 Native 专用 `cmd/logcheck` 包：严格参数校验、可选三态快照；普通本地文件只读，1 MiB 上限，严格 UTF-8 解码，无原始数据回显。退出码区分成功、参数错误、文件/编码错误。采用 SDK 自带 async/fs、env、stdio 和 encoding/utf8。
- 新增 `cmd/logcheck/options_wbtest.mbt` 四项测试；`tests/test_cli.py` 八项黑盒验证（帮助/错误码、混合文件及原件哈希、空文件、未识别内容、缺失/目录、Linux 符号链接/FIFO、UTF-8、1 MiB 边界）。
- 新增 `examples/synthetic-capture.log`，更新 README 运行说明、支持范围与限制；CI 增加 Native 检查/构建和合成文件演示。
- 先前解析器、分类逻辑与默认 Wasm 演示保持，未改包名、许可证、原 ZIP、用户申报材料。
- 本地 Linux Native 与 Wasm 验证通过；不宣称 Mac/Windows 或远程 CI 已跑通。不用管理员权限、捕获原始流量或主动网络访问。未创建 Git 提交、公开仓库或 Mooncakes 发布；无虚构用户贡献。

## 私有 Git 工作区与 JSON 报告

- 将验证过的 CLI ZIP 作为单一、真实基线提交导入私有 Git，不能被解释为重造此前的提交记录或用户个人贡献；保留之前模板 Apache-2.0 LICENSE，未发现上游模板 NOTICE 文件，许可范围仍待用户确认。
- 新增公开 `Finding::code` 稳定标识，确保脚本无需匹配英文消息；补一项覆盖所有诊断变体的单元测试。
- CLI 新增可选 `--json`，输出版本化 JSON v1、明确未验证公网连通性、四类计数、三态快照、稳定诊断标识和警告。正常文本输出与错误退出行为不变。
- 新增参数测试及两项实际二进制黑盒测试，覆盖错误契约、结构、未知/明确状态、隐私与警告。
- 两种后端共同测试：Linux Native 17/17、Wasm 12/12，Native 黑盒 10/10。macOS/Windows 和远程 CI 未实测。
- 此为一个独立功能的真实开发修改，由 AI 助手编写并验证；不代表用户亲自实现、公开发布或完成参赛。未改用户申报书；未涉及付费工具、真实日志或外部服务。

## 独立复核后的解析与语义纠错

- 复核复现两项缺陷：任意 warning 文本伪前缀被计作 RA，未识别摘要可能被误读为缺失 RS/RA。此次纠错为单一相干工程变更。
- 解析前缀改为严格时间戳/IP6 和支持的 IPv6 字面组形状，限定 verbose 格式、校验和注记；坏校验和候选计作畸形。仍不验证真实包或抓包真实性。
- 诊断措辞明确仅匹配文本摘要、无法推断缺失。私有预发布的三个 finding 枚举/标识同步更名，避免 JSON 消费者误解。
- 新增三项解析回归测试和一项实际 CLI 回归验证；Linux Native 20/20、Wasm 15/15、CLI 黑盒 11/11。CI 加最小读取权限、禁凭据持久化，明确 Native 测试和 Linux 实际 CLI 黑盒；未远程运行。

## Verbose 头字段误识别修正（AI 协助）

- 在原生二进制上复现：伪字段名包含关键词，导致不受支持文本被计作 RA。改为按顺序完整解析有限的 tcpdump 字段，不再做子串匹配。
- 增加独立的肯定和否定用例，覆盖字段边界、完整协议名/协议号、合法与越界跳限、可选字段及畸形后缀。非 255 的合法数值仍可识别为文本；不表示验证了相应的 ND 数据包。

## 文本文件首个 UTF-8 BOM 兼容（AI 协助）

- 原生 CLI 确认：UTF-8 签名会使合法首行误入畸形计数。修复在整个解析样本起点移除至多一个 BOM，不改变其他位置或原始文件。
- 添加库测试和真实二进制测试，覆盖纯 BOM、重复/中间/末尾 BOM、CRLF 与非 ASCII 文件名；退出码、JSON v1 与日志隐私约束不变。

## 原生跨平台验证范围（AI 协助配置）

- 先前 CI 只在 Linux 运行真实 CLI 黑盒，macOS/Windows 仅跑单元测试和普通演示；现在对三种主机都安排同一组本地合成文件黑盒测试。没有第三方包依赖，移除无关的注册表刷新。发布测试显式指定支持的 Wasm/Native 目标。
- 本地 Linux x86-64：Native 单元 23/23、Wasm 和 Wasm-GC 各 18/18、Native 独立 CLI 黑盒 12/12，调试及发布构建分别通过；除了故障回归还验证了现有行为：内嵌 NUL 不会使后续正常行漏计，恰好 1 MiB 的无关单行单独计数，并未据此新增任意长度限制。未运行远端 CI，未声称 macOS/Windows 原生通过。

## tcpdump 版本输出兼容（AI 协助）

- 对照 tcpdump 4.99.4 与 4.99.6 官方 `print-ip6.c`，实际版本间有无逗号、冒号的 payload-length 格式变化。旧基线在 Linux Native 上误将新版形状的合成 RA 摘要计入畸形。新增明确的第二种语法分支，不放宽协议名称、协议号、字段边界或数字范围。
- 库和 CLI 合成回归同时覆盖两个版本的头部写法，拒绝拼接两种标点的混合格式、重复字段及越界数值。这里只验证支持的单行文本摘要，不声称所有 tcpdump 选项/版本、实际数据包、跨行 RA 或系统兼容性均已验证。
- Linux Native 24/24、Wasm/Wasm-GC 各 19/19、CLI 黑盒 13/13，调试和发布构建分别运行。

## 跨平台 CI 退出码传递修正（AI 协助）

- 原工作流在几个必需步骤中连续运行原生程序。依据 [GitHub Actions shell 默认行为](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#exit-codes-and-error-action-preference) 和 [PowerShell 原生命令错误行为](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_preference_variables#psnativecommanduseerroractionpreference)，前一条原生命令的非零退出可能被后续成功覆写。将各命令拆成独立必需步骤，保留所有现有原生检查、测试、合成案例、格式校验与两个发布测试。
- 静态核对 YAML 结构、步骤覆盖与退出码边界；用全新本地恢复的 Git 仓库验证 Linux 适用的所有命令依次成功。未改变安装器、访问权限和三个 OS 的矩阵，未实际启动远程 CI 或 Windows PowerShell，因此不作 Windows 已运行的结论。

## JSON v1 消费者互操作契约（AI 协助）

- 先前虽有版本号、稳定 finding/warning 标识和三态值，但外部工具只能手工根据 README 写结构校验。新增 `schemas/report-v1.schema.json` 和可重新生成的合成 `examples/synthetic-report-v1.json`，不改现有输出、退出码或错误消息。
- 独立标准库黑盒覆盖 72 个组合的语义及隐私约束，并逐项比较示例和实际二进制生成的 JSON。额外可选的独立 Draft 2020-12 校验器验证 schema、报告和负例（错误版本/类型/范围/未知字段/非法标识等）；本机使用已安装的 jsonschema 4.26.0，未安装时可选测试明确跳过。无需新增运行时或 CI 依赖，未下载任何依赖包。
- Linux Native 24/24、Wasm 与 Wasm-GC 各 19/19；CLI 黑盒 16/16（调试及发布各通过，含 schema 可选校验），纯标准库模式 15 通过、1 跳过。未运行真实抓包、远程 CI 或 macOS/Windows。
- 核查固定 setup-moonbit action 的实际版本输入规范：只支持滚动发布通道，不支持明确的版本号。保留已验证配置的 action SHA 与本地 SDK 复测记录，不宣称 SDK 已锁定或比特级可重现构建。

## CLI 版本及模块元数据（AI 协助）

- 旧二进制对 `--version` 返回参数错误；新增离线独立查询，输出模块版本与所支持的 JSON schema 版本。普通 JSON 与版本查询共享 schema 常量，不修改原 JSON 成功结构、错误退出或日志读取行为，也不添加真实日志、Git、环境或 SDK 自动采集。
- 模块版本 0.1.0 保持不变，补充事实性软件说明，继续使用未发布的 local/ipv6lab 与空仓库 URL，不制造发布记录。黑盒查询从空目录执行，比较实际输出与 moon.mod、JSON Schema；附加参数一律仍报参数错误。版本号不是唯一构建标识，各私有构建需另存 Git HEAD/ZIP 与 SDK 信息。
- 本地 Linux Native 24/24、Wasm/Wasm-GC 各 19/19，CLI 黑盒 17/17（调试和发布均通过）。纯标准库模式 16 个必需测试通过、1 个可选 schema 验证跳过。未执行远程 CI 或 Windows/macOS 实机验证。
