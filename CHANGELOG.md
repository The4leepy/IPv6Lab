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
