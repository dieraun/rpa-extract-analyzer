# RPA Loader Analyzer 3.0.1

[English](README.en.md) | **简体中文** | [项目首页](README.md)

本地、只读的 Ren'Py `loader.pyo` / RPA 资源包研究工具，带中英文 GUI、自动化版本检查和
Windows 单文件 EXE。

> **用途限制**：仅供对**拥有合法授权**的文件进行技术学习、兼容性研究和数据恢复。
> 不用于绕过访问控制、破解商业内容、规避反作弊或分发游戏资源。使用者需自行确认
> 当地法律、游戏许可协议和授权范围。详见 [docs/COMPLIANCE.md](docs/COMPLIANCE.md)。

## v3.0.1 更新

- **修复分析完成后的报错**：翻译模板参数不再与 XOR 规则的 `key` 变量冲突，分析结果与
  `rules.json` 可正常处理，不再抛出 `TypeError`，每条规则行都能显示密钥。
- **RPA 导出改为按选择执行**：归档列表支持 Ctrl/Shift 多选、全选按钮与 Ctrl+A；
  导出按钮只处理选中的归档。未选择任何归档时给出提示，不创建输出目录。
- **切换语言保留扫描结果**：中英文界面重建后会恢复已发现的 loader 与归档列表，可直接
  选择并导出。
- **动态掩码 RPA-3.0 支持**：对头部放置诱饵密钥、用 PRNG 派生的 32 位掩码还原
  offset/length 的改版归档，引擎会在全部分段通过范围与重叠校验后自动选用正确掩码。

## v3.0.0 更新

- **静态分析语义更准确**：方法、lambda 与嵌套类不再读取外层类命名空间；局部变量赋值前
  的读取不再被错误折叠；参数、循环、with、except、import、del 等绑定会正确遮蔽外层常量。
- **RPA 解析更稳健**：未压缩的 pickle 索引（包括 XOR 后的索引）按 STOP 精确计算消耗长度；
  候选评分只为胜出密钥物化条目；XOR 规则改用 C 速度的翻译表实现。
- **Windows 与本地工具加固**：跳过目录联接（junction）并计入扫描条目上限；裸
  `ffmpeg`/`ffprobe` 名称只从排除当前目录的绝对 PATH 项解析；硬件编码返回成功但无有效
  输出时自动回退 CPU。
- **边界与持久性**：超大源码/字节码在昂贵操作前拒绝，非 UTF-8 源码返回结构化报告；
  原子写入执行 `fsync`；GUI 媒体转换页同样拒绝输出到游戏目录内。

## v2.0.0 更新

- 新增 `pyproject.toml` 与 GitHub Actions CI；锁定依赖版本，支持 Python 3.10–3.14。
- GUI 导出接入 `ProgressCallback` 和进度条；更新检查增加预发布版本比较与限频缓存。
- RPA 批量导出复用文件句柄；exporter 缓存已验证父目录；原子文本/JSON 写入统一到
  `src/utils/io_utils.py`。

## v1.0.0 更新

- GUI 新增 **帮助 → 关于**：显示开发者 `dieraun`、构建版本 `1.0.0 (2026-10-17)`、
  MIT License、仓库地址和运行时版本。
- GUI 新增 **帮助 → 检查更新**：通过 GitHub Releases/Tags API 比较最新版本。
  启动后自动检查，失败只记录日志，不阻塞使用。
- WebM → MP4 转换器基于 `mp4_merger.py v4.5` 重构：GPU 实际试编码验证、
  NVENC/QSV/AMF/VAAPI 支持、运行时失败自动回退 CPU、CRF 16 / AAC 320k。
- 提供 v1.0.0 单文件 EXE 和 GitHub tag；可在 Releases 页面手动创建 Release 并上传 EXE。

## 项目定位

`rpa-loader-analyzer` 是一个本地 GUI/CLI 研究工具，解决三个问题：

1. 用 uncompyle6 将 `renpy/loader.pyo` 静态反编译为文本；
2. 用 Python AST 静态提取 XOR 解密常量，输出标准化规则 JSON；
3. 在**不使用 `pickle.load`** 的前提下安全解析 RPA 索引，应用 XOR 规则还原
   offset/size，将资源导出到独立目录。

它不会导入、执行或 `eval` 反编译得到的源码，也不会上传任何文件。

## 功能模块

| 模块 | 职责 |
| --- | --- |
| `src/scanner` | 递归定位 `renpy/loader.pyo`，收集全部 `*.rpa`，拒绝符号链接逃逸 |
| `src/decompiler` | 读取 `.pyo` magic，调用 uncompyle6；失败时用 xdis 静态反汇编 |
| `src/ast_analyzer` | AST 遍历 `BitXor`，常量/别名/简单表达式数据流追踪；反汇编文本的 XOR 回退分析 |
| `src/rpa_core` | RPA 头部、zlib 索引、安全 pickle 解析、XOR 规则应用 |
| `src/exporter` | 重建目录树、原子写入、过滤空文件、路径穿越防护 |
| `src/media_convert` | 基于 mp4_merger v4.5：硬件验证、CPU 回退、H.264/AAC 重编码 |

## 安全设计（硬约束）

- **只读原始文件**：解析器只以 `rb` 打开 `.pyo`/`.rpa`；导出前校验输出目录不在游戏目录内。
- **不执行反编译源码**：没有 `exec`、`eval`、`importlib` 加载恢复代码。只做文本、
  `ast.parse` 分析和 xdis 反汇编。
- **反汇编也是静态的**：xdis 只读取 bytecode/code object 并生成指令文本，不导入、不执行。
  AST 失败时自动以反汇编作为低置信度回退。
- **禁止 `pickle.load`**：RPA 索引由 `pickletools.genops` 驱动自研白名单解释器解析，
  只允许基础类型；拒绝 `GLOBAL`/`REDUCE`/`BUILD`/`NEWOBJ` 等对象构造路径。
  仅对 Python 3 pickle 表示 bytes 的两个纯构造模式做结构化白名单处理：
  `_codecs.encode(str, encoding)` 和 `__builtin__ bytes`。
- **资源上限**：输入大小、解压后大小、字符串长度、容器元素数、嵌套深度、节点数均有上限，
  防止 zlib/pickle 炸弹。
- **路径穿越防护**：拒绝绝对路径、`..`、盘符、Windows ADS 冒号、保留设备名和链接目录。
- **原子导出**：先写同目录临时文件，成功后再替换；默认不覆盖已有文件。
- **本地处理**：无网络上传逻辑；FFmpeg 调用限制 `file` 协议。
- **外部进程最小化**：开发/测试期间只执行 Python 测试、目录创建等白名单操作；
  程序运行时只有用户显式执行 `convert` 才会以参数数组、`shell=False` 调用本地
  `ffmpeg`/`ffprobe`。未执行 `convert` 时不会启动 FFmpeg。

详细威胁模型见 [docs/SECURITY.md](docs/SECURITY.md)。

## 环境要求

- Python 3.10–3.14（`pyproject.toml` 声明 `>=3.10,<3.15`）
- Python 包：`uncompyle6`、`xdis`
- 可选：本地 `ffmpeg` 与 `ffprobe`（仅媒体转换需要，不随项目下载）

> uncompyle6 能处理的字节码版本由 `uncompyle6`/`xdis` 决定。Ren'Py 7 常见的
> Python 2.7 `loader.pyo` 是主要目标。若 uncompyle6 无法恢复源码，工具会调用
> xdis 生成反汇编并尝试低置信度 XOR 提取；不支持的目标版本会返回结构化错误。

## 安装

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

## Windows GUI / EXE

已生成单文件 GUI：

```text
dist\RpaLoaderAnalyzer.exe
```

![RPA Loader Analyzer GUI](docs/gui.png)

双击运行即可。界面包含三个简单页签：

1. **扫描与分析**：选择游戏目录，扫描 `renpy/loader.pyo` 和 RPA；一键分析并生成
   `工作目录\rules.json`。
2. **导出 RPA**：自动使用 `rules.json`（存在时）；在列表中单选或按住 Ctrl/Shift 多选
   （也可用“全选”或 Ctrl+A），只将选中的归档导出到 `工作目录\export\<归档名>\`。
   未选择任何归档时会弹出提示，不创建目录、不写文件。
3. **媒体转换**：选择 WebM 和输出 MP4；基于 mp4_merger v4.5，自动验证
   NVIDIA / Intel / AMD 硬件编码器，失败回退 CPU，默认 H.264/AAC（CRF 16 / 320k）。

界面右上角可切换 **简体中文 / English**，仅支持这两种语言。切换后界面立即重建，
选择会保存到：

```text
%APPDATA%\rpa-loader-analyzer\settings.json
```

英文界面：

![RPA Loader Analyzer GUI English](docs/gui-en.png)

### 关于与版本检查

菜单 **帮助 → 关于** 显示：

- 开发者：`dieraun`
- 构建版本：`3.0.1 (2026-12-26)`
- MIT License
- 项目仓库地址
- 当前 Python / Tk 运行时

菜单 **帮助 → 检查更新** 会请求 GitHub 固定 API：

```text
https://api.github.com/repos/dieraun/rpa-extract-analyzer/releases/latest
```

如果还没有 GitHub Release，则回退到仓库 tags。程序启动后也会自动检查一次。
检查只做 HTTPS GET，不上传本地文件、游戏数据或用户信息；离线/限流/证书错误只写日志，
不会阻塞启动。发现新版本时会提示并打开下载页面。

GUI 仍然遵守 CLI 的安全边界：只读原件、不执行反编译代码、不使用 `pickle.load`、
输出不在游戏目录内、FFmpeg 只在点击“开始转换”时调用。

重新构建 EXE：

```bash
python -m pip install -r requirements-build.txt
python -m PyInstaller --noconfirm --clean --onefile --windowed \
  --name RpaLoaderAnalyzer --paths . \
  --collect-all uncompyle6 --collect-all xdis \
  --hidden-import urllib.request --hidden-import urllib.error \
  --distpath dist --workpath build --specpath build gui_entry.py
```

构建产物：

- `dist\RpaLoaderAnalyzer.exe`：窗口版单文件程序
- `build\`：PyInstaller 中间文件和警告报告

> 单文件 EXE 首次启动会解压运行时依赖，通常需要数秒。某些杀毒软件可能对
> PyInstaller 单文件程序误报；如遇到，可在受信任目录中从源码运行或改用 `--onedir` 构建。

## Git 仓库

项目已初始化为 `main` 分支的 Git 仓库，包含源码、测试、文档、截图和最终 EXE：

```bash
git status
git log --oneline
```

[.gitignore](.gitignore) 忽略 Python 缓存、虚拟环境、PyInstaller 中间目录
`build/`、运行时输出和临时文件，但通过例外规则保留：

```text
dist/RpaLoaderAnalyzer.exe
```

因此仓库可直接分发源码和最终 GUI 程序，同时避免提交构建中间产物。

## 快速开始

### 1. 扫描游戏目录

```bash
python -m src scan "D:\Games\MyGame"
```

输出 loader 路径、全部 RPA 和警告。可附加 `--json-out scan.json`。

### 2. 分析 loader

```bash
# 反编译 .pyo 并提取规则
python -m src analyze "D:\Games\MyGame\renpy\loader.pyo" \
  --source-out .\output \
  --asm-out .\output \
  --rules-out .\output\rules.json

# 已存在 loader.py 时直接分析
python -m src analyze "D:\Games\MyGame\renpy\loader.py" \
  --rules-out .\output\rules.json

# 只反汇编（uncompyle6 失败或需要人工核对时）
python -m src disassemble "D:\Games\MyGame\renpy\loader.pyo" \
  --output-dir .\output --print-text
```

`analyze` 的策略：优先 uncompyle6 + AST；如果反编译或 AST 解析失败，自动调用 xdis
反汇编并生成 `analysis: "bytecode-disassembly"` 的启发式规则。反汇编规则置信度较低，
必须人工核对后再用于导出。

规则输出位于游戏目录之外，避免污染原始资源。

### 3. 查看 RPA 索引（不导出）

```bash
python -m src list "D:\Games\MyGame\game\archive.rpa" \
  --rules .\output\rules.json
```

### 4. 导出单个 RPA

```bash
python -m src export "D:\Games\MyGame\game\archive.rpa" \
  --game-root "D:\Games\MyGame" \
  --output "D:\Research\MyGame-export" \
  --rules .\output\rules.json \
  --report "D:\Research\MyGame-export-report.json"
```

输出目录必须位于游戏根目录之外。默认跳过已存在文件和空文件；`--overwrite` 才覆盖。
使用 `--stop-on-error` 可在首个失败时停止。

### 5. 批量导出

```bash
python -m src export-all "D:\Games\MyGame" \
  --output "D:\Research\MyGame-export" \
  --rules .\output\rules.json \
  --report "D:\Research\MyGame-export-report.json"
```

每个归档导出到 `output/<归档名>/`。

### 6. WebM 转 MP4

转换器基于参考实现 `mp4_merger.py v4.5` 的策略重构：

- 默认直接重编码为 H.264/AAC：CRF 16、AAC 320k、faststart
- 自动检测硬件编码器，并用 1 秒测试源验证是否真的可用
- 支持 NVIDIA NVENC、Intel QSV、AMD AMF、VAAPI 和 CPU
- 硬件验证或运行时失败自动回退 CPU
- 除非源视频确实是 10-bit，否则统一 8-bit 4:2:0 以保证兼容性
- 可选流复制快速路径；失败后自动重编码

```bash
# 默认：自动选择硬件编码器，失败回退 CPU，H.264/AAC 高画质
python -m src convert ".\output\video.webm" ".\output\video.mp4"

# 强制 CPU
python -m src convert ".\output\video.webm" ".\output\video.mp4" --hardware cpu

# NVIDIA / Intel / AMD
python -m src convert ".\output\video.webm" ".\output\video.mp4" --hardware nvidia
python -m src convert ".\output\video.webm" ".\output\video.mp4" --hardware intel
python -m src convert ".\output\video.webm" ".\output\video.mp4" --hardware amd

# 先尝试快速流复制；失败后仍然重编码
python -m src convert ".\output\video.webm" ".\output\video.mp4" --copy

# 更快的编码 preset（画质/体积略有取舍）
python -m src convert ".\output\video.webm" ".\output\video.mp4" --fast
```

如果 ffmpeg 未安装，命令会给出友好错误。硬件验证、流复制失败和 CPU 回退原因都会
记录在结果的 `attempts` 字段中。

## 规则 JSON 格式

```json
{
  "schema": "rpa-loader-analyzer/rules-v1",
  "source": "loader.pyo",
  "parse": {"ok": true, "mode": "python2-normalized"},
  "rules": [
    {
      "id": "xor-0001",
      "target": "offset",
      "key_int": 3735928559,
      "key_hex": "0xDEADBEEF",
      "key_bytes_hex": null,
      "confidence": 0.85,
      "line": 42,
      "expression": "raw_offset ^ KEY",
      "occurrences": [
        {
          "assigned_to": ["offset"],
          "key_sources": ["KEY", "literal"],
          "scope": "load_archive"
        }
      ]
    }
  ],
  "findings": []
}
```

- `target`：`offset`、`size`、`data`、`unknown`（解析器会尝试匹配）。
- 整数键使用 `key_int`/`key_hex`；字节键使用 `key_bytes_hex`。
- 规则会按“密钥 + 目标”合并重复出现，保留全部 `occurrences`。
- 无法确定密钥时仍保留 `findings`，但不会生成不可靠的 `rules`。

## RPA 格式支持

- `RPA-2.0 <index-offset>`：索引无 XOR。
- `RPA-3.0 <index-offset> <key>`、兼容 `RPA-3.2`、`RPA-4.0`：offset/length 与
  头部 key 异或。
- 索引是 zlib 压缩的受限 pickle；值支持 `(offset, length[, prefix])` 及多段列表。
- `length` 包含索引中的合成 `prefix`；实际归档存储长度为
  `length - len(prefix)`，导出时先写 `prefix` 再写归档数据。
- 头部 key 无效时，可用 AST 规则作为候选；解析器按“全部 offset/length 合法”
  评分选择候选，并支持压缩索引本身被 XOR 的变体。
- 头部 key 与静态规则冲突时会给出结构化错误，不导出可疑数据。

更多格式说明见 [docs/FORMATS.md](docs/FORMATS.md)。

## 目录结构

```text
rpa-loader-analyzer/
├── src/
│   ├── __main__.py
│   ├── cli.py
│   ├── gui.py
│   ├── i18n.py
│   ├── build_info.py
│   ├── update_checker.py
│   ├── scanner/
│   ├── decompiler/
│   ├── ast_analyzer/
│   ├── rpa_core/
│   ├── exporter/
│   └── media_convert/
├── gui_entry.py
├── tests/
├── docs/
│   ├── SECURITY.md
│   ├── COMPLIANCE.md
│   ├── FORMATS.md
│   ├── gui.png
│   └── gui-en.png
├── dist/
│   └── RpaLoaderAnalyzer.exe
├── README.md
├── LICENSE
├── .gitignore
├── .gitattributes
├── requirements.txt
└── requirements-build.txt
```

## 测试

```bash
python -m unittest discover -s tests -v
```

测试覆盖扫描、字节码头、uncompyle6 调用封装、xdis 反汇编、Python 2 语法规范化、
XOR 数据流与反汇编回退、恶意 pickle 拒绝、RPA-2/3/3.2/4 解析、规则覆盖、路径穿越、
原子导出、GUI 关于/更新检查、中英文语言切换与设置持久化、GPU 验证/CPU 回退、
FFmpeg 命令构造与 CLI 端到端流程。FFmpeg 单元测试使用 mock 验证回退逻辑；如果本机
存在 `ffmpeg`/`ffprobe`，集成测试还会生成短视频并执行一次真实 WebM -> MP4 转换
（缺少编码器时自动跳过）。版本检查测试使用 fake opener，不访问真实网络。

## 常见问题

**uncompyle6 报 “Unsupported Python version”**
：当前字节码版本超出 uncompyle6 支持范围。工具会自动回退到 xdis 反汇编；
也可以换用支持该版本的 `uncompyle6`/`xdis`，或直接分析已有的 `loader.py`。

**反编译输出为空或控制流异常**
：loader 可能被高强度混淆。工具会返回 `status=failed` 和诊断信息，不生成破损源码，
随后尝试反汇编回退；可用 `disassemble` 命令查看完整指令文本并人工分析。

**反汇编规则可靠吗**
：反汇编只能看到 opcode 附近的常量，不能完整恢复变量作用域，因此规则置信度较低。
请用 `disassemble` 核对 `BINARY_XOR`/`BINARY_OP (^)` 上下文，必要时手工修正规则 JSON。

**解析器找不到有效 offset/size**
：先用 `analyze` 提取规则并通过 `--rules` 传入。若仍失败，说明密钥推导或
索引结构与已支持格式不同；不会盲目导出。

**输出目录被拒绝**
：这是安全设计。资源输出必须位于游戏根目录之外；使用 `--game-root` 明确边界。

## 合规与免责

本项目不提供游戏内容、密钥或破解服务，不保证对任何特定游戏有效。使用者必须：
仅处理合法授权的文件；遵守游戏 EULA 和当地法律；不传播提取的资源；不将工具用于
规避技术保护措施或侵犯著作权。作者不对误用承担责任。

- [安全模型](docs/SECURITY.md)
- [合规与免责声明](docs/COMPLIANCE.md)
- [RPA 与规则格式](docs/FORMATS.md)
- [MIT License](LICENSE)

## License

本项目源代码采用 **MIT License** 发布，详见 [LICENSE](LICENSE)。

Copyright (c) 2026 dieraun

> MIT 许可仅覆盖本仓库的源代码和文档，不覆盖游戏本体、游戏资源、第三方组件
> （uncompyle6、xdis、FFmpeg、PyInstaller 等），也不构成对任何游戏内容的授权。

