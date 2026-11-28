# ZipCenOp 行为对照与 MiscKiller 重写策略

本文说明 ZipCenOp.jar 的已知行为、MiscKiller 当前 ZIP 处理方式，以及两者混用时的风险。重点不是复刻 Java 工具的全部交互，而是避免盲写中央目录导致样本损坏。

> **证据边界**：上游行为依据项目计划中明确记录的“单 Java 文件、全文件盲扫 CDH、覆盖 flags”描述；本地仅确认 `ZipCenOp.jar` 是有效 JAR/ZIP，包含 `zip/CenOp.class` 等类。当前环境没有可用的 `javap`，因此**没有完成字节码级审计**。下文不声称已验证 Java 工具的全部边界条件。MiscKiller 部分依据当前 Rust 源码静态核对，运行效果仍为 **CI 待验证**。

## 1. ZIP 中与伪加密有关的结构

ZIP 条目至少在两个位置记录通用标志位：

| 结构 | 签名 | flags 位置 | 作用 |
| --- | --- | --- | --- |
| Local File Header（LFH） | `PK\x03\x04` | 结构起点 +6 | 本地数据读取与解密判断 |
| Central Directory Header（CDH） | `PK\x01\x02` | 结构起点 +8 | 中央目录索引与解密判断 |
| End of Central Directory（EOCD） | `PK\x05\x06` | 文件尾附近 | 中央目录位置、条目数、注释长度 |

通用标志位 bit0（`0x0001`）表示加密。经典伪加密只把中央目录 bit0 置 1，而本地头仍为 0：部分读取器信任中央目录并尝试解密，另一些读取器信任本地头而直接读取，从而出现“看似加密但可解压”的不一致状态。

bit0 只是整个 flags 字段中的一位。bit3（`0x0008`）表示数据描述符，bit11（`0x0800`）表示文件名按 UTF-8 编码。修复时若覆盖整个字段，可能破坏这些语义。

## 2. ZipCenOp 的已知行为模型

依据项目计划记录，ZipCenOp 具有以下特征：

1. 上游工具以单个 Java 源文件/主类 `zip/CenOp` 为核心。
2. 定位条目时采用全文件盲扫中央目录头签名，而不是先建立完整 ZIP 布局。
3. 修改通用标志位时以覆盖 flags 字段为主，目标是切换中央目录加密标记。

这种实现适合快速处理结构简单、只有普通 ZIP 布局的 CTF 样本，但也有明显边界：

- 文件内容中可能出现伪签名 `PK\x01\x02`，盲扫命中不一定是真实中央目录。
- SFX/prefix ZIP 的绝对文件偏移与 ZIP 内相对偏移可能不同。
- ZIP64、损坏 EOCD、重复条目和混合条目需要额外结构判断。
- 覆盖整个 flags 字段可能丢失数据描述符、UTF-8 等位。
- 对签名容器（APK/JAR/OOXML）原地修改可能破坏既有签名。

以上是行为模型与风险分析，不等于已经逐条验证 Java 字节码。

## 3. MiscKiller 当前实现

### 3.1 先解析布局，再决定是否可写

`src/zipinfo.rs` 优先定位 EOCD 与基本 ZIP64 记录，解析中央目录；中央目录不可用时才回退到 LFH/CDH 全文件签名扫描。回退是为了容忍部分损坏样本，不意味着回退结果可以安全写入。

解析结果包含：

```text
EntryInfo.local_flags / central_flags
EntryInfo.lfh_offset / central_offset
ZipLayout.archive_base
ZipInfo.layout_certain
```

`layout_certain=false` 时，`fix`/`fake` 拒绝按偏移写入。SFX/prefix ZIP 会计算归档基址，并避免对已经包含前缀的偏移重复叠加。

### 3.2 只改 bit0

修复伪加密/不一致条目：

```text
new_flags = old_flags & !0x0001
```

制造伪加密：

```text
new_flags = old_flags | 0x0001
```

因此其他 flags 位保持不变。`fix` 处理本地与中央两侧需要修复的位；`fake` 只置位中央目录，以构造经典伪加密状态。

### 3.3 写入前验证结构签名

- 本地 flags 写入前要求对应 LFH 存在，且起点确实为 `PK\x03\x04`。
- 中央 flags 写入前要求对应 CDH 存在，且起点确实为 `PK\x01\x02`。
- 对中央目录不可用、偏移不可信或布局不唯一的样本，不进行危险盲写。
- 默认输出 `.fixed.zip`/`.fake.zip` 副本；只有 `--in-place` 才原地修改。

修复后还会尝试用 zip crate 打开产物，并把结果记录为 `crate_verified`。这能发现部分结构错误，但不是所有损坏场景的完整证明。

## 4. 行为对照表

| 维度 | ZipCenOp.jar（已知模型） | MiscKiller 当前 Rust 实现 |
| --- | --- | --- |
| 核心形态 | 单个 Java 主类/源文件 | Rust 库模块 + `misckiller` CLI |
| 条目定位 | 全文件盲扫 CDH 签名 | EOCD/ZIP64 解析优先，损坏时回退签名扫描 |
| flags 修改 | 以整字段覆写为主 | 只清/置 bit0，保留其他位 |
| 写入保护 | 主要依赖扫描命中 | 校验 LFH/CDH 签名与唯一布局，否则拒绝 |
| SFX/prefix | 盲扫位置需额外处理 | 计算 `archive_base` 修正偏移 |
| 混合 ZIP | 不是当前文档声明能力 | 逐条目分类，fix 跳过真加密并报告 `skipped_real` |
| 真加密 | 不是 flags 切换工具的核心目标 | 判定结构后进行 ZipCrypto/AES 字典验证 |
| 输出 | Java 工具交互为主 | 人类 stderr 日志 + schema v1 JSON + 退出码 |
| 原文件保护 | 需由调用方注意 | 默认写副本，`--in-place` 才原地修改 |

## 5. 为什么不直接复刻盲扫

盲扫在损坏样本上可能找到更多“看起来像 CDH”的字节，但找到字节不等于可以安全修改。随机数据、SFX 前缀、嵌套 ZIP 或损坏偏移都可能使命中位置并非真实条目。

MiscKiller 的策略是把“识别”和“可写”分开：

```text
能识别为 ZIP
  ≠ 能唯一恢复布局
  ≠ 能安全修改 flags
  ≠ 修复后一定可被所有读取器接受
```

因此遇到布局不唯一、结构签名不符或无法解析的样本，应保留原文件并人工检查，而不是为了提高“修复成功率”进行盲写。

## 6. 推荐使用流程

1. 在样本副本目录中先运行 `detect`，查看逐条目本地/中央 flags 与判定。
2. 对 `pseudo-encrypted`/`inconsistent` 运行 `fix`，保留默认副本。
3. 对 `real-encrypted` 使用 `crack`；不要把真加密当成只改 flags 就能解决的问题。
4. 检查 JSON 的 `crate_verified`、`skipped_real`、逐条目状态与退出码。
5. 对修复产物再用 zip crate、系统读取器或题目环境交叉验证。
6. APK/JAR/OOXML 等签名容器修改后重新验证签名，不把“能列出条目”当作“签名仍有效”。

## 7. 安全与验证限制

- 本工具不是 ZipCenOp 的逐字节兼容替代品；两者对损坏结构的容忍和输出行为不同。
- 不保证修复所有 EOCD 损坏、ZIP64 变体、重复条目、特殊压缩方法或恶意构造样本。
- 按位修改仍会改变文件哈希；需要取证场景应保留原始样本和操作记录。
- 当前真实 fixture、SFX、混合条目、AES、跨平台运行和发布结果均为 **CI 待验证**。
- 如需声称与 ZipCenOp 字节码行为完全一致，必须另行完成上游反编译/动态对照测试；本文未提供该证据。
