# holotheca-components-base

可复用组件的第一批参考实现。组件是**插件静态链入的库**（ADR-0008），不是内核的一部分：
插件用哪块取哪块，内核不实现这些能力。

当前组件：

| 组件 | 头文件 | 作用 |
|---|---|---|
| `holo-json` | `include/holo/json.h` | 无依赖 JSON 读取器：解析、取值、拒绝非法输入。用于校验 manifest 与控制消息 |

## 契约

**不对外承诺稳定 ABI。** 组件版本只在 platform 内部有意义（ADR-0008 §5：对外只有 platform 版本）。
头文件是 C99，插件可以静态链入，也可以自己实现等价物——行为由 `holo-json` 的测试与
`spec` 的 schema 约束，不由这个实现约束。

支持范围（有意收窄，够校验 manifest 即可）：

- 对象、数组、字符串（含 `\uXXXX` 与代理对）、整数、布尔、`null`
- 拒绝：浮点/指数、重复键、尾随多余字节、非法转义、孤立代理项、未转义控制字符、深度 > 32

## 构建与自测

```powershell
zig build test      # 34 项断言
zig build           # 产出 zig-out/lib/libholobase.a
```

## 产物

- `zig-out/lib/libholobase.a`
- `include/holo/*.h`（随源码分发，不单独发布）

## 状态

进度与缺陷清单见工作区私有文档 `docs/status/`；本仓 README 不写数字型状态。

## License

Apache-2.0.
