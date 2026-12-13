# 有限域契约验证

- 实现提交 `f62b5489ed3b92492c3c3236bd4a49119b031fba`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按 RFC 6750 解析单个 Authorization 值，要求调用方提供全部未合并的字段，令牌上限 16384 字节。提取成功不授予身份。可另用本地可信 SHA-256 指纹表检查唯一主体、有效区间和撤销。新增 Kubernetes cluster-bootstrap 令牌（[a-z0-9]{6}.[a-z0-9]{16}）解析、无偏随机生成、Secret 命名、system:bootstrappers: 附加组前缀强制及带用途与有效期的鉴权。仅适用于高熵令牌，未提供 TLS、JWT 验签、远程内省或编译器恒定时间保证。
- [独立判据及枚举](model.k) 生成 448 个观察值，期望为真的有 32 个，为假的有 416 个。
- 输入边界为保留原 256 项 Bearer 头、有效区间、授权表与头数量组合；新增 64 项 Bootstrap Token 解析与命名组合、64 项附加组前缀与防越权组合及 64 项 Bootstrap 鉴权状态组合，共 448 项。真实 kube-apiserver 引导令牌联测另行记录。
- 契约文件 SHA-256 为 `bc3f255a5875e1e2ed8a806cb0de8057a07c46e33c8d83c4d07192e16fde3b66`。

## 结果

```text
states: 895 generated, 448 distinct, 0 left on queue, depth 2
actions (times enabled): Done=447 Evaluate=447
VERDICT: PASS
states: 897 generated, 449 distinct, 0 left on queue, depth 2
actions (times enabled): Done=448 Evaluate=448
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `if !starts_with(group, "system:bootstrappers:")` 改为 `if !starts_with(group, "system:")` 后，第 368 号观察值出现反例。预期 0，实际 1，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
