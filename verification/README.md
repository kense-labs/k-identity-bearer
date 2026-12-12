# 有限域契约验证

- 实现提交 `6e117ce18128e0edc4747ae859adc1b731508a1d`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按 RFC 6750 解析单个 Authorization 值，要求调用方提供全部未合并的字段，令牌上限 16384 字节。提取成功不授予身份。可另用本地可信 SHA-256 指纹表检查唯一主体、有效区间和撤销。仅适用于高熵令牌，未提供 TLS、JWT 验签、远程内省或恒定时间保证。
- [独立判据及枚举](model.k) 生成 256 个观察值，期望为真的有 4 个，为假的有 252 个。
- 输入边界为八个头值、四个时间点、四类授权表和两种头数量，检查失败保留与未知主体拒绝。TCP 本地模拟另测生效、到期、撤销与恢复。未穷举所有 HTTP 解析器行为或实时撤销传播。
- 契约文件 SHA-256 为 `272878244c1a4a6e0f34c0bb2bec478c67cd72b272d12eb38ed9cd41afcd6a03`。

## 结果

```text
states: 511 generated, 256 distinct, 0 left on queue, depth 2
actions (times enabled): Done=255 Evaluate=255
VERDICT: PASS
states: 513 generated, 257 distinct, 0 left on queue, depth 2
actions (times enabled): Done=256 Evaluate=256
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `now >= g.expires` 改为 `now > g.expires` 后，第 24 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
