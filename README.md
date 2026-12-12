# k-identity-bearer

K0486 · 访问令牌提取 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按 RFC 6750 解析单个 Authorization 值，要求调用方提供全部未合并的字段，令牌上限 16384 字节。提取成功不授予身份。可另用本地可信 SHA-256 指纹表检查唯一主体、有效区间和撤销。仅适用于高熵令牌，未提供 TLS、JWT 验签、远程内省或恒定时间保证。

## 使用与验证

在消费项目运行 `k add kense-labs/k-identity-bearer` 和 `k lock`，然后在源码中使用 `import identity_bearer;`。

[实现](identity_bearer.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

八个头值、四个时间点、四类授权表和两种头数量，检查失败保留与未知主体拒绝。TCP 本地模拟另测生效、到期、撤销与恢复。未穷举所有 HTTP 解析器行为或实时撤销传播。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
