## 改动摘要 / Summary

- 描述本次 PR 解决的问题、改动范围与核心思路。

## 关联 Issue / Related Issues

- Closes #

## 安全与架构护栏自查 / Safety & Architecture Checklist

- [ ] 未破坏权限分离（`diskpulse.exe` / `diskpulse-cli.exe` / `DiskPulseSvc.exe` 保持 `asInvoker` + `uiAccess="false"`）
- [ ] 未削弱引擎层系统/云盘/WSL/反作弊黑名单或引入任意 Shell 执行
- [ ] 空间口径诚实（未将同盘暂存或跨盘搬移虚报为即时净释放）
- [ ] 源码、测试与文档未引入个人本机路径、密钥或未脱敏样本

## 本地验证结果 / Verification

请勾选并附实际运行结果（严禁勾选未运行项）：

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `$env:RUSTDOCFLAGS = "-D warnings"; cargo doc --workspace --no-deps`
- [ ] `cargo test --workspace`
- [ ] `pnpm --dir apps/desktop typecheck`
- [ ] `pnpm --dir apps/desktop test:run`
- [ ] `pnpm --dir apps/desktop build`
- [ ] `pwsh -File scripts/check-oss-hygiene.ps1`
