## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Security / compliance improvement
- [ ] Documentation / CI / chore

## Verification Checklist

- [ ] `bash scripts/version.sh check` passes
- [ ] `cargo test --workspace --all-targets` passes (excluding `#[ignore]` host-mutating tests)
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings
- [ ] `cd ui && npm run lint && npm test && npm run build` passes
- [ ] No real subscriptions, tokens, private keys, or personal paths included
