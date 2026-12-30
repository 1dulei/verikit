# VeriKit — Zero-Custody Open-Source Verification Suite

[Live Portal](https://1dulei.github.io/verikit/) · [`funding.json` Manifest](https://1dulei.github.io/verikit/funding.json) · [ProofMRR](https://1dulei.github.io/proofmrr/) · [Guardrail Runner](https://1dulei.github.io/guardrail-runner-kit/)

**VeriKit** is a zero-dependency, MIT-licensed verification toolkit built by Lei Du (`@1dulei`) for independent software builders. It brings together local pre-release safety checks, secret-leak assertions, strict JSON guards, and zero-custody browser CORS revenue audits without requiring third-party SaaS servers or secret key uploads.

## Quick Start

```bash
node --test test-verikit.mjs
node verikit.mjs --demo
node verikit.mjs --manifest-check funding.json
```

## Funding & Public Goods Disclosure

VeriKit publishes a machine-readable [`funding.json`](./funding.json) manifest compliant with [fundingjson.org](https://fundingjson.org/) (`v1.1.0`) and cross-domain verification at [`.well-known/funding-manifest-urls`](./.well-known/funding-manifest-urls).

## License

MIT — see [LICENSE](./LICENSE).
