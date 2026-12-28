# LedgerWell Predict MCP

[![Lean 4.36 Verified: 0 sorry](https://img.shields.io/badge/Lean%204.36%20Verified-0%20sorry-4B32C3)](https://github.com/trustzeledgers/ledgerwell-proof-bundle)
[![MCP Server: 16 Free / 36 Paid](https://img.shields.io/badge/MCP%20Server-16%20Free%20%2F%2036%20Paid-1f6feb)](https://github.com/trustzeledgers/ledgerwell-predict-mcp)
[![Glama MCP server](https://img.shields.io/badge/Glama-MCP%20server-2ea44f)](https://glama.ai/mcp/servers/trustzeledgers/ledgerwell-predict-mcp)
[![VS Marketplace](https://img.shields.io/badge/VS%20Marketplace-ledgerwell--verifiers-0078d4)](https://marketplace.visualstudio.com/items?itemName=trustzeledgers.ledgerwell-verifiers)
[![Open VSX](https://img.shields.io/badge/Open%20VSX-ledgerwell--verifier-c1605f)](https://open-vsx.org/extension/trustzeledgers/ledgerwell-verifier)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/trustzeledgers/ledgerwell-predict-mcp/blob/main/LICENSE)

Standalone **Model Context Protocol (MCP)** stdio server exposing **52 prediction, floor-boundary, and boundary-transfer capabilities** anchored to **Lean 4.36** formalizations (**0 `sorry`**) from **Ledgerwell Verification Services PLC**:

- **16 Free capabilities** — run **100% offline** in local memory with **zero API key**, **zero network calls**, and **zero disk writes**.
- **36 Paid capabilities** — gated by `LEDGERWELL_API_KEY` and enforced **fail-closed** as `NO-RECEIPT` when the key is unset or empty. Never falls back to unverified local estimates and never fabricates a receipt.

Zero third-party Python dependencies: pure Python **3.10+ standard library** only (`mcp/ledgerwell_predict_mcp.py`).

## Related LedgerWell Projects & Extensions

- **Lean 4.36 Public Proof Bundle (0 `sorry`, receipts & seals):** [trustzeledgers/ledgerwell-proof-bundle](https://github.com/trustzeledgers/ledgerwell-proof-bundle)
- **Full 13-tool LedgerWell MCP Server & Verifiers Extension:** [trustzeledgers/ledgerwell-mcp](https://github.com/trustzeledgers/ledgerwell-mcp)
- **VS Code extension (Visual Studio Marketplace):** [trustzeledgers.ledgerwell-verifiers](https://marketplace.visualstudio.com/items?itemName=trustzeledgers.ledgerwell-verifiers)
- **VS Code / VSCodium extension (Open VSX):** [trustzeledgers/ledgerwell-verifier](https://open-vsx.org/extension/trustzeledgers/ledgerwell-verifier)

---

## Quickstart

Requirements: **Python 3.10 or newer**. No `pip install` step is needed.

Run the stdio server directly from the repository root:

```bash
python3 mcp/ledgerwell_predict_mcp.py
```

### MCP client configuration

Add the server to any MCP-compatible client (Claude Desktop, Cursor, VS Code MCP, OpenCode, etc.) using stdio transport.

**Free-only configuration (no API key required):**

```json
{
  "mcpServers": {
    "ledgerwell-predict": {
      "command": "python3",
      "args": ["<repo-path>/mcp/ledgerwell_predict_mcp.py"]
    }
  }
}
```

**Configuration with a paid certification key (replace `<repo-path>` with your local checkout directory):**

```json
{
  "mcpServers": {
    "ledgerwell-predict": {
      "command": "python3",
      "args": ["<repo-path>/mcp/ledgerwell_predict_mcp.py"],
      "env": {
        "LEDGERWELL_API_KEY": "your-ledgerwell-api-key"
      }
    }
  }
}
```

For Windows clients where `python` is on `PATH`, set `"command": "python"` and `"args": ["<repo-path>\\mcp\\ledgerwell_predict_mcp.py"]`.

---

## How to Request `LEDGERWELL_API_KEY`

The 36 paid modes require an API key issued by **Ledgerwell Verification Services PLC**.

1. **Request access from Ledgerwell Verification Services PLC:**
   - Open an issue on [trustzeledgers/ledgerwell-proof-bundle](https://github.com/trustzeledgers/ledgerwell-proof-bundle/issues) (or [trustzeledgers/ledgerwell-mcp](https://github.com/trustzeledgers/ledgerwell-mcp/issues)) titled `API key request: ledgerwell-predict-mcp`.
   - State your organization, intended use case, and which paid categories you plan to use (e.g. `cross-family-e233`, `tail-risk`, `implied-volatility`, `conjugacy`, `multi-channel-coupling`, or `kernel-certified`).
2. **Keep keys private:** Ledgerwell Verification Services PLC issues credentials through a private channel. **Never paste an issued secret API key into a public GitHub issue, pull request, or chat log.**
3. **Set the environment variable** `LEDGERWELL_API_KEY` in your MCP client `env` block (see above). Do not hardcode keys into `mcp/ledgerwell_predict_mcp.py` or commit them to git.
4. **Understand local fail-closed behavior:**
   - With `LEDGERWELL_API_KEY` **unset or empty**, `predict_request_certified` returns the exact deterministic JSON below (no receipt, no estimate, no network call):
     ```json
     {"ok": false, "status": "NO-RECEIPT", "verdict": "NO-RECEIPT", "tier": "paid", "fail_closed": true, "reason": "Paid prediction mode requires LEDGERWELL_API_KEY from Ledgerwell Verification Services PLC."}
     ```
   - With `LEDGERWELL_API_KEY` **set**, this local stdio server still performs **zero remote calls** and **never signs or mints receipts itself**. Instead it returns `ok: false`, `status: "NO-RECEIPT"`, `receipt: null`, and a canonical, content-addressed `request_envelope` (with `request_sha256`) to submit to the official LedgerWell certification endpoint authenticated with your key. Any receipt returned by that official endpoint can then be checked offline with `predict_verify_receipt`.

---

## The 5 MCP Tools

All 5 tools expose complete MCP `annotations` (Glama TDQS hints), `inputSchema`, and `outputSchema`. Every tool returns both `content` (JSON text) and `structuredContent`.

| Tool | Tier / Access | What it does |
|---|---|---|
| `predict_mode_catalog` | Free, offline | Lists and filters the **52** capabilities (16 free / 36 paid). Filters: `tier` (`free`, `paid`, `all`), `category`, `family`, `capability_id`, `mode_id`, `query`. Returns public metadata, parameters, and Lean 4.36 module references only. |
| `predict_preflight_spend` | Free, offline | Zero-spend preflight spend gate for one capability or all 52 at once. Shows which modes are `ALLOW-FREE` (spend 0) and which are held at `NO-RECEIPT` without `LEDGERWELL_API_KEY`. Never reveals the key value or spends signature indices. |
| `predict_run_free` | 16 free offline modes | Executes a free capability locally by `capability_id` (or `mode_id` + optional `variant`), with optional parameter overrides via `inputs` (or top-level parameters) merged over bundled `default_inputs`. Calling a paid `capability_id` here hits the spend gate and returns `NO-RECEIPT` without a key. |
| `predict_request_certified` | 36 paid modes (gated) | Enforces fail-closed gating on paid capabilities. Without `LEDGERWELL_API_KEY`, returns the exact `NO-RECEIPT` object above. With a key, builds a deterministic `request_envelope` for the official LedgerWell endpoint without ever fabricating a receipt. |
| `predict_verify_receipt` | Free, offline | Pure-stdlib **Ed25519** verification over canonical receipt JSON (`sort_keys=True`, compact separators, `ensure_ascii=False`) plus **SHA-256 seal body integrity** and **receipt-to-seal binding** checks (both compact and default JSON canonical forms). Public key accepted as hex, base64 (raw 32-byte or SPKI DER), PEM, or `public_key_path`. |

### Example calls

Run a free boundary-floor baseline offline (no key, no network):

```json
{"name": "predict_run_free", "arguments": {"capability_id": "certify_floor"}}
```

Run a free mode with parameter overrides:

```json
{"name": "predict_run_free", "arguments": {"capability_id": "certify_queue", "inputs": {"interarrival": [1.0, 1.1, 0.9, 1.2], "service": [0.6, 0.7, 0.5, 0.6], "threshold": 0.85}}}
```

Call a paid mode without `LEDGERWELL_API_KEY` (fails closed `NO-RECEIPT`):

```json
{"name": "predict_request_certified", "arguments": {"capability_id": "certify_tail"}}
```

Verify a signed receipt and its pre-run seal offline:

```json
{
  "name": "predict_verify_receipt",
  "arguments": {
    "receipt": {"receipt": {"kind": "ledgerwell-engine-receipt", "name": "...", "created": "...", "result": {}, "provenance": "..."}, "signature": {"sig_hex": "<128-hex-chars>"}},
    "public_key": "<64-hex-ed25519-public-key-or-pem>",
    "seal": {"name": "...", "sha256": "<64-hex-sha256>"}
  }
}
```

---

## The 16 Free Offline Capabilities

Every call to `predict_run_free` on a free capability returns `ok: true`, `status: "OK"`, `certified: false`, `receipt: null`, `evidence_tier: "LOCAL-OFFLINE-ESTIMATE"`, `network_calls: 0`, and `api_key_required: false`. Results are deterministic for identical inputs.

| `capability_id` | `mode_id` | Category | Offline computation |
|---|---|---|---|
| `certify_floor` | `certify` (`floor`) | `core-baseline` | Inverse floor law `w_star = A / (threshold^2 - B)` and `RMSE = sqrt(A/w_current + B)` budget curve. |
| `certify_discrimination` | `certify` (`discrimination`) | `core-baseline` | Tie-averaged Mann–Whitney AUC, Gini, within-group AUC, and seeded within-group shuffle null. |
| `certify_horizon` | `certify_horizon` | `core-baseline` | Zero-lookahead persistence skill score `1 - (RMSE_p / RMSE_base)^2` vs expanding historical mean. |
| `certify_interval` | `certify_interval` | `core-baseline` | Split-conformal absolute-residual quantile floor with Wilson lower coverage bound. |
| `certify_observability` | `certify_observability` | `core-baseline` | Observability matrix rank (Gaussian elimination) and Gramian spectrum via Jacobi rotations; Cramér–Rao variance floor. |
| `certify_queue` | `certify_queue` | `single-axis-floor` | Traffic intensity `rho = E[S]/E[A]`, heavy-traffic `(1-rho)^(-2)` factor, and stability gate (`rho >= 1` never certifies). |
| `certify_ceiling` | `certify_ceiling` | `single-axis-floor` | Leave-one-out 1-NN error and Cover–Hart Bayes error bracket `[r_1nn/2, r_1nn]`. |
| `floor_general` | `floor_general` | `offline-boundary-floor` | Single-axis boundary floor `w_star = A / (threshold^2 - B)` with anti-TBC and `B_ci_upper` fail-closed checks. |
| `floor_zirconolite_durability` | `floor_zirconolite_durability` | `single-axis-floor` | Zirconolite durability domain floor (`A/w + B` budget law). |
| `floor_certificate_longevity` | `floor_certificate_longevity` | `single-axis-floor` | Certificate longevity domain floor (`A/w + B` budget law). |
| `floor_sensor_observability` | `floor_sensor_observability` | `single-axis-floor` | Sensor observability domain floor (`A/w + B` budget law). |
| `pre_run_seal` | `pre_run_seal` | `pre-run-seal` | Canonical JSON SHA-256 pre-run commitment seal (computed in memory, never written to disk). |
| `preflight_gate` | `preflight_gate` | `preflight-gate` | Local preflight gate checking capability existence, tier, threshold positivity, API-key gating, and spend budget. |
| `mode_lookup` | `mode_lookup` | `mode-lookup` | Filter/search the bundled 52-capability catalog by `capability_id`, `mode_id`, `family`, `tier`, or `query`. |
| `batch_mvi_planner` | `batch_mvi_planner` | `batch-mvi-planner` | Marginal value of information ranking `MVI = A / (w^2 * cost)` with `max_index_spend` deferral budget. |
| `receipt_inspect` | `receipt_inspect` | `receipt-inspection` | Structural read-order inspection (anti-TBC → P4 validity → `B_ci_upper` vs threshold → verdict routes → E233/switch → evidence tier). |

---

## The 36 Paid Kernel-Certified Capabilities

All 36 paid entries have `tier: "paid"` and `requires_api_key: true` in `bundled/predict_catalog.json`. They run only with live certification from Ledgerwell Verification Services PLC; locally they fail closed `NO-RECEIPT` rather than producing unverified substitutes.

| Paid category | Count | `capability_id`s |
|---|---|---|
| `cross-family-e233` | 3 | `certify_between_footing`, `certify_extrapolation`, `e233_boundary_transfer` (E233 25% relative-gap band `\|predicted_B - B\| / \|B\| <= 0.25`) |
| `tail-risk` | 5 | `certify_tail`, `certify_portfolio`, `certify_portfolio_ensemble`, `certify_portfolio_rolling`, `certify_selection` |
| `implied-volatility` | 1 | `certify_impliedvol` |
| `conjugacy` | 1 | `certify_conjugacy` |
| `multi-channel-coupling` | 4 | `mvi`, `certify_weld`, `certify_two_resource`, `certify_currency_compare` |
| `kernel-certified` | 22 | `certify_through_nuisance`, `certify_recoverability`, `certify_equilibrium`, `certify_causal`, `certify_completion`, `certify_attribution`, `certify_fairness`, `certify_privacy`, `certify_epi`, `certify_spatial`, `certify_match`, `certify_match_disparity`, `certify_legitimacy`, `certify_divergence_exponent`, `certify_role_taxonomy`, `certify_eval_binding_floor`, `certify_fast_forward`, `certify_two_window`, `certify_manifold_floor`, `certify_moment_floor`, `certify_body_order_ladder`, `certify_pin_coordinate` |

Total: `3 + 5 + 1 + 1 + 4 + 22 = 36` paid capabilities.

---

## Honesty & Trust Boundaries

- **Free outputs are local estimates, not certificates.** Every free result explicitly sets `certified: false` and `receipt: null`. Only receipts issued by Ledgerwell's signing endpoint and verified offline carry certification weight.
- **Lean references are public metadata.** `predict_catalog.json` records Lean `4.36` module names and the `0 sorry` verification anchor from the [public proof bundle](https://github.com/trustzeledgers/ledgerwell-proof-bundle). It does not embed Lean proofs, private keys, or signing seeds.
- **`predict_verify_receipt` verifies Ed25519 envelopes.** It checks `Ed25519(pk, sig, canon(receipt))` and optional seal SHA-256 digests. Rail envelopes that carry only non-Ed25519 signature schemes (without `sig_hex`) are reported `ok: false` here and should be checked with the full verifier in [ledgerwell-proof-bundle](https://github.com/trustzeledgers/ledgerwell-proof-bundle).
- **No telemetry, no network, no hidden spend.** This repository's Python code imports only the Python standard library and never opens sockets or sends environment variables over a network.

## Repository Layout

```text
mcp/ledgerwell_predict_mcp.py      # Zero-dependency MCP stdio server (Python 3.10+)
bundled/predict_catalog.json       # 52 tagged capabilities (16 free, 36 paid)
glama.json                         # Glama directory manifest
server.json                        # Official MCP server registry manifest
LICENSE                            # MIT License (Ledgerwell Verification Services PLC)
README.md                          # This file
```

## VS Code Extension Wrapper (`ledgerwell-predict`)

This repository also packages a lightweight VS Code extension (`package.json`: publisher `trustzeledgers`, name `ledgerwell-predict`, version `0.1.0`, license `MIT`) that bundles both `mcp/ledgerwell_predict_mcp.py` and `bundled/predict_catalog.json` directly inside the `.vsix` so it works out of the box.

- **MCP registration:** Registers a VS Code MCP server definition provider (`ledgerwell-predict.mcp-servers`) exposing `LedgerWell Predict (16 Free / 36 Paid)` over stdio to VS Code MCP / Copilot tools. All 16 free modes work with zero API key; the 36 paid modes stay fail-closed `NO-RECEIPT` without `LEDGERWELL_API_KEY` in the environment.
- **Commands (Command Palette):**
  - `LedgerWell Predict: Run Free Mode` — pick one of the 16 free modes, optionally enter JSON input overrides, and inspect the deterministic offline result.
  - `LedgerWell Predict: Request Certified Run` — pick one of the 36 paid modes; with `LEDGERWELL_API_KEY` set you can copy the canonical request envelope, without it you get the fail-closed `NO-RECEIPT` gate.
  - `LedgerWell Predict: Inspect 52-Mode Catalog` — loads all 52 capabilities over MCP and lets you inspect full JSON, free-only, or paid-only listings.
- **Settings:**
  - `ledgerwellPredict.pythonPath` — optional path to a Python 3.10+ executable (defaults to `python` on Windows and `python3` on macOS/Linux).
  - `ledgerwellPredict.mcpServerTimeoutMs` — local tool call timeout (default `30000` ms).

### Build and package the extension locally

Requires Node.js 20+ and Python 3.10+.

```bash
npm ci
npm run compile
npx @vscode/vsce package
```

### Publishing workflows (`.github/workflows`)

- `publish-vsmarketplace.yml` — runs on `workflow_dispatch` and `v*` tag pushes. Packages and publishes to the Visual Studio Marketplace via OIDC Trusted Publishing using `npx @vscode/vsce publish --oidc`. Requires Trusted Publishing configured for `trustzeledgers.ledgerwell-predict` on VS Marketplace and `id-token: write` permission (already in workflow).
- `publish-openvsx.yml` — runs on `v*` tag pushes (and manual `workflow_dispatch`). Publishes with `npx ovsx publish` using the first configured method: repository secret `OVSX_PAT` (`-p`, for the one-time first publish of a brand-new Open VSX extension), then `OVSX_PREDICT_REGISTRATION_CODE` (`--registrationCode`, for pending trusted publisher registrations on private repositories), otherwise `--trusted-publishing` OIDC once the trusted publisher is registered for `trustzeledgers/ledgerwell-predict` on Open VSX.

## License

MIT License — Copyright (c) 2026 **Ledgerwell Verification Services PLC**. See [LICENSE](https://github.com/trustzeledgers/ledgerwell-predict-mcp/blob/main/LICENSE).
