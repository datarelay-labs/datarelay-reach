# DataRelay Reach — Developer verification — Rev20

Use direct Chromium/Playwright, existing MCP gateway, cert-verify launcher and Rust core. Current product requirements in ../docs/PROJECT_CHARTER.md, design/roadmap and test plan.

Install locked development dependencies using poc/mcp/setup-dev.sh. `.engineering/tests.yaml` is the only definition of the gate; CI and a local run use the same selector, which runs every scenario registered for pull requests: `python3 -B tools/affected_test_selection.py --manifest .engineering/tests.yaml --base "$(git merge-base origin/main HEAD)" --trigger pr`. Select affected registered checks in .engineering/tests.yaml:
```sh
python3 -B -m unittest discover -s tests -v
# in poc/mcp
npm test
# in poc/browser
npm test
npm run test:fixture
npm run test:cli:fixture
# in poc/rust-core
cargo test --locked
```
Use current fixture setup instructions and locked Playwright Chromium for browser tests. Legacy fixtures are regression only; no alternative product runtime. No real credentials in fixtures/logs. Actual Docs and DP with ChatGPT/Claude and original artifacts are the product acceptance surface. Confirm current worktree/CI/runtime; no source changes without authorized execution.

## Native RDP PoC evidence (O-12)
IronRDP is selected for direct replacement. Prior report at dev-atlas:/home/aella/isoc-reports/rdp-compare-20261211/report.md is evidence only; reuse proven pinned code and tests. No second provider or fallback. Integrated qualification requires NR-T01–NR-T08.
