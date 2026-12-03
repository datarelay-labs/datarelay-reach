#!/usr/bin/env bash
# Allow the installed Playwright browser to create its own namespaces on the
# disposable GitHub-hosted Ubuntu runner. Chromium still starts sandboxed.
set -euo pipefail

[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 0
restriction=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
[[ -r $restriction && $(<"$restriction") == 1 ]] || exit 0

headless=$(node --input-type=module -e '
import { chromium } from "playwright";
import { realpathSync } from "node:fs";
const executable = chromium.executablePath();
const headless = executable.replace(/\/chromium-(\d+)\/chrome-linux64\/chrome$/u,
  "/chromium_headless_shell-$1/chrome-headless-shell-linux64/chrome-headless-shell");
if (headless === executable) throw Error("Unexpected Playwright executable layout");
console.log(realpathSync(headless));
')
[[ $headless =~ ^/home/runner/\.cache/ms-playwright/chromium_headless_shell-[0-9]+/chrome-headless-shell-linux64/chrome-headless-shell$ ]]
[[ -x $headless ]]
{
  printf '%s\n' 'abi <abi/4.0>,' 'include <tunables/global>'
  printf 'profile isoc-ci-chromium %s flags=(unconfined) {\n  userns,\n}\n' "$headless"
} | sudo -n apparmor_parser -r
