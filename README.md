# npm-pypi-supply-chain-compromise-scanner

A bash script to detect and clean up known-compromised packages from the **Mini Shai-Hulud** supply chain campaign (TeamPCP, May 2026). Covers **npm and PyPI**. Scans your global npm and Python installations, project lockfiles, npm cache, and filesystem for indicators of compromise — and optionally removes affected files and packages automatically for low-risk hits.

```bash
git clone https://github.com/rvmoretti/npm-pypi-supply-chain-compromise-scanner
cd npm-pypi-supply-chain-compromise-scanner
chmod +x check-supply-chain-compromise.sh
```

---

## Why I Built This

I've been coding for a while. When news of these npm supply chain attacks started coming in, I felt genuinely lost trying to figure out if I was affected, how badly, and what I was supposed to do about it. The advisories are thorough but scattered across a dozen blog posts, and none of them gave me a simple "run this, here's what you have, here's what to do" answer.

So I built this script for myself. It's not a product, it's not maintained by a team, and there's no support contract. I'll do my best to keep it updated as new compromised packages are reported, but I make no promises.

If you're a developer who felt the same kind of confusion I did — just wanting to know if your machine is clean and what to do next — I hope this saves you some time. We're all building things in an environment that's increasingly being targeted by sophisticated attackers, and the least we can do is look out for each other.

Stay safe out there. 🙏

---

## ⚠️ Before You Run This — A Note on Trust

This script is open source and you can read every line of it. But I want to say something that applies to this script and to everything else you download from the internet:

**Don't blindly run code you find online. Including this.**

Before running any script from any source — even one trying to help you stay safe — take 60 seconds and ask your AI assistant to review it first. Paste the code in and ask: *"Is this safe to run on my machine? Does it do anything unexpected or harmful?"*

That's what I do every time I download code from the internet, and I think it's a habit every developer should adopt. It takes almost no time, and it's one of the simplest ways to protect yourself. The irony of a security script being the thing that compromises your machine is very real — supply chain attackers know that developers are more likely to run something that looks helpful.

So please — read it, ask your AI to check it, understand what it does, and only then run it. That goes for this script too.

---

## Background

On May 11, 2026, a threat group known as **TeamPCP** launched a coordinated supply chain attack against the npm and PyPI ecosystems, compromising over 170 packages with a self-propagating credential-stealing worm dubbed **Mini Shai-Hulud**.

The attack chained three GitHub Actions vulnerabilities to publish malicious versions through legitimate CI/CD pipelines, making them indistinguishable from real releases — including valid SLSA Build Level 3 provenance attestations. Once installed, the malware:

- Harvests credentials from AWS, GCP, Azure, Kubernetes, Vault, GitHub, npm, SSH keys, `.env` files, and crypto wallets
- Exfiltrates data via the Session decentralised messenger network (encrypted, no attacker-controlled C2)
- Self-propagates by stealing OIDC tokens and republishing itself to packages the victim maintains
- Installs a persistent daemon that **wipes your disk if it detects token revocation** — so credentials must be rotated before being revoked

The primary advisory is [GHSA-g7cv-rxg3-hmpx](https://github.com/TanStack/router/security/advisories/GHSA-g7cv-rxg3-hmpx) (CVE-2026-45321, CVSS 9.6 Critical), covering 42 `@tanstack/*` packages. The worm then self-propagated to dozens of other packages across the ecosystem within hours.

**Sources:** [TanStack postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem) · [Socket](https://socket.dev/blog/tanstack-npm-packages-compromised-mini-shai-hulud-supply-chain-attack) · [Wiz](https://www.wiz.io/blog/mini-shai-hulud-strikes-again-tanstack-more-npm-packages-compromised) · [Snyk](https://snyk.io/blog/tanstack-npm-packages-compromised/) · [StepSecurity](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)

---

## What This Script Checks

### npm Packages (exact version matching)

| Package family | Bad versions | Source |
|---|---|---|
| `@tanstack/*` | 42 packages, 84 versions | GHSA-g7cv-rxg3-hmpx |
| `@uipath/*` | 65 packages (namespace warning) | Wiz / Socket |
| `@opensearch-project/opensearch` | 3.5.3, 3.6.2, 3.7.0, 3.8.0 | Socket |
| `@squawk/mcp` | 0.9.5 | Socket |
| `@squawk/weather` | 0.5.10 | Socket |
| `@squawk/flightplan` | 0.5.6 | Socket |
| `@mistralai/mistralai` | any (flag for review) | MAL-2026-3432 |
| `intercom-client` | 7.0.4 | StepSecurity |
| `mbt` | 1.2.48 | SAP wave (April 2026) |
| `@cap-js/db-service` | 2.10.1 | SAP wave |
| `@cap-js/postgres` | 2.2.2 | SAP wave |
| `@cap-js/sqlite` | 2.2.2 | SAP wave |
| `axios` | 1.14.1, 0.30.4 | 2026 Axios compromise |
| `plain-crypto-js` | 4.2.1 | Related compromise |
| `cross-stitch`, `ts-dna`, `wot-api`, `safe-action` | any (flag for review) | Propagated victims |

### PyPI (actively scanned — installed packages and lockfiles)

| Package | Bad version(s) | Note |
|---|---|---|
| `mistralai` | 2.4.6 | Executes on import — MAL-2026-3432 |
| `guardrails-ai` | 0.10.1 | Downloads payload from git-tanstack.com on import |
| `pytorch-lightning` | 2.6.2, 2.6.3 | Mini Shai-Hulud wave 3 (April 2026) |

The script checks installed packages via `pip`/`pip3`, common `site-packages` directories (including pyenv, homebrew, and user installs), and project lockfiles (`requirements.txt`, `Pipfile.lock`, `poetry.lock`, `pyproject.toml`).

> **Note:** PyPI packages in this campaign execute their payload **on import**, not on install. This means having the package installed is a risk indicator, but actual compromise requires that you imported it in running code during the attack window.

### Indicators of Compromise (IoC)

Beyond package versions, the script also scans for:

- **Payload files** on disk: `router_init.js`, `router_runtime.js`, `tanstack_runner.js`, `setup.mjs`
- **Malicious `optionalDependency`** (`@tanstack/setup`) in installed `package.json` files
- **Attacker git ref** (`79ac49eedf774dd4b0cfa308722bc463cfe5885c`) in any package manifest
- **Persistence hooks** in `~/.claude/settings.json` and `~/.vscode/tasks.json` (the worm survives `npm uninstall` by hooking these)
- **C2 domains** in shell history, launchd plists (macOS), and systemd units (Linux): `*.getsession.org`, `git-tanstack.com`
- **npm cache** entries containing the malicious optional dependency

---

## Requirements

- **bash** (the script requires `/bin/bash` — not `sh` or `zsh`)
- **npm** on PATH (for global package scan and cache detection)
- macOS or Linux (natively), or Windows via WSL — see below
- **Python / pip** (optional — for PyPI scanning; the script skips Python checks gracefully if not found)

No external dependencies. The script only reads files and never executes npm scripts, install hooks, or Python code unless `--fix` is explicitly passed.

---

## Usage

```bash
# Make executable
chmod +x check-supply-chain-compromise.sh

# Scan your home directory (covers all projects, dotfiles, npm cache, shell history)
./check-supply-chain-compromise.sh "$HOME"

# Scan multiple locations in one run
./check-supply-chain-compromise.sh "$HOME" /your_project_path

# Scan + automatically clean up LOW-risk hits
./check-supply-chain-compromise.sh "$HOME" /your_project_path --fix

# IoC artefacts only (skip package version scanning)
./check-supply-chain-compromise.sh --ioc-only

# Run with sudo for full filesystem access (recommended on macOS to avoid
# "Operation not permitted" errors on protected directories)
sudo ./check-supply-chain-compromise.sh "$HOME" /your_project_path 2>/dev/null

# With --fix and sudo
sudo ./check-supply-chain-compromise.sh "$HOME" /your_project_path --fix 2>/dev/null
```

> **Important — use `"$HOME"` instead of `~` when running with sudo.** On macOS, `sudo` resolves `~` to `/var/root` (root's home) rather than your own home directory. The script handles bare `~` automatically via `$SUDO_USER`, but using `"$HOME"` explicitly is cleaner and avoids any ambiguity.

> The `--fix` flag can appear anywhere in the argument list.

---

## Windows

The script is written in bash and uses Unix tools, so it does not run natively on Windows. The easiest way to use it on Windows is via **WSL (Windows Subsystem for Linux)**.

### Using WSL

1. If you don't have WSL installed, open PowerShell as Administrator and run:
   ```powershell
   wsl --install
   ```
   Then restart your machine and complete the Ubuntu setup.

2. Open a WSL terminal and navigate to where you cloned this repo:
   ```bash
   cd /mnt/c/Users/YourName/path/to/repo
   ```

3. Run the script as normal, pointing it at your Windows home directory via the WSL mount:
   ```bash
   chmod +x check-supply-chain-compromise.sh
   ./check-supply-chain-compromise.sh /mnt/c/Users/YourName
   ```

4. If your projects live on a different drive (e.g. `D:`), it's mounted at `/mnt/d/`:
   ```bash
   ./check-supply-chain-compromise.sh /mnt/c/Users/YourName /mnt/d/projects
   ```

> **Note:** The launchd plist checks (macOS-specific) are automatically skipped on Linux/WSL. The systemd unit checks will run but are unlikely to find anything in a standard WSL environment. Everything else — lockfile scanning, IoC file detection, npm cache, shell history — works normally.

### Git Bash / MSYS2

Git Bash (included with Git for Windows) can run most of the script, but `stat` behaves differently and some checks may produce errors. WSL is the more reliable option for Windows users.

---

## Understanding the Results

Each npm hit is classified into one of five risk scenarios based on whether the package was installed and when:

| Scenario | Risk | What it means |
|---|---|---|
| Lockfile only, no `node_modules` | 🟢 LOW | Package listed in lockfile but never installed — no code executed |
| `node_modules` present, installed before May 11 2026 | 🟢 LOW | Clean version was installed before the attack window |
| `node_modules` present, installed May 11–12 2026 | 🔴 CRITICAL | Payload almost certainly executed — rotate all credentials |
| `node_modules` present, installed after May 12 2026 | 🟡 MEDIUM | Possibly reinstalled from a stale lockfile — verify manually |
| Install date unknown | 🟡 MEDIUM | Can't determine timing — treat conservatively |

PyPI hits use the same risk model, with install date derived from the `.dist-info` directory timestamp:

| Scenario | Risk | What it means |
|---|---|---|
| In lockfile only, package not installed | 🟢 LOW | Never executed — update lockfile when you next work on the project |
| Installed before May 11 2026 | 🟢 LOW | Clean version — safe to uninstall and reinstall |
| Installed May 11–12 2026 | 🔴 CRITICAL | Check import history — if imported during attack window, rotate credentials |
| Installed after May 12 2026 | 🟡 MEDIUM | Likely clean but verify before trusting |
| Install date unknown | 🟡 MEDIUM | Treat conservatively |

> **PyPI note:** these packages fire on **import**, not install. Being installed is a risk indicator, but actual credential theft only occurred if your code ran `import mistralai`, `import guardrails`, or `import pytorch_lightning` during the attack window.

The final report includes per-hit step-by-step remediation instructions tailored to each scenario, for both npm and PyPI.

---

## `--fix` Mode

When `--fix` is passed, the script automatically handles **LOW-risk hits only**:

**npm (LOW-risk):**
- Removes `node_modules/` and `package-lock.json` from affected project directories
- Clears the npm cache (`npm cache clean --force`)
- Prints a reminder to run `npm install` when you next actively work on the project

**PyPI (LOW-risk):**
- Runs `pip uninstall <package>` for packages installed before the attack window or found only in lockfiles
- Prints a reminder to reinstall a clean version when you next need the package

`--fix` deliberately does **not** run `npm install` or `pip install` automatically — this prevents unintentional reinstalls on archived or backup projects. Reinstall when you next need to work on the project and it will pull clean versions.

**MEDIUM and CRITICAL hits are never auto-fixed** — they require human judgment. The script prints exact step-by-step instructions for every one of them.

All results — including auto-fixed items — appear in the final report with clear `[✓ AUTO-FIXED]` or `[⚠ MANUAL ACTION REQUIRED]` badges, so you always have a complete picture of everything found and everything done.

---

## ⚠️ Critical: Rotate Before You Revoke

If you have any CRITICAL hits, **do not revoke your tokens first.** The worm installs a dead-man daemon that monitors GitHub tokens and **wipes your home directory if it detects revocation.**

The correct order is:

1. Create new credentials (npm token, GitHub PAT, AWS key, etc.)
2. Deploy the new credentials everywhere they're used
3. Check for and remove the daemon **before** revoking anything:
   ```bash
   # macOS
   ls ~/Library/LaunchAgents/com.user.gh-token-monitor.plist
   launchctl unload ~/Library/LaunchAgents/com.user.gh-token-monitor.plist
   rm ~/Library/LaunchAgents/com.user.gh-token-monitor.plist

   # Linux / WSL
   ls ~/.config/systemd/user/gh-token-monitor.service
   systemctl --user stop gh-token-monitor
   systemctl --user disable gh-token-monitor
   rm ~/.config/systemd/user/gh-token-monitor.service
   ```
4. Only then revoke the old credentials

---

## What the Script Does NOT Do

- Does not execute any npm lifecycle scripts or install hooks
- Does not make network requests
- Does not modify any files unless `--fix` is explicitly passed
- Does not check whether PyPI packages were actually imported during the attack window — only whether they are installed or referenced in lockfiles (import history must be checked manually for CRITICAL PyPI hits)
- Does not guarantee a clean machine — it checks known indicators; a negative result means no known indicators were found, not that the machine was never compromised

---

## Disclaimer

This is a personal project, not a maintained security product. I built it to solve my own problem and I'm sharing it in case it helps others in the same situation. I'll do my best to keep the package list updated as new compromised packages are confirmed, but I make no guarantees about completeness or timeliness.

This script checks for known indicators from publicly documented incidents as of May 2026. The Mini Shai-Hulud campaign is actively evolving — new packages may be compromised after this script was last updated. Always cross-reference with live advisories:

- [GHSA-g7cv-rxg3-hmpx](https://github.com/advisories/GHSA-g7cv-rxg3-hmpx)
- [Socket live tracker](https://socket.dev/blog/tanstack-npm-packages-compromised-mini-shai-hulud-supply-chain-attack#All-Compromised-Packages)
- [StepSecurity blog](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)

---

## License

MIT License

Copyright (c) 2026

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
