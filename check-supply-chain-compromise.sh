#!/bin/bash
# check-supply-chain-compromise.sh
# Scans for known-compromised packages from the Mini Shai-Hulud supply chain
# campaign (TeamPCP, May 2026). Checks global npm, project lockfiles/manifests,
# npm cache, persistence artefacts, and C2 indicators.
#
# PACKAGES COVERED (npm unless noted):
#   @tanstack/*      — 42 packages, exact versions (GHSA-g7cv-rxg3-hmpx / CVE-2026-45321)
#   @uipath/*        — 65 packages, exact versions (Socket/Wiz research, 2026-05-11)
#   @opensearch-project/opensearch — versions 3.5.3, 3.6.2, 3.7.0, 3.8.0
#   @squawk/*        — mcp@0.9.5, weather@0.5.10, flightplan@0.5.6 + related
#   @mistralai/*     — mistralai (npm + PyPI 2.4.6)
#   intercom-client  — 7.0.4
#   cross-stitch, ts-dna, wot-api, safe-action — unscoped propagated packages
#   mbt, @cap-js/*   — SAP-related wave (April 2026)
#   axios            — 1.14.1, 0.30.4
#   plain-crypto-js  — 4.2.1
#   guardrails-ai    — PyPI 0.10.1
#
# IOC ARTEFACTS CHECKED:
#   router_init.js / router_runtime.js / tanstack_runner.js / setup.mjs
#   .claude/settings.json hooks, .vscode/tasks.json (persistence mechanisms)
#   @tanstack/setup optionalDependency + malicious git ref in package.json
#   npm cache for malicious manifests
#   C2 domains in shell history, launchd plists (macOS), systemd units (Linux)
#
# Sources:
#   GHSA-g7cv-rxg3-hmpx | CVE-2026-45321 | Socket | Wiz | Snyk | StepSecurity
#
# Usage:
#   ./check-supply-chain-compromise.sh                           # scans current directory
#   ./check-supply-chain-compromise.sh ~/projects                # scans a specific directory
#   ./check-supply-chain-compromise.sh ~ /Volumes/SSD/code       # scans multiple directories in one run
#   ./check-supply-chain-compromise.sh ~ /opt/services/ --fix    # scan + auto-fix LOW-risk hits
#   ./check-supply-chain-compromise.sh --ioc-only                # only check IoC indicators
#
# When running with sudo, use "$HOME" instead of ~ to ensure your home directory
# is used rather than root's (/var/root). The script handles bare ~ automatically
# via $SUDO_USER, but explicit $HOME is clearest:
#   sudo ./check-supply-chain-compromise.sh "$HOME" /opt/services/ --fix 2>/dev/null

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'



FOUND_BAD=0
FOUND_WARN=0
SCANNED_LOCKFILES=0
SCANNED_GLOBALS=0
SCANNED_PYFILES=0
IOC_ONLY=false
FIX_MODE=false
SCAN_DIRS=()

# Attack window: malicious versions published 2026-05-11 19:20 UTC.
# Worm self-propagated through 2026-05-12. Use end-of-day May 12 as safe cutoff.
ATTACK_WINDOW_START="2026-05-11"
ATTACK_WINDOW_END="2026-05-12"
ATTACK_START_EPOCH=0  # resolved at runtime via init_epochs
ATTACK_END_EPOCH=0    # resolved at runtime via init_epochs

# Accumulates hit records for the structured summary
# Format: "pkg|ver|location|risk_level|proj_dir|action_hint|install_date|fix_status"
#   risk_level: CRITICAL | MEDIUM | LOW
#   fix_status: FIXED | SKIPPED | NA
HITS=()

# Accumulates PyPI hit records for summary
# Format: "pkg|ver|location|note|risk_level|action_hint|install_date|fix_status"
PYPI_HITS=()

# Accumulates PyPI auto-fix log entries
PYPI_FIX_LOG=()

# Accumulates IoC records for summary
IOC_HITS=()

# Accumulates auto-fix log entries: "status|pkg|proj_dir|detail"
#   status: OK | FAILED | SKIPPED
FIX_LOG=()

# npm cache clean runs once at the end if --fix cleaned anything
CACHE_CLEANED=false

TMPDIR_SCAN="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_SCAN"' EXIT

# ---------------------------------------------------------------------------
# Known-bad versions: "package|bad_version1,bad_version2|patched_version|note"
# TanStack entries sourced directly from GHSA-g7cv-rxg3-hmpx (2026-05-11)
# ---------------------------------------------------------------------------
TANSTACK_BAD=(
  "@tanstack/arktype-adapter|1.166.12,1.166.15|1.166.16|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/eslint-plugin-router|1.161.9,1.161.12|1.161.13|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/eslint-plugin-start|0.0.4,0.0.7|0.0.8|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/history|1.161.9,1.161.12|1.161.13|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/nitro-v2-vite-plugin|1.154.12,1.154.15|1.154.16|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/react-router|1.169.5,1.169.8|1.169.9|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/react-router-devtools|1.166.16,1.166.19|1.166.20|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/react-router-ssr-query|1.166.15,1.166.18|1.166.19|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/react-start|1.167.68,1.167.71|1.167.72|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/react-start-client|1.166.51,1.166.54|1.166.55|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/react-start-rsc|0.0.47,0.0.50|0.0.51|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/react-start-server|1.166.55,1.166.58|1.166.59|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-cli|1.166.46,1.166.49|1.166.50|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-core|1.169.5,1.169.8|1.169.9|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-devtools|1.166.16,1.166.19|1.166.20|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-devtools-core|1.167.6,1.167.9|1.167.10|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-generator|1.166.45,1.166.48|1.166.49|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-plugin|1.167.38,1.167.41|1.167.42|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-ssr-query-core|1.168.3,1.168.6|1.168.7|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-utils|1.161.11,1.161.14|1.161.15|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/router-vite-plugin|1.166.53,1.166.56|1.166.57|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/solid-router|1.169.5,1.169.8|1.169.9|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/solid-router-devtools|1.166.16,1.166.19|1.166.20|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/solid-router-ssr-query|1.166.15,1.166.18|1.166.19|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/solid-start|1.167.65,1.167.68|1.167.69|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/solid-start-client|1.166.50,1.166.53|1.166.54|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/solid-start-server|1.166.54,1.166.57|1.166.58|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/start-client-core|1.168.5,1.168.8|1.168.9|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/start-fn-stubs|1.161.9,1.161.12|1.161.13|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/start-plugin-core|1.169.23,1.169.26|1.169.27|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/start-server-core|1.167.33,1.167.36|1.167.37|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/start-static-server-functions|1.166.44,1.166.47|1.166.48|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/start-storage-context|1.166.38,1.166.41|1.166.42|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/valibot-adapter|1.166.12,1.166.15|1.166.16|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/virtual-file-routes|1.161.10,1.161.13|1.161.14|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/vue-router|1.169.5,1.169.8|1.169.9|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/vue-router-devtools|1.166.16,1.166.19|1.166.20|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/vue-router-ssr-query|1.166.15,1.166.18|1.166.19|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/vue-start|1.167.61,1.167.64|1.167.65|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/vue-start-client|1.166.46,1.166.49|1.166.50|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/vue-start-server|1.166.50,1.166.53|1.166.54|GHSA-g7cv-rxg3-hmpx"
  "@tanstack/zod-adapter|1.166.12,1.166.15|1.166.16|GHSA-g7cv-rxg3-hmpx"
)

# Other known-bad packages from the same campaign wave
# Sources: Socket, Wiz, Snyk, Infosecurity Magazine (2026-05-11/12)
OTHER_BAD=(
  # OpenSearch — exact versions confirmed by Socket (2026-05-12)
  "@opensearch-project/opensearch|3.5.3,3.6.2,3.7.0,3.8.0||Mini Shai-Hulud wave 4 (Socket, 2026-05-12)"

  # Squawk — exact versions confirmed by Socket (2026-05-12)
  "@squawk/mcp|0.9.5||Mini Shai-Hulud wave 4 (Socket, 2026-05-12)"
  "@squawk/weather|0.5.10||Mini Shai-Hulud wave 4 (Socket, 2026-05-12)"
  "@squawk/flightplan|0.5.6||Mini Shai-Hulud wave 4 (Socket, 2026-05-12)"

  # Mistral AI — npm (exact version not confirmed; flag presence for manual review)
  "@mistralai/mistralai|||Check any version published 2026-05-11 (MAL-2026-3432 / GHSA-3q49-cfcf-g5fm)"

  # Intercom — exact version confirmed by StepSecurity (2026-05-12)
  "intercom-client|7.0.4||Mini Shai-Hulud self-propagation via stolen OIDC token"

  # Unscoped packages confirmed as propagated victims (Mend / Orca research)
  "cross-stitch|||Check any version published 2026-05-11/12 — Mini Shai-Hulud propagation"
  "ts-dna|||Check any version published 2026-05-11/12 — Mini Shai-Hulud propagation"
  "wot-api|||Check any version published 2026-05-11/12 — Mini Shai-Hulud propagation"
  "safe-action|||Check any version published 2026-05-11/12 — Mini Shai-Hulud propagation"

  # SAP-related wave (April 2026, wave 3)
  "mbt|1.2.48||SAP-related Mini Shai-Hulud wave 3"
  "@cap-js/db-service|2.10.1||SAP-related Mini Shai-Hulud wave 3"
  "@cap-js/postgres|2.2.2||SAP-related Mini Shai-Hulud wave 3"
  "@cap-js/sqlite|2.2.2||SAP-related Mini Shai-Hulud wave 3"

  # Earlier campaign entries
  "axios|1.14.1,0.30.4||2026 Axios compromise"
  "plain-crypto-js|4.2.1||Related 2026 compromise"
)

# Known-bad PyPI packages — exact versions confirmed by Socket / Infosecurity (2026-05-12)
# Format: "package|bad_version1,bad_version2|patched_version|note"
PYPI_BAD=(
  "mistralai|2.4.6||Mini Shai-Hulud wave 4 — executes on import (MAL-2026-3432)"
  "guardrails-ai|0.10.1||Mini Shai-Hulud wave 4 — downloads payload from git-tanstack.com on import"
  "pytorch-lightning|2.6.2,2.6.3||Mini Shai-Hulud wave 3 (April 2026)"
)

# Known-clean @tanstack families — never flag these
# Source: TanStack postmortem. react-query/vue-query/solid-query are wrappers
# around @tanstack/query-core and were not listed in GHSA-g7cv-rxg3-hmpx.
CLEAN_TANSTACK_PREFIXES=(
  "@tanstack/query"         # query-core, query-devtools, etc.
  "@tanstack/react-query"   # most widely used — explicitly confirmed clean
  "@tanstack/vue-query"
  "@tanstack/solid-query"
  "@tanstack/angular-query"
  "@tanstack/svelte-query"
  "@tanstack/table"
  "@tanstack/form"
  "@tanstack/virtual"
  "@tanstack/store"
)

# @uipath/* — 65 packages compromised but exact per-package versions not yet
# published in a machine-readable advisory. Flag the entire namespace for manual
# review if found. Source: Wiz / SecurityWeek (2026-05-11).
UIPATH_WARN=true

# ---------------------------------------------------------------------------
# Indicators of Compromise (IoC) — file-system and network artefacts
# ---------------------------------------------------------------------------
IOC_FILES=(
  "router_init.js"       # primary payload (~2.3 MB obfuscated)
  "router_runtime.js"    # self-copy filename used for blending in
  "tanstack_runner.js"   # helper in orphan commit
  "setup.mjs"            # Bun downloader / persistence shim
)
IOC_OPT_DEP="@tanstack/setup"
IOC_GIT_REF="79ac49eedf774dd4b0cfa308722bc463cfe5885c"
IOC_DOMAINS=("filev2.getsession.org" "seed1.getsession.org" "seed2.getsession.org" "seed3.getsession.org" "git-tanstack.com")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
print_header() {
  echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${BLUE}║     npm Supply Chain Compromise Scanner                      ║${NC}"
  echo -e "${BOLD}${BLUE}║     Mini Shai-Hulud / TeamPCP  —  May 2026                   ║${NC}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════════════╝${NC}"
  echo -e "  Advisory : ${CYAN}GHSA-g7cv-rxg3-hmpx${NC}  |  CVE-2026-45321  |  CVSS 9.6"
  echo
  echo -e "  ${BOLD}Packages checked (npm):${NC}"
  echo -e "    @tanstack/*          42 packages, exact bad versions (GHSA-g7cv-rxg3-hmpx)"
  echo -e "    @uipath/*            65 packages, namespace-level warning (Wiz/Socket)"
  echo -e "    @opensearch-project  versions 3.5.3 / 3.6.2 / 3.7.0 / 3.8.0"
  echo -e "    @squawk/*            mcp@0.9.5, weather@0.5.10, flightplan@0.5.6"
  echo -e "    @mistralai/*         flag any version (MAL-2026-3432)"
  echo -e "    intercom-client      7.0.4"
  echo -e "    cross-stitch, ts-dna, wot-api, safe-action  (propagated victims)"
  echo -e "    mbt, @cap-js/*       SAP wave (April 2026)"
  echo -e "    axios                1.14.1 / 0.30.4"
  echo -e "  ${BOLD}Packages checked (PyPI):${NC}"
  echo -e "    mistralai            2.4.6"
  echo -e "    guardrails-ai        0.10.1"
  echo -e "    pytorch-lightning    2.6.2, 2.6.3"
  echo -e "  ${BOLD}IoC artefacts:${NC}"
  echo -e "    router_init.js / router_runtime.js / tanstack_runner.js / setup.mjs"
  echo -e "    .claude/settings.json hooks  |  .vscode/tasks.json persistence"
  echo -e "    C2 domains: *.getsession.org  |  git-tanstack.com"
  echo
}

# ---------------------------------------------------------------------------
# Resolve attack window epoch timestamps once at startup (portable macOS/Linux)
# ---------------------------------------------------------------------------
init_epochs() {
  if date -j >/dev/null 2>&1; then
    # macOS BSD date
    ATTACK_START_EPOCH=$(date -j -f "%Y-%m-%d" "$ATTACK_WINDOW_START" "+%s" 2>/dev/null || echo 0)
    ATTACK_END_EPOCH=$(date -j -f "%Y-%m-%d" "$ATTACK_WINDOW_END" "+%s" 2>/dev/null || echo 0)
  else
    # GNU date (Linux)
    ATTACK_START_EPOCH=$(date -d "$ATTACK_WINDOW_START" "+%s" 2>/dev/null || echo 0)
    ATTACK_END_EPOCH=$(date -d "$ATTACK_WINDOW_END 23:59:59" "+%s" 2>/dev/null || echo 0)
  fi
}

# ---------------------------------------------------------------------------
# Assess risk of a package hit by checking node_modules install timestamp.
# Prints inline verdict and records the hit for the summary.
# Args: location pkg ver patched note
# ---------------------------------------------------------------------------
assess_hit() {
  local location="$1" pkg="$2" ver="$3" patched="$4" note="$5"
  local proj_dir risk_level risk_label risk_color install_date verdict action_hint

  FOUND_BAD=1
  proj_dir="$(dirname "$location")"

  # Derive the package's directory name (strip scope if present)
  local pkg_dir_name="${pkg##*/}"   # e.g. @tanstack/react-router -> react-router
  local pkg_scope=""
  [[ "$pkg" == @*/* ]] && pkg_scope="${pkg%%/*}/"  # e.g. @tanstack/
  local nm_path="${proj_dir}/node_modules/${pkg_scope}${pkg_dir_name}"

  if [[ ! -d "$nm_path" ]]; then
    # ── Scenario A: lockfile hit, package never installed ──────────────────
    risk_level="LOW"
    risk_label="LOW RISK"
    risk_color="$GREEN"
    verdict="Package is in lockfile but node_modules not found — likely never installed."
    install_date="n/a"
    action_hint="LOCKFILE_ONLY"
  else
    # Get mtime of the package directory
    local mtime_epoch=0
    if date -j >/dev/null 2>&1; then
      # macOS
      install_date=$(stat -f "%Sm" -t "%Y-%m-%d" "$nm_path" 2>/dev/null || echo "unknown")
      mtime_epoch=$(stat -f "%m" "$nm_path" 2>/dev/null || echo 0)
    else
      # Linux
      install_date=$(stat -c "%y" "$nm_path" 2>/dev/null | cut -d' ' -f1 || echo "unknown")
      mtime_epoch=$(stat -c "%Y" "$nm_path" 2>/dev/null || echo 0)
    fi

    if [[ "$mtime_epoch" -eq 0 || "$install_date" == "unknown" ]]; then
      # ── Scenario D: can't determine date ───────────────────────────────
      risk_level="MEDIUM"
      risk_label="MEDIUM RISK"
      risk_color="$YELLOW"
      verdict="Package installed but install date could not be determined."
      action_hint="INSTALLED_UNKNOWN_DATE"
    elif [[ "$mtime_epoch" -ge "$ATTACK_START_EPOCH" && "$mtime_epoch" -le "$ATTACK_END_EPOCH" ]]; then
      # ── Scenario B: installed DURING attack window ──────────────────────
      risk_level="CRITICAL"
      risk_label="CRITICAL — INSTALLED DURING ATTACK WINDOW"
      risk_color="$RED"
      verdict="Installed on ${install_date}, which falls inside the attack window (May 11–12 2026). Payload almost certainly executed."
      action_hint="INSTALLED_DURING_ATTACK"
    elif [[ "$mtime_epoch" -lt "$ATTACK_START_EPOCH" ]]; then
      # ── Scenario C: installed BEFORE attack window ──────────────────────
      risk_level="LOW"
      risk_label="LOW RISK — installed before attack window"
      risk_color="$GREEN"
      verdict="Installed on ${install_date}, which is before the attack window. Clean version was installed."
      action_hint="INSTALLED_BEFORE_ATTACK"
    else
      # ── Scenario E: installed AFTER attack window ───────────────────────
      risk_level="MEDIUM"
      risk_label="MEDIUM RISK — installed after attack window"
      risk_color="$YELLOW"
      verdict="Installed on ${install_date}. Installed after the attack window — lockfile may reference a bad version that was re-installed from a stale lockfile."
      action_hint="INSTALLED_AFTER_ATTACK"
    fi
  fi

  # Print inline hit with verdict
  echo -e "  ${RED}${BOLD}[HIT]${NC}  ${BOLD}${pkg}@${ver}${NC}  →  ${risk_color}${BOLD}${risk_label}${NC}"
  echo -e "         Location  : ${location}"
  echo -e "         Installed : ${install_date}"
  echo -e "         Verdict   : ${verdict}"
  [[ -n "$patched" ]] && echo -e "         Update to : ${GREEN}${patched}${NC}"
  echo -e "         Advisory  : ${note}"

  # Inline quick action
  case "$action_hint" in
    LOCKFILE_ONLY)
      echo -e "         ${GREEN}▶ Action${NC}   : Remove node_modules if present, run npm install when you next work on this project."
      echo -e "                      cd $(dirname "$location") && rm -rf node_modules package-lock.json"
      ;;
    INSTALLED_BEFORE_ATTACK)
      echo -e "         ${GREEN}▶ Action${NC}   : Remove node_modules and lockfile. Run npm install when you next work on this project."
      echo -e "                      cd $(dirname "$location") && rm -rf node_modules package-lock.json"
      ;;
    INSTALLED_DURING_ATTACK)
      echo -e "         ${RED}▶ Action${NC}   : ROTATE ALL CREDENTIALS. See full remediation steps at end of report."
      ;;
    INSTALLED_AFTER_ATTACK)
      echo -e "         ${YELLOW}▶ Action${NC}   : Remove node_modules and lockfile. Verify before reinstalling."
      echo -e "                      cd $(dirname "$location") && rm -rf node_modules package-lock.json"
      ;;
    INSTALLED_UNKNOWN_DATE)
      echo -e "         ${YELLOW}▶ Action${NC}   : Install date unclear — remove node_modules and treat as potentially exposed."
      echo -e "                      cd $(dirname "$location") && rm -rf node_modules package-lock.json"
      ;;
  esac
  echo

  # Auto-fix for safe scenarios (LOW risk only), if --fix is set
  local fix_status="NA"
  if $FIX_MODE; then
    # Call directly (not in subshell) so FIX_LOG array updates are preserved
    _auto_fix_hit "$action_hint" "$pkg" "$proj_dir"
    fix_status="$_FIX_STATUS"
  fi

  # Record for summary (includes fix_status)
  HITS+=("${pkg}|${ver}|${location}|${risk_level}|${proj_dir}|${action_hint}|${install_date}|${fix_status}")
}

# ---------------------------------------------------------------------------
# Auto-fix: removes node_modules and lockfile for LOW-risk hits only.
# Sets global _FIX_STATUS to FIXED | SKIPPED | FAILED (not a subshell —
# must be called directly so FIX_LOG array updates survive).
# ---------------------------------------------------------------------------
_FIX_STATUS="NA"
_auto_fix_hit() {
  local action_hint="$1" pkg="$2" proj_dir="$3"
  _FIX_STATUS="NA"

  case "$action_hint" in

    LOCKFILE_ONLY|INSTALLED_BEFORE_ATTACK)
      echo -e "  ${CYAN}  [FIX]${NC} Removing node_modules and package-lock.json in ${proj_dir} ..."
      local fix_rc=0
      ( cd "$proj_dir" && rm -rf node_modules package-lock.json ) || fix_rc=$?
      if [[ "$fix_rc" -eq 0 ]]; then
        echo -e "  ${GREEN}  [FIX ✓]${NC} Removed: ${proj_dir}"
        echo -e "           Run ${CYAN}npm install${NC} in this project when you next work on it."
        FIX_LOG+=("OK|${pkg}|${proj_dir}|Removed node_modules and package-lock.json — run npm install when needed")
        _FIX_STATUS="FIXED"
      else
        echo -e "  ${RED}  [FIX ✗]${NC} Failed to remove files in ${proj_dir}"
        FIX_LOG+=("FAILED|${pkg}|${proj_dir}|rm -rf node_modules package-lock.json failed")
        _FIX_STATUS="FAILED"
      fi
      ;;

    INSTALLED_DURING_ATTACK|INSTALLED_AFTER_ATTACK|INSTALLED_UNKNOWN_DATE)
      echo -e "  ${YELLOW}  [FIX SKIPPED]${NC} ${pkg} in ${proj_dir} — risk level requires manual action"
      FIX_LOG+=("SKIPPED|${pkg}|${proj_dir}|Risk level ${action_hint} — manual action required")
      _FIX_STATUS="SKIPPED"
      ;;

    *)
      _FIX_STATUS="NA"
      ;;
  esac
}

report_hit() {
  # Wrapper — all hits now go through assess_hit for risk scoring
  assess_hit "$1" "$2" "$3" "$4" "$5"
}

report_ioc() {
  local desc="$1" detail="$2"
  FOUND_BAD=1
  echo -e "  ${RED}${BOLD}[IOC] ${NC} ${BOLD}${desc}${NC}"
  echo -e "         Detail   : ${detail}"
  echo -e "         ${RED}▶ Action${NC}   : CRITICAL — payload on disk. See full remediation steps at end of report."
  echo
  IOC_HITS+=("${desc}|${detail}")
}

report_warn() {
  FOUND_WARN=1
  echo -e "  ${YELLOW}[WARN]${NC}  $1"
}

report_ok() {
  echo -e "  ${GREEN}[OK]${NC}    $1"
}

section() {
  echo -e "${BOLD}${CYAN}── $1 ──────────────────────────────────────────────────${NC}"
}

is_clean_tanstack() {
  local pkg="$1"
  for prefix in "${CLEAN_TANSTACK_PREFIXES[@]}"; do
    [[ "$pkg" == "${prefix}"* ]] && return 0
  done
  return 1
}

# ---------------------------------------------------------------------------
# Check a single text file for known-bad package+version pairs
# ---------------------------------------------------------------------------
check_text_file() {
  local file="$1"
  [[ -f "$file" ]] || return 0

  # TanStack: exact version matching from the advisory
  for entry in "${TANSTACK_BAD[@]}"; do
    IFS='|' read -r pkg bad_versions patched note <<< "$entry"
    IFS=',' read -ra vers <<< "$bad_versions"
    for ver in "${vers[@]}"; do
      # Match the package name AND the specific version string in the file
      if grep -Fq "\"$pkg\"" "$file" && grep -Fq "\"$ver\"" "$file"; then
        report_hit "$file" "$pkg" "$ver" "$patched" "$note"
      fi
    done
  done

  # Other known-bad packages
  for entry in "${OTHER_BAD[@]}"; do
    IFS='|' read -r pkg bad_versions patched note <<< "$entry"
    if [[ -z "$bad_versions" ]]; then
      # No specific versions known — flag presence as a warning
      if grep -Fq "\"$pkg\"" "$file"; then
        report_warn "${pkg} found in ${file} — ${note}"
      fi
      continue
    fi
    IFS=',' read -ra vers <<< "$bad_versions"
    for ver in "${vers[@]}"; do
      if grep -Fq "\"$pkg\"" "$file" && grep -Fq "\"$ver\"" "$file"; then
        report_hit "$file" "$pkg" "$ver" "$patched" "$note"
      fi
    done
  done

  # @uipath/* — 65 packages compromised; no exact per-package version list published yet
  if ${UIPATH_WARN} && { grep -Fq '"@uipath/' "$file" || grep -Fq '@uipath/' "$file"; }; then
    report_warn "@uipath/* packages found in ${file} — 65 packages were compromised on 2026-05-11. Check any @uipath/* version installed on that date against https://wiz.io/blog/mini-shai-hulud-strikes-again (Wiz advisory)"
  fi

  # Catch any remaining @tanstack/* packages we don't have an exact entry for
  # (campaign self-propagates to packages the victim maintains)
  if grep -Fq '"@tanstack/' "$file"; then
    # Extract unique package names mentioned
    local unknown_pkgs
    unknown_pkgs=$(grep -oE '"@tanstack/[^"]+' "$file" | sort -u | sed 's/^"//' || true)
    while IFS= read -r pkg; do
      # Skip if it's in our known-bad list (already handled above)
      local already_known=false
      for entry in "${TANSTACK_BAD[@]}"; do
        [[ "$entry" == "${pkg}|"* ]] && already_known=true && break
      done
      # Skip confirmed-clean families
      is_clean_tanstack "$pkg" && already_known=true
      if ! $already_known; then
        report_warn "${pkg} in ${file} is not in the GHSA-g7cv-rxg3-hmpx advisory list — verify manually (worm self-propagates to victim-maintained packages)"
      fi
    done <<< "$unknown_pkgs"
  fi
}

# ---------------------------------------------------------------------------
# Check node_modules for IoC artefacts (router_init.js, optionalDeps)
# Does NOT execute any scripts — only reads file contents
# ---------------------------------------------------------------------------
check_node_modules_ioc() {
  local base="$1"
  [[ -d "$base/node_modules" ]] || return 0

  local ioc_found=false

  # Look for payload files dropped at package root
  for ioc_file in "${IOC_FILES[@]}"; do
    local hits
    hits=$(find "$base/node_modules" -maxdepth 3 -name "$ioc_file" 2>/dev/null || true)
    if [[ -n "$hits" ]]; then
      if ! $ioc_found; then
        section "IoC scan: ${base}/node_modules"
        ioc_found=true
      fi
      while IFS= read -r hit; do
        report_ioc "Payload file found: ${ioc_file}" "$hit"
      done <<< "$hits"
    fi
  done

  # Scan @tanstack package.json files for malicious optionalDependency
  local pkg_jsons
  pkg_jsons=$(find "$base/node_modules/@tanstack" -maxdepth 2 -name "package.json" 2>/dev/null || true)
  while IFS= read -r pj; do
    [[ -f "$pj" ]] || continue
    if grep -Fq "$IOC_OPT_DEP" "$pj" || grep -Fq "$IOC_GIT_REF" "$pj"; then
      if ! $ioc_found; then
        section "IoC scan: ${base}/node_modules"
        ioc_found=true
      fi
      grep -Fq "$IOC_OPT_DEP" "$pj" && report_ioc "Malicious optionalDependency '@tanstack/setup' in installed package" "$pj"
      grep -Fq "$IOC_GIT_REF" "$pj" && report_ioc "Malicious git ref ${IOC_GIT_REF} found in installed package" "$pj"
    fi
  done <<< "$pkg_jsons"
}

# ---------------------------------------------------------------------------
# Check shell history and environment for IoC domains
# ---------------------------------------------------------------------------
check_ioc_environment() {
  section "IoC scan: environment & shell history"

  # Check hosts file / DNS cache for known C2 domains (passive, no network)
  for domain in "${IOC_DOMAINS[@]}"; do
    if grep -qF "$domain" /etc/hosts 2>/dev/null; then
      report_ioc "C2 domain in /etc/hosts (may be a block entry — verify)" "$domain"
    fi
  done

  # Check for worm persistence in .claude/ and .vscode/ directories
  # The worm hooks Claude Code's settings and VS Code's task runner to survive npm uninstall
  local persistence_checks=(
    "$HOME/.claude/settings.json"
    "$HOME/.claude/setup.mjs"
    "$HOME/.vscode/tasks.json"
    "$HOME/.vscode/setup.mjs"
  )
  for pf in "${persistence_checks[@]}"; do
    [[ -f "$pf" ]] || continue
    for ioc_file in "${IOC_FILES[@]}"; do
      if grep -qF "$ioc_file" "$pf" 2>/dev/null; then
        report_ioc "Worm persistence: payload reference '${ioc_file}' in ${pf}" \
          "npm uninstall is NOT sufficient — delete this file and audit its contents"
      fi
    done
    if grep -qF "$IOC_OPT_DEP" "$pf" 2>/dev/null || grep -qF "$IOC_GIT_REF" "$pf" 2>/dev/null; then
      report_ioc "Worm persistence: IoC string found in ${pf}" \
        "npm uninstall is NOT sufficient — delete this file and audit its contents"
    fi
  done

  # Also scan project-level .claude/ and .vscode/ directories
  for scan_dir in "${SCAN_DIRS[@]}"; do
    while IFS= read -r -d '' pf; do
      for ioc_file in "${IOC_FILES[@]}"; do
        if grep -qF "$ioc_file" "$pf" 2>/dev/null; then
          report_ioc "Worm persistence in project: '${ioc_file}' referenced in ${pf}" \
            "npm uninstall is NOT sufficient — delete and audit"
        fi
      done
    done < <(find "$scan_dir" \
      \( -path "*/.claude/settings.json" -o -path "*/.claude/setup.mjs" \
         -o -path "*/.vscode/tasks.json" -o -path "*/.vscode/setup.mjs" \) \
      -print0 2>/dev/null)
  done

  # Check shell history files
  local hist_files=("$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.zshrc" "$HOME/.bashrc")
  for hist in "${hist_files[@]}"; do
    [[ -f "$hist" ]] || continue
    for domain in "${IOC_DOMAINS[@]}"; do
      if grep -qF "$domain" "$hist" 2>/dev/null; then
        report_ioc "C2 domain reference in ${hist}" "$domain"
      fi
    done
  done

  # Check launchd user agents for suspicious persistent daemons (macOS)
  if [[ "$(uname)" == "Darwin" ]]; then
    local launchd_dirs=("$HOME/Library/LaunchAgents" "/Library/LaunchAgents" "/Library/LaunchDaemons")
    for dir in "${launchd_dirs[@]}"; do
      [[ -d "$dir" ]] || continue
      for domain in "${IOC_DOMAINS[@]}"; do
        local hits
        hits=$(grep -rlF "$domain" "$dir" 2>/dev/null || true)
        if [[ -n "$hits" ]]; then
          report_ioc "C2 domain in launchd plist (persistent daemon!)" "${hits}"
        fi
      done
      # Also flag any plist referencing known IoC payload files
      for ioc_file in "${IOC_FILES[@]}"; do
        local hits
        hits=$(grep -rlF "$ioc_file" "$dir" 2>/dev/null || true)
        if [[ -n "$hits" ]]; then
          report_ioc "Payload filename '${ioc_file}' referenced in launchd plist" "${hits}"
        fi
      done
    done
  fi

  # Check systemd user units (Linux)
  if command -v systemctl >/dev/null 2>&1; then
    local systemd_dirs=("$HOME/.config/systemd/user" "/etc/systemd/system" "/etc/systemd/user")
    for dir in "${systemd_dirs[@]}"; do
      [[ -d "$dir" ]] || continue
      for domain in "${IOC_DOMAINS[@]}"; do
        local hits
        hits=$(grep -rlF "$domain" "$dir" 2>/dev/null || true)
        if [[ -n "$hits" ]]; then
          report_ioc "C2 domain in systemd unit (persistent daemon!)" "${hits}"
        fi
      done
    done
  fi

  report_ok "Environment IoC scan complete."
  echo
}

# ---------------------------------------------------------------------------
# Global npm scan
# ---------------------------------------------------------------------------
scan_global_npm() {
  section "Global npm packages"
  if ! command -v npm >/dev/null 2>&1; then
    report_warn "npm not found on PATH — skipping global scan."
    echo
    return
  fi

  local global_json="$TMPDIR_SCAN/npm-global.json"
  if npm ls -g --all --json > "$global_json" 2>/dev/null; then
    SCANNED_GLOBALS=1
    check_text_file "$global_json"
    report_ok "Global npm tree scanned."
  else
    report_warn "Full global tree failed — falling back to top-level."
    if npm ls -g --depth=0 --json > "$global_json" 2>/dev/null; then
      SCANNED_GLOBALS=1
      check_text_file "$global_json"
      report_ok "Global npm top-level packages scanned (depth=0 only)."
    else
      report_warn "Global npm scan failed entirely."
    fi
  fi
  echo
}

# ---------------------------------------------------------------------------
# Project lockfile / manifest scan
# ---------------------------------------------------------------------------
scan_projects() {
  local dir="${1:-.}"
  section "Project files under: ${dir}"

  # Track directories already IoC-scanned to avoid scanning twice when both
  # package.json and package-lock.json exist in the same folder
  local scanned_ioc_dirs=""

  while IFS= read -r -d '' file; do
    SCANNED_LOCKFILES=$((SCANNED_LOCKFILES + 1))
    check_text_file "$file"
    # Scan adjacent node_modules for IoC artefacts — once per directory only
    local proj_dir
    proj_dir="$(dirname "$file")"
    if [[ "$scanned_ioc_dirs" != *"|${proj_dir}|"* ]]; then
      scanned_ioc_dirs="${scanned_ioc_dirs}|${proj_dir}|"
      check_node_modules_ioc "$proj_dir"
    fi
  done < <(find "$dir" \
    -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name .nuxt -o -name coverage \) -prune -o \
    -type f \( -name package-lock.json -o -name npm-shrinkwrap.json -o -name package.json -o -name yarn.lock -o -name pnpm-lock.yaml \) -print0)

  if [[ "$SCANNED_LOCKFILES" -eq 0 ]]; then
    report_warn "No package or lock files found under ${dir}"
  else
    report_ok "Scanned ${SCANNED_LOCKFILES} project manifest/lockfile(s)."
  fi
  echo
}

# ---------------------------------------------------------------------------
# npm cache scan (checks cached tarballs for IoC, no execution)
# ---------------------------------------------------------------------------
scan_npm_cache() {
  section "npm cache (passive — no scripts executed)"
  local cache_dir
  cache_dir="$(npm config get cache 2>/dev/null || echo "$HOME/.npm")"

  if [[ ! -d "$cache_dir" ]]; then
    report_warn "npm cache dir not found at ${cache_dir}"
    echo
    return
  fi

  local hit_count=0
  # Search cache content files for the IoC optionalDependency string
  while IFS= read -r -d '' content_file; do
    if grep -lFq "$IOC_OPT_DEP" "$content_file" 2>/dev/null; then
      report_ioc "Malicious '@tanstack/setup' optionalDependency found in npm cache" "$content_file"
      hit_count=$((hit_count + 1))
    fi
  done < <(find "$cache_dir" -type f -name "package.json" -print0 2>/dev/null)

  if [[ "$hit_count" -eq 0 ]]; then
    report_ok "npm cache: no malicious optionalDependency entries found."
  fi
  echo
}

# ---------------------------------------------------------------------------
# Python / PyPI scan
# Checks: installed packages via pip/pip3, common site-packages paths,
# and project lockfiles (requirements.txt, Pipfile.lock, poetry.lock,
# pyproject.toml). Does NOT execute any Python code.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# PyPI hit assessment — mirrors assess_hit logic for npm.
# Checks .dist-info mtime to determine install date vs attack window.
# Args: location pkg ver note [site_dir_override]
# ---------------------------------------------------------------------------
_PYPI_FIX_STATUS="NA"

assess_pypi_hit() {
  local location="$1" pkg="$2" ver="$3" note="$4"
  local site_dir_override="${5:-}"
  FOUND_BAD=1

  # ── Determine install date from .dist-info mtime ────────────────────────
  local install_date="unknown" mtime_epoch=0 risk_level risk_label risk_color action_hint verdict

  # Find the dist-info dir — try the location passed, or search site-packages
  local dist_info_dir=""
  local pkg_norm
  pkg_norm="$(echo "$pkg" | tr '-' '_')"
  for candidate in \
    "${location}/${pkg}-${ver}.dist-info" \
    "${location}/${pkg_norm}-${ver}.dist-info" \
    "${site_dir_override}/${pkg}-${ver}.dist-info" \
    "${site_dir_override}/${pkg_norm}-${ver}.dist-info"
  do
    [[ -d "$candidate" ]] && dist_info_dir="$candidate" && break
  done

  if [[ -n "$dist_info_dir" ]]; then
    if date -j >/dev/null 2>&1; then
      install_date=$(stat -f "%Sm" -t "%Y-%m-%d" "$dist_info_dir" 2>/dev/null || echo "unknown")
      mtime_epoch=$(stat -f "%m" "$dist_info_dir" 2>/dev/null || echo 0)
    else
      install_date=$(stat -c "%y" "$dist_info_dir" 2>/dev/null | cut -d' ' -f1 || echo "unknown")
      mtime_epoch=$(stat -c "%Y" "$dist_info_dir" 2>/dev/null || echo 0)
    fi
  fi

  # ── Score risk based on install date ────────────────────────────────────
  if [[ -z "$dist_info_dir" ]]; then
    # Found only in a lockfile — never actually installed
    risk_level="LOW"; risk_label="LOW RISK — in lockfile only"; risk_color="$GREEN"
    verdict="Package version appears in a lockfile but does not appear to be installed."
    action_hint="PYPI_LOCKFILE_ONLY"
  elif [[ "$mtime_epoch" -eq 0 || "$install_date" == "unknown" ]]; then
    risk_level="MEDIUM"; risk_label="MEDIUM RISK — install date unknown"; risk_color="$YELLOW"
    verdict="Package is installed but install date could not be determined — treat conservatively."
    action_hint="PYPI_UNKNOWN_DATE"
  elif [[ "$mtime_epoch" -ge "$ATTACK_START_EPOCH" && "$mtime_epoch" -le "$ATTACK_END_EPOCH" ]]; then
    risk_level="CRITICAL"; risk_label="CRITICAL — installed during attack window"; risk_color="$RED"
    verdict="Installed on ${install_date}, which falls inside the attack window (May 11–12 2026)."
    action_hint="PYPI_DURING_ATTACK"
  elif [[ "$mtime_epoch" -lt "$ATTACK_START_EPOCH" ]]; then
    risk_level="LOW"; risk_label="LOW RISK — installed before attack window"; risk_color="$GREEN"
    verdict="Installed on ${install_date}, before the attack window. Package was clean when installed."
    action_hint="PYPI_BEFORE_ATTACK"
  else
    risk_level="MEDIUM"; risk_label="MEDIUM RISK — installed after attack window"; risk_color="$YELLOW"
    verdict="Installed on ${install_date}. Installed after the attack window — verify this is a clean version."
    action_hint="PYPI_AFTER_ATTACK"
  fi

  # ── Print inline hit ─────────────────────────────────────────────────────
  echo -e "  ${RED}${BOLD}[PYPI HIT]${NC}  ${BOLD}${pkg}==${ver}${NC}  →  ${risk_color}${BOLD}${risk_label}${NC}"
  echo -e "             Location  : ${location}"
  echo -e "             Installed : ${install_date}"
  echo -e "             Verdict   : ${verdict}"
  echo -e "             Note      : ${note}"

  case "$action_hint" in
    PYPI_LOCKFILE_ONLY|PYPI_BEFORE_ATTACK)
      echo -e "             ${GREEN}▶ Action${NC}   : Safe to uninstall. Run: ${CYAN}pip uninstall ${pkg}${NC}"
      ;;
    PYPI_DURING_ATTACK)
      echo -e "             ${RED}▶ Action${NC}   : CRITICAL — check import history, rotate credentials. See end of report."
      ;;
    PYPI_AFTER_ATTACK|PYPI_UNKNOWN_DATE)
      echo -e "             ${YELLOW}▶ Action${NC}   : Verify version is clean, then uninstall: ${CYAN}pip uninstall ${pkg}${NC}"
      ;;
  esac
  echo

  # ── Auto-fix for LOW-risk hits ───────────────────────────────────────────
  local fix_status="NA"
  if $FIX_MODE; then
    _auto_fix_pypi_hit "$action_hint" "$pkg" "$ver"
    fix_status="$_PYPI_FIX_STATUS"
  fi

  PYPI_HITS+=("${pkg}|${ver}|${location}|${note}|${risk_level}|${action_hint}|${install_date}|${fix_status}")
}

# ---------------------------------------------------------------------------
# PyPI auto-fix: pip uninstall for LOW-risk hits only.
# Sets global _PYPI_FIX_STATUS. Called directly (not in subshell).
# ---------------------------------------------------------------------------
_auto_fix_pypi_hit() {
  local action_hint="$1" pkg="$2" ver="$3"
  _PYPI_FIX_STATUS="NA"

  case "$action_hint" in
    PYPI_LOCKFILE_ONLY|PYPI_BEFORE_ATTACK)
      # Safe to uninstall — package was clean or never ran
      local pip_cmd="pip3"
      command -v pip3 >/dev/null 2>&1 || pip_cmd="pip"
      if ! command -v "$pip_cmd" >/dev/null 2>&1; then
        echo -e "  ${YELLOW}  [PYPI FIX SKIPPED]${NC} pip not found — uninstall ${pkg} manually"
        PYPI_FIX_LOG+=("SKIPPED|${pkg}|pip not on PATH")
        _PYPI_FIX_STATUS="SKIPPED"
        return
      fi
      echo -e "  ${CYAN}  [PYPI FIX]${NC} Uninstalling ${pkg}==${ver} ..."
      local fix_rc=0
      "$pip_cmd" uninstall -y "$pkg" 2>/dev/null || fix_rc=$?
      if [[ "$fix_rc" -eq 0 ]]; then
        echo -e "  ${GREEN}  [PYPI FIX ✓]${NC} Uninstalled ${pkg}==${ver}"
        echo -e "               Reinstall a clean version when needed: ${CYAN}pip install ${pkg}${NC}"
        PYPI_FIX_LOG+=("OK|${pkg}|Uninstalled ${pkg}==${ver} via ${pip_cmd}")
        _PYPI_FIX_STATUS="FIXED"
      else
        echo -e "  ${RED}  [PYPI FIX ✗]${NC} Failed to uninstall ${pkg} — run manually: ${CYAN}pip uninstall ${pkg}${NC}"
        PYPI_FIX_LOG+=("FAILED|${pkg}|pip uninstall failed — run manually")
        _PYPI_FIX_STATUS="FAILED"
      fi
      ;;

    PYPI_DURING_ATTACK|PYPI_AFTER_ATTACK|PYPI_UNKNOWN_DATE)
      echo -e "  ${YELLOW}  [PYPI FIX SKIPPED]${NC} ${pkg} — risk level requires manual action"
      PYPI_FIX_LOG+=("SKIPPED|${pkg}|Risk level ${action_hint} — manual action required")
      _PYPI_FIX_STATUS="SKIPPED"
      ;;

    *)
      _PYPI_FIX_STATUS="NA"
      ;;
  esac
}

scan_python() {
  section "Python / PyPI packages"

  if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
    report_ok "Python not found on PATH — skipping PyPI scan."
    echo
    return
  fi

  local found_any=false

  # ── 1. Check installed packages via pip / pip3 ───────────────────────────
  for pip_cmd in pip3 pip; do
    command -v "$pip_cmd" >/dev/null 2>&1 || continue
    local pip_list
    pip_list=$("$pip_cmd" list --format=freeze 2>/dev/null || true)
    [[ -z "$pip_list" ]] && continue

    for entry in "${PYPI_BAD[@]}"; do
      IFS='|' read -r pkg bad_versions patched note <<< "$entry"
      IFS=',' read -ra vers <<< "$bad_versions"
      for ver in "${vers[@]}"; do
        # pip freeze format: package==version (case-insensitive name matching)
        if echo "$pip_list" | grep -iqE "^${pkg}==${ver}$"; then
          local pkg_location
          pkg_location=$("$pip_cmd" show "$pkg" 2>/dev/null | grep ^Location | cut -d' ' -f2)
          assess_pypi_hit "$pkg_location" "$pkg" "$ver" "$note"
          found_any=true
        fi
      done
    done
  done

  # ── 2. Check common site-packages directories directly ───────────────────
  local py_site_paths=()
  # Standard locations across macOS, Linux, pyenv, homebrew
  for base in \
    "/usr/lib/python3" \
    "/usr/local/lib" \
    "$HOME/.local/lib" \
    "$HOME/Library/Python" \
    "$HOME/.pyenv/versions" \
    "/opt/homebrew/lib" \
    "/usr/local/Cellar"
  do
    while IFS= read -r sp; do
      py_site_paths+=("$sp")
    done < <(find "$base" -maxdepth 5 -type d -name "site-packages" 2>/dev/null)
  done

  for site_dir in "${py_site_paths[@]+"${py_site_paths[@]}"}"; do
    for entry in "${PYPI_BAD[@]}"; do
      IFS='|' read -r pkg bad_versions patched note <<< "$entry"
      IFS=',' read -ra vers <<< "$bad_versions"
      for ver in "${vers[@]}"; do
        # dist-info directory name: Package-Version.dist-info
        local dist_info="${site_dir}/${pkg}-${ver}.dist-info"
        # Also check with underscores/dashes normalised
        local dist_info_alt="${site_dir}/$(echo "$pkg" | tr '-' '_')-${ver}.dist-info"
        if [[ -d "$dist_info" || -d "$dist_info_alt" ]]; then
          assess_pypi_hit "$site_dir" "$pkg" "$ver" "$note" "$site_dir"
          found_any=true
        fi
      done
    done
  done

  # ── 3. Scan project lockfiles for bad versions ───────────────────────────
  local scanned_py=0
  for scan_dir in "${SCAN_DIRS[@]}"; do
    while IFS= read -r -d '' pyfile; do
      scanned_py=$((scanned_py + 1))
      SCANNED_PYFILES=$((SCANNED_PYFILES + 1))
      for entry in "${PYPI_BAD[@]}"; do
        IFS='|' read -r pkg bad_versions patched note <<< "$entry"
        IFS=',' read -ra vers <<< "$bad_versions"
        for ver in "${vers[@]}"; do
          # Match "package==version" in requirements.txt style
          # Also match quoted versions in pyproject.toml / poetry.lock
          if grep -iqE "${pkg}[=><! ]*==${ver}|\"${pkg}\".*\"${ver}\"|'${pkg}'.*'${ver}'" "$pyfile" 2>/dev/null; then
            assess_pypi_hit "$pyfile" "$pkg" "$ver" "$note"
            found_any=true
          fi
        done
      done
    done < <(find "$scan_dir" \
      -type d \( -name .git -o -name __pycache__ -o -name .venv -o -name venv -o -name env \) -prune -o \
      -type f \( \
        -name "requirements*.txt" \
        -o -name "Pipfile.lock" \
        -o -name "poetry.lock" \
        -o -name "pyproject.toml" \
        -o -name "setup.cfg" \
      \) -print0 2>/dev/null)
  done

  if ! $found_any; then
    report_ok "PyPI scan complete — no compromised packages found."
    [[ "$scanned_py" -gt 0 ]] && report_ok "Scanned ${scanned_py} Python lockfile(s)."
  fi
  echo
}

# ---------------------------------------------------------------------------
# Summary & per-hit remediation guidance
# ---------------------------------------------------------------------------
print_summary() {
  section "SCAN RESULTS SUMMARY"

  # ── Tally ALL hits upfront so every section can reference them ────────────
  local n_critical=0 n_medium=0 n_low=0 n_ioc=0 n_fixed=0 n_skipped=0
  local t_lockfile_only=0 t_before=0 t_critical=0 t_medium=0 t_unknown=0
  local t_pypi_low=0 t_pypi_medium=0 t_pypi_critical=0 t_pypi_fixed=0
  local t_action_needed=0 t_no_action=0 t_auto_fixed=0

  for h in "${HITS[@]+"${HITS[@]}"}"; do
    IFS='|' read -r _ _ _ risk _ action_hint _ fix_status <<< "$h"
    case "$risk" in
      CRITICAL) n_critical=$((n_critical + 1)) ;;
      MEDIUM)   n_medium=$((n_medium + 1)) ;;
      LOW)      n_low=$((n_low + 1)) ;;
    esac
    [[ "$fix_status" == "FIXED"   ]] && n_fixed=$((n_fixed + 1))
    [[ "$fix_status" == "SKIPPED" ]] && n_skipped=$((n_skipped + 1))
    case "$action_hint" in
      LOCKFILE_ONLY)           t_lockfile_only=$((t_lockfile_only + 1)) ;;
      INSTALLED_BEFORE_ATTACK) t_before=$((t_before + 1)) ;;
      INSTALLED_DURING_ATTACK) t_critical=$((t_critical + 1)) ;;
      INSTALLED_AFTER_ATTACK)  t_medium=$((t_medium + 1)) ;;
      INSTALLED_UNKNOWN_DATE)  t_unknown=$((t_unknown + 1)) ;;
    esac
    case "$action_hint" in
      LOCKFILE_ONLY|INSTALLED_BEFORE_ATTACK)
        if [[ "$fix_status" == "FIXED" ]]; then
          t_auto_fixed=$((t_auto_fixed + 1))
        else
          t_no_action=$((t_no_action + 1))
        fi
        ;;
      *) t_action_needed=$((t_action_needed + 1)) ;;
    esac
  done

  for h in "${PYPI_HITS[@]+"${PYPI_HITS[@]}"}"; do
    IFS='|' read -r _ _ _ _ _ action_hint _ fix_status <<< "$h"
    case "$action_hint" in
      PYPI_LOCKFILE_ONLY|PYPI_BEFORE_ATTACK) t_pypi_low=$((t_pypi_low + 1)) ;;
      PYPI_DURING_ATTACK)                    t_pypi_critical=$((t_pypi_critical + 1)) ;;
      PYPI_AFTER_ATTACK|PYPI_UNKNOWN_DATE)   t_pypi_medium=$((t_pypi_medium + 1)) ;;
    esac
    [[ "$fix_status" == "FIXED" ]] && t_pypi_fixed=$((t_pypi_fixed + 1))
    case "$action_hint" in
      PYPI_LOCKFILE_ONLY|PYPI_BEFORE_ATTACK)
        [[ "$fix_status" != "FIXED" ]] && t_no_action=$((t_no_action + 1)) ;;
      *) t_action_needed=$((t_action_needed + 1)) ;;
    esac
  done

  n_ioc=${#IOC_HITS[@]}
  local t_ioc_count=${#IOC_HITS[@]}
  [[ "$t_ioc_count" -gt 0 ]] && t_action_needed=$((t_action_needed + t_ioc_count)) || true
  local t_pypi=$(( t_pypi_low + t_pypi_medium + t_pypi_critical ))
  local n_npm_hits=${#HITS[@]}
  local total=$(( n_npm_hits + t_ioc_count + t_pypi ))

  if [[ "$FOUND_BAD" -eq 0 && "$FOUND_WARN" -eq 0 ]]; then
    echo -e "  ${GREEN}${BOLD}✓  No compromise indicators found${NC}"
    echo
    echo -e "  This script checks exact package+version matches from GHSA-g7cv-rxg3-hmpx"
    echo -e "  and known IoC artefacts. A clean result does not guarantee a clean machine;"
    echo -e "  if you ran npm install on 2026-05-11, treat that host as suspect regardless."
    echo
    echo -e "  Advisory : ${CYAN}GHSA-g7cv-rxg3-hmpx${NC}  |  CVE-2026-45321  |  CVSS 9.6"
    echo -e "  Scope    : 42 @tanstack/* + 65 @uipath/* + opensearch + squawk + mistralai"
    echo -e "           : intercom-client + mbt + @cap-js/* + axios + propagated packages"
    echo -e "  PyPI     : mistralai 2.4.6 + guardrails-ai 0.10.1 + pytorch-lightning 2.6.2/2.6.3"
    echo
    return 0
  fi

  # ── Hit count banner ──────────────────────────────────────────────────────
  echo -e "  Hits found:  ${RED}${n_critical} CRITICAL${NC}  |  ${YELLOW}${n_medium} MEDIUM${NC}  |  ${GREEN}${n_low} LOW${NC}  |  ${RED}${n_ioc} IOC${NC}"
  if $FIX_MODE; then
    local total_fixed=$(( t_auto_fixed + t_pypi_fixed ))
    echo -e "  Auto-fixed:  ${GREEN}${total_fixed} fixed automatically${NC}  |  ${YELLOW}${n_skipped} skipped (manual action required)${NC}"
    $CACHE_CLEANED && echo -e "               ${GREEN}npm cache cleared${NC}"
  fi
  echo

  # ── Per-hit remediation steps ─────────────────────────────────────────────
  if [[ "${#HITS[@]}" -gt 0 ]]; then
    section "Per-hit Remediation Steps"

    local idx=0
    for h in "${HITS[@]}"; do
      idx=$((idx + 1))
      IFS='|' read -r pkg ver location risk proj_dir action_hint install_date fix_status <<< "$h"
      local risk_color="$GREEN"
      [[ "$risk" == "CRITICAL" ]] && risk_color="$RED"
      [[ "$risk" == "MEDIUM"   ]] && risk_color="$YELLOW"

      # Fix status badge
      local fix_badge=""
      if $FIX_MODE; then
        case "$fix_status" in
          FIXED)   fix_badge="  ${GREEN}${BOLD}[✓ AUTO-FIXED]${NC}" ;;
          SKIPPED) fix_badge="  ${YELLOW}${BOLD}[⚠ MANUAL ACTION REQUIRED]${NC}" ;;
          FAILED)  fix_badge="  ${RED}${BOLD}[✗ FIX FAILED — MANUAL ACTION REQUIRED]${NC}" ;;
        esac
      fi

      echo -e "  ${BOLD}Hit #${idx}${NC}  ${pkg}@${ver}  ${risk_color}[${risk}]${NC}${fix_badge}"
      echo -e "  Location : ${location}"
      echo -e "  Installed: ${install_date}"
      echo

      case "$action_hint" in

        LOCKFILE_ONLY)
          echo -e "  ${GREEN}${BOLD}Scenario: Package is in lockfile but was never installed.${NC}"
          echo -e "  Risk: Low. The malicious code was never executed on this machine."
          echo
          echo -e "  Steps:"
          echo -e "  1. Remove node_modules and lockfile (if present):"
          echo -e "     ${CYAN}cd ${proj_dir}${NC}"
          echo -e "     ${CYAN}rm -rf node_modules package-lock.json${NC}"
          echo -e "  2. Run ${CYAN}npm install${NC} when you next actively work on this project."
          echo -e "     It will pull the latest clean versions at that point."
          echo -e "  3. No credential rotation needed."
          ;;

        INSTALLED_BEFORE_ATTACK)
          echo -e "  ${GREEN}${BOLD}Scenario: Installed before the attack window (before May 11 2026).${NC}"
          echo -e "  Risk: Low. You had a clean version installed before the attack occurred."
          echo
          echo -e "  Steps:"
          echo -e "  1. Remove node_modules and lockfile:"
          echo -e "     ${CYAN}cd ${proj_dir}${NC}"
          echo -e "     ${CYAN}rm -rf node_modules package-lock.json${NC}"
          echo -e "  2. Run ${CYAN}npm install${NC} when you next actively work on this project."
          echo -e "     It will pull the latest clean versions at that point."
          echo -e "  3. No credential rotation needed."
          ;;

        INSTALLED_DURING_ATTACK)
          echo -e "  ${RED}${BOLD}Scenario: Installed DURING the attack window (May 11–12 2026).${NC}"
          echo -e "  Risk: CRITICAL. The malicious payload almost certainly executed on this machine."
          echo
          echo -e "  ${RED}${BOLD}⚠  DO NOT REVOKE TOKENS FIRST — the worm installs a dead-man daemon${NC}"
          echo -e "  ${RED}${BOLD}   that wipes your disk if it detects token revocation.${NC}"
          echo -e "  ${RED}${BOLD}   Rotate first, then revoke.${NC}"
          echo
          echo -e "  Steps (in this exact order):"
          echo -e "  1. ${BOLD}Isolate this machine${NC} from the network if possible."
          echo -e "  2. ${BOLD}Image the disk${NC} for forensics before any cleanup."
          echo -e "  3. ${BOLD}Rotate${NC} all credentials accessible from this machine:"
          echo -e "       • npm token:   ${CYAN}npm token create${NC}  (create new first)"
          echo -e "       • GitHub PATs: create new tokens at github.com/settings/tokens"
          echo -e "       • AWS keys:    create new IAM key in AWS console"
          echo -e "       • GCP/Azure:   rotate service account keys"
          echo -e "       • SSH keys:    generate new keypair, deploy new public key"
          echo -e "       • Vault tokens, K8s service accounts, .env secrets, crypto wallets"
          echo -e "  4. ${BOLD}After${NC} new credentials are deployed and working, revoke the old ones."
          echo -e "  5. Check for the dead-man daemon and remove it BEFORE revoking:"
          echo -e "     ${CYAN}ls ~/Library/LaunchAgents/com.user.gh-token-monitor.plist${NC}  (macOS)"
          echo -e "     ${CYAN}ls ~/.config/systemd/user/gh-token-monitor.service${NC}         (Linux)"
          echo -e "     If found: ${CYAN}launchctl unload ~/Library/LaunchAgents/com.user.gh-token-monitor.plist${NC}"
          echo -e "               ${CYAN}rm ~/Library/LaunchAgents/com.user.gh-token-monitor.plist${NC}"
          echo -e "  6. Remove persistence artefacts:"
          echo -e "     ${CYAN}rm -f ~/.claude/router_runtime.js ~/.claude/setup.mjs${NC}"
          echo -e "     ${CYAN}rm -f ~/.vscode/setup.mjs${NC}"
          echo -e "     Review and restore ${CYAN}~/.claude/settings.json${NC} and ${CYAN}~/.vscode/tasks.json${NC}"
          echo -e "  7. Remove the compromised project files:"
          echo -e "     ${CYAN}cd ${proj_dir}${NC}"
          echo -e "     ${CYAN}rm -rf node_modules package-lock.json${NC}"
          echo -e "     Run ${CYAN}npm install${NC} when you are ready to resume work on this project."
          echo -e "  8. Clear the npm cache:"
          echo -e "     ${CYAN}npm cache clean --force${NC}"
          echo -e "  9. Review CI runs after 2026-05-11 19:20 UTC for unexpected publishes."
          echo -e "  10. Check cloud audit logs for unexpected API calls from this host."
          ;;

        INSTALLED_AFTER_ATTACK)
          echo -e "  ${YELLOW}${BOLD}Scenario: Installed after the attack window (after May 12 2026).${NC}"
          echo -e "  Risk: Medium. The lockfile may reference a bad version that was re-installed"
          echo -e "  from a stale lockfile after the attack. Verify the installed version is clean."
          echo
          echo -e "  Steps:"
          echo -e "  1. Verify the installed package is not malicious:"
          echo -e "     ${CYAN}ls ${proj_dir}/node_modules/${pkg##*/}/router_init.js${NC}  (should NOT exist)"
          echo -e "     ${CYAN}grep optionalDependencies ${proj_dir}/node_modules/${pkg##*/}/package.json${NC}"
          echo -e "     (should NOT contain @tanstack/setup)"
          echo -e "  2. If clean, update lockfile to patched version and reinstall:"
          echo -e "     ${CYAN}cd ${proj_dir}${NC}"
          echo -e "     ${CYAN}rm -rf node_modules package-lock.json${NC}"
          echo -e "     ${CYAN}npm install ${pkg}@latest${NC}"
          echo -e "  3. If malicious payload found: follow CRITICAL steps above."
          echo -e "  4. Clear the npm cache: ${CYAN}npm cache clean --force${NC}"
          ;;

        INSTALLED_UNKNOWN_DATE)
          echo -e "  ${YELLOW}${BOLD}Scenario: Package installed but install date could not be determined.${NC}"
          echo -e "  Risk: Medium. Treat conservatively."
          echo
          echo -e "  Steps:"
          echo -e "  1. Check manually when this was last installed:"
          echo -e "     ${CYAN}ls -la ${proj_dir}/node_modules/${pkg##*/}${NC}"
          echo -e "  2. If installed May 11–12 2026: follow CRITICAL steps above."
          echo -e "  3. Otherwise: reinstall clean version:"
          echo -e "     ${CYAN}cd ${proj_dir} && rm -rf node_modules package-lock.json && npm install${NC}"
          ;;
      esac
      echo
      echo -e "  ─────────────────────────────────────────────────────────────"
      echo
    done
  fi

  # ── Auto-fix log ──────────────────────────────────────────────────────────
  if $FIX_MODE && [[ "${#FIX_LOG[@]}" -gt 0 ]]; then
    section "Auto-fix Log (--fix mode)"
    for entry in "${FIX_LOG[@]}"; do
      IFS='|' read -r status pkg proj_dir detail <<< "$entry"
      case "$status" in
        OK)      echo -e "  ${GREEN}${BOLD}[✓ FIXED  ]${NC}  ${pkg}"
                 echo -e "             Project : ${proj_dir}"
                 echo -e "             Action  : ${detail}" ;;
        FAILED)  echo -e "  ${RED}${BOLD}[✗ FAILED ]${NC}  ${pkg}"
                 echo -e "             Project : ${proj_dir}"
                 echo -e "             Error   : ${detail}" ;;
        SKIPPED) echo -e "  ${YELLOW}${BOLD}[⚠ SKIPPED]${NC}  ${pkg}"
                 echo -e "             Project : ${proj_dir}"
                 echo -e "             Reason  : ${detail}" ;;
      esac
      echo
    done
    if $CACHE_CLEANED; then
      echo -e "  ${GREEN}[✓ FIXED  ]${NC}  npm cache cleared (npm cache clean --force)"
      echo
    fi
  fi

  # ── IoC hits ──────────────────────────────────────────────────────────────
  if [[ "${#IOC_HITS[@]}" -gt 0 ]]; then
    section "IoC Remediation Steps"
    echo -e "  ${RED}${BOLD}Payload artefacts or C2 indicators were found on disk.${NC}"
    echo -e "  This means the worm may have executed regardless of package versions."
    echo
    echo -e "  Steps:"
    echo -e "  1. ${RED}${BOLD}DO NOT revoke tokens yet.${NC} Rotate them first (see below)."
    echo -e "  2. Check for and remove the dead-man daemon:"
    echo -e "     ${CYAN}ls ~/Library/LaunchAgents/com.user.gh-token-monitor.plist${NC}  (macOS)"
    echo -e "     If found: ${CYAN}launchctl unload ~/Library/LaunchAgents/com.user.gh-token-monitor.plist${NC}"
    echo -e "               ${CYAN}rm ~/Library/LaunchAgents/com.user.gh-token-monitor.plist${NC}"
    echo -e "  3. Remove all known payload files:"
    echo -e "     ${CYAN}find ~ -name 'router_init.js' -o -name 'router_runtime.js' -o -name 'tanstack_runner.js'${NC}"
    echo -e "     Delete every result."
    echo -e "  4. Review and restore persistence hooks:"
    echo -e "     ${CYAN}cat ~/.claude/settings.json${NC}  — remove any hooks referencing the above files"
    echo -e "     ${CYAN}cat ~/.vscode/tasks.json${NC}     — remove any tasks referencing the above files"
    echo -e "  5. Rotate ALL credentials (npm, GitHub, AWS, GCP, SSH, Vault, .env, crypto wallets)."
    echo -e "  6. Only THEN revoke the old credentials."
    echo -e "  7. Audit recent npm publish activity and GitHub commits authored by"
    echo -e "     ${CYAN}claude@users.noreply.github.com${NC} that you did not initiate:"
    echo -e "     ${CYAN}git log --all --author=claude@users.noreply.github.com${NC}"
    echo
  fi

  # ── PyPI per-hit remediation steps ───────────────────────────────────────
  if [[ "${#PYPI_HITS[@]}" -gt 0 ]]; then
    section "PyPI Per-hit Remediation Steps"

    local pidx=0
    for h in "${PYPI_HITS[@]}"; do
      pidx=$((pidx + 1))
      IFS='|' read -r pkg ver location note risk_level action_hint install_date fix_status <<< "$h"

      local risk_color="$GREEN"
      [[ "$risk_level" == "CRITICAL" ]] && risk_color="$RED"
      [[ "$risk_level" == "MEDIUM"   ]] && risk_color="$YELLOW"

      local fix_badge=""
      if $FIX_MODE; then
        case "$fix_status" in
          FIXED)   fix_badge="  ${GREEN}${BOLD}[✓ AUTO-UNINSTALLED]${NC}" ;;
          SKIPPED) fix_badge="  ${YELLOW}${BOLD}[⚠ MANUAL ACTION REQUIRED]${NC}" ;;
          FAILED)  fix_badge="  ${RED}${BOLD}[✗ UNINSTALL FAILED — MANUAL ACTION REQUIRED]${NC}" ;;
        esac
      fi

      echo -e "  ${BOLD}PyPI Hit #${pidx}${NC}  ${pkg}==${ver}  ${risk_color}[${risk_level}]${NC}${fix_badge}"
      echo -e "  Location  : ${location}"
      echo -e "  Installed : ${install_date}"
      echo

      case "$action_hint" in

        PYPI_LOCKFILE_ONLY)
          echo -e "  ${GREEN}${BOLD}Scenario: Version in lockfile but package not installed.${NC}"
          echo -e "  Risk: Low. The malicious code was never executed."
          echo
          echo -e "  Steps:"
          echo -e "  1. No uninstall needed — package is not installed."
          echo -e "  2. Update your lockfile to a safe version when you next work on this project:"
          echo -e "     ${CYAN}pip install ${pkg}  # pulls latest clean version${NC}"
          echo -e "     ${CYAN}pip freeze > requirements.txt  # update lockfile${NC}"
          echo -e "  3. No credential rotation needed."
          ;;

        PYPI_BEFORE_ATTACK)
          echo -e "  ${GREEN}${BOLD}Scenario: Installed before the attack window (before May 11 2026).${NC}"
          echo -e "  Risk: Low. You had a clean version installed before the attack occurred."
          echo
          echo -e "  Steps:"
          echo -e "  1. Uninstall the package:"
          echo -e "     ${CYAN}pip uninstall ${pkg}${NC}"
          echo -e "  2. Reinstall a clean version when you next need it:"
          echo -e "     ${CYAN}pip install ${pkg}${NC}"
          echo -e "  3. No credential rotation needed."
          ;;

        PYPI_DURING_ATTACK)
          echo -e "  ${RED}${BOLD}Scenario: Installed DURING the attack window (May 11–12 2026).${NC}"
          echo -e "  Risk: CRITICAL. If you imported this package on those dates, the payload may have run."
          echo
          echo -e "  ${RED}${BOLD}⚠  Check your code and shell history for any import of this package on May 11–12.${NC}"
          echo
          echo -e "  Steps (in this exact order):"
          echo -e "  1. Check if the package was imported during the attack window:"
          echo -e "     ${CYAN}grep -r 'import ${pkg}' .${NC}  — look for usage in code that ran on May 11–12"
          echo -e "     ${CYAN}grep '${pkg}' ~/.zsh_history ~/.bash_history${NC}  — check shell history"
          echo -e "  2. If imported: treat this machine as compromised."
          echo -e "     ${RED}DO NOT revoke tokens yet${NC} — rotate first, then revoke."
          echo -e "     Rotate: npm tokens, GitHub PATs, AWS/GCP/Azure keys, SSH keys, .env secrets"
          echo -e "  3. Uninstall the package:"
          echo -e "     ${CYAN}pip uninstall ${pkg}${NC}"
          echo -e "  4. Check for PyPI-specific payload files:"
          echo -e "     ${CYAN}find ~ -name 'transformers.pyz' -o -name '__init__.py' -newer /tmp${NC}"
          echo -e "  5. After credentials are rotated, revoke the old ones."
          echo -e "  6. Reinstall a clean version when ready:"
          echo -e "     ${CYAN}pip install ${pkg}${NC}"
          ;;

        PYPI_AFTER_ATTACK)
          echo -e "  ${YELLOW}${BOLD}Scenario: Installed after the attack window (after May 12 2026).${NC}"
          echo -e "  Risk: Medium. Likely a clean version but verify before trusting it."
          echo
          echo -e "  Steps:"
          echo -e "  1. Verify the installed package is not malicious:"
          echo -e "     ${CYAN}pip show ${pkg}${NC}  — check the version and location"
          echo -e "     ${CYAN}python3 -c \"import ${pkg}; print(${pkg}.__file__)\"${NC}  — find the source"
          echo -e "     Check the source file for suspicious imports or network calls."
          echo -e "  2. If clean, no action needed beyond keeping it updated."
          echo -e "  3. If suspicious: uninstall and reinstall:"
          echo -e "     ${CYAN}pip uninstall ${pkg} && pip install ${pkg}${NC}"
          ;;

        PYPI_UNKNOWN_DATE)
          echo -e "  ${YELLOW}${BOLD}Scenario: Package installed but install date could not be determined.${NC}"
          echo -e "  Risk: Medium. Treat conservatively."
          echo
          echo -e "  Steps:"
          echo -e "  1. Check when this was installed:"
          echo -e "     ${CYAN}pip show ${pkg}${NC}"
          echo -e "     ${CYAN}ls -la \$(pip show ${pkg} | grep Location | cut -d' ' -f2)/${pkg}-*.dist-info${NC}"
          echo -e "  2. If installed May 11–12 2026: follow CRITICAL steps above."
          echo -e "  3. Otherwise: uninstall and reinstall clean:"
          echo -e "     ${CYAN}pip uninstall ${pkg} && pip install ${pkg}${NC}"
          ;;
      esac
      echo
      echo -e "  ─────────────────────────────────────────────────────────────"
      echo
    done
  fi

  # ── PyPI auto-fix log ─────────────────────────────────────────────────────
  if $FIX_MODE && [[ "${#PYPI_FIX_LOG[@]}" -gt 0 ]]; then
    section "PyPI Auto-fix Log (--fix mode)"
    for entry in "${PYPI_FIX_LOG[@]}"; do
      IFS='|' read -r status pkg detail <<< "$entry"
      case "$status" in
        OK)      echo -e "  ${GREEN}${BOLD}[✓ UNINSTALLED]${NC}  ${pkg}"
                 echo -e "                  ${detail}" ;;
        FAILED)  echo -e "  ${RED}${BOLD}[✗ FAILED     ]${NC}  ${pkg}"
                 echo -e "                  ${detail}" ;;
        SKIPPED) echo -e "  ${YELLOW}${BOLD}[⚠ SKIPPED    ]${NC}  ${pkg}"
                 echo -e "                  ${detail}" ;;
      esac
      echo
    done
  fi

  # ── Warnings ─────────────────────────────────────────────────────────────
  if [[ "$FOUND_WARN" -eq 1 && "$FOUND_BAD" -eq 0 ]]; then
    echo -e "  ${YELLOW}${BOLD}⚡  Warnings only — no exact bad-version matches found${NC}"
    echo
    echo -e "  Some packages need manual verification. To inspect a package safely:"
    echo -e "  ${CYAN}npm pack <package>@<version> --dry-run${NC}"
    echo -e "  ${CYAN}npm pack <package>@<version> && tar -xzf *.tgz${NC}"
    echo -e "  ${CYAN}grep optionalDependencies package/package.json${NC}  (should not contain @tanstack/setup)"
    echo -e "  ${CYAN}ls -lh package/router_init.js${NC}                   (should NOT exist)"
    echo
  fi

  # ── Final summary table ───────────────────────────────────────────────────
  section "Final Summary"

  # All tallies already computed at top of print_summary — use them directly
  if [[ "$total" -eq 0 && "$FOUND_WARN" -eq 0 ]]; then
    echo -e "  ${GREEN}${BOLD}Your machine is clean. No action required.${NC}"
    echo
  else
    local fix_col_header="Auto-fixed"
    local div="------------------------------------------"

    # Table header
    printf "  %-42s %6s %14s %12s\n" "Finding Type" "Count" "Action Needed" "$fix_col_header"
    printf "  %-42s %6s %14s %12s\n" "$div" "-----" "--------------" "----------"

    local fix_label="—"

    if [[ "$t_lockfile_only" -gt 0 ]]; then
      $FIX_MODE && fix_label="${t_auto_fixed} fixed" || fix_label="—"
      echo -e "  ${GREEN}$(printf '%-42s' 'Lockfile only (never installed)')${NC} $(printf '%6d %14s %12s' "$t_lockfile_only" 'No' "$fix_label")"
    fi

    if [[ "$t_before" -gt 0 ]]; then
      $FIX_MODE && fix_label="fixed" || fix_label="—"
      echo -e "  ${GREEN}$(printf '%-42s' 'Installed before attack window')${NC} $(printf '%6d %14s %12s' "$t_before" 'No' "$fix_label")"
    fi

    if [[ "$t_medium" -gt 0 ]]; then
      echo -e "  ${YELLOW}$(printf '%-42s' 'Installed after attack window')${NC} $(printf '%6d %14s %12s' "$t_medium" 'Yes — verify' '—')"
    fi

    if [[ "$t_unknown" -gt 0 ]]; then
      echo -e "  ${YELLOW}$(printf '%-42s' 'Installed — date unknown')${NC} $(printf '%6d %14s %12s' "$t_unknown" 'Yes — verify' '—')"
    fi

    if [[ "$t_critical" -gt 0 ]]; then
      echo -e "  ${RED}$(printf '%-42s' 'Installed DURING attack window')${NC} $(printf '%6d %14s %12s' "$t_critical" 'YES — CRITICAL' '—')"
    fi

    if [[ "$t_ioc_count" -gt 0 ]]; then
      echo -e "  ${RED}$(printf '%-42s' 'IoC artefacts on disk')${NC} $(printf '%6d %14s %12s' "$t_ioc_count" 'YES — CRITICAL' '—')"
    fi

    if [[ "$t_pypi_low" -gt 0 ]]; then
      $FIX_MODE && fix_label="${t_pypi_fixed} uninstalled" || fix_label="—"
      echo -e "  ${GREEN}$(printf '%-42s' 'PyPI — lockfile/pre-attack (LOW)')${NC} $(printf '%6d %14s %12s' "$t_pypi_low" 'No' "$fix_label")"
    fi

    if [[ "$t_pypi_medium" -gt 0 ]]; then
      echo -e "  ${YELLOW}$(printf '%-42s' 'PyPI — post-attack/unknown (MEDIUM)')${NC} $(printf '%6d %14s %12s' "$t_pypi_medium" 'Yes — verify' '—')"
    fi

    if [[ "$t_pypi_critical" -gt 0 ]]; then
      echo -e "  ${RED}$(printf '%-42s' 'PyPI — installed during attack (CRITICAL)')${NC} $(printf '%6d %14s %12s' "$t_pypi_critical" 'YES — CRITICAL' '—')"
    fi

    local total_action_str="None"
    [[ "$t_action_needed" -gt 0 ]] && total_action_str="${t_action_needed} need action"
    local total_fix_str="—"
    local combined_fixed=$(( t_auto_fixed + t_pypi_fixed ))
    [[ "$combined_fixed" -gt 0 ]] && total_fix_str="${combined_fixed} fixed"

    printf "  %-42s %6s %14s %12s\n" "$div" "-----" "--------------" "----------"
    printf "  %-42s %6d %14s %12s\n" "TOTAL" "$total" "$total_action_str" "$total_fix_str"
    echo

    if [[ "$t_critical" -gt 0 || "$t_ioc_count" -gt 0 || "$t_pypi_critical" -gt 0 ]]; then
      echo -e "  ${RED}${BOLD}Verdict: CRITICAL issues found — follow remediation steps above immediately.${NC}"
    elif [[ "$t_action_needed" -gt 0 ]]; then
      echo -e "  ${YELLOW}${BOLD}Verdict: Issues found that need manual review — see details above.${NC}"
    elif [[ "$combined_fixed" -gt 0 ]]; then
      echo -e "  ${GREEN}${BOLD}Verdict: All findings were LOW risk and have been auto-fixed. Reinstall packages when you next need them.${NC}"
    else
      echo -e "  ${GREEN}${BOLD}Verdict: All findings are LOW risk — no immediate action required. Clean up when you next touch these projects.${NC}"
    fi
    echo
  fi

  # ── Footer ────────────────────────────────────────────────────────────────
  echo -e "  Advisory : ${CYAN}GHSA-g7cv-rxg3-hmpx${NC}  |  CVE-2026-45321  |  CVSS 9.6"
  echo -e "  npm      : 42 @tanstack/* + 65 @uipath/* + opensearch + squawk + mistralai"
  echo -e "           : intercom-client + mbt + @cap-js/* + axios + propagated packages"
  echo -e "  PyPI     : mistralai 2.4.6 + guardrails-ai 0.10.1 + pytorch-lightning 2.6.2/2.6.3"
  echo -e "  Postmortem: ${CYAN}https://tanstack.com/blog/npm-supply-chain-compromise-postmortem${NC}"
  echo
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
for arg in "$@"; do
  case "$arg" in
    --ioc-only) IOC_ONLY=true ;;
    --fix)      FIX_MODE=true ;;
    -*) echo "Unknown flag: $arg" && exit 1 ;;
    *)
      # Manually expand leading ~ so it resolves to the invoking user's home
      # directory even when running under sudo (where ~ expands to /var/root)
      if [[ "$arg" == "~" ]]; then
        SCAN_DIRS+=("$(eval echo ~$SUDO_USER)")
      elif [[ "$arg" == "~/"* ]]; then
        SCAN_DIRS+=("$(eval echo ~$SUDO_USER)/${arg#~/}")
      else
        SCAN_DIRS+=("$arg")
      fi
      ;;
  esac
done

# Default to current directory if no paths given
[[ "${#SCAN_DIRS[@]}" -eq 0 ]] && SCAN_DIRS=(".")

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
init_epochs
print_header

if $FIX_MODE; then
  echo -e "  ${YELLOW}${BOLD}⚙  --fix mode enabled${NC}"
  echo -e "  LOW-risk hits (lockfile-only and pre-attack installs) will be"
  echo -e "  automatically cleaned up. MEDIUM and CRITICAL hits will be flagged"
  echo -e "  for manual action. All results are recorded in the final report."
  echo
fi

if $IOC_ONLY; then
  check_ioc_environment
else
  scan_global_npm
  for dir in "${SCAN_DIRS[@]}"; do
    scan_projects "$dir"
  done
  scan_npm_cache
  scan_python
  check_ioc_environment
fi

# Run npm cache clean once after all fixes, if --fix mode cleaned anything
if $FIX_MODE; then
  local_fixed=0
  for entry in "${FIX_LOG[@]+"${FIX_LOG[@]}"}"; do
    [[ "$entry" == OK* ]] && local_fixed=$((local_fixed + 1))
  done
  if [[ "$local_fixed" -gt 0 ]]; then
    echo -e "  ${CYAN}[FIX]${NC} Clearing npm cache..."
    if npm cache clean --force 2>/dev/null; then
      echo -e "  ${GREEN}[FIX ✓]${NC} npm cache cleared."
      CACHE_CLEANED=true
    else
      echo -e "  ${YELLOW}[FIX !]${NC} npm cache clean failed — run manually: ${CYAN}npm cache clean --force${NC}"
    fi
    echo
  fi
fi

print_summary
