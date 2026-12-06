#!/usr/bin/env bash
# Publish the working tree to a LAN Gitea snapshot branch and wait for Linux CI.
#
# ubuntu-latest compiles this snapshot. This script copies the project
# (honoring .gitignore), force-pushes ci/snapshot-linux, waits for that commit's
# workflow run, and saves job logs. Success means the Linux build compiled.
#
# Required environment: GITEA_URL, GITEA_USER, GITEA_TOKEN
# Example: scripts/linux_ci_loop.sh
set -Eeuo pipefail

readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"

TMP_FILES=()
CREDENTIAL_HELPER=""
API_HTTP_CODE=""
CANCELLED_IDS=""
TARGET_ID=""
TARGET_STATUS=""
TARGET_CONCLUSION=""
TARGET_PHASE=""
TARGET_URL=""
HEAD_SHA=""
REPO_API=""
BRANCH_NAME=""
LOG_FILE=""

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME}

Push the current project tree to a LAN Gitea repository and wait for the
Linux workflow run of that exact commit. Exits 0 when that run's build
succeeds. Job logs are always saved.

Options:
  -h, --help    Print this help message.

Required environment:
  GITEA_URL     Absolute http(s) URL of the Gitea instance, no credentials.
  GITEA_USER    Repository owner.
  GITEA_TOKEN   Personal access token with push and Actions read access.
  GITEA_REPO    Repository name (may be set in CI_ENV_FILE).

Optional environment:
  CI_ENV_FILE            Env file to load before reading variables
                         (default: scripts/ci.env if present).
  LINUX_CI_BRANCH        Snapshot branch (default: ci/snapshot-linux).
  LINUX_CI_WORKFLOW_NAME Run name to wait for (default: Linux Build).
  LINUX_CI_WORKFLOW_FILE Workflow file to wait for (default: linux-build.yml).
  LINUX_CI_CACHE_DIR     Throwaway git cache outside the project tree
                         (default: ~/.cache/<GITEA_REPO>-linux-ci).
  LINUX_CI_LOG_FILE      Job log path (default: /tmp/linux-ci.log).
  POLL_INTERVAL          Seconds between polls (default: 5).
  MAX_WAIT_SECONDS       Give up after this many seconds (default: 1800).

Exit codes:
  0  The run's Linux build succeeded.
  1  The run failed.
  2  Timed out, or no run matched this push.

Example:
  export GITEA_URL="http://127.0.0.1:3000"
  export GITEA_USER="alice"
  export GITEA_TOKEN="\${GITEA_TOKEN}"
  scripts/linux_ci_loop.sh
EOF
}

log() {
    printf '[linux_ci] %s\n' "$*"
}

fail() {
    local exit_code="$1"
    shift
    printf '[linux_ci] error: %s\n' "$*" >&2
    exit "${exit_code}"
}

die() {
    fail 1 "$@"
}

on_error() {
    local exit_code="$?"
    local line_number="$1"
    trap - ERR
    printf '[linux_ci] error: command failed near line %s (exit %s)\n' \
        "${line_number}" "${exit_code}" >&2
    exit "${exit_code}"
}

cleanup() {
    local path
    if [[ -n "${CREDENTIAL_HELPER}" ]]; then
        rm -rf "${CREDENTIAL_HELPER}"
    fi
    # ${TMP_FILES[@]+...}: empty-array expansion under set -u is an
    # unbound-variable error on bash 3.2 (stock macOS); guard it.
    for path in ${TMP_FILES[@]+"${TMP_FILES[@]}"}; do
        if [[ -n "${path}" ]]; then
            rm -rf "${path}"
        fi
    done
}

make_temp() {
    local path
    path="$(mktemp)"
    TMP_FILES+=("${path}")
    printf '%s\n' "${path}"
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

require_uint() {
    local name="$1"
    local value="$2"
    case "${value}" in
        ""|*[!0-9]*)
            die "${name} must be a positive integer"
            ;;
    esac
    if (( value < 1 )); then
        die "${name} must be a positive integer"
    fi
}

# Purpose: build an https remote that carries the username but never the token.
# Args: $1 base URL, $2 user, $3 repo.
# Stdout: git remote URL.
# Exits 2 when the base URL is not absolute http(s).
build_git_remote() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
import urllib.parse

base, user, repo = sys.argv[1:]
parsed = urllib.parse.urlparse(base.strip().rstrip("/"))
if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
    sys.stderr.write("GITEA_URL must be an absolute http(s) URL without userinfo\n")
    sys.exit(2)
host = parsed.netloc.split("@")[-1]
quoted_user = urllib.parse.quote(user, safe="")
quoted_repo = urllib.parse.quote(repo, safe="")
path = parsed.path.rstrip("/")
remote_path = "{0}/{1}/{2}.git".format(path, quoted_user, quoted_repo)
sys.stdout.write(urllib.parse.urlunparse((parsed.scheme, "{0}@{1}".format(quoted_user, host), remote_path, "", "", "")))
sys.stdout.write("\n")
PY
}

# Purpose: build the Gitea repository API prefix.
# Args: $1 base URL, $2 user, $3 repo.
# Stdout: API URL with no trailing slash.
build_repo_api() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
import urllib.parse

base, user, repo = sys.argv[1:]
parsed = urllib.parse.urlparse(base.strip().rstrip("/"))
if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
    sys.stderr.write("GITEA_URL must be an absolute http(s) URL without userinfo\n")
    sys.exit(2)
host = parsed.netloc.split("@")[-1]
path = parsed.path.rstrip("/")
api_path = "{0}/api/v1/repos/{1}/{2}".format(
    path,
    urllib.parse.quote(user, safe=""),
    urllib.parse.quote(repo, safe=""),
)
sys.stdout.write(urllib.parse.urlunparse((parsed.scheme, host, api_path, "", "", "")))
sys.stdout.write("\n")
PY
}

# Purpose: HTTP request that stores the status in API_HTTP_CODE.
# Args: $1 method, $2 URL, $3 output file, $4 max seconds (optional).
api_request() {
    local method="$1"
    local url="$2"
    local body_file="$3"
    local max_time="${4:-60}"
    local attempt
    API_HTTP_CODE="000"
    for attempt in 1 2 3; do
        API_HTTP_CODE="$(
            curl -sS --connect-timeout 10 --max-time "${max_time}" \
                -o "${body_file}" -w '%{http_code}' \
                -X "${method}" \
                -H "Authorization: token ${GITEA_TOKEN}" \
                "${url}"
        )" || API_HTTP_CODE="000"
        case "${API_HTTP_CODE}" in
            000|408|429|500|502|503|504)
                if (( attempt < 3 )); then
                    sleep "${attempt}"
                    continue
                fi
                ;;
        esac
        return 0
    done
}

http_excerpt() {
    python3 -c 'import pathlib, sys; data = pathlib.Path(sys.argv[1]).read_bytes()[:400]; sys.stdout.write(data.decode("utf-8", "replace").replace("\n", " ").replace("\r", " "))' "$1" 2>/dev/null || true
}

# Purpose: list snapshot paths, NUL-separated, excluding build output and secrets.
# Args: $1 source work tree, $2 manifest path.
write_manifest() {
    local src="$1"
    local out="$2"
    git -C "${src}" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
        || die "source is not a git work tree: ${src}"
    : > "${out}"
    git -C "${src}" ls-files -co --exclude-standard -z \
        | while IFS= read -r -d '' rel || [[ -n "${rel}" ]]; do
            [[ -n "${rel}" ]] || continue
            [[ -e "${src}/${rel}" || -L "${src}/${rel}" ]] || continue
            case "${rel}" in
                target|target/*|dist|dist/*|dist-win|dist-win/*|.git|.git/*|.DS_Store|*/.DS_Store|.env|.env.*|*/.env|*/.env.*|.envrc|*/.envrc|*.pem|*.p12|*.pfx|.cargo/credentials|*/.cargo/credentials)
                    continue
                    ;;
            esac
            printf '%s\0' "${rel}"
        done > "${out}"
    [[ -s "${out}" ]] || die "snapshot file list is empty"
}

# Purpose: copy the manifest into the cache work tree and delete stale files.
# Args: $1 source, $2 cache, $3 manifest. Does not touch cache/.git.
sync_tree() {
    python3 - "$1" "$2" "$3" <<'PY'
import os
import shutil
import sys

src, dst, manifest = sys.argv[1:]
wanted = set()
with open(manifest, "rb") as handle:
    blob = handle.read()
for raw in blob.split(b"\0"):
    if not raw:
        continue
    rel = raw.decode("utf-8", "surrogateescape")
    source = os.path.join(src, rel)
    if not os.path.lexists(source):
        continue
    target = os.path.join(dst, rel)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.lexists(target):
        if os.path.islink(target) or not os.path.isdir(target):
            os.remove(target)
        else:
            shutil.rmtree(target)
    if os.path.islink(source):
        os.symlink(os.readlink(source), target)
    elif os.path.isdir(source):
        if os.path.lexists(target):
            shutil.rmtree(target)
        shutil.copytree(source, target)
    else:
        shutil.copy2(source, target)
    wanted.add(rel)

if not wanted:
    sys.stderr.write("snapshot copy produced no files\n")
    sys.exit(3)

dst_abs = os.path.abspath(dst)
git_abs = os.path.abspath(os.path.join(dst, ".git"))
for root, dirs, files in os.walk(dst_abs, topdown=True):
    if os.path.abspath(root) == dst_abs:
        dirs[:] = [name for name in dirs if name != ".git"]
    for name in list(dirs):
        path = os.path.join(root, name)
        if not os.path.islink(path):
            continue
        dirs.remove(name)
        rel = os.path.relpath(path, dst_abs)
        if rel not in wanted:
            os.remove(path)
    for name in files:
        path = os.path.join(root, name)
        rel = os.path.relpath(path, dst_abs)
        if rel not in wanted and not os.path.islink(path):
            os.remove(path)
        elif rel not in wanted and os.path.islink(path):
            os.remove(path)

for root, dirs, files in os.walk(dst_abs, topdown=False):
    abs_root = os.path.abspath(root)
    if abs_root == dst_abs or abs_root == git_abs or abs_root.startswith(git_abs + os.sep):
        continue
    if not os.listdir(abs_root):
        os.rmdir(abs_root)
PY
}

# Purpose: classify workflow runs for one pushed SHA and one workflow.
# Args: $1 expected sha, $2 branch, $3 JSON file, $4 workflow name, $5 workflow file.
# Stdout: RUN and CANCEL lines. Exits 1 on unreadable JSON.
parse_runs() {
    python3 - "$1" "$2" "$3" "$4" "$5" <<'PY'
import json
import sys

expected, branch, path, workflow_name, workflow_file = sys.argv[1:]
with open(path, encoding="utf-8") as handle:
    try:
        data = json.load(handle)
    except json.JSONDecodeError:
        sys.exit(1)

def extract_runs(payload):
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    for key in ("workflow_runs", "runs", "data"):
        value = payload.get(key)
        if isinstance(value, list):
            return value
    if "id" in payload and ("head_sha" in payload or "status" in payload or "state" in payload):
        return [payload]
    return []

SUCCESS = {"success", "successful"}
FAILURE = {
    "failure", "failed", "cancelled", "canceled", "skipped",
    "timed_out", "startup_failure", "stale", "action_required", "neutral",
}

def norm(value):
    return str(value or "").strip().lower()

def phase_of(status, conclusion):
    if status == "completed":
        if conclusion in SUCCESS:
            return "success"
        if conclusion == "":
            return "running"
        return "failure"
    if status in SUCCESS or conclusion in SUCCESS:
        return "success"
    if status in FAILURE or conclusion in FAILURE:
        return "failure"
    return "running"

def same_branch(value):
    text = str(value or "")
    return text == branch or text == "refs/heads/" + branch

def workflow_verdict(run):
    name = str(run.get("name") or "")
    workflow = str(run.get("workflow_id") or run.get("path") or "")
    workflow = workflow.split("@", 1)[0]
    if not name and not workflow:
        return None
    if workflow == workflow_file or workflow.endswith("/" + workflow_file):
        return True
    if name == workflow_name:
        return True
    return False

matched = []
for run in extract_runs(data):
    if not isinstance(run, dict) or run.get("id") is None:
        continue
    sha = str(run.get("head_sha") or run.get("headSha") or "")
    status = norm(run.get("status") or run.get("state"))
    conclusion = norm(run.get("conclusion") or run.get("result"))
    phase = phase_of(status, conclusion)
    run_id = int(run.get("id"))
    verdict = workflow_verdict(run)
    if sha == expected and verdict is not False:
        html = str(run.get("html_url") or run.get("url") or "")
        matched.append((run_id, status, conclusion, phase, html))
        continue
    if (
        verdict is True
        and same_branch(run.get("head_branch") or run.get("headBranch"))
        and phase == "running"
    ):
        sys.stdout.write("CANCEL\t{0}\n".format(run_id))

if matched:
    run_id, status, conclusion, phase, html = sorted(matched)[-1]
    sys.stdout.write("RUN\t{0}\t{1}\t{2}\t{3}\t{4}\n".format(run_id, status, conclusion, phase, html))
PY
}

write_credential_helper() {
    CREDENTIAL_HELPER="$(mktemp)"
    cat > "${CREDENTIAL_HELPER}" <<'EOF'
#!/bin/sh
if [ "${1:-}" != "get" ]; then
    cat >/dev/null
    exit 0
fi
cat >/dev/null
printf 'username=%s\n' "${GITEA_USER}"
printf 'password=%s\n' "${GITEA_TOKEN}"
printf '\n'
EOF
    chmod 700 "${CREDENTIAL_HELPER}"
}

commit_and_push() {
    local cache="$1"
    local remote stamp
    remote="$(build_git_remote "${GITEA_URL}" "${GITEA_USER}" "${GITEA_REPO}")" \
        || die "invalid GITEA_URL"
    if [[ ! -d "${cache}/.git" ]]; then
        git init -q -b main "${cache}"
    fi
    if git -C "${cache}" remote get-url origin >/dev/null 2>&1; then
        git -C "${cache}" remote set-url origin "${remote}"
    else
        git -C "${cache}" remote add origin "${remote}"
    fi
    stamp="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    git -C "${cache}" add -A --
    git -C "${cache}" \
        -c user.name="${GITEA_USER}" \
        -c user.email="${GITEA_USER}@local.invalid" \
        commit --allow-empty -q -m "ci: snapshot ${stamp}"
    HEAD_SHA="$(git -C "${cache}" rev-parse HEAD)"
    write_credential_helper
    log "pushing ${GITEA_USER}/${GITEA_REPO} ${BRANCH_NAME} ${HEAD_SHA}"
    GIT_TERMINAL_PROMPT=0 \
        git -C "${cache}" \
            -c credential.helper= \
            -c "credential.helper=${CREDENTIAL_HELPER}" \
            push --force origin "HEAD:refs/heads/${BRANCH_NAME}"
}

maybe_cancel() {
    local run_id="$1"
    local code
    if [[ -n "${TARGET_ID}" && "${run_id}" == "${TARGET_ID}" ]]; then
        return 0
    fi
    case " ${CANCELLED_IDS} " in
        *" ${run_id} "*) return 0 ;;
    esac
    CANCELLED_IDS="${CANCELLED_IDS} ${run_id}"
    code="$(
        curl -sS --connect-timeout 10 --max-time 30 \
            -o /dev/null -w '%{http_code}' \
            -X POST \
            -H "Authorization: token ${GITEA_TOKEN}" \
            "${REPO_API}/actions/runs/${run_id}/cancel"
    )" || code="000"
    log "cancel in-progress run ${run_id} (http ${code})"
}

apply_parsed_runs() {
    local parsed="$1"
    local kind run_id status conclusion phase html
    while IFS=$'\t' read -r kind run_id status conclusion phase html; do
        [[ -n "${kind}" ]] || continue
        case "${kind}" in
            RUN)
                TARGET_ID="${run_id}"
                TARGET_STATUS="${status}"
                TARGET_CONCLUSION="${conclusion}"
                TARGET_PHASE="${phase}"
                TARGET_URL="${html}"
                ;;
            CANCEL)
                maybe_cancel "${run_id}"
                ;;
        esac
    done < "${parsed}"
}

poll_run() {
    local start body parsed elapsed single single_parsed
    start="${SECONDS}"
    body="$(make_temp)"
    parsed="$(make_temp)"
    single="$(make_temp)"
    single_parsed="$(make_temp)"
    while true; do
        if (( SECONDS - start >= MAX_WAIT_SECONDS )); then
            break
        fi
        elapsed=$((SECONDS - start))
        api_request GET "${REPO_API}/actions/runs?limit=30" "${body}" 60
        if [[ "${API_HTTP_CODE}" == "200" ]] && parse_runs "${HEAD_SHA}" "${BRANCH_NAME}" "${body}" "${WORKFLOW_NAME}" "${WORKFLOW_FILE}" > "${parsed}"; then
            apply_parsed_runs "${parsed}"
        else
            log "waiting for runs API (http ${API_HTTP_CODE}, ${elapsed}s)"
        fi
        if [[ -n "${TARGET_ID}" ]]; then
            api_request GET "${REPO_API}/actions/runs/${TARGET_ID}" "${single}" 60
            if [[ "${API_HTTP_CODE}" == "200" ]] && parse_runs "${HEAD_SHA}" "${BRANCH_NAME}" "${single}" "${WORKFLOW_NAME}" "${WORKFLOW_FILE}" > "${single_parsed}"; then
                if grep -q "^RUN$(printf '\t')" "${single_parsed}"; then
                    apply_parsed_runs "${single_parsed}"
                fi
            fi
            log "run ${TARGET_ID} phase=${TARGET_PHASE} status=${TARGET_STATUS} conclusion=${TARGET_CONCLUSION} (${elapsed}s)"
            if [[ "${TARGET_PHASE}" == "success" || "${TARGET_PHASE}" == "failure" ]]; then
                break
            fi
        else
            log "waiting for run head_sha=${HEAD_SHA} (${elapsed}s)"
        fi
        if (( SECONDS - start >= MAX_WAIT_SECONDS )); then
            break
        fi
        sleep "${POLL_INTERVAL}"
    done
    if [[ "${TARGET_PHASE}" == "success" ]]; then
        return 0
    fi
    if [[ "${TARGET_PHASE}" == "failure" ]]; then
        return 1
    fi
    return 2
}

is_zip_file() {
    local sig
    [[ -s "$1" ]] || return 1
    sig="$(od -An -tx1 -N2 "$1" | tr -d '[:space:]')"
    [[ "${sig}" == "504b" ]]
}

save_logs() {
    local body jid jname tmp code
    mkdir -p "$(dirname "${LOG_FILE}")"
    : > "${LOG_FILE}"
    chmod 600 "${LOG_FILE}"
    {
        printf 'sha %s\n' "${HEAD_SHA}"
        printf 'run %s status=%s conclusion=%s phase=%s\n' \
            "${TARGET_ID:-unknown}" "${TARGET_STATUS}" "${TARGET_CONCLUSION}" "${TARGET_PHASE}"
        printf 'url %s\n' "${TARGET_URL}"
    } >> "${LOG_FILE}"
    if [[ -z "${TARGET_ID}" ]]; then
        return 0
    fi
    body="$(make_temp)"
    api_request GET "${REPO_API}/actions/runs/${TARGET_ID}/jobs" "${body}" 60
    if [[ "${API_HTTP_CODE}" != "200" ]]; then
        {
            printf 'jobs request failed http %s\n' "${API_HTTP_CODE}"
            http_excerpt "${body}"
            printf '\n'
        } >> "${LOG_FILE}"
        return 0
    fi
    while IFS=$'\t' read -r jid jname; do
        [[ -n "${jid}" ]] || continue
        tmp="$(make_temp)"
        code="$(
            curl -sS -L --connect-timeout 10 --max-time 120 \
                -o "${tmp}" -w '%{http_code}' \
                -H "Authorization: token ${GITEA_TOKEN}" \
                "${REPO_API}/actions/jobs/${jid}/logs"
        )" || code="000"
        {
            printf '==================== JOB %s %s (http %s) ====================\n' "${jid}" "${jname}" "${code}"
            if [[ "${code}" == "200" ]] && is_zip_file "${tmp}"; then
                cp "${tmp}" "${LOG_FILE}.${jid}.zip"
                printf 'zip log saved to %s.%s.zip\n' "${LOG_FILE}" "${jid}"
            elif [[ "${code}" == "200" ]]; then
                cat "${tmp}"
            else
                http_excerpt "${tmp}"
            fi
            printf '\n'
        } >> "${LOG_FILE}"
    done < <(python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    try:
        data = json.load(handle)
    except json.JSONDecodeError:
        sys.exit(0)
jobs = data if isinstance(data, list) else []
if isinstance(data, dict):
    jobs = data.get("jobs") or data.get("data") or []
for job in jobs:
    if isinstance(job, dict) and job.get("id") is not None:
        name = str(job.get("name") or "").replace("\t", " ").replace("\n", " ")
        sys.stdout.write("{0}\t{1}\n".format(job.get("id"), name))
' "${body}")
}

tail_log() {
    if [[ ! -s "${LOG_FILE}" ]] || is_zip_file "${LOG_FILE}"; then
        return 0
    fi
    printf '[linux_ci] --- log tail ---\n' >&2
    tail -n 80 "${LOG_FILE}" >&2 || true
}

check_repo_access() {
    local body
    body="$(make_temp)"
    api_request GET "${REPO_API}" "${body}" 60
    case "${API_HTTP_CODE}" in
        200) return 0 ;;
        000) die "cannot reach ${GITEA_URL}" ;;
        401|403) die "Gitea rejected GITEA_TOKEN (http ${API_HTTP_CODE})" ;;
        404) die "repository ${GITEA_USER}/${GITEA_REPO} was not found (http 404)" ;;
        *) die "repository check failed (http ${API_HTTP_CODE}): $(http_excerpt "${body}")" ;;
    esac
}

prepare_cache() {
    local cache_real root_real
    mkdir -p "${LINUX_CI_CACHE_DIR}"
    cache_real="$(cd -- "${LINUX_CI_CACHE_DIR}" && pwd -P)"
    root_real="$(cd -- "${PROJECT_ROOT}" && pwd -P)"
    if [[ "${cache_real}" == "${root_real}" || "${cache_real}" == "${root_real}"/* ]]; then
        die "LINUX_CI_CACHE_DIR must be outside the project tree"
    fi
    printf '%s\n' "${cache_real}"
}

load_ci_env() {
    local env_file
    if [[ -n "${CI_ENV_FILE:-}" ]]; then
        env_file="${CI_ENV_FILE}"
        [[ -f "${env_file}" ]] || die "CI_ENV_FILE not found: ${env_file}"
    else
        env_file="${SCRIPT_DIR}/ci.env"
        [[ -f "${env_file}" ]] || return 0
    fi
    # shellcheck disable=SC1090
    . "${env_file}"
}

main() {
    local cache manifest poll_rc
    umask 077
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument '$1'; use --help to see supported options"
                ;;
        esac
    done

    trap 'on_error "${LINENO}"' ERR
    trap cleanup EXIT

    load_ci_env

    GITEA_REPO="${GITEA_REPO:-}"
    BRANCH_NAME="${LINUX_CI_BRANCH:-ci/snapshot-linux}"
    WORKFLOW_NAME="${LINUX_CI_WORKFLOW_NAME:-Linux Build}"
    WORKFLOW_FILE="${LINUX_CI_WORKFLOW_FILE:-linux-build.yml}"
    LOG_FILE="${LINUX_CI_LOG_FILE:-/tmp/linux-ci.log}"
    POLL_INTERVAL="${POLL_INTERVAL:-5}"
    MAX_WAIT_SECONDS="${MAX_WAIT_SECONDS:-1800}"

    local name
    for name in GITEA_URL GITEA_USER GITEA_TOKEN GITEA_REPO; do
        if [[ -z "${!name:-}" ]]; then
            die "environment variable ${name} is required"
        fi
    done
    case "${GITEA_TOKEN}" in
        *[[:space:]]*) die "GITEA_TOKEN must not contain whitespace" ;;
    esac
    case "${GITEA_USER}" in
        *$'\n'*|*$'\r'*) die "GITEA_USER must be a single line" ;;
    esac
    case "${GITEA_REPO}" in
        */*|*[[:space:]]*) die "GITEA_REPO must be a single repository name" ;;
    esac
    case "${BRANCH_NAME}" in
        *[[:space:]]*|*$'\n'*|*..*) die "invalid LINUX_CI_BRANCH" ;;
    esac
    LINUX_CI_CACHE_DIR="${LINUX_CI_CACHE_DIR:-${HOME}/.cache/${GITEA_REPO}-linux-ci}"
    require_uint POLL_INTERVAL "${POLL_INTERVAL}"
    require_uint MAX_WAIT_SECONDS "${MAX_WAIT_SECONDS}"
    export GITEA_USER GITEA_TOKEN

    require_command git
    require_command curl
    require_command python3

    if [[ "${BRANCH_NAME}" != "ci/snapshot-linux" ]]; then
        log "warning: .gitea/workflows/${WORKFLOW_FILE} triggers ci/snapshot-linux, not ${BRANCH_NAME}"
    fi

    REPO_API="$(build_repo_api "${GITEA_URL}" "${GITEA_USER}" "${GITEA_REPO}")" \
        || die "invalid GITEA_URL"
    log "checking ${REPO_API}"
    check_repo_access

    cache="$(prepare_cache)"
    manifest="$(make_temp)"
    log "syncing ${PROJECT_ROOT} to ${cache}"
    write_manifest "${PROJECT_ROOT}" "${manifest}"
    sync_tree "${PROJECT_ROOT}" "${cache}" "${manifest}" \
        || die "failed to copy the snapshot into ${cache}"
    commit_and_push "${cache}"

    log "waiting for Gitea Actions run ${HEAD_SHA}"
    poll_rc=0
    poll_run || poll_rc=$?
    save_logs || true
    if [[ -n "${TARGET_URL}" ]]; then
        log "run url ${TARGET_URL}"
    fi
    case "${poll_rc}" in
        0)
            log "Linux CI succeeded. Logs: ${LOG_FILE}"
            exit 0
            ;;
        1)
            tail_log
            fail 1 "Linux CI failed (status=${TARGET_STATUS}, conclusion=${TARGET_CONCLUSION}). See ${LOG_FILE}"
            ;;
        *)
            if [[ -n "${TARGET_ID}" ]]; then
                fail 2 "timed out waiting for run ${TARGET_ID} (status=${TARGET_STATUS}, conclusion=${TARGET_CONCLUSION}). See ${LOG_FILE}"
            fi
            fail 2 "timed out waiting for a run of ${HEAD_SHA} on ${GITEA_USER}/${GITEA_REPO}. Actions must be enabled, .gitea/workflows/${WORKFLOW_FILE} must trigger ${BRANCH_NAME}, and a runner with label ubuntu-latest must be online."
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
