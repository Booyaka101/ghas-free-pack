#!/bin/bash
# ghas-free-pack — free security scanning for the file types GitHub gated
# behind Advanced Security (Shell/Bash, Dockerfiles, Terraform HCL, PHP).
# Deliberately NOT `set -e`: the scanners exit non-zero when they find issues;
# we aggregate findings and decide the exit code ourselves at the end.
set -uo pipefail

# Action inputs arrive as INPUT_<NAME> env vars with dashes preserved
# (e.g. INPUT_ENABLE-SHELLCHECK), which bash cannot reference directly.
input() {
    printenv "INPUT_$1" 2>/dev/null || true
}

ENABLE_SHELLCHECK="$(input 'ENABLE-SHELLCHECK')"
ENABLE_HADOLINT="$(input 'ENABLE-HADOLINT')"
ENABLE_TRIVY="$(input 'ENABLE-TRIVY')"
ENABLE_TFSEC="$(input 'ENABLE-TFSEC')"
ENABLE_PSALM="$(input 'ENABLE-PSALM')"
ENABLE_PHPSTAN="$(input 'ENABLE-PHPSTAN')"
FAIL_ON_WARNING="$(input 'FAIL-ON-WARNING')"
PHPSTAN_LEVEL="$(input 'PHPSTAN-LEVEL')"
EMIT_ANNOTATIONS="$(input 'EMIT-ANNOTATIONS')"
CHANGED_FILES_ONLY="$(input 'CHANGED-FILES-ONLY')"
EXCLUDE_PATHS="$(input 'EXCLUDE-PATHS')"

: "${ENABLE_SHELLCHECK:=true}"
: "${ENABLE_HADOLINT:=true}"
: "${ENABLE_TRIVY:=true}"
: "${ENABLE_PSALM:=true}"
: "${ENABLE_PHPSTAN:=false}"
: "${FAIL_ON_WARNING:=false}"
: "${PHPSTAN_LEVEL:=5}"
: "${EMIT_ANNOTATIONS:=true}"
: "${CHANGED_FILES_ONLY:=false}"
: "${EXCLUDE_PATHS:=}"

# enable-tfsec now controls the Trivy step. The 1.0.x action.yml also pulls the
# floating :v1 image, has no enable-trivy input and always sends enable-tfsec
# (default 'true'), so only warn when enable-trivy is present, i.e. the workflow
# really does use the 1.1+ inputs.
if [ -n "$ENABLE_TFSEC" ]; then
    if printenv 'INPUT_ENABLE-TRIVY' >/dev/null; then
        echo "::warning::enable-tfsec is deprecated: tfsec was replaced by Trivy in ghas-free-pack 1.1.0. Rename the input to enable-trivy."
    fi
    [ "$ENABLE_TRIVY" = "true" ] && ENABLE_TRIVY="$ENABLE_TFSEC"
fi

WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
cd "$WORKSPACE" || { echo "::error::Cannot cd to workspace $WORKSPACE"; exit 2; }

rm -f /tmp/sc.json /tmp/hd.json /tmp/tv.json /tmp/php.json /tmp/psalm.sarif /tmp/psalm.json /tmp/psalm.xml /tmp/results.sarif /tmp/counts.json /tmp/scan-meta.json

# Prune vendored/generated trees so we only scan the repo's own code.
PRUNE=( -path './.git' -o -path '*/node_modules' -o -path '*/vendor' -o -path '*/.terraform' )

maybe_exclude() {
    if [ -n "$EXCLUDE_PATHS" ]; then
        env "INPUT_EXCLUDE-PATHS=$EXCLUDE_PATHS" node /action/src/filters.js --filter-exclude
    else
        cat
    fi
}

echo "ghas-free-pack: scanning $WORKSPACE"

# ---------------------------------------------------------------- shellcheck
if [ "$ENABLE_SHELLCHECK" = "true" ]; then
    mapfile -d '' SH_FILES < <(find . \( "${PRUNE[@]}" \) -prune -o -type f \( -name '*.sh' -o -name '*.bash' \) -print0 | maybe_exclude)
    mapfile -d '' SHEBANG_FILES < <(
        find . \( "${PRUNE[@]}" \) -prune -o -type f -size +0c -size -2097153c \
            ! -name '*.sh' ! -name '*.bash' ! -name '*.php' ! -name '*.tf' ! -name '*.tofu' \
            ! -name 'Dockerfile' ! -name 'Dockerfile.*' ! -name '*.Dockerfile' ! -name '*.dockerfile' \
            -print0 | env "INPUT_EXCLUDE-PATHS=$EXCLUDE_PATHS" node /action/src/filters.js --filter-shebang
    )
    if [ "${#SHEBANG_FILES[@]}" -gt 0 ]; then
        SH_FILES+=( "${SHEBANG_FILES[@]}" )
    fi
    if [ "${#SH_FILES[@]}" -gt 0 ]; then
        echo "shellcheck: ${#SH_FILES[@]} file(s)"
        shellcheck -f json "${SH_FILES[@]}" >> /tmp/sc.json 2>/dev/null
    else
        echo "shellcheck: no .sh/.bash or shebang scripts found"
    fi
fi

# ------------------------------------------------------------------ hadolint
if [ "$ENABLE_HADOLINT" = "true" ]; then
    mapfile -d '' DOCKER_FILES < <(find . \( "${PRUNE[@]}" \) -prune -o -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' -o -name '*.Dockerfile' -o -name '*.dockerfile' \) -print0 | maybe_exclude)
    if [ "${#DOCKER_FILES[@]}" -gt 0 ]; then
        echo "hadolint: ${#DOCKER_FILES[@]} file(s)"
        hadolint -f json --no-fail "${DOCKER_FILES[@]}" >> /tmp/hd.json 2>/dev/null
    else
        echo "hadolint: no Dockerfiles found"
    fi
fi

# --------------------------------------------------------------------- trivy
# Terraform and OpenTofu only: hadolint already covers Dockerfiles. The checks
# bundle is baked into the image (TRIVY_CACHE_DIR) and never updated at run time.
# Remote module sources missing from .terraform/modules are still downloaded, as
# tfsec did. .terraform is not skipped: Trivy reads downloaded modules from it.
if [ "$ENABLE_TRIVY" = "true" ]; then
    mapfile -d '' TF_FILES < <(find . \( "${PRUNE[@]}" \) -prune -o -type f \( -name '*.tf' -o -name '*.tofu' \) -print0 | maybe_exclude)
    if [ "${#TF_FILES[@]}" -gt 0 ]; then
        echo "trivy: ${#TF_FILES[@]} file(s)"
        trivy config . --misconfig-scanners terraform \
            --skip-dirs '**/node_modules' --skip-dirs '**/vendor' \
            --skip-check-update --skip-version-check --disable-telemetry \
            --format json --output /tmp/tv.json --exit-code 0 \
            || echo "::warning::trivy config failed, Terraform results are missing"
    else
        echo "trivy: no .tf/.tofu files found"
    fi
fi

# ----------------------------------------------------------------------- php
PHP_FILES=()
if [ "$ENABLE_PSALM" = "true" ] || [ "$ENABLE_PHPSTAN" = "true" ]; then
    mapfile -d '' PHP_FILES < <(find . \( "${PRUNE[@]}" \) -prune -o -type f -name '*.php' -print0 | maybe_exclude)
fi

write_psalm_config() {
    node /action/src/psalm-config.js "$WORKSPACE" /tmp/psalm.xml
}

run_psalm() {
    local cfg="$1"
    local rc=0
    psalm --config="$cfg" --taint-analysis --no-progress --no-cache \
        --report-show-info=false --output-format=sarif --report=/tmp/psalm.sarif >/dev/null || rc=$?
    return "$rc"
}

# --------------------------------------------------------------------- psalm
if [ "$ENABLE_PSALM" = "true" ]; then
    if [ "${#PHP_FILES[@]}" -gt 0 ]; then
        echo "psalm: ${#PHP_FILES[@]} file(s)"
        PSALM_CFG=""
        if [ -f psalm.xml ]; then
            PSALM_CFG="$WORKSPACE/psalm.xml"
        elif [ -f psalm.xml.dist ]; then
            PSALM_CFG="$WORKSPACE/psalm.xml.dist"
        else
            write_psalm_config
            PSALM_CFG="/tmp/psalm.xml"
        fi
        psalm_rc=0
        run_psalm "$PSALM_CFG" || psalm_rc=$?
        if [ "$psalm_rc" -ne 0 ] && [ "$psalm_rc" -ne 2 ] && [ "$PSALM_CFG" != "/tmp/psalm.xml" ] && [ ! -s /tmp/psalm.sarif ]; then
            echo "::warning::psalm failed with repo config (exit ${psalm_rc}), retrying with ephemeral taint-only config"
            rm -f /tmp/psalm.sarif
            write_psalm_config
            psalm_rc=0
            run_psalm /tmp/psalm.xml || psalm_rc=$?
        fi
        if [ "$psalm_rc" -ne 0 ] && [ "$psalm_rc" -ne 2 ]; then
            echo "::warning::psalm failed (exit ${psalm_rc}), PHP taint results may be incomplete"
        fi
    else
        echo "psalm: no .php files found"
    fi
fi

# ------------------------------------------------------------------- phpstan
if [ "$ENABLE_PHPSTAN" = "true" ]; then
    if [ "${#PHP_FILES[@]}" -gt 0 ]; then
        echo "phpstan: ${#PHP_FILES[@]} file(s)"
        PHPSTAN_ARGS=( analyse --no-progress --error-format=json )
        # Respect a repo-provided config; otherwise scan discovered files at the chosen level.
        if [ -f phpstan.neon ] || [ -f phpstan.neon.dist ] || [ -f phpstan.dist.neon ]; then
            phpstan "${PHPSTAN_ARGS[@]}" >> /tmp/php.json 2>/dev/null
        else
            phpstan "${PHPSTAN_ARGS[@]}" --level="$PHPSTAN_LEVEL" "${PHP_FILES[@]}" >> /tmp/php.json 2>/dev/null
        fi
    else
        echo "phpstan: no .php files found"
    fi
fi

# ------------------------------------------- aggregate, report, decide exit
env "INPUT_CHANGED-FILES-ONLY=$CHANGED_FILES_ONLY" "INPUT_EXCLUDE-PATHS=$EXCLUDE_PATHS" \
    node /action/src/sarif.js || { echo "::error::SARIF generation failed"; exit 2; }
env "INPUT_EMIT-ANNOTATIONS=$EMIT_ANNOTATIONS" \
    node /action/src/comment.js || echo "::warning::PR comment / SARIF upload step had errors (see log above)"

# Local-test hook: export raw + aggregated results to a mounted directory.
if [ -n "${GFP_ARTIFACT_DIR:-}" ]; then
    mkdir -p "$GFP_ARTIFACT_DIR"
    cp /tmp/sc.json /tmp/hd.json /tmp/tv.json /tmp/php.json /tmp/psalm.sarif /tmp/psalm.json /tmp/results.sarif /tmp/counts.json /tmp/scan-meta.json "$GFP_ARTIFACT_DIR/" 2>/dev/null || true
fi

ERRORS=0
WARNINGS=0
if [ -f /tmp/counts.json ]; then
    ERRORS=$(node -p "JSON.parse(require('fs').readFileSync('/tmp/counts.json','utf8')).errors")
    WARNINGS=$(node -p "JSON.parse(require('fs').readFileSync('/tmp/counts.json','utf8')).warnings")
fi

echo "ghas-free-pack: ${ERRORS} error(s), ${WARNINGS} warning(s)"

if [ "$ERRORS" -gt 0 ]; then
    echo "::error::ghas-free-pack found ${ERRORS} error-level finding(s)"
    exit 1
fi
if [ "$FAIL_ON_WARNING" = "true" ] && [ "$WARNINGS" -gt 0 ]; then
    echo "::error::ghas-free-pack found ${WARNINGS} warning(s) and fail-on-warning is enabled"
    exit 1
fi
exit 0
