#!/usr/bin/env bash
# validate-drawio.sh - PostToolUse hook for validating draw.io XML files
# Receives JSON on stdin with tool_input.file_path
# Outputs JSON with systemMessage field
# After validation passes, generates a draw.io URL for instant browser preview

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Read stdin (hook input JSON)
INPUT=$(cat)

# Extract file path from the hook input.
# -I: `python3 -c` puts the CWD (the user's project) first on sys.path, so a
# planted json.py would run on every Edit/Write (CWE-426). Scripts run by path
# below get their own directory there instead and are not affected.
FILE_PATH=$(echo "$INPUT" | python3 -I -c "
import sys, json
try:
    data = json.load(sys.stdin)
    path = data.get('tool_input', {}).get('file_path', '')
    print(path)
except (json.JSONDecodeError, KeyError, TypeError, ValueError):
    print('')
" 2>/dev/null || echo "")

# Only validate .drawio or .drawio.xml files -- exit early for all other files
if [[ -z "$FILE_PATH" ]]; then
    exit 0
fi

if [[ ! "$FILE_PATH" =~ \.(drawio|drawio\.xml)$ ]]; then
    exit 0
fi

if [[ ! -f "$FILE_PATH" ]]; then
    exit 0
fi

# Ensure defusedxml is available (required for safe XML parsing)
# See scripts/requirements.txt or plugin README for installation instructions
# Probe from the plugin dir, not the project (CWE-426, see above). Not -I: it
# would also hide user-site/PYTHONPATH installs the validators below can import.
(cd "$SCRIPT_DIR" && python3 -c "import defusedxml") 2>/dev/null || {
  echo '{"systemMessage": "Missing required dependency: defusedxml. Install it with: pip3 install defusedxml>=0.7.1"}'
  exit 0
}

# Step 0: Run post-processing fixers BEFORE validation
# This fixes badge overlaps, external actor placement, and legend sizing
# timeout prevents runaway processes from blocking the hook indefinitely
POST_STATUS=0
POST_RESULT=$(timeout 10 python3 "$SCRIPT_DIR/lib/post_process_drawio.py" "$FILE_PATH" 2>&1) || POST_STATUS=$?
if [[ "$POST_STATUS" -ne 0 ]]; then
    # Say plainly that the fixers did not finish, so a later VALIDATION PASSED is
    # not read as "post-processed and valid". Output is dropped on failure: a crash at
    # import prints a traceback with file paths, which post_process_drawio.py's own
    # handler deliberately keeps out of the agent context.
    if [[ "$POST_STATUS" -eq 124 ]]; then
        POST_REASON="timed out after 10 seconds"
    else
        POST_REASON="exited with status ${POST_STATUS}"
    fi
    POST_RESULT="POST-PROCESSING FAILED: the layout fixers ${POST_REASON}, so the file was not post-processed. \
Run scripts/lib/post_process_drawio.py from the deploy-on-aws plugin on the file to see the error."
fi

# Step 1: Run the Python validator on the post-processed file
VALIDATE_RESULT=$(timeout 10 python3 "$SCRIPT_DIR/lib/validate_drawio.py" "$FILE_PATH" 2>&1) || true
VALIDATION_PASSED=false
if echo "$VALIDATE_RESULT" | grep -q "VALIDATION PASSED"; then
    VALIDATION_PASSED=true
fi

# Step 2: Only generate draw.io preview URL AFTER validation passes
URL_RESULT=""
if [[ "$VALIDATION_PASSED" == "true" ]]; then
    URL_RESULT=$(timeout 5 python3 "$SCRIPT_DIR/lib/drawio_url.py" "$FILE_PATH" 2>/dev/null) || true
fi

# Build the response message
FULL_RESULT=""
if [[ "$POST_STATUS" -ne 0 ]]; then
    FULL_RESULT="${POST_RESULT}
"
elif [[ -n "$POST_RESULT" ]] && [[ "$POST_RESULT" != *"no changes needed"* ]]; then
    FULL_RESULT="POST-PROCESSING: ${POST_RESULT}
"
fi
FULL_RESULT="${FULL_RESULT}${VALIDATE_RESULT}"
if [[ -n "$URL_RESULT" ]]; then
    FULL_RESULT="${FULL_RESULT}
PREVIEW URL: ${URL_RESULT}"
fi

if [[ -n "$FULL_RESULT" ]]; then
    ESCAPED=$(echo "$FULL_RESULT" | python3 -I -c "import sys,json; print(json.dumps(sys.stdin.read().strip()))" 2>/dev/null)
    if [[ -z "$ESCAPED" ]]; then
        ESCAPED='"draw.io validation completed but output encoding failed. Run validator manually for details."'
    fi
    echo "{\"systemMessage\": $ESCAPED}"
else
    echo '{"systemMessage": "draw.io XML validation passed. All AWS shapes are valid."}'
fi

exit 0
