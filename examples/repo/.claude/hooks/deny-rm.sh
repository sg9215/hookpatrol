#!/bin/bash
# Deny Bash commands that start with rm; fails closed through onFailure: "block".
input=$(cat)
command=$(jq -er '.tool_input.command // ""' <<<"$input") || { echo "Blocked: can't read hook input" >&2; exit 2; }
if [[ "$command" == rm* ]]; then
  echo "Blocked: rm commands are not allowed" >&2
  exit 2
fi
exit 0
