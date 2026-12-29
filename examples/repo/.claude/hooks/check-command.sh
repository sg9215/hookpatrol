#!/bin/bash
# Same policy as block-rm.sh, but the hook that runs it does not set onFailure,
# so a crash or a timeout lets the command through (HP-204).
input=$(cat)
command=$(jq -er '.tool_input.command // ""' <<<"$input") || exit 1
if [[ "$command" == rm* ]]; then
  echo "Blocked: rm commands are not allowed" >&2
  exit 2
fi
exit 0
