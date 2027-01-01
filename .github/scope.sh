#!/bin/sh
# Which jobs of the CI are useful for this commit: "draft", "docs" or "all". In doubt: "all".
set -eu

if [ "${GITHUB_EVENT_NAME:-}" != pull_request ]; then
  echo all
elif [ "${IS_DRAFT:-}" = true ]; then
  echo draft
else
  # HEAD is the merge of the pull request: its first parent is the branch that receives it.
  # Without --no-renames, a file of the code moved into docs/ would look like documentation.
  files=$(git diff --name-only --no-renames HEAD^1 HEAD)
  if [ -n "$files" ] && ! printf '%s\n' "$files" | grep -qvE '^(docs/.+|[^/]+)\.md$'; then
    echo docs
  else
    echo all
  fi
fi
