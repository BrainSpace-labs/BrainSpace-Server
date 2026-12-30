#!/usr/bin/env bash
# Writes the repository URL set in internal/repository/repository.go into the files that cannot read it.
# The address they hold so far is the one assets/app.json names.
set -euo pipefail
cd "$(dirname "$0")/.."

manifest=internal/server/assets/app.json
url=$(sed -n 's/^const URL = "\(.*\)"$/\1/p' internal/repository/repository.go)
if [[ ! "$url" =~ ^https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9._-]+)-Server$ ]]; then
  echo "the URL has to look like https://github.com/<owner>/<app>-Server: '$url'" >&2
  exit 1
fi
new=${BASH_REMATCH[1]}
old=$(jq -r .repository "$manifest")
pattern=${old//./\\.}

# image names on ghcr.io are lower case
sed -i "s|$pattern|$new|g; s|ghcr\.io/${pattern,,}|ghcr.io/${new,,}|g" \
  README.md SECURITY.md AGENTS.md docs/*.md openapi.yaml "$manifest"
echo "$old -> $new"
