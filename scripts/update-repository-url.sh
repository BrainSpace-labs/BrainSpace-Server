#!/usr/bin/env bash
# Writes the repository URL set in internal/repository/repository.go into the files that cannot read it.
# The app's name they hold so far is the one assets/app.json names.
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
# any owner matches, so that an address an older branch brings back is corrected too
owner='[A-Za-z0-9-]+'
names="(${old##*/}|${new##*/})"
names=${names//./\\.}

# image names on ghcr.io are lower case
sed -Ei "s#(github\.com/|\"repository\": \")$owner/$names\b#\1$new#gI; s#ghcr\.io/$owner/$names\b#ghcr.io/${new,,}#gI" \
  README.md SECURITY.md AGENTS.md docs/*.md openapi.yaml "$manifest"
echo "$old -> $new"
