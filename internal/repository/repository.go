package repository

import "strings"

// URL is the only place to set the repository's address. After a change, run scripts/update-repository-url.sh, which
// brings the files that cannot read it (the docs, openapi.yaml, assets/app.json) in line.
const URL = "https://github.com/BrainSpace-labs/BrainSpace-Server"

// AppURL is the app's repository, next to this one.
var AppURL = strings.TrimSuffix(URL, "-Server")
