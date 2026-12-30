package repository

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestFilesNameTheRepository(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"README.md", "SECURITY.md", "AGENTS.md", "openapi.yaml", "internal/server/assets/app.json"} {
		files = append(files, filepath.Join(root, name))
	}
	app := strings.TrimPrefix(AppURL, "https://github.com/")
	name := app[strings.Index(app, "/")+1:]
	address := regexp.MustCompile(`(?i)(?:github\.com/|ghcr\.io/|"repository": ")([\w.-]+/` + regexp.QuoteMeta(name) + `)`)
	for _, file := range files {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range address.FindAllStringSubmatch(string(text), -1) {
			if !strings.EqualFold(match[1], app) {
				t.Errorf("%s names %s, not %s: run scripts/update-repository-url.sh", file, match[1], app)
			}
		}
	}
}

func TestTheManifestNamesTheApp(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "server", "assets", "app.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct{ Repository string }
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if app := strings.TrimPrefix(AppURL, "https://github.com/"); manifest.Repository != app {
		t.Errorf("assets/app.json names %q, not %q: run scripts/update-repository-url.sh", manifest.Repository, app)
	}
}
