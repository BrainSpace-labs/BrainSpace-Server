package server

import (
	"bufio"
	"context"
	"encoding/json"
	"html"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// audited is the stored audit log, oldest first, one event a line: level, event and its details as key=value.
func (f *fixture) audited() string {
	f.t.Helper()
	entries, err := f.store.Audit(context.Background(), time.Time{}, 0, 1000)
	if err != nil {
		f.t.Fatal(err)
	}
	var b strings.Builder
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		b.WriteString(e.Level + " " + e.Event)
		for _, d := range e.Details {
			b.WriteString(" " + d.Key + "=" + d.Value)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// auditLines makes the server write its audit lines into the returned builder.
func (f *fixture) auditLines() *strings.Builder {
	var lines strings.Builder
	f.srv.auditLines = slog.New(slog.NewJSONHandler(&lines, nil))
	return &lines
}

func TestAuditEventsAreStoredAndWrittenAsJSONLines(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			lines := f.auditLines()
			f.addUser("ada", "password of ada")
			f.signIn("ada", "password of ada")
			if audited := f.audited(); !strings.Contains(audited, "INFO signed in user=ada with=password address=127.0.0.1") {
				t.Fatalf("not stored:\n%s", audited)
			}
			var line map[string]any
			scanner := bufio.NewScanner(strings.NewReader(lines.String()))
			for scanner.Scan() {
				if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
					t.Fatalf("not a JSON line: %s", scanner.Text())
				}
			}
			if line["msg"] != "signed in" || line["level"] != "INFO" || line["user"] != "ada" || line["with"] != "password" || line["time"] == nil {
				t.Fatalf("the last line: %v\n%s", line, lines.String())
			}
		})
	}
}

func TestNoAuditEventsAreStoredWithoutRetention(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.AuditRetention = 0 })
	lines := f.auditLines()
	f.addUser("ada", "password of ada")
	f.signIn("ada", "password of ada")
	if audited := f.audited(); audited != "" {
		t.Fatalf("stored with AUDIT_DAYS=0:\n%s", audited)
	}
	if !strings.Contains(lines.String(), `"msg":"signed in"`) {
		t.Fatalf("no JSON line: %s", lines.String())
	}
}

func TestOldAuditEventsArePruned(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.AuditRetention = 24 * time.Hour })
			ctx := context.Background()
			for _, e := range []store.AuditEntry{
				{At: time.Now().Add(-25 * time.Hour), Level: "INFO", Event: "too old"},
				{At: time.Now().Add(-23 * time.Hour), Level: "INFO", Event: "recent"},
			} {
				if err := f.store.AddAudit(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			// as if the server had run for an hour since its start pruned
			f.srv.swept.forget("audit")
			f.addUser("ada", "password of ada")
			f.signIn("ada", "password of ada")
			audited := f.audited()
			if strings.Contains(audited, "too old") || !strings.Contains(audited, "INFO recent") || !strings.Contains(audited, "INFO signed in user=ada") {
				t.Fatalf("after an event:\n%s", audited)
			}
		})
	}
}

func TestTheAdminPageListsTheAuditLog(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			ada, _ := f.store.UserByName(ctx, "ada")
			if err := f.store.SetRole(ctx, ada.ID, store.RoleAdmin); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-time.Hour)
			for i := range auditPageSize + 5 {
				e := store.AuditEntry{At: old, Level: "INFO", Event: "event " + strconv.Itoa(i), Details: []store.AuditDetail{{Key: "user", Value: "<bob>"}}}
				if i == 0 {
					e.Level = "WARN"
				}
				if err := f.store.AddAudit(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			window, page := f.adminWindow("ada", "correct horse battery")
			for _, want := range []string{"Audit log", "signed in to the account page", `<span class="muted">user</span> &lt;bob&gt;`, "event 54", "Older"} {
				if !strings.Contains(page, want) {
					t.Errorf("the newest page has no %q\n%s", want, page)
				}
			}
			if strings.Contains(page, ">event 5<") || strings.Contains(page, ">Newest<") {
				t.Errorf("the newest page goes too far back\n%s", page)
			}
			_, byName := get(t, window, f.server.URL+"/admin?sort=name")
			status, sorted := get(t, window, f.server.URL+olderLink(t, byName))
			if status != 200 || !strings.Contains(sorted, ">event 0<") || strings.Contains(sorted, ">event 54<") || !strings.Contains(sorted, `class="on" aria-current="true">Name<`) {
				t.Fatalf("the older page with the accounts by name: %d\n%s", status, sorted)
			}
			for _, label := range []string{"Storage", "Name", "Last sign-in"} {
				status, resorted := get(t, window, f.server.URL+sortLink(t, sorted, label))
				if status != 200 || !strings.Contains(resorted, ">event 0<") || strings.Contains(resorted, ">event 54<") || !strings.Contains(resorted, `class="on" aria-current="true">`+label+"<") {
					t.Fatalf("the older page after sorting by %s: %d\n%s", label, status, resorted)
				}
			}
			status, page = get(t, window, f.server.URL+olderLink(t, page))
			if status != 200 || !strings.Contains(page, `class="warning">event 0<`) || !strings.Contains(page, ">event 5<") ||
				strings.Contains(page, ">event 6<") || !strings.Contains(page, ">Newest<") || strings.Contains(page, ">Older<") {
				t.Fatalf("the older page: %d\n%s", status, page)
			}
		})
	}
}

func olderLink(t *testing.T, page string) string {
	t.Helper()
	link := regexp.MustCompile(`href="(/admin\?[^"#]*before=[^"#]+)#audit">Older`).FindStringSubmatch(page)
	if link == nil {
		t.Fatalf("no link to older events\n%s", page)
	}
	return html.UnescapeString(link[1])
}

func sortLink(t *testing.T, page, label string) string {
	t.Helper()
	link := regexp.MustCompile(`href="(/admin[^"#]*)#accounts"[^>]*>` + label + "<").FindStringSubmatch(page)
	if link == nil {
		t.Fatalf("no link to sort by %s\n%s", label, page)
	}
	return html.UnescapeString(link[1])
}

func TestTheAdminPageSaysWhenNoAuditEventsAreKept(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.AuditRetention = 0 })
	f.addUser("ada", "correct horse battery")
	ada, _ := f.store.UserByName(context.Background(), "ada")
	if err := f.store.SetRole(context.Background(), ada.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if _, page := f.adminWindow("ada", "correct horse battery"); !strings.Contains(page, "AUDIT_DAYS is 0") {
		t.Fatalf("no word on AUDIT_DAYS\n%s", page)
	}
}

func TestAnInvalidStartShowsTheNewestAuditPage(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada, _ := f.store.UserByName(context.Background(), "ada")
	if err := f.store.SetRole(context.Background(), ada.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	window, _ := f.adminWindow("ada", "correct horse battery")
	for _, before := range []string{"-1", "99999999999999999999", "-99999999999999999999", "x"} {
		status, page := get(t, window, f.server.URL+"/admin?before="+before)
		if status != 200 || !strings.Contains(page, "signed in to the account page") || strings.Contains(page, "Newest</a>") {
			t.Errorf("the page before event %s: %d\n%s", before, status, page)
		}
	}
}

func TestTheServerPrunesTheAuditLogAtStart(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			for _, e := range []store.AuditEntry{
				{At: time.Now().Add(-48 * time.Hour), Level: "INFO", Event: "two days ago"},
				{At: time.Now().Add(-time.Hour), Level: "INFO", Event: "an hour ago"},
			} {
				if err := f.store.AddAudit(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			f.cfg.AuditRetention = 24 * time.Hour
			if _, err := New(ctx, f.cfg, f.store, f.srv.log); err != nil {
				t.Fatal(err)
			}
			if audited := f.audited(); audited != "INFO an hour ago\n" {
				t.Fatalf("after a start with a day:\n%s", audited)
			}
			f.cfg.AuditRetention = 0
			if _, err := New(ctx, f.cfg, f.store, f.srv.log); err != nil {
				t.Fatal(err)
			}
			if audited := f.audited(); audited != "" {
				t.Fatalf("after a start with AUDIT_DAYS=0:\n%s", audited)
			}
		})
	}
}
