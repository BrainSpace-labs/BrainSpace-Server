package server

import (
	"context"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// accountRow is the row of an account in the list of the administration page.
func accountRow(t *testing.T, page, name string) string {
	t.Helper()
	for _, row := range strings.Split(page, `<li class="person">`)[1:] {
		if strings.Contains(row, `<p class="name">`+name) {
			row, _, _ = strings.Cut(row, "</li>")
			return row
		}
	}
	t.Fatalf("no row for %s:\n%s", name, page)
	return ""
}

func accountOrder(page string) string {
	var names []string
	for _, match := range regexp.MustCompile(`aria-label="Actions for ([^"]+)"`).FindAllStringSubmatch(page, -1) {
		names = append(names, match[1])
	}
	return strings.Join(names, " ")
}

// storeBytes adds a deck of the account's with that many bytes.
func (f *fixture) storeBytes(name, id string, bytes int) {
	f.t.Helper()
	f.signIn(name, name+"'s password here").expect(200, "POST", "/docs/"+id+"/updates", []byte(strings.Repeat("x", bytes)))
}

func TestTheAccountListCountsAndSorts(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			for _, user := range []string{"bob", "carol", "dan", "erin"} {
				f.addUser(user, user+"'s password here")
			}
			f.storeBytes("bob", "d-00000001", 1000)
			f.storeBytes("carol", "d-00000002", 3000)
			f.storeBytes("carol", "d-00000003", 1000)
			if err := f.store.SetDisabled(ctx, f.userID("dan"), true); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.Register(ctx, store.Registration{Name: "wendy", Email: "wendy@example.org", Pending: true}); err != nil {
				t.Fatal(err)
			}
			window, _ := f.withAdmin()

			for address, want := range map[string]string{
				"/admin":              "carol bob ada dan erin",
				"/admin?sort=storage": "carol bob ada dan erin",
				"/admin?sort=name":    "ada bob carol dan erin",
				"/admin?sort=sign-in": "ada carol bob dan erin",
				"/admin?sort=":        "carol bob ada dan erin",
				"/admin?sort=" + url.QueryEscape(`"><script>bytes; DROP TABLE users`): "carol bob ada dan erin",
			} {
				status, page := get(t, window, f.server.URL+address)
				if status != 200 || accountOrder(page) != want {
					t.Errorf("%s: %d, order %q, want %q", address, status, accountOrder(page), want)
				}
				if strings.Contains(page, "DROP TABLE") {
					t.Errorf("%s: the page repeats the unknown order", address)
				}
			}
			_, page := get(t, window, f.server.URL+"/admin?sort=name")
			if !strings.Contains(page, `<a href="/admin?sort=name#accounts" class="on" aria-current="true">Name</a>`) {
				t.Errorf("the order in use is not marked:\n%s", page)
			}

			for _, want := range []string{"Storage used</dt><dd>5 KB</dd>", "Accounts</dt><dd>5</dd>", "Administrators</dt><dd>1</dd>", "Blocked · waiting</dt><dd>1 · 1</dd>"} {
				if !strings.Contains(page, want) {
					t.Errorf("the overview lacks %q:\n%s", want, page)
				}
			}
		})
	}
}

func TestTheAccountListKeepsItsOrderAfterAnAction(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			for _, user := range []string{"bob", "carol", "dan"} {
				f.addUser(user, user+"'s password here")
			}
			f.storeBytes("carol", "d-00000001", 3000)
			window, _ := f.withAdmin()
			const byName, byStorage = "ada bob carol dan", "carol ada bob dan"
			_, page := get(t, window, f.server.URL+"/admin?sort=name")
			if forms, kept := strings.Count(page, `name="csrf"`), strings.Count(page, `name="sort" value="name"`); kept < forms-1 {
				t.Errorf("%d of %d forms keep the order", kept, forms)
			}
			bob := strconv.FormatInt(f.userID("bob"), 10)
			form := func(more ...string) url.Values {
				values := url.Values{"csrf": {formValue(page, "csrf")}, "user": {bob}, "sort": {"name"}}
				for i := 0; i < len(more); i += 2 {
					values.Set(more[i], more[i+1])
				}
				return values
			}
			for _, step := range []struct {
				path   string
				values url.Values
				status int
				want   string
			}{
				{"/admin/quota", form("quota", "5"), 200, byName},
				{"/admin/quota", form("quota", "five"), 400, byName},
				{"/admin/disable", form(), 200, byName},
				{"/admin/enable", form("sort", ""), 200, byStorage},
				{"/admin/enable", form("sort", "x&done=delete"), 200, byStorage},
				{"/admin/users", form("username", "?"), 400, byName},
			} {
				status, answer, _ := post(t, window, f.server.URL+step.path, step.values)
				if status != step.status || accountOrder(answer) != step.want {
					t.Errorf("%s %v: %d, order %q, want %d, %q", step.path, step.values, status, accountOrder(answer), step.status, step.want)
				}
			}
			_, page = get(t, window, f.server.URL+"/admin/delete?sort=name&user="+bob)
			if !strings.Contains(page, `href="/admin?sort=name"`) || formValue(page, "sort") != "name" {
				t.Errorf("the page that deletes an account loses the order:\n%s", page)
			}
		})
	}
}

func TestTheAccountListShowsTheStorageAgainstTheQuota(t *testing.T) {
	f := start(t, "", nil)
	ctx := context.Background()
	quota := func(user string, bytes int64) {
		t.Helper()
		if err := f.store.SetQuota(ctx, f.userID(user), &bytes); err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []string{"bob", "carol", "dan"} {
		f.addUser(user, user+"'s password here")
	}
	f.storeBytes("bob", "d-00000001", 2048)
	quota("bob", 0)
	quota("carol", 4096)
	f.storeBytes("dan", "d-00000002", 3000)
	quota("dan", 2000)
	window, _ := f.withAdmin()
	_, page := get(t, window, f.server.URL+"/admin")
	if bob := accountRow(t, page, "bob"); !strings.Contains(bob, "2 KB") || !strings.Contains(bob, "no limit") || strings.Contains(bob, "<rect width") {
		t.Errorf("without a limit:\n%s", bob)
	}
	if carol := accountRow(t, page, "carol"); !strings.Contains(carol, "<span class=\"muted\">of 4 KB</span>") || !strings.Contains(carol, ">0%<") || !strings.Contains(carol, `<rect width="0" height="1"/>`) {
		t.Errorf("with nothing stored:\n%s", carol)
	}
	if dan := accountRow(t, page, "dan"); !strings.Contains(dan, ">150%<") || !strings.Contains(dan, `<rect width="100" height="1"/>`) || !strings.Contains(dan, "full</span>") {
		t.Errorf("over the quota:\n%s", dan)
	}
	if strings.Contains(page, "style=") || strings.Contains(page, "<script") {
		t.Error("the page has inline styles or scripts, which its Content-Security-Policy blocks")
	}
}

func TestUsageOf(t *testing.T) {
	for _, c := range []struct {
		used, quota int64
		want        usageBar
	}{
		{0, 0, usageBar{Used: "0"}},
		{2 << 20, 0, usageBar{Used: "2 MB"}},
		{0, 1 << 20, usageBar{Used: "0", Quota: "1 MB", Share: "0%"}},
		{1, 1 << 40, usageBar{Used: "1 B", Quota: "1 TB", Share: "<1%", Width: 1}},
		{29 << 20, 100 << 20, usageBar{Used: "29 MB", Quota: "100 MB", Share: "29%", Width: 29}},
		{57 << 20, 100 << 20, usageBar{Used: "57 MB", Quota: "100 MB", Share: "57%", Width: 57}},
		{58 << 20, 100 << 20, usageBar{Used: "58 MB", Quota: "100 MB", Share: "58%", Width: 58}},
		{50 << 20, 100 << 20, usageBar{Used: "50 MB", Quota: "100 MB", Share: "50%", Width: 50}},
		{90 << 20, 100 << 20, usageBar{Used: "90 MB", Quota: "100 MB", Share: "90%", Width: 90, Close: true}},
		{100 << 20, 100 << 20, usageBar{Used: "100 MB", Quota: "100 MB", Share: "100%", Width: 100, Close: true, Full: true}},
		{250 << 20, 100 << 20, usageBar{Used: "250 MB", Quota: "100 MB", Share: "250%", Width: 100, Close: true, Full: true}},
	} {
		if got := usageOf(c.used, c.quota); got != c.want {
			t.Errorf("usageOf(%d, %d) = %+v, want %+v", c.used, c.quota, got, c.want)
		}
	}
}

func TestTheAccountListEscapesNames(t *testing.T) {
	f := start(t, "", nil)
	ctx := context.Background()
	f.addUser("bob", "bob's password here")
	if err := f.store.SetDisplayName(ctx, f.userID("bob"), `"><script>alert(1)</script>&`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.CreateIdentityUser(ctx, `https://<img src=x>`, "sub-1", "olga", ""); err != nil {
		t.Fatal(err)
	}
	window, _ := f.withAdmin()
	_, page := get(t, window, f.server.URL+"/admin")
	if strings.Contains(page, "<script") || strings.Contains(page, "<img src=x") {
		t.Fatalf("a name is not escaped:\n%s", page)
	}
	if bob := accountRow(t, page, "bob"); !strings.Contains(bob, "&lt;script&gt;alert(1)&lt;/script&gt;&amp;") {
		t.Errorf("bob's display name:\n%s", bob)
	}
}

func TestInitials(t *testing.T) {
	for name, want := range map[string]string{"ada": "AD", "x": "X", "Ada Lovelace": "AL", "dan.brown": "DB", "Ada King of Lovelace": "AL",
		"émile zola": "ÉZ", "E\u0301mile": "E\u0301M", "E\u0301mile Zola": "E\u0301Z", "किरण": "किर", "\u0301": "\u0301", "李 小龙": "李小", "<b>": "B", "---": "?", "": "?"} {
		if got := initials(name); got != want {
			t.Errorf("initials(%q) = %q, want %q", name, got, want)
		}
	}
}

// assets/icons holds the icons the pages use, no more and no fewer; a template that names a missing one fails when
// it runs.
func TestTheIconsAreTheOnesInUse(t *testing.T) {
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range regexp.MustCompile(`\{\{icon "([^"]+)"\}\}`).FindAllStringSubmatch(string(data), -1) {
			used[match[1]] = true
			if _, err := icon(match[1]); err != nil {
				t.Errorf("%s: %v", source, err)
			}
		}
	}
	for name, svg := range icons {
		if !used[name] {
			t.Errorf("assets/icons/%s.svg is not used", name)
		}
		if !strings.Contains(string(svg), `aria-hidden="true"`) || strings.Contains(string(svg), "<!--") {
			t.Errorf("the icon %s: %s", name, svg)
		}
	}
	if _, err := fs.Stat(os.DirFS("assets/icons"), "LICENSE"); err != nil {
		t.Error(err)
	}
	if _, err := icon("no-such-icon"); err == nil {
		t.Error("an unknown icon is no error")
	}
}

func TestUsageByOwner(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("bob", "bob's password here")
	f.addUser("carol", "carol's password here")
	f.storeBytes("bob", "d-00000001", 70)
	f.storeBytes("bob", "d-00000002", 30)
	usage, err := f.store.UsageByOwner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bob", "carol"} {
		one, _ := f.store.Usage(context.Background(), f.userID(name))
		if usage[f.userID(name)] != one {
			t.Errorf("%s uses %d, want %d", name, usage[f.userID(name)], one)
		}
	}
	if len(usage) != 1 {
		t.Errorf("usage of %d accounts, want only those that own decks", len(usage))
	}
}
