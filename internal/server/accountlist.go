package server

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// How the administration page lists the accounts: their order, the overview above them, and their avatars.

const (
	sortStorage = "storage"
	sortName    = "name"
	sortSignIn  = "sign-in"
)

// adminSort is one of the links that sort the accounts.
type adminSort struct {
	Label, Href string
	On          bool
}

// accountSort reads the order from the address; anything unknown is the default, the largest storage first.
func accountSort(value string) string {
	if value == sortName || value == sortSignIn {
		return value
	}
	return sortStorage
}

// sortLinks keeps the page of the audit log, which starts before the given event, or is the newest for 0.
func sortLinks(current string, before int64) []adminSort {
	link := func(label, order string) adminSort {
		address := url.URL{Path: "/admin", RawQuery: placeQuery(order, before), Fragment: "accounts"}
		return adminSort{Label: label, Href: address.String(), On: current == order}
	}
	return []adminSort{link("Storage", sortStorage), link("Name", sortName), link("Last sign-in", sortSignIn)}
}

// placeQuery names an order of the accounts and a page of the audit log; empty for the defaults.
func placeQuery(order string, before int64) string {
	query := url.Values{}
	if before > 0 {
		query.Set("before", strconv.FormatInt(before, 10))
	}
	if order != sortStorage && order != "" {
		query.Set("sort", order)
	}
	return query.Encode()
}

// PlaceQuery keeps the order and the page of the audit log in links and redirects.
func (p *adminPage) PlaceQuery(separator string) string {
	query := placeQuery(p.Sort, p.Audit.Before)
	if query == "" {
		return ""
	}
	return separator + query
}

// SortQuery keeps the order in links and forms of the page; empty for the default.
func (p *adminPage) SortQuery(separator string) string {
	if p.Sort == sortStorage || p.Sort == "" {
		return ""
	}
	return separator + "sort=" + p.Sort
}

// sortAccounts orders the accounts, which come sorted by name: equal ones stay in that order.
func sortAccounts(users []*store.User, usage map[int64]int64, by string) {
	switch by {
	case sortStorage:
		slices.SortStableFunc(users, func(a, b *store.User) int { return cmp.Compare(usage[b.ID], usage[a.ID]) })
	case sortSignIn:
		slices.SortStableFunc(users, func(a, b *store.User) int { return b.LastSignIn.Compare(a.LastSignIn) })
	}
}

// adminOverview is what the page counts at the top. Accounts that wait for approval count only as waiting.
type adminOverview struct {
	Used                               string
	Accounts, Admins, Blocked, Waiting int
}

func overviewOf(users []*store.User, usage map[int64]int64) adminOverview {
	var out adminOverview
	var used int64
	for _, u := range users {
		used += usage[u.ID]
		if u.Pending {
			out.Waiting++
			continue
		}
		out.Accounts++
		if u.Role == store.RoleAdmin {
			out.Admins++
		}
		if u.Disabled {
			out.Blocked++
		}
	}
	out.Used = humanBytes(used)
	return out
}

// avatar stands in for a picture: initials on one of the tints of pages.css.
type avatar struct {
	Initials string
	Tint     int64
}

const avatarTints = 5

func avatarOf(u *store.User) avatar {
	name := u.DisplayName
	if name == "" {
		name = u.Name
	}
	return avatar{Initials: initials(name), Tint: u.ID % avatarTints}
}

// initials takes the first letters of the first and the last word, or the first two of a single word.
func initials(name string) string {
	words := strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) })
	if len(words) == 0 {
		return "?"
	}
	first, rest := cutLetter(words[0])
	if len(words) > 1 {
		rest = words[len(words)-1]
	}
	second, _ := cutLetter(rest)
	return strings.ToUpper(first + second)
}

// cutLetter splits a word after its first letter and the marks that belong to it.
func cutLetter(word string) (letter, rest string) {
	for i, r := range word {
		if i > 0 && !unicode.IsMark(r) {
			return word[:i], word[i:]
		}
	}
	return word, ""
}
