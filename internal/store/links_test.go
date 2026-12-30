package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestTheMigrationCountsTheLinksThatAreThere(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:slices.IndexFunc(all, func(m string) bool { return strings.Contains(m, "FROM doc_links WHERE doc_pk = docs.pk") })]
	s, err := Open(ctx, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	ada, err := s.CreateUser(ctx, "ada", "", "hash")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"d-11111111-2222-4333-8444-555555555555", "s-11111111-2222-4333-8444-555555555555"} {
		doc, err := docFromBefore(ctx, s, ada.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddUpdate(ctx, doc, "", []byte("card"), 0); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(id, "s-") {
			if _, err := s.Exec(ctx, "INSERT INTO doc_links (id, doc_pk, role, proof_hash, data, created_at) VALUES ('a', ?, 'read', '', ?, 1)", doc.PK, []byte("sealed")); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.Close()
	migrations = all
	if s, err = Open(ctx, "", dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if used, err := s.Usage(ctx, ada.ID); err != nil || used != int64(2*len("card")+len("sealed")) {
		t.Fatalf("the storage used after the migration: %d %v", used, err)
	}
}

func TestTheShareLinksMigrationKeepsWhatIsThere(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:slices.IndexFunc(all, func(m string) bool { return strings.Contains(m, "CREATE TABLE doc_links") })]
	s, err := Open(ctx, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	ada, err := s.CreateUser(ctx, "ada", "", "hash")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := docFromBefore(ctx, s, ada.ID, "d-11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUpdate(ctx, doc, "", []byte("card"), 0); err != nil {
		t.Fatal(err)
	}
	s.Close()
	migrations = all
	if s, err = Open(ctx, "", dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if updates, _, _, err := s.Updates(ctx, doc, 0, 1<<20); err != nil || len(updates) != 1 || string(updates[0].Data) != "card" {
		t.Fatalf("the updates after the migration: %v %v", updates, err)
	}
	link := ShareLink{ID: strings.Repeat("a", 32), Role: "read", ProofHash: strings.Repeat("0", 64), Data: []byte("sealed")}
	if err := s.AddLink(ctx, doc, ada.ID, link, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.AddLink(ctx, doc, ada.ID, link, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("a link of the same id: %v", err)
	}
	// a proof whose hash is what an unknown link is compared with opens nothing
	if _, err := s.OpenLink(ctx, strings.Repeat("b", 32), strings.Repeat("0", 64), ada); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown link: %v", err)
	}
	if n, err := s.Exec(ctx, "DELETE FROM docs WHERE pk = ?", doc.PK); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if links, err := s.Links(ctx, doc); err != nil || len(links) != 0 {
		t.Fatalf("the links of a deleted document: %v %v", links, err)
	}
}

// docFromBefore makes a document in a database from before the later migrations, which EnsureDoc needs.
func docFromBefore(ctx context.Context, s *Store, owner int64, id string) (*Doc, error) {
	if _, err := s.Exec(ctx, "INSERT INTO docs (id, owner_id, created_at) VALUES (?, ?, 1)", id, owner); err != nil {
		return nil, err
	}
	if _, err := s.Exec(ctx, "INSERT INTO doc_members (doc_pk, user_id, doc_id, role) SELECT pk, owner_id, id, 'owner' FROM docs WHERE id = ?", id); err != nil {
		return nil, err
	}
	return s.Doc(ctx, owner, id)
}
