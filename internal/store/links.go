package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// A share link lets anyone with an account who has its secret become a member of a document. The secret stays with
// the apps: the server keeps the hash of a proof derived from it, and the document's keys sealed with another key
// derived from it.

// ErrKeysOutdated is returned for joining without the newest key of the document.
var ErrKeysOutdated = errors.New("the newest key of the document is missing")

// ErrTooManyLinks is returned when a document has maxLinks links that still work.
var ErrTooManyLinks = errors.New("too many links")

const maxLinks = 100

// ShareLink is a link to a document. ExpiresAt and UsesLeft are nil for a link without that limit.
type ShareLink struct {
	ID        string
	Role      string
	ProofHash string
	Data      []byte
	CreatedAt time.Time
	ExpiresAt *time.Time
	UsesLeft  *int64
}

// OpenedLink is a link as someone with its secret sees it. MemberRole is the role they have in the document, empty
// when they are no member.
type OpenedLink struct {
	ShareLink
	Doc        Doc
	MemberRole string
}

func optionalTime(ms sql.NullInt64) *time.Time {
	if !ms.Valid {
		return nil
	}
	t := time.UnixMilli(ms.Int64).UTC()
	return &t
}

func optionalCount(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	return &n.Int64
}

// lockDoc makes changes to a document's members, keys and links wait for each other on Postgres; ErrNotFound when
// the document is gone.
func (s *Store) lockDoc(ctx context.Context, tx *sql.Tx, docPK int64) error {
	return s.lockDocRow(ctx, tx, docPK, ` FOR NO KEY UPDATE`)
}

// lockDocToDelete is lockDoc for a transaction that deletes the document. It also waits for uploads that inserted a
// row of the document already, which lockDoc lets run and which would wait for the delete while it waits for them.
func (s *Store) lockDocToDelete(ctx context.Context, tx *sql.Tx, docPK int64) error {
	return s.lockDocRow(ctx, tx, docPK, ` FOR UPDATE`)
}

func (s *Store) lockDocRow(ctx context.Context, tx *sql.Tx, docPK int64, lock string) error {
	query := `SELECT pk FROM docs WHERE pk = ?`
	if s.postgres {
		query += lock
	}
	return notFound(s.row(ctx, tx, query, docPK).Scan(&docPK))
}

// deleteLinks deletes those of the document's links that match the condition, with the space their data takes, and
// tells how many there were. The caller has the document locked.
func (s *Store) deleteLinks(ctx context.Context, tx *sql.Tx, docPK int64, condition string, args ...any) (int, error) {
	args = append([]any{docPK}, args...)
	var links int
	var size int64
	if err := s.row(ctx, tx, `SELECT COUNT(*), COALESCE(SUM(length(data)), 0) FROM doc_links WHERE doc_pk = ? AND `+condition, args...).Scan(&links, &size); err != nil || links == 0 {
		return 0, err
	}
	if err := s.endLinks(ctx, tx, `doc_pk = ? AND `+condition, args...); err != nil {
		return 0, err
	}
	if _, err := s.exec(ctx, tx, `DELETE FROM doc_links WHERE doc_pk = ? AND `+condition, args...); err != nil {
		return 0, err
	}
	_, err := s.exec(ctx, tx, `UPDATE docs SET bytes = bytes - ? WHERE pk = ?`, size, docPK)
	return links, err
}

// endLinks keeps the ids of the links that match the condition from being used again.
func (s *Store) endLinks(ctx context.Context, tx *sql.Tx, condition string, args ...any) error {
	_, err := s.exec(ctx, tx, `INSERT INTO ended_links (id) SELECT id FROM doc_links WHERE `+condition+` ON CONFLICT DO NOTHING`, args...)
	return err
}

// AddLink adds a link the owner made; its data counts for their storage as an update does. ErrConflict when a link of
// that id exists or existed, ErrNotFound when the user does not own the document any more, ErrQuota as for AddUpdate.
func (s *Store) AddLink(ctx context.Context, doc *Doc, ownerID int64, link ShareLink, defaultQuota int64) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// the owner's row before the document's, in the order of the other writes
		if err := s.lockOwner(ctx, tx, doc); err != nil {
			return err
		}
		if err := s.lockDoc(ctx, tx, doc.PK); err != nil {
			return err
		}
		owns, err := s.exists(ctx, tx, `SELECT 1 FROM docs WHERE pk = ? AND owner_id = ?`, doc.PK, ownerID)
		if err != nil {
			return err
		}
		if !owns {
			return ErrNotFound
		}
		if err := s.roomForLink(ctx, tx, doc.PK); err != nil {
			return err
		}
		if err := s.fits(ctx, tx, doc, int64(len(link.Data)), defaultQuota); err != nil {
			return err
		}
		var expires, uses any
		if link.ExpiresAt != nil {
			expires = link.ExpiresAt.UnixMilli()
		}
		if link.UsesLeft != nil {
			uses = *link.UsesLeft
		}
		_, err = s.exec(ctx, tx, `INSERT INTO doc_links (id, doc_pk, role, proof_hash, data, created_at, expires_at, uses_left) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			link.ID, doc.PK, link.Role, link.ProofHash, link.Data, now(), expires, uses)
		if err != nil {
			return err
		}
		// after the insert, which waits for a transaction that is deleting the link of that id
		if ended, err := s.exists(ctx, tx, `SELECT 1 FROM ended_links WHERE id = ?`, link.ID); err != nil {
			return err
		} else if ended {
			return ErrConflict
		}
		_, err = s.exec(ctx, tx, `UPDATE docs SET bytes = bytes + ? WHERE pk = ?`, len(link.Data), doc.PK)
		return err
	})
	if err != nil && uniqueViolation(err) != "" {
		return ErrConflict
	}
	return err
}

// roomForLink deletes the document's links that no longer work once it has maxLinks.
func (s *Store) roomForLink(ctx context.Context, tx *sql.Tx, docPK int64) error {
	var links, dead int
	if err := s.row(ctx, tx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN expires_at <= ? OR uses_left <= 0 THEN 1 ELSE 0 END), 0) FROM doc_links WHERE doc_pk = ?`,
		now(), docPK).Scan(&links, &dead); err != nil {
		return err
	}
	if links < maxLinks {
		return nil
	}
	if dead == 0 {
		return ErrTooManyLinks
	}
	_, err := s.deleteLinks(ctx, tx, docPK, `(expires_at <= ? OR uses_left <= 0)`, now())
	return err
}

// Links lists the document's links, oldest first, also the ones that expired or are used up.
func (s *Store) Links(ctx context.Context, doc *Doc) ([]ShareLink, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, role, data, created_at, expires_at, uses_left FROM doc_links WHERE doc_pk = ? ORDER BY created_at, id`), doc.PK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ShareLink{}
	for rows.Next() {
		var l ShareLink
		var created int64
		var expires, uses sql.NullInt64
		if err := rows.Scan(&l.ID, &l.Role, &l.Data, &created, &expires, &uses); err != nil {
			return nil, err
		}
		l.CreatedAt, l.ExpiresAt, l.UsesLeft = time.UnixMilli(created).UTC(), optionalTime(expires), optionalCount(uses)
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteLink revokes a link: once it returns, nobody joins through it any more. ErrNotFound when the document has none
// of that id.
func (s *Store) DeleteLink(ctx context.Context, doc *Doc, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.lockDoc(ctx, tx, doc.PK); err != nil {
			return err
		}
		n, err := s.deleteLinks(ctx, tx, doc.PK, `id = ?`, id)
		if err == nil && n == 0 {
			return ErrNotFound
		}
		return err
	})
}

// OpenLink finds the link for a user who shows the proof with the given hash. Every reason not to let them in is
// ErrNotFound: no such link, a wrong proof, expired, used up, the owner's account disabled, or one of the two
// blocked the other. A member still opens a link that is used up, so an app that lost the answer to joining can ask
// again.
func (s *Store) OpenLink(ctx context.Context, id, proofHash string, user *User) (*OpenedLink, error) {
	return s.openLink(ctx, s.db, id, proofHash, user)
}

func (s *Store) openLink(ctx context.Context, db queryer, id, proofHash string, user *User) (*OpenedLink, error) {
	var l OpenedLink
	var created int64
	var expires, uses sql.NullInt64
	var disabled int
	var memberRole sql.NullString
	err := s.row(ctx, db, `SELECT l.id, l.role, l.proof_hash, l.data, l.created_at, l.expires_at, l.uses_left, d.pk, d.id, d.owner_id, u.name, u.disabled,
		(SELECT m.role FROM doc_members m WHERE m.doc_pk = d.pk AND m.user_id = ?)
		FROM doc_links l JOIN docs d ON d.pk = l.doc_pk JOIN users u ON u.id = d.owner_id WHERE l.id = ?`, user.ID, id).
		Scan(&l.ID, &l.Role, &l.ProofHash, &l.Data, &created, &expires, &uses, &l.Doc.PK, &l.Doc.ID, &l.Doc.OwnerID, &l.Doc.Owner, &disabled, &memberRole)
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return nil, err
	}
	if missing {
		l.ProofHash = strings.Repeat("0", len(proofHash))
	}
	if proves := subtle.ConstantTimeCompare([]byte(l.ProofHash), []byte(proofHash)) == 1; !proves || missing {
		return nil, ErrNotFound
	}
	l.CreatedAt, l.ExpiresAt, l.UsesLeft, l.MemberRole = time.UnixMilli(created).UTC(), optionalTime(expires), optionalCount(uses), memberRole.String
	expired := expires.Valid && expires.Int64 <= now()
	usedUp := uses.Valid && uses.Int64 <= 0 && l.MemberRole == ""
	if expired || usedUp || disabled != 0 {
		return nil, ErrNotFound
	}
	blocked, err := s.blockedBetween(ctx, db, user, l.Doc.OwnerID, l.Doc.Owner)
	if err != nil {
		return nil, err
	}
	if blocked {
		return nil, ErrNotFound
	}
	return &l, nil
}

// blockedBetween tells whether one of the two blocked the other.
func (s *Store) blockedBetween(ctx context.Context, db queryer, user *User, otherID int64, otherName string) (bool, error) {
	return s.exists(ctx, db, `SELECT 1 FROM user_blocks WHERE (user_id = ? AND (blocked_id = ? OR (blocked_id IS NULL AND name = ?)))
		OR (user_id = ? AND (blocked_id = ? OR (blocked_id IS NULL AND name = ?)))`, user.ID, otherID, otherName, otherID, user.ID, user.Name)
}

// Join makes the user a member through a link, with the document's keys wrapped for them and the memberProof their
// app made (empty for none; one given again replaces the one before), and takes one of the
// link's uses. It returns the role they have now and whether they were no member before. A member keeps their role,
// takes no use and only gets the keys they lack. An open invitation to the document ends; when it offered write,
// they get that, and without a memberProof they keep the proof stored with it. Errors: ErrNotFound as OpenLink, ErrConflict when the user has another document of that id,
// ErrKeysOutdated when the keys lack the document's newest.
func (s *Store) Join(ctx context.Context, id, proofHash string, user *User, keys []DocKey, memberProof string) (link *OpenedLink, joined bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		joined = false
		if link, err = s.openLink(ctx, tx, id, proofHash, user); err != nil {
			return err
		}
		if err := s.lockDoc(ctx, tx, link.Doc.PK); err != nil {
			return err
		}
		// again, for what a removal, a new key or another join changed before the lock
		if link, err = s.openLink(ctx, tx, id, proofHash, user); err != nil {
			return err
		}
		known, err := s.ownersKeys(ctx, tx, &link.Doc)
		if err != nil {
			return err
		}
		if link.MemberRole != "" {
			if memberProof != "" {
				if _, err := s.exec(ctx, tx, `UPDATE doc_members SET proof = ? WHERE doc_pk = ? AND user_id = ?`, memberProof, link.Doc.PK, user.ID); err != nil {
					return err
				}
			}
			return s.addMissingKeys(ctx, tx, link.Doc.PK, user.ID, known, keys)
		}
		if taken, err := s.exists(ctx, tx, `SELECT 1 FROM doc_members WHERE user_id = ? AND doc_id = ?`, user.ID, link.Doc.ID); err != nil {
			return err
		} else if taken {
			return ErrConflict
		}
		if len(known) == 0 || !hasKey(keys, known[0]) {
			return ErrKeysOutdated
		}
		if link.UsesLeft != nil {
			n, err := s.exec(ctx, tx, `UPDATE doc_links SET uses_left = uses_left - 1 WHERE id = ? AND uses_left > 0`, id)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrNotFound
			}
		}
		var invitedProof string
		if link.MemberRole, invitedProof, err = s.endInvitation(ctx, tx, link.Doc.PK, user.ID, link.Role); err != nil {
			return err
		}
		if memberProof == "" {
			memberProof = invitedProof
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role, proof) VALUES (?, ?, ?, ?, ?)`, link.Doc.PK, user.ID, link.Doc.ID, link.MemberRole, memberProof); err != nil {
			return err
		}
		joined = true
		return s.putDocKeys(ctx, tx, link.Doc.PK, user.ID, onlyKnown(keys, known))
	})
	if err != nil {
		return nil, false, err
	}
	return link, joined, nil
}

// ownersKeys lists the ids of the document's keys, the newest first. The owner has a copy of each; one that only
// another member has is not a key the owner gave the document.
func (s *Store) ownersKeys(ctx context.Context, tx *sql.Tx, doc *Doc) ([]string, error) {
	return s.keyIDs(ctx, tx, doc.PK, doc.OwnerID)
}

// keyIDs lists the keys the user has a copy of, in the order of DocKeys.
func (s *Store) keyIDs(ctx context.Context, tx *sql.Tx, docPK, userID int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT key_id FROM doc_keys WHERE doc_pk = ? AND user_id = ? ORDER BY created_at DESC, key_id`), docPK, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func hasKey(keys []DocKey, id string) bool {
	return slices.ContainsFunc(keys, func(k DocKey) bool { return k.ID == id })
}

func onlyKnown(keys []DocKey, known []string) []DocKey {
	var out []DocKey
	for _, k := range keys {
		if slices.Contains(known, k.ID) {
			out = append(out, k)
		}
	}
	return out
}

func (s *Store) addMissingKeys(ctx context.Context, tx *sql.Tx, docPK, userID int64, known []string, keys []DocKey) error {
	have, err := s.keyIDs(ctx, tx, docPK, userID)
	if err != nil {
		return err
	}
	var missing []DocKey
	for _, k := range onlyKnown(keys, known) {
		if !slices.Contains(have, k.ID) {
			missing = append(missing, k)
		}
	}
	return s.putDocKeys(ctx, tx, docPK, userID, missing)
}

// endInvitation ends an open invitation of the user who joins through a link with the given role, and returns the role
// they join with and the proof stored with the invitation.
func (s *Store) endInvitation(ctx context.Context, tx *sql.Tx, docPK, userID int64, linkRole string) (role, proof string, err error) {
	var invited string
	err = s.row(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ? RETURNING role, proof`, docPK, userID).Scan(&invited, &proof)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	if invited == "write" {
		return "write", proof, nil
	}
	return linkRole, proof, nil
}

// changeRole changes the role of a member who is not the owner, and tells whether there is one. Someone who loses
// write may know a link that gives it, so those links go too.
func (s *Store) changeRole(ctx context.Context, tx *sql.Tx, docPK, userID int64, role string) (bool, error) {
	if role != "write" {
		if _, err := s.deleteLinks(ctx, tx, docPK, `role = 'write'
			AND EXISTS (SELECT 1 FROM doc_members m WHERE m.doc_pk = ? AND m.user_id = ? AND m.role = 'write')`, docPK, userID); err != nil {
			return false, err
		}
	}
	n, err := s.exec(ctx, tx, `UPDATE doc_members SET role = ? WHERE doc_pk = ? AND user_id = ? AND role <> 'owner'`, role, docPK, userID)
	return n > 0, err
}
