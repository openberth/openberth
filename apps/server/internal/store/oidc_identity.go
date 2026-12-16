package store

import "database/sql"

// GetUserByOIDC returns the user bound to the given IdP identity, or nil.
func (s *Store) GetUserByOIDC(issuer, subject string) (*User, error) {
	if subject == "" {
		return nil, nil
	}
	var id string
	err := s.db.QueryRow(
		"SELECT id FROM users WHERE oidc_issuer = ? AND oidc_subject = ?", issuer, subject,
	).Scan(&id)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.GetUserByID(id)
}

// GetOIDCBinding returns the IdP identity bound to a user ("" if unbound).
func (s *Store) GetOIDCBinding(userID string) (issuer, subject string, err error) {
	err = s.db.QueryRow(
		"SELECT COALESCE(oidc_issuer,''), COALESCE(oidc_subject,'') FROM users WHERE id = ?", userID,
	).Scan(&issuer, &subject)
	if err == sql.ErrNoRows {
		return "", "", nil
	}
	return issuer, subject, err
}

// BindOIDC records the IdP identity for a user. It only binds a user that
// is not bound yet, and reports whether the binding was written.
func (s *Store) BindOIDC(userID, issuer, subject string) (bool, error) {
	res, err := s.db.Exec(
		"UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ? AND COALESCE(oidc_subject,'') = ''",
		issuer, subject, userID,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SetOIDCBinding records the IdP identity for a user, replacing any previous
// binding. Used when an administrator has switched identity providers and an
// account is re-linked under the new issuer.
func (s *Store) SetOIDCBinding(userID, issuer, subject string) error {
	_, err := s.db.Exec("UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ?", issuer, subject, userID)
	return err
}
