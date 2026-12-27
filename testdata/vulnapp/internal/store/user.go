// Package store contains database access helpers.
package store

import "database/sql"

var db *sql.DB

// FindUser executes an arbitrary SQL query string against the users table.
func FindUser(query string) (string, error) {
	rows, err := db.Query(query)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var name string
	if rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
	}
	return name, nil
}

// FindUserArgs executes a parameterized query.
func FindUserArgs(query string, id string) (string, error) {
	rows, err := db.Query(query, id)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var name string
	if rows.Next() {
		if err := rows.Scan(&name); err != nil {
			return "", err
		}
	}
	return name, nil
}
