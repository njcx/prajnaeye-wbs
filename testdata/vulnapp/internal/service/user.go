// Package service contains business logic for user lookups.
package service

import "example.com/vulnapp/internal/store"

// GetUserByID builds a SQL statement by concatenating the user supplied id.
func GetUserByID(id string) (string, error) {
	query := "SELECT id, name FROM users WHERE id = '" + id + "'"
	return store.FindUser(query)
}

// GetUserByIDSafe uses a parameterized statement.
func GetUserByIDSafe(id string) (string, error) {
	query := "SELECT id, name FROM users WHERE id = ?"
	return store.FindUserArgs(query, id)
}
