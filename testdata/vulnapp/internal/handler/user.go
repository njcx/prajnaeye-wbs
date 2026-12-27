// Package handler contains HTTP entry points.
package handler

import (
	"fmt"
	"net/http"

	"example.com/vulnapp/internal/service"
)

// GetUser returns a user looked up by the "id" query parameter.
// The parameter is passed straight into the service layer.
func GetUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	name, err := service.GetUserByID(id)
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "user: %s", name)
}

// GetUserSafe returns a user using the parameterized lookup.
func GetUserSafe(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	name, err := service.GetUserByIDSafe(id)
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "user: %s", name)
}
