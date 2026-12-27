package handler

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

var baseDir = "/var/www/files"

// DownloadFile serves a file chosen by the "name" query parameter.
// The parameter is joined into the base directory without normalization.
func DownloadFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fullPath := filepath.Join(baseDir, name)
	f, err := os.Open(fullPath)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	io.Copy(w, f)
}

// Ping runs the system ping utility with a host from the request.
func Ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, err := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	if err != nil {
		http.Error(w, "ping failed", http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "%s", out)
}
