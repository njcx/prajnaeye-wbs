// Command vulnapp is an intentionally vulnerable web service used for
// exercising the prajnaeye-wbs audit agent. Do not deploy it.
package main

import (
	"log"
	"net/http"

	"example.com/vulnapp/internal/handler"
)

func main() {
	http.HandleFunc("/user", handler.GetUser)
	http.HandleFunc("/user-safe", handler.GetUserSafe)
	http.HandleFunc("/file", handler.DownloadFile)
	http.HandleFunc("/ping", handler.Ping)
	log.Println("listening on :8080")
	if err := http.ListenAndServe(":8080", nil); err != nil {
		log.Fatal(err)
	}
}
