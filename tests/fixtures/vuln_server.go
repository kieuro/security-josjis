package fixtures

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
)

func insecureClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func insecureHandler(db *sql.DB, verifyAuth func(*http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = verifyAuth(r)
		query := fmt.Sprintf("SELECT id FROM items WHERE name = '%s'", r.URL.Query().Get("q"))
		_, _ = db.Query(query)
		w.WriteHeader(http.StatusOK)
	}
}
