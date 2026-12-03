package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type LoginPage struct {
	Username string
	Error    string
}

func authenticate(username, password string) (Session, bool, error) {
	var id int
	var hash, role string
	err := db.QueryRow("SELECT id, password, role FROM users WHERE username = ?", username).
		Scan(&id, &hash, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return Session{}, false, nil
	}
	return Session{UserID: id, Username: username, Role: role}, true, nil
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if _, ok := currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if r.Method == http.MethodGet {
		renderTemplate(w, "login.html", LoginPage{})
		return
	}

	ip := clientIP(r)
	if isLoginBlocked(ip) {
		renderTemplate(w, "login.html", LoginPage{
			Error: "Too many failed attempts. Please wait 1 minute.",
		})
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	s, ok, err := authenticate(username, password)
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	if !ok {
		recordFailedLogin(ip)
		renderTemplate(w, "login.html", LoginPage{
			Username: username,
			Error:    "Invalid username or password.",
		})
		return
	}

	clearFailedLogins(ip)
	createSession(w, s)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	destroySession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}