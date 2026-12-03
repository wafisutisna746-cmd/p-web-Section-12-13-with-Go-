package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

const sessionTTL = 30 * time.Minute

type Session struct {
	UserID    int
	Username  string
	Role      string
	CSRFToken string
	ExpiresAt time.Time
}

func (s Session) IsAdmin() bool {
	return s.Role == "admin"
}

var (
	sessions   = map[string]Session{}
	sessionsMu sync.RWMutex
)

func newToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func createSession(w http.ResponseWriter, s Session) Session {
	token := newToken()
	s.CSRFToken = newToken()
	s.ExpiresAt = time.Now().Add(sessionTTL)

	sessionsMu.Lock()
	sessions[token] = s
	sessionsMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return s
}

func currentSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie("session_id")
	if err != nil {
		return Session{}, false
	}

	sessionsMu.Lock()
	defer sessionsMu.Unlock()

	s, ok := sessions[c.Value]
	if !ok {
		return Session{}, false
	}
	if time.Now().After(s.ExpiresAt) {
		delete(sessions, c.Value)
		return Session{}, false
	}
	s.ExpiresAt = time.Now().Add(sessionTTL)
	sessions[c.Value] = s
	return s, true
}

func destroySession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session_id"); err == nil {
		sessionsMu.Lock()
		delete(sessions, c.Value)
		sessionsMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})
}

func validCSRF(s Session, provided string) bool {
	if s.CSRFToken == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.CSRFToken), []byte(provided)) == 1
}

type protectedHandler func(w http.ResponseWriter, r *http.Request, s Session)

func requireLogin(next protectedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := currentSession(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if !validCSRF(s, r.FormValue("csrf_token")) {
				http.Error(w, "403 Forbidden: Invalid CSRF token.", http.StatusForbidden)
				return
			}
		}
		next(w, r, s)
	}
}

func requireAdmin(next protectedHandler) http.HandlerFunc {
	return requireLogin(func(w http.ResponseWriter, r *http.Request, s Session) {
		if !s.IsAdmin() {
			http.Error(w, "403 Forbidden: Admins only.", http.StatusForbidden)
			return
		}
		next(w, r, s)
	})
}