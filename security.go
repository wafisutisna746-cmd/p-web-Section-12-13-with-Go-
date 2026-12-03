package main

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// 1. Login Rate Limiter (maks 5 kali gagal per IP dalam 1 menit)
type attemptInfo struct {
	count   int
	resetAt time.Time
}

var (
	loginAttempts = map[string]*attemptInfo{}
	attemptsMu    sync.Mutex
)

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isLoginBlocked(ip string) bool {
	attemptsMu.Lock()
	defer attemptsMu.Unlock()

	info, ok := loginAttempts[ip]
	if !ok {
		return false
	}
	if time.Now().After(info.resetAt) {
		delete(loginAttempts, ip)
		return false
	}
	return info.count >= 5
}

func recordFailedLogin(ip string) {
	attemptsMu.Lock()
	defer attemptsMu.Unlock()

	now := time.Now()
	info, ok := loginAttempts[ip]
	if !ok || now.After(info.resetAt) {
		loginAttempts[ip] = &attemptInfo{count: 1, resetAt: now.Add(time.Minute)}
		return
	}
	info.count++
}

func clearFailedLogins(ip string) {
	attemptsMu.Lock()
	delete(loginAttempts, ip)
	attemptsMu.Unlock()
}

// 2. Security Headers + Body Size Limit Middleware (1 MB max)
func securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; "+
				"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "+
				"script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "+
				"font-src 'self' https://cdn.jsdelivr.net;")

		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB
		next.ServeHTTP(w, r)
	})
}