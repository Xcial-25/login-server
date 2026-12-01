package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"sync"
	"time"
)

const sessionName = "login_session"
const sessionLifetime = 24 * time.Hour

type session struct {
	email   string
	expires time.Time
}

type sessions struct {
	mu          sync.Mutex
	entries     map[[32]byte]session
	nextCleanup time.Time
	forceSecure bool
}

func (s *sessions) setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionName, Value: value, Path: "/", MaxAge: maxAge, Expires: expires,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.forceSecure || r.TLS != nil,
	})
}

func (s *sessions) start(w http.ResponseWriter, r *http.Request, email string) {
	secret := make([]byte, 32)
	rand.Read(secret)
	token := base64.RawURLEncoding.EncodeToString(secret)
	now := time.Now()
	expires := now.Add(sessionLifetime)
	s.mu.Lock()
	if now.After(s.nextCleanup) {
		for key, entry := range s.entries {
			if !entry.expires.After(now) {
				delete(s.entries, key)
			}
		}
		s.nextCleanup = now.Add(time.Hour)
	}
	if old, err := r.Cookie(sessionName); err == nil {
		delete(s.entries, sha256.Sum256([]byte(old.Value)))
	}
	s.entries[sha256.Sum256([]byte(token))] = session{email: email, expires: expires}
	s.mu.Unlock()
	s.setCookie(w, r, token, int(sessionLifetime.Seconds()), expires)
}

func (s *sessions) current(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(sessionName)
	if err != nil {
		return "", false
	}
	key := sha256.Sum256([]byte(cookie.Value))
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok || !entry.expires.After(time.Now()) {
		delete(s.entries, key)
		return "", false
	}
	return entry.email, true
}

func (s *sessions) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionName); err == nil {
		s.mu.Lock()
		delete(s.entries, sha256.Sum256([]byte(cookie.Value)))
		s.mu.Unlock()
	}
	s.setCookie(w, r, "", -1, time.Unix(1, 0))
	w.WriteHeader(http.StatusNoContent)
}
