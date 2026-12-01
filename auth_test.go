package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccountLifecycle(t *testing.T) {
	data := t.TempDir()
	store, err := openAccounts(data)
	if err != nil {
		t.Fatal(err)
	}
	handler := newHandler(store, t.TempDir(), true)
	send := func(method, path, body string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d (%s), want %d", method, path, w.Code, w.Body.String(), want)
		}
		return w
	}

	const signup = `{"email":" Person@Example.COM ","password":"一二三四五六七八"}`
	send("GET", "/api/me", "", nil, 401)
	w := send("POST", "/api/register", signup, nil, 201)
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("unexpected session cookie attributes")
	}
	w = send("GET", "/api/me", "", cookie, 200)
	var response struct{ User struct{ Email string } }
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.User.Email != "person@example.com" {
		t.Fatalf("unexpected account: %s", w.Body.String())
	}
	send("POST", "/api/register", signup, nil, 409)
	send("POST", "/api/login", `{"email":"person@example.com","password":"password"}`, nil, 401)
	send("POST", "/api/logout", "", cookie, 204)
	send("GET", "/api/me", "", cookie, 401)

	reopened, err := openAccounts(data)
	if err != nil {
		t.Fatal(err)
	}
	handler = newHandler(reopened, t.TempDir(), false)
	w = send("POST", "/api/login", signup, nil, 200)
	send("GET", "/api/me", "", w.Result().Cookies()[0], 200)
}

func TestConcurrentRegistration(t *testing.T) {
	store, err := openAccounts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- store.register("hello@example.com", "夏日里的海边小镇") }()
	}
	first, second := <-results, <-results
	if !((first == nil && errors.Is(second, fs.ErrExist)) || (second == nil && errors.Is(first, fs.ErrExist))) {
		t.Fatalf("concurrent signups: %v, %v", first, second)
	}
}

func TestRejectInvalidSignup(t *testing.T) {
	store, err := openAccounts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := newHandler(store, t.TempDir(), false)
	cases := []struct {
		body, origin string
		status       int
	}{
		{`{"email":"invalid","password":"password"}`, "", 400},
		{`{"email":"a@b.com","password":"三个字"}`, "", 400},
		{`{"email":"a@b.com","password":"password"}{}`, "", 400},
		{`{"email":"a@b.com","password":"password"}`, "https://other.example", 403},
	}
	for _, tc := range cases {
		r := httptest.NewRequest("POST", "/api/register", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var response struct{ Error string }
		if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Error == "" {
			t.Errorf("expected JSON error %d, got %d (%s)", tc.status, w.Code, w.Body.String())
		}
	}
}
