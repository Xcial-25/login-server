package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func newTestApp(t *testing.T) (accountStore, http.Handler, string) {
	t.Helper()
	data := t.TempDir()
	store, err := openAccounts(data)
	if err != nil {
		t.Fatal(err)
	}
	return store, newHandler(store, t.TempDir(), false), data
}

func post(t *testing.T, h http.Handler, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decodeUser(t *testing.T, w *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var response struct {
		User struct{ Email, Nickname string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode user: %v (%s)", err, w.Body.String())
	}
	return response.User.Email, response.User.Nickname
}

func decodeError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var response struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode error: %v (%s)", err, w.Body.String())
	}
	return response.Error
}

func writeLegacyRecord(t *testing.T, store accountStore, email, password string) {
	t.Helper()
	if err := store.register(email, password); err != nil {
		t.Fatal(err)
	}
	path := store.path(email)
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(payload, &record); err != nil {
		t.Fatal(err)
	}
	if _, ok := record["nickname"]; !ok {
		t.Fatal("new record unexpectedly has no nickname key")
	}
	delete(record, "nickname")
	updated, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, updated, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterWithNickname(t *testing.T) {
	_, handler, _ := newTestApp(t)
	body := `{"email":"person@example.com","password":"12345678","nickname":"小门"}`
	w := post(t, handler, "/api/register", body, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("got %d (%s), want 201", w.Code, w.Body.String())
	}
	email, nickname := decodeUser(t, w)
	if email != "person@example.com" || nickname != "小门" {
		t.Fatalf("unexpected user: %s", w.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing login_session cookie")
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.MaxAge != 86400 {
		t.Fatalf("unexpected session cookie: %+v", cookie)
	}
}

func TestRegisterNicknameDefaults(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"omitted", `{"email":"person@example.com","password":"12345678"}`},
		{"empty", `{"email":"person@example.com","password":"12345678","nickname":""}`},
		{"null", `{"email":"person@example.com","password":"12345678","nickname":null}`},
		{"spaces", `{"email":"person@example.com","password":"12345678","nickname":"   "}`},
		{"fullwidth spaces", `{"email":"person@example.com","password":"12345678","nickname":"\u3000\u3000"}`},
		{"normalized email", `{"email":" Person@Example.COM ","password":"12345678"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, handler, _ := newTestApp(t)
			w := post(t, handler, "/api/register", tc.body, nil)
			if w.Code != http.StatusCreated {
				t.Fatalf("got %d (%s), want 201", w.Code, w.Body.String())
			}
			email, nickname := decodeUser(t, w)
			if email != "person@example.com" {
				t.Fatalf("email = %q, want person@example.com", email)
			}
			if nickname != "person" {
				t.Fatalf("nickname = %q, want person", nickname)
			}
		})
	}
}

func TestRegisterNicknameTrims(t *testing.T) {
	cases := []struct{ raw, want string }{
		{" 小门 ", "小门"},
		{"小 门", "小 门"},
	}
	for _, tc := range cases {
		_, handler, _ := newTestApp(t)
		body, err := json.Marshal(map[string]string{
			"email": "person@example.com", "password": "12345678", "nickname": tc.raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		w := post(t, handler, "/api/register", string(body), nil)
		if w.Code != http.StatusCreated {
			t.Fatalf("got %d (%s), want 201", w.Code, w.Body.String())
		}
		if _, nickname := decodeUser(t, w); nickname != tc.want {
			t.Fatalf("nickname = %q, want %q", nickname, tc.want)
		}
	}
}

func TestRegisterNicknameLengthBoundary(t *testing.T) {
	withEmoji := func(n int) string {
		body, err := json.Marshal(map[string]string{
			"email": "person@example.com", "password": "12345678", "nickname": strings.Repeat("🙂", n),
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	t.Run("32", func(t *testing.T) {
		_, handler, _ := newTestApp(t)
		w := post(t, handler, "/api/register", withEmoji(32), nil)
		if w.Code != http.StatusCreated {
			t.Fatalf("got %d (%s), want 201", w.Code, w.Body.String())
		}
		if _, nickname := decodeUser(t, w); nickname != strings.Repeat("🙂", 32) {
			t.Fatalf("unexpected nickname %q", nickname)
		}
	})
	t.Run("33", func(t *testing.T) {
		_, handler, _ := newTestApp(t)
		w := post(t, handler, "/api/register", withEmoji(33), nil)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("got %d (%s), want 400", w.Code, w.Body.String())
		}
		if got := decodeError(t, w); got != "昵称不能超过 32 个字符。" {
			t.Fatalf("error = %q", got)
		}
	})
}

func TestRegisterNicknameRejectsControlChars(t *testing.T) {
	cases := []string{"小\n门", "a\tb", "a\u007fb", "a\rb"}
	for _, raw := range cases {
		_, handler, _ := newTestApp(t)
		body, err := json.Marshal(map[string]string{
			"email": "person@example.com", "password": "12345678", "nickname": raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		w := post(t, handler, "/api/register", string(body), nil)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("nickname %q: got %d (%s), want 400", raw, w.Code, w.Body.String())
		}
		if got := decodeError(t, w); got != "昵称不能包含控制字符。" {
			t.Fatalf("nickname %q: error = %q", raw, got)
		}
	}
}

func TestRegisterDuplicateKeepsNickname(t *testing.T) {
	_, handler, _ := newTestApp(t)
	first := `{"email":"person@example.com","password":"12345678","nickname":"小门"}`
	second := `{"email":"person@example.com","password":"12345678","nickname":"别的"}`
	if w := post(t, handler, "/api/register", first, nil); w.Code != http.StatusCreated {
		t.Fatalf("first: got %d (%s), want 201", w.Code, w.Body.String())
	}
	w := post(t, handler, "/api/register", second, nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("second: got %d (%s), want 409", w.Code, w.Body.String())
	}
	if got := decodeError(t, w); got != "该邮箱已注册，请直接登录。" {
		t.Fatalf("error = %q", got)
	}
	login := `{"email":"person@example.com","password":"12345678"}`
	w = post(t, handler, "/api/login", login, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login: got %d (%s), want 200", w.Code, w.Body.String())
	}
	if _, nickname := decodeUser(t, w); nickname != "小门" {
		t.Fatalf("nickname = %q, want 小门", nickname)
	}
}

func TestLoginAcceptsAndIgnoresNickname(t *testing.T) {
	store, handler, _ := newTestApp(t)
	signup := `{"email":"person@example.com","password":"12345678","nickname":"小门"}`
	if w := post(t, handler, "/api/register", signup, nil); w.Code != http.StatusCreated {
		t.Fatalf("register: got %d (%s), want 201", w.Code, w.Body.String())
	}

	bodies := []string{
		`{"email":"person@example.com","password":"12345678","nickname":"新昵称"}`,
	}
	long, err := json.Marshal(map[string]string{
		"email": "person@example.com", "password": "12345678", "nickname": strings.Repeat("🙂", 33),
	})
	if err != nil {
		t.Fatal(err)
	}
	bodies = append(bodies, string(long))

	for _, body := range bodies {
		w := post(t, handler, "/api/login", body, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("login: got %d (%s), want 200", w.Code, w.Body.String())
		}
		if _, nickname := decodeUser(t, w); nickname != "小门" {
			t.Fatalf("nickname = %q, want 小门", nickname)
		}
	}
	stored, err := store.nicknameOf("person@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if stored != "小门" {
		t.Fatalf("stored nickname = %q, want 小门", stored)
	}
}

func TestLoginRejectsOtherUnknownFields(t *testing.T) {
	store, handler, _ := newTestApp(t)
	if err := store.register("person@example.com", "12345678"); err != nil {
		t.Fatal(err)
	}
	body := `{"email":"person@example.com","password":"12345678","name":"x"}`
	w := post(t, handler, "/api/login", body, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("got %d (%s), want 400", w.Code, w.Body.String())
	}
	if got := decodeError(t, w); got != "请求内容格式有误。" {
		t.Fatalf("error = %q", got)
	}
}

func TestMeReturnsNickname(t *testing.T) {
	_, handler, _ := newTestApp(t)
	body := `{"email":"person@example.com","password":"12345678","nickname":"小门"}`
	w := post(t, handler, "/api/register", body, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: got %d (%s), want 201", w.Code, w.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	r := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("me: got %d (%s), want 200", w.Code, w.Body.String())
	}
	if _, nickname := decodeUser(t, w); nickname != "小门" {
		t.Fatalf("nickname = %q, want 小门", nickname)
	}

	if w := post(t, handler, "/api/logout", "", cookie); w.Code != http.StatusNoContent {
		t.Fatalf("logout: got %d, want 204", w.Code)
	}

	r = httptest.NewRequest(http.MethodGet, "/api/me", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("me after logout: got %d (%s), want 401", w.Code, w.Body.String())
	}
	if got := decodeError(t, w); got != "请先登录。" {
		t.Fatalf("error = %q", got)
	}
}

func TestLegacyRecordWithoutNickname(t *testing.T) {
	store, handler, _ := newTestApp(t)
	writeLegacyRecord(t, store, "person@example.com", "12345678")

	body := `{"email":"person@example.com","password":"12345678"}`
	w := post(t, handler, "/api/login", body, nil)
	if w.Code == http.StatusInternalServerError {
		t.Fatalf("login returned 500: %s", w.Body.String())
	}
	if w.Code != http.StatusOK {
		t.Fatalf("login: got %d (%s), want 200", w.Code, w.Body.String())
	}
	if _, nickname := decodeUser(t, w); nickname != "person" {
		t.Fatalf("login nickname = %q, want person", nickname)
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	r := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code == http.StatusInternalServerError {
		t.Fatalf("me returned 500: %s", w.Body.String())
	}
	if w.Code != http.StatusOK {
		t.Fatalf("me: got %d (%s), want 200", w.Code, w.Body.String())
	}
	if _, nickname := decodeUser(t, w); nickname != "person" {
		t.Fatalf("me nickname = %q, want person", nickname)
	}
}

func TestNicknameContractUnchanged(t *testing.T) {
	_, handler, _ := newTestApp(t)

	r := httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(`{"email":"a@b.com","password":"12345678"}`))
	r.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON: got %d (%s), want 415", w.Code, w.Body.String())
	}

	body := `{"email":"a@b.com","password":"12345678"}`
	r = httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://other.example")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin: got %d (%s), want 403", w.Code, w.Body.String())
	}

	w = post(t, handler, "/api/register", body, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: got %d (%s), want 201", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

func TestDefaultNicknameTruncates(t *testing.T) {
	if got := defaultNickname(strings.Repeat("a", 40) + "@example.com"); got != strings.Repeat("a", 32) {
		t.Fatalf("defaultNickname long = %q", got)
	}
	if got := defaultNickname("person@example.com"); got != "person" {
		t.Fatalf("defaultNickname = %q, want person", got)
	}
}
