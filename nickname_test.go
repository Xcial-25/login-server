package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

type testUserResponse struct {
	User struct {
		Email    string `json:"email"`
		Nickname string `json:"nickname"`
	} `json:"user"`
	Error string `json:"error"`
}

func newTestServer(t *testing.T) (accountStore, http.Handler, string) {
	t.Helper()
	data := t.TempDir()
	store, err := openAccounts(data)
	if err != nil {
		t.Fatal(err)
	}
	return store, newHandler(store, t.TempDir(), false), data
}

func sendJSON(t *testing.T, h http.Handler, method, path, body string, cookie *http.Cookie, want int) (*httptest.ResponseRecorder, testUserResponse) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: got %d (%s), want %d", method, path, w.Code, w.Body.String(), want)
	}
	var response testUserResponse
	if strings.Contains(w.Header().Get("Content-Type"), "application/json") && w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatalf("%s %s: cannot decode response %q: %v", method, path, w.Body.String(), err)
		}
	}
	return w, response
}

func registerBody(email, password, nicknameJSON string) string {
	if nicknameJSON == "" {
		return `{"email":"` + email + `","password":"` + password + `"}`
	}
	return `{"email":"` + email + `","password":"` + password + `","nickname":` + nicknameJSON + `}`
}

func TestNicknameDefaultsToEmailLocalPart(t *testing.T) {
	_, handler, _ := newTestServer(t)
	w, response := sendJSON(t, handler, "POST", "/api/register", registerBody(" Person@Example.COM ", "password123", ""), nil, http.StatusCreated)
	if response.User.Email != "person@example.com" || response.User.Nickname != "person" {
		t.Fatalf("unexpected user: %+v", response.User)
	}
	if cookies := w.Result().Cookies(); len(cookies) != 1 {
		t.Fatalf("expected exactly one cookie, got %d", len(cookies))
	}
}

func TestNicknameTrimsOuterSpaces(t *testing.T) {
	_, handler, _ := newTestServer(t)
	_, response := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"  小林 张 "`), nil, http.StatusCreated)
	if response.User.Nickname != "小林 张" {
		t.Fatalf("nickname = %q, want %q", response.User.Nickname, "小林 张")
	}
}

func TestNicknameRuneBoundary(t *testing.T) {
	t.Run("32 runes accepted", func(t *testing.T) {
		_, handler, _ := newTestServer(t)
		nickname := strings.Repeat("🙂", nicknameMaxRunes)
		_, response := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"`+nickname+`"`), nil, http.StatusCreated)
		if response.User.Nickname != nickname {
			t.Fatalf("nickname mismatch: got %q want %q", response.User.Nickname, nickname)
		}
	})
	t.Run("33 runes rejected", func(t *testing.T) {
		store, handler, _ := newTestServer(t)
		w, response := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"`+strings.Repeat("字", 33)+`"`), nil, http.StatusBadRequest)
		if response.Error != "昵称最多 32 个字符。" {
			t.Fatalf("error = %q", response.Error)
		}
		entries, err := os.ReadDir(store.dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected no stored account, found %d entries", len(entries))
		}
		if cookies := w.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("expected no cookie, got %d", len(cookies))
		}
	})
}

func TestNicknameBlankBecomesEmailLocalPart(t *testing.T) {
	_, handler, _ := newTestServer(t)
	_, response := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"   "`), nil, http.StatusCreated)
	if response.User.Nickname != "a" {
		t.Fatalf("nickname = %q, want %q", response.User.Nickname, "a")
	}
}

func TestNicknameRejectsNonString(t *testing.T) {
	_, handler, _ := newTestServer(t)
	for _, value := range []string{"null", "42", `{"a":1}`, "true", `["x"]`} {
		w, response := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", value), nil, http.StatusBadRequest)
		if response.Error != "请求内容格式有误。" {
			t.Fatalf("nickname %s: error = %q", value, response.Error)
		}
		if cookies := w.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("nickname %s: unexpected cookie", value)
		}
	}
}

func TestNicknameRejectsControlCharacters(t *testing.T) {
	_, handler, _ := newTestServer(t)
	for _, value := range []string{`"小\n林"`, `"小\t林"`, `"小\u0000林"`} {
		_, response := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", value), nil, http.StatusBadRequest)
		if response.Error != "昵称不能包含换行或控制字符。" {
			t.Fatalf("nickname %s: error = %q", value, response.Error)
		}
	}
}

func TestNicknameRejectsAliasField(t *testing.T) {
	_, handler, _ := newTestServer(t)
	body := `{"email":"a@b.com","password":"password123","name":"小林"}`
	_, response := sendJSON(t, handler, "POST", "/api/register", body, nil, http.StatusBadRequest)
	if response.Error != "请求内容格式有误。" {
		t.Fatalf("error = %q", response.Error)
	}
}

func TestNicknameSurvivesLoginAndMe(t *testing.T) {
	_, handler, _ := newTestServer(t)
	w, _ := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"小林"`), nil, http.StatusCreated)
	registerCookie := w.Result().Cookies()[0]

	w, response := sendJSON(t, handler, "POST", "/api/login", registerBody("a@b.com", "password123", `"改名"`), nil, http.StatusOK)
	if response.User.Nickname != "小林" {
		t.Fatalf("login nickname = %q, want %q", response.User.Nickname, "小林")
	}
	loginCookie := w.Result().Cookies()[0]

	for _, cookie := range []*http.Cookie{registerCookie, loginCookie} {
		_, response := sendJSON(t, handler, "GET", "/api/me", "", cookie, http.StatusOK)
		if response.User.Email != "a@b.com" || response.User.Nickname != "小林" {
			t.Fatalf("/api/me user = %+v", response.User)
		}
	}
}

func TestNicknameMeRequiresLogin(t *testing.T) {
	_, handler, _ := newTestServer(t)
	_, response := sendJSON(t, handler, "GET", "/api/me", "", nil, http.StatusUnauthorized)
	if response.Error != "请先登录。" {
		t.Fatalf("error = %q", response.Error)
	}
}

func TestNicknameLegacyFileEndToEnd(t *testing.T) {
	store, handler, _ := newTestServer(t)
	sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"小林"`), nil, http.StatusCreated)

	path := store.path("a@b.com")
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "nickname")
	trimmed, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, trimmed, 0600); err != nil {
		t.Fatal(err)
	}

	w, login := sendJSON(t, handler, "POST", "/api/login", registerBody("a@b.com", "password123", ""), nil, http.StatusOK)
	if login.User.Nickname != "a" {
		t.Fatalf("legacy login nickname = %q, want %q", login.User.Nickname, "a")
	}
	_, me := sendJSON(t, handler, "GET", "/api/me", "", w.Result().Cookies()[0], http.StatusOK)
	if me.User.Nickname != "a" {
		t.Fatalf("legacy /api/me nickname = %q, want %q", me.User.Nickname, "a")
	}
}

func TestNicknameMissingRecordStillResolves(t *testing.T) {
	store, handler, _ := newTestServer(t)
	sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"小林"`), nil, http.StatusCreated)
	w, _ := sendJSON(t, handler, "POST", "/api/login", registerBody("a@b.com", "password123", ""), nil, http.StatusOK)
	cookie := w.Result().Cookies()[0]

	if err := os.Remove(store.path("a@b.com")); err != nil {
		t.Fatal(err)
	}
	_, me := sendJSON(t, handler, "GET", "/api/me", "", cookie, http.StatusOK)
	if me.User.Nickname != "a" || me.User.Email != "a@b.com" {
		t.Fatalf("/api/me user = %+v", me.User)
	}
}

func TestNicknamePersistsAcrossRestart(t *testing.T) {
	store, handler, data := newTestServer(t)
	sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"小林"`), nil, http.StatusCreated)

	reopened, err := openAccounts(data)
	if err != nil {
		t.Fatal(err)
	}
	restarted := newHandler(reopened, t.TempDir(), false)
	_, response := sendJSON(t, restarted, "POST", "/api/login", registerBody("a@b.com", "password123", ""), nil, http.StatusOK)
	if response.User.Nickname != "小林" {
		t.Fatalf("restart login nickname = %q, want %q", response.User.Nickname, "小林")
	}
	if store.dir != reopened.dir {
		t.Fatalf("reopened store points to %q, want %q", reopened.dir, store.dir)
	}
}

func TestNicknameDuplicateRegistrationKeepsOriginal(t *testing.T) {
	_, handler, _ := newTestServer(t)
	sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"小林"`), nil, http.StatusCreated)
	_, conflict := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"另一个人"`), nil, http.StatusConflict)
	if conflict.Error != "该邮箱已注册，请直接登录。" {
		t.Fatalf("conflict error = %q", conflict.Error)
	}
	_, login := sendJSON(t, handler, "POST", "/api/login", registerBody("a@b.com", "password123", ""), nil, http.StatusOK)
	if login.User.Nickname != "小林" {
		t.Fatalf("login nickname = %q, want %q", login.User.Nickname, "小林")
	}
}

func TestNicknameKeepsStoredFileShape(t *testing.T) {
	store, _, _ := newTestServer(t)
	if err := store.register("a@b.com", "password123"); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(store.path("a@b.com"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte("nickname")) {
		t.Fatalf("stored record should omit nickname, got %s", payload)
	}
}

func TestNicknameResponseShape(t *testing.T) {
	_, handler, _ := newTestServer(t)
	w, _ := sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", ""), nil, http.StatusCreated)
	if got, want := w.Body.String(), `{"user":{"email":"a@b.com","nickname":"a"}}`+"\n"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("content type = %q", got)
	}
}

func TestNicknameLoginRejectsBadPassword(t *testing.T) {
	_, handler, _ := newTestServer(t)
	sendJSON(t, handler, "POST", "/api/register", registerBody("a@b.com", "password123", `"小林"`), nil, http.StatusCreated)
	w, response := sendJSON(t, handler, "POST", "/api/login", registerBody("a@b.com", "wrongpassword", ""), nil, http.StatusUnauthorized)
	if response.Error != "邮箱或密码不正确。" {
		t.Fatalf("error = %q", response.Error)
	}
	if cookies := w.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("expected no cookie, got %d", len(cookies))
	}
}
