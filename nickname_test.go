package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// newTestEnv 构建一套带独立数据目录的 handler，forceSecure 固定为 true。
func newTestEnv(t *testing.T) (accountStore, http.Handler) {
	t.Helper()
	store, err := openAccounts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return store, newHandler(store, t.TempDir(), true)
}

func send(t *testing.T, h http.Handler, method, path, body string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: got %d (%s), want %d", method, path, w.Code, w.Body.String(), want)
	}
	return w
}

// body 生成请求体；nickname 为 nil 时不写入该键（模拟旧客户端）。
func body(t *testing.T, email, password string, nickname *string) string {
	t.Helper()
	m := map[string]string{"email": email, "password": password}
	if nickname != nil {
		m["nickname"] = *nickname
	}
	payload, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func strp(s string) *string { return &s }

type userResp struct {
	Email    string
	Nickname string
}

// userOf 解析响应并断言 user.nickname 键存在、非 null、非空串。
func userOf(t *testing.T, w *httptest.ResponseRecorder) userResp {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("invalid JSON: %v (%s)", err, w.Body.String())
	}
	userRaw, ok := raw["user"]
	if !ok {
		t.Fatalf("missing user key: %s", w.Body.String())
	}
	var user map[string]json.RawMessage
	if err := json.Unmarshal(userRaw, &user); err != nil {
		t.Fatalf("invalid user object: %v (%s)", err, w.Body.String())
	}
	nickRaw, ok := user["nickname"]
	if !ok {
		t.Fatalf("missing nickname key: %s", w.Body.String())
	}
	if string(nickRaw) == "null" {
		t.Fatalf("nickname is null: %s", w.Body.String())
	}
	var u userResp
	if err := json.Unmarshal(userRaw, &u); err != nil {
		t.Fatalf("invalid user fields: %v (%s)", err, w.Body.String())
	}
	if u.Nickname == "" {
		t.Fatalf("nickname empty: %s", w.Body.String())
	}
	return u
}

// TestRegisterWithNickname 覆盖 AC-01：注册写入昵称并返回 201 + 合规 Cookie。
func TestRegisterWithNickname(t *testing.T) {
	_, h := newTestEnv(t)
	w := send(t, h, "POST", "/api/register", body(t, "a@b.com", "password", strp("小明")), nil, 201)
	u := userOf(t, w)
	if u.Email != "a@b.com" || u.Nickname != "小明" {
		t.Fatalf("unexpected user: %+v", u)
	}
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("missing session cookie")
	}
	cookie := cookies[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected cookie attributes: %+v", cookie)
	}
}

// TestNicknameTrimming 覆盖 AC-02：去首尾空白，纯空白派生默认值。
func TestNicknameTrimming(t *testing.T) {
	_, h := newTestEnv(t)
	cases := []struct {
		email    string
		nickname string
		want     string
	}{
		{"t1@example.com", "  小明  ", "小明"},
		{"t2@example.com", "\u3000小明\t", "小明"},
		{"t3@example.com", "小明\n", "小明"},
		{"blank@example.com", "\u3000 \t\n", "blank"},
	}
	for _, tc := range cases {
		w := send(t, h, "POST", "/api/register", body(t, tc.email, "password", strp(tc.nickname)), nil, 201)
		if got := userOf(t, w).Nickname; got != tc.want {
			t.Errorf("nickname %q -> %q, want %q", tc.nickname, got, tc.want)
		}
	}
}

// TestNicknameDefaultFromEmail 覆盖 AC-03：缺省 / 空串均取小写邮箱前缀。
func TestNicknameDefaultFromEmail(t *testing.T) {
	_, h := newTestEnv(t)
	cases := []struct {
		email string
		nick  *string
		want  string
	}{
		{"person@example.com", nil, "person"},
		{"second@example.com", strp(""), "second"},
		{" Another@Example.COM ", strp(""), "another"},
	}
	for _, tc := range cases {
		w := send(t, h, "POST", "/api/register", body(t, tc.email, "password", tc.nick), nil, 201)
		if got := userOf(t, w).Nickname; got != tc.want {
			t.Errorf("email %q -> nickname %q, want %q", tc.email, got, tc.want)
		}
	}
}

// TestNicknameRuneLengthBoundary 覆盖 AC-04/AC-05：32 码点合法、33 码点拒绝且不建号。
func TestNicknameRuneLengthBoundary(t *testing.T) {
	_, h := newTestEnv(t)

	// (a) 32 码点混合中文 + emoji。
	ok32 := strings.Repeat("😀", 16) + strings.Repeat("汉", 16)
	if n := utf8.RuneCountInString(ok32); n != 32 {
		t.Fatalf("test setup: got %d runes", n)
	}
	w := send(t, h, "POST", "/api/register", body(t, "ok@example.com", "password", strp(ok32)), nil, 201)
	got := userOf(t, w).Nickname
	if got != ok32 || utf8.RuneCountInString(got) != 32 {
		t.Fatalf("32-rune nickname mismatch: got %q (%d runes)", got, utf8.RuneCountInString(got))
	}

	// (b) 33 码点 -> 400，且文案逐字一致。
	bad33 := strings.Repeat("汉", 33)
	w = send(t, h, "POST", "/api/register", body(t, "boundary@example.com", "password", strp(bad33)), nil, 400)
	if trimmed := strings.TrimSpace(w.Body.String()); trimmed != `{"error":"昵称长度不能超过 32 个字符。"}` {
		t.Fatalf("unexpected error body: %s", w.Body.String())
	}

	// 同一邮箱不带昵称注册应成功，证明失败请求未创建账户。
	w = send(t, h, "POST", "/api/register", body(t, "boundary@example.com", "password", nil), nil, 201)
	if got := userOf(t, w).Nickname; got != "boundary" {
		t.Fatalf("expected account not created earlier, got nickname %q", got)
	}
}

// TestNicknameControlCharacters 覆盖 AC-06：内部换行/制表符/控制字符均拒绝。
func TestNicknameControlCharacters(t *testing.T) {
	_, h := newTestEnv(t)
	bad := []string{
		"小\n明",
		"小\t明",
		"\u0000abc",
		"x\u007fy",
	}
	for i, nickname := range bad {
		email := "ctrl" + string(rune('a'+i)) + "@example.com"
		w := send(t, h, "POST", "/api/register", body(t, email, "password", strp(nickname)), nil, 400)
		if trimmed := strings.TrimSpace(w.Body.String()); trimmed != `{"error":"昵称不能包含换行或控制字符。"}` {
			t.Errorf("nickname %q: unexpected error body: %s", nickname, w.Body.String())
		}
	}
}

// TestLoginReturnsStoredNickname 覆盖 AC-07：登录回读已存昵称。
func TestLoginReturnsStoredNickname(t *testing.T) {
	_, h := newTestEnv(t)
	send(t, h, "POST", "/api/register", body(t, "person@example.com", "password", strp("小明")), nil, 201)
	w := send(t, h, "POST", "/api/login", body(t, "person@example.com", "password", nil), nil, 200)
	u := userOf(t, w)
	if u.Email != "person@example.com" || u.Nickname != "小明" {
		t.Fatalf("unexpected login user: %+v", u)
	}
}

// TestLoginIgnoresNicknameField 覆盖 AC-08：login 携带非法 nickname 不影响认证。
func TestLoginIgnoresNicknameField(t *testing.T) {
	_, h := newTestEnv(t)
	send(t, h, "POST", "/api/register", body(t, "person@example.com", "password", strp("小明")), nil, 201)

	bad := strings.Repeat("汉", 40) + "\n"
	w := send(t, h, "POST", "/api/login", body(t, "person@example.com", "password", strp(bad)), nil, 200)
	if got := userOf(t, w).Nickname; got != "小明" {
		t.Fatalf("login should ignore nickname field, got %q", got)
	}
	cookie := w.Result().Cookies()[0]
	w = send(t, h, "GET", "/api/me", "", cookie, 200)
	if got := userOf(t, w).Nickname; got != "小明" {
		t.Fatalf("nickname changed after login with junk field: %q", got)
	}
}

// TestMeNicknameAndUnauthorized 覆盖 AC-09：me 返回昵称，未登录 401。
func TestMeNicknameAndUnauthorized(t *testing.T) {
	_, h := newTestEnv(t)
	w := send(t, h, "POST", "/api/register", body(t, "person@example.com", "password", strp("小明")), nil, 201)
	cookie := w.Result().Cookies()[0]

	w = send(t, h, "GET", "/api/me", "", cookie, 200)
	if got := userOf(t, w).Nickname; got != "小明" {
		t.Fatalf("me nickname = %q, want 小明", got)
	}

	w = send(t, h, "GET", "/api/me", "", nil, 401)
	var resp struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Error != "请先登录。" {
		t.Fatalf("unexpected unauthorized body: %s", w.Body.String())
	}
}

// TestResponseAlwaysCarriesNickname 覆盖 AC-10：三接口响应均带非空 nickname。
func TestResponseAlwaysCarriesNickname(t *testing.T) {
	_, h := newTestEnv(t)

	assertPresent := func(label string, w *httptest.ResponseRecorder) {
		t.Helper()
		var payload map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s: invalid JSON: %v", label, err)
		}
		user, ok := payload["user"].(map[string]any)
		if !ok {
			t.Fatalf("%s: user is not an object: %s", label, w.Body.String())
		}
		nick, ok := user["nickname"]
		if !ok {
			t.Fatalf("%s: missing nickname key: %s", label, w.Body.String())
		}
		s, ok := nick.(string)
		if !ok || len(s) == 0 {
			t.Fatalf("%s: nickname is not a non-empty string: %s", label, w.Body.String())
		}
	}

	w := send(t, h, "POST", "/api/register", body(t, "person@example.com", "password", strp("小明")), nil, 201)
	assertPresent("register", w)
	cookie := w.Result().Cookies()[0]

	w = send(t, h, "POST", "/api/login", body(t, "person@example.com", "password", nil), nil, 200)
	assertPresent("login", w)
	cookie = w.Result().Cookies()[0]

	w = send(t, h, "GET", "/api/me", "", cookie, 200)
	assertPresent("me", w)
}

// TestLegacyRecordDerivedNickname 覆盖 AC-11：旧记录派生默认昵称且不被写回。
func TestLegacyRecordDerivedNickname(t *testing.T) {
	store, h := newTestEnv(t)
	const email = "person@example.com"
	if err := store.register(email, "password"); err != nil {
		t.Fatal(err)
	}
	recordPath := store.path(email)
	before, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte(`"nickname"`)) {
		t.Fatalf("legacy record unexpectedly contains nickname field: %s", before)
	}

	w := send(t, h, "POST", "/api/login", body(t, email, "password", nil), nil, 200)
	if got := userOf(t, w).Nickname; got != "person" {
		t.Fatalf("legacy nickname = %q, want person", got)
	}
	cookie := w.Result().Cookies()[0]

	w = send(t, h, "GET", "/api/me", "", cookie, 200)
	if got := userOf(t, w).Nickname; got != "person" {
		t.Fatalf("legacy me nickname = %q, want person", got)
	}

	after, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("legacy account record was rewritten during read")
	}
}

// TestLongLocalPartTruncated 覆盖 PRD 3.2-3：超长邮箱前缀截断到 32 码点。
func TestLongLocalPartTruncated(t *testing.T) {
	_, h := newTestEnv(t)
	email := strings.Repeat("a", 40) + "@b.com"
	w := send(t, h, "POST", "/api/register", body(t, email, "password", nil), nil, 201)
	nickname := userOf(t, w).Nickname
	if n := utf8.RuneCountInString(nickname); n != 32 {
		t.Fatalf("truncated nickname rune count = %d, want 32", n)
	}
	if nickname != strings.Repeat("a", 32) {
		t.Fatalf("unexpected truncated nickname: %q", nickname)
	}
}

// TestLogoutClearsNicknameSession 覆盖 AC-12：注销后 me 返回 401。
func TestLogoutClearsNicknameSession(t *testing.T) {
	_, h := newTestEnv(t)
	w := send(t, h, "POST", "/api/register", body(t, "person@example.com", "password", strp("小明")), nil, 201)
	cookie := w.Result().Cookies()[0]

	send(t, h, "POST", "/api/logout", "", cookie, 204)
	send(t, h, "GET", "/api/me", "", cookie, 401)
}

// TestNicknameStoredVerbatim 覆盖 AC-24（服务端侧）：昵称按值原样保存与返回。
func TestNicknameStoredVerbatim(t *testing.T) {
	_, h := newTestEnv(t)
	cases := []struct {
		email    string
		nickname string
	}{
		{"html@example.com", "<img src=x onerror=alert(1)>"},
		{"space@example.com", "小 明"},
		{"case@example.com", "MiXeD"},
	}
	for _, tc := range cases {
		w := send(t, h, "POST", "/api/register", body(t, tc.email, "password", strp(tc.nickname)), nil, 201)
		if got := userOf(t, w).Nickname; got != tc.nickname {
			t.Errorf("nickname not verbatim: got %q, want %q", got, tc.nickname)
		}
	}
}

// TestRegisterErrorsOrder 覆盖 PRD 3.3：email -> password -> nickname 的校验顺序。
func TestRegisterErrorsOrder(t *testing.T) {
	_, h := newTestEnv(t)
	long := strings.Repeat("汉", 33)

	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "email before nickname",
			body: body(t, "invalid", "password", strp(long)),
			want: "请输入有效的邮箱地址。",
		},
		{
			name: "password before nickname",
			body: body(t, "a@b.com", "short", strp(long)),
			want: "密码长度须为 8 至 128 个字符。",
		},
	}
	for _, tc := range cases {
		w := send(t, h, "POST", "/api/register", tc.body, nil, 400)
		var resp struct{ Error string }
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Error != tc.want {
			t.Errorf("%s: got %q (%s), want %q", tc.name, resp.Error, w.Body.String(), tc.want)
		}
	}
}
