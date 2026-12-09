package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/mail"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

func main() {
	store, err := openAccounts(envOr("DATA_DIR", "./data"))
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              envOr("ADDR", ":8080"),
		Handler:           newHandler(store, envOr("FRONTEND_DIR", "../frontend"), os.Getenv("COOKIE_SECURE") == "true"),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second,
	}
	log.Printf("服务监听 %s", server.Addr)
	log.Fatal(server.ListenAndServe())
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

type app struct {
	accounts accountStore
	sessions sessions
}

func newHandler(store accountStore, frontendDir string, secure bool) http.Handler {
	a := &app{accounts: store, sessions: sessions{entries: make(map[[32]byte]session), forceSecure: secure}}
	api := http.NewServeMux()
	api.HandleFunc("POST /api/register", a.register)
	api.HandleFunc("POST /api/login", a.login)
	api.HandleFunc("GET /api/me", a.me)
	api.HandleFunc("POST /api/logout", a.sessions.logout)

	csrf := http.NewCrossOriginProtection()
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusForbidden, "此请求来源无效。")
	}))
	protectedAPI := csrf.Handler(api)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		protectedAPI.ServeHTTP(w, r)
	})
	assets := http.FileServer(http.Dir(frontendDir))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		assets.ServeHTTP(w, r)
	})
	return mux
}

type nicknameValue struct {
	Set   bool
	Value string
}

func (n *nicknameValue) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return errors.New("nickname must be a JSON string")
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return err
	}
	n.Set = true
	n.Value = value
	return nil
}

type credentials struct {
	Email    string        `json:"email"`
	Password string        `json:"password"`
	Nickname nicknameValue `json:"nickname"`
}

const nicknameMaxRunes = 32

func normalizeNickname(w http.ResponseWriter, raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", true
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7F {
			writeError(w, http.StatusBadRequest, "昵称不能包含换行或控制字符。")
			return "", false
		}
	}
	if utf8.RuneCountInString(trimmed) > nicknameMaxRunes {
		writeError(w, http.StatusBadRequest, "昵称最多 32 个字符。")
		return "", false
	}
	return trimmed, true
}

func readCredentials(w http.ResponseWriter, r *http.Request) (credentials, bool) {
	var input credentials
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "请求内容须使用 JSON 格式。")
		return input, false
	}
	reader := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	reader.DisallowUnknownFields()
	if err := reader.Decode(&input); err != nil || reader.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "请求内容格式有误。")
		return input, false
	}
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	address, err := mail.ParseAddress(input.Email)
	if err != nil || address.Address != input.Email || len(input.Email) > 254 {
		writeError(w, http.StatusBadRequest, "请输入有效的邮箱地址。")
		return input, false
	}
	length := utf8.RuneCountInString(input.Password)
	if length < 8 || length > 128 {
		writeError(w, http.StatusBadRequest, "密码长度须为 8 至 128 个字符。")
		return input, false
	}
	return input, true
}

func (a *app) register(w http.ResponseWriter, r *http.Request) {
	input, ok := readCredentials(w, r)
	if !ok {
		return
	}
	nickname, ok := normalizeNickname(w, input.Nickname.Value)
	if !ok {
		return
	}
	err := a.accounts.registerWithNickname(input.Email, nickname, input.Password)
	if errors.Is(err, fs.ErrExist) {
		writeError(w, http.StatusConflict, "该邮箱已注册，请直接登录。")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	a.sessions.start(w, r, input.Email)
	writeUser(w, http.StatusCreated, input.Email, effectiveNickname(input.Email, nickname))
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	input, ok := readCredentials(w, r)
	if !ok {
		return
	}
	record, correct, err := a.accounts.verify(input.Email, input.Password)
	if err != nil {
		internalError(w, err)
		return
	}
	if !correct {
		writeError(w, http.StatusUnauthorized, "邮箱或密码不正确。")
		return
	}
	a.sessions.start(w, r, input.Email)
	writeUser(w, http.StatusOK, input.Email, effectiveNickname(input.Email, record.Nickname))
}

func (a *app) me(w http.ResponseWriter, r *http.Request) {
	email, ok := a.sessions.current(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "请先登录。")
		return
	}
	record, err := a.accounts.lookup(email)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		internalError(w, err)
		return
	}
	writeUser(w, http.StatusOK, email, effectiveNickname(email, record.Nickname))
}

func internalError(w http.ResponseWriter, err error) {
	log.Printf("处理账户请求失败: %v", err)
	writeError(w, http.StatusInternalServerError, "暂时无法处理请求，请稍后重试。")
}

func writeUser(w http.ResponseWriter, status int, email, nickname string) {
	writeJSON(w, status, map[string]any{"user": map[string]string{"email": email, "nickname": nickname}})
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
