package main

import (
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

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Nickname string `json:"nickname"` // 选填；login 忽略
}

// defaultNickname 返回邮箱 @ 前的本地部分，按码点截断至 32；保证非空。
func defaultNickname(email string) string {
	local, _, _ := strings.Cut(email, "@")
	if local == "" {
		local = email
	}
	if utf8.RuneCountInString(local) > 32 {
		local = string([]rune(local)[:32])
	}
	return local
}

func normalizeNickname(email, raw string) (string, error) {
	n := strings.TrimSpace(raw)
	if n == "" {
		return defaultNickname(email), nil
	}
	if utf8.RuneCountInString(n) > 32 {
		return "", errors.New("昵称长度不能超过 32 个字符。")
	}
	for _, r := range n {
		if r <= 0x1F || r == 0x7F {
			return "", errors.New("昵称不能包含换行或控制字符。")
		}
	}
	return n, nil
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
	nickname, err := normalizeNickname(input.Email, input.Nickname)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err = a.accounts.registerWithNickname(input.Email, input.Password, nickname)
	if errors.Is(err, fs.ErrExist) {
		writeError(w, http.StatusConflict, "该邮箱已注册，请直接登录。")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	a.sessions.start(w, r, input.Email)
	writeUser(w, http.StatusCreated, input.Email, nickname)
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	input, ok := readCredentials(w, r)
	if !ok {
		return
	}
	correct, err := a.accounts.authenticate(input.Email, input.Password)
	if err != nil {
		internalError(w, err)
		return
	}
	if !correct {
		writeError(w, http.StatusUnauthorized, "邮箱或密码不正确。")
		return
	}
	a.sessions.start(w, r, input.Email)
	writeUser(w, http.StatusOK, input.Email, a.nicknameFor(input.Email))
}

func (a *app) me(w http.ResponseWriter, r *http.Request) {
	email, ok := a.sessions.current(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "请先登录。")
		return
	}
	writeUser(w, http.StatusOK, email, a.nicknameFor(email))
}

// nicknameFor 回读账户昵称；任何缺失或读取异常都派生默认值，保证永不 500、永不为空。
func (a *app) nicknameFor(email string) string {
	name, err := a.accounts.lookupNickname(email)
	if err != nil || name == "" {
		return defaultNickname(email)
	}
	return name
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
