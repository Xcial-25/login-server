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
	Nickname string `json:"nickname"`
}

var (
	errNicknameTooLong = errors.New("nickname exceeds 32 runes")
	errNicknameControl = errors.New("nickname contains control characters")
)

// resolveNickname validates and normalizes a submitted nickname. An empty
// submission falls back to the default derived from the email address.
func resolveNickname(raw, email string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return defaultNickname(email), nil
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", errNicknameControl
		}
	}
	if utf8.RuneCountInString(name) > maxNicknameRunes {
		return "", errNicknameTooLong
	}
	return name, nil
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
	nickname, err := resolveNickname(input.Nickname, input.Email)
	if err != nil {
		switch {
		case errors.Is(err, errNicknameTooLong):
			writeError(w, http.StatusBadRequest, "昵称不能超过 32 个字符。")
		case errors.Is(err, errNicknameControl):
			writeError(w, http.StatusBadRequest, "昵称不能包含控制字符。")
		default:
			internalError(w, err)
		}
		return
	}
	if err := a.accounts.register(input.Email, input.Password, nickname); err != nil {
		if errors.Is(err, fs.ErrExist) {
			writeError(w, http.StatusConflict, "该邮箱已注册，请直接登录。")
			return
		}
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
	nickname, err := a.accounts.nicknameOf(input.Email)
	if err != nil {
		internalError(w, err)
		return
	}
	a.sessions.start(w, r, input.Email)
	writeUser(w, http.StatusOK, input.Email, nickname)
}

func (a *app) me(w http.ResponseWriter, r *http.Request) {
	email, ok := a.sessions.current(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "请先登录。")
		return
	}
	nickname, err := a.accounts.nicknameOf(email)
	if err != nil {
		internalError(w, err)
		return
	}
	writeUser(w, http.StatusOK, email, nickname)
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
