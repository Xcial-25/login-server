package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const passwordIterations = 600_000

const maxNicknameRunes = 32

type passwordRecord struct {
	Salt       []byte `json:"salt"`
	Hash       []byte `json:"pbkdf2_sha256"`
	Iterations int    `json:"iterations"`
	Nickname   string `json:"nickname,omitempty"`
}

// defaultNickname derives the fallback display name from a normalized email
// address: the part before the first "@", truncated to maxNicknameRunes.
func defaultNickname(email string) string {
	name := email
	if at := strings.IndexByte(name, '@'); at >= 0 {
		name = name[:at]
	}
	if utf8.RuneCountInString(name) <= maxNicknameRunes {
		return name
	}
	return string([]rune(name)[:maxNicknameRunes])
}

type accountStore struct{ dir string }

func openAccounts(dataDir string) (accountStore, error) {
	dir := filepath.Join(dataDir, "users")
	return accountStore{dir}, os.MkdirAll(dir, 0700)
}

func (s accountStore) path(email string) string {
	digest := sha256.Sum256([]byte(email))
	return filepath.Join(s.dir, hex.EncodeToString(digest[:])+".json")
}

func (s accountStore) register(email, password string, nickname ...string) error {
	name := ""
	if len(nickname) > 0 {
		name = strings.TrimSpace(nickname[0])
	}
	if name == "" {
		name = defaultNickname(email)
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	hash, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(s.dir, ".new-account-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(passwordRecord{
		Salt: salt, Hash: hash, Iterations: passwordIterations, Nickname: name,
	})
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	// A fully written record becomes visible atomically, and concurrent
	// registrations of the same address cannot overwrite it.
	return os.Link(file.Name(), s.path(email))
}

func (s accountStore) authenticate(email, password string) (bool, error) {
	payload, err := os.ReadFile(s.path(email))
	exists := err == nil
	if !exists && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	// Unknown accounts incur the same password derivation as existing ones.
	var record passwordRecord
	if exists {
		if err := json.Unmarshal(payload, &record); err != nil {
			return false, err
		}
		if len(record.Salt) != 16 || len(record.Hash) != 32 || record.Iterations < 1 {
			return false, errors.New("invalid stored password record")
		}
	} else {
		record = passwordRecord{Salt: make([]byte, 16), Hash: make([]byte, 32), Iterations: passwordIterations}
	}
	got, err := pbkdf2.Key(sha256.New, password, record.Salt, record.Iterations, 32)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, record.Hash) == 1 && exists, nil
}

// nicknameOf returns the stored nickname for an account, falling back to the
// email local part when the record is missing, has no nickname, or is empty.
func (s accountStore) nicknameOf(email string) (string, error) {
	payload, err := os.ReadFile(s.path(email))
	if errors.Is(err, fs.ErrNotExist) {
		return defaultNickname(email), nil
	}
	if err != nil {
		return "", err
	}
	var record passwordRecord
	if err := json.Unmarshal(payload, &record); err != nil {
		return "", err
	}
	if name := strings.TrimSpace(record.Nickname); name != "" {
		return name, nil
	}
	return defaultNickname(email), nil
}
