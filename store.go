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
)

const passwordIterations = 600_000

type passwordRecord struct {
	Salt       []byte `json:"salt"`
	Hash       []byte `json:"pbkdf2_sha256"`
	Iterations int    `json:"iterations"`
	Nickname   string `json:"nickname,omitempty"`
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

func (s accountStore) register(email, password string) error {
	return s.registerWithNickname(email, "", password)
}

func (s accountStore) registerWithNickname(email, nickname, password string) error {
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
	err = json.NewEncoder(file).Encode(passwordRecord{Salt: salt, Hash: hash, Iterations: passwordIterations, Nickname: nickname})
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
	_, ok, err := s.verify(email, password)
	return ok, err
}

func (s accountStore) verify(email, password string) (passwordRecord, bool, error) {
	payload, err := os.ReadFile(s.path(email))
	exists := err == nil
	if !exists && !errors.Is(err, fs.ErrNotExist) {
		return passwordRecord{}, false, err
	}
	// Unknown accounts incur the same password derivation as existing ones.
	var record passwordRecord
	if exists {
		if err := json.Unmarshal(payload, &record); err != nil {
			return passwordRecord{}, false, err
		}
		if len(record.Salt) != 16 || len(record.Hash) != 32 || record.Iterations < 1 {
			return passwordRecord{}, false, errors.New("invalid stored password record")
		}
	} else {
		record = passwordRecord{Salt: make([]byte, 16), Hash: make([]byte, 32), Iterations: passwordIterations}
	}
	got, err := pbkdf2.Key(sha256.New, password, record.Salt, record.Iterations, 32)
	if err != nil {
		return record, false, err
	}
	return record, subtle.ConstantTimeCompare(got, record.Hash) == 1 && exists, nil
}

func (s accountStore) lookup(email string) (passwordRecord, error) {
	payload, err := os.ReadFile(s.path(email))
	if err != nil {
		return passwordRecord{}, err
	}
	var record passwordRecord
	if err := json.Unmarshal(payload, &record); err != nil {
		return passwordRecord{}, err
	}
	return record, nil
}

func effectiveNickname(email, stored string) string {
	if stored != "" {
		return stored
	}
	if index := strings.IndexByte(email, '@'); index > 0 {
		return email[:index]
	}
	return email
}
