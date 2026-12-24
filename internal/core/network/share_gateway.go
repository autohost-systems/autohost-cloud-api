// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package network

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/arturo/autohost-cloud-api/internal/platform"
)

var (
	ErrShareNotFound      = errors.New("share not found")
	ErrWrongSharePassword = errors.New("wrong share password")
	ErrInvalidSharePasswd = errors.New("invalid share password")
	// ErrGatewayPersist wraps storage failures; the in-memory state is left unchanged.
	ErrGatewayPersist = errors.New("could not persist gateway state")
)

// MinSharePasswordLen is the minimum length for custom share passwords (generated ones are 12 chars).
const MinSharePasswordLen = 8

// shareTokenTTL is how long a visitor's share session stays valid after unlocking.
const shareTokenTTL = 12 * time.Hour

// ShareGatewayConfig wires the gateway's dependencies.
type ShareGatewayConfig struct {
	Store GatewayStateStore
	// LegacyStatePath is the old state.json, imported once into the store and then renamed.
	LegacyStatePath string
	// SigningSecret derives the HMAC key for visitor share tokens.
	SigningSecret string
}

// ShareGateway owns password-protected folder shares: their state and persistence and the visitor share
// tokens. Visitors reach a share through the panel (/share/<id>). HTTP handlers only authenticate/authorize
// callers and translate requests.
//
// Mutations are applied to a copy of the state and only published after it is persisted; readers always
// receive copies, so callers can never mutate gateway state outside the lock.
type ShareGateway struct {
	cfg        ShareGatewayConfig
	signingKey []byte

	mu    sync.RWMutex
	state *ShareState
}

func NewShareGateway(cfg ShareGatewayConfig) *ShareGateway {
	secret := cfg.SigningSecret
	if secret == "" {
		secret = "autohost-default-share-secret-key"
	}
	// Separate domain key so a share token is cryptographically distinct from user JWTs.
	sum := sha256.Sum256([]byte("autohost-share-scope-v1:" + secret))
	g := &ShareGateway{
		cfg:        cfg,
		signingKey: sum[:],
		state:      &ShareState{Shares: []*SharedFolderLink{}},
	}
	g.Load()
	return g
}

// ─── State, persistence and legacy import ────────────────────────────────────

func cloneState(st *ShareState) *ShareState {
	out := &ShareState{Shares: make([]*SharedFolderLink, 0, len(st.Shares))}
	for _, s := range st.Shares {
		c := *s
		out.Shares = append(out.Shares, &c)
	}
	return out
}

// Load (re)reads the state from the store; on the first start after the DB migration it imports the legacy
// state.json (hashing plaintext share passwords) and renames it.
func (g *ShareGateway) Load() {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.cfg.Store == nil {
		log.Printf("[WARN] public shares: no state store configured; shares will not persist")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st, err := g.cfg.Store.LoadShareState(ctx)
	if err != nil {
		log.Printf("[ERROR] public shares: load state from database: %v", err)
		return
	}
	g.state = st
	if len(st.Shares) == 0 {
		g.importLegacyStateLocked(ctx)
	}
}

// legacyShareState mirrors the old state.json layout, where share passwords were stored in plaintext.
type legacyShareState struct {
	Shares []struct {
		SharedFolderLink
		Password string `json:"password"`
	} `json:"shares"`
}

func (g *ShareGateway) importLegacyStateLocked(ctx context.Context) {
	if g.cfg.LegacyStatePath == "" {
		return
	}
	data, err := os.ReadFile(g.cfg.LegacyStatePath)
	if err != nil {
		return
	}
	var legacy legacyShareState
	if err := json.Unmarshal(data, &legacy); err != nil {
		log.Printf("[WARN] public shares: cannot parse legacy %s: %v", g.cfg.LegacyStatePath, err)
		return
	}

	st := &ShareState{Shares: []*SharedFolderLink{}}
	for _, ls := range legacy.Shares {
		share := ls.SharedFolderLink
		if ls.Password == "" {
			log.Printf("[WARN] public shares: skipping legacy share %s without a usable password", share.ID)
			continue
		}
		hash, err := platform.HashPassword(ls.Password)
		if err != nil {
			log.Printf("[WARN] public shares: skipping legacy share %s: %v", share.ID, err)
			continue
		}
		share.PasswordHash = hash
		st.Shares = append(st.Shares, &share)
	}
	if err := g.cfg.Store.SaveShareState(ctx, st); err != nil {
		log.Printf("[ERROR] public shares: import legacy state into database: %v", err)
		return
	}
	// Reload so rows dropped by foreign keys (deleted nodes/users) are reflected in memory.
	if reloaded, err := g.cfg.Store.LoadShareState(ctx); err == nil {
		g.state = reloaded
	} else {
		g.state = st
	}
	if err := os.Rename(g.cfg.LegacyStatePath, g.cfg.LegacyStatePath+".migrated"); err != nil {
		log.Printf("[WARN] public shares: imported legacy state but could not rename %s: %v", g.cfg.LegacyStatePath, err)
	}
	log.Printf("[INFO] public shares: imported %d share(s) from legacy %s", len(g.state.Shares), g.cfg.LegacyStatePath)
}

// mutate applies fn to a copy of the state, persists it, and publishes it only if the save succeeded.
func (g *ShareGateway) mutate(fn func(st *ShareState) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := cloneState(g.state)
	if err := fn(next); err != nil {
		return err
	}
	if g.cfg.Store == nil {
		return fmt.Errorf("%w: no state store configured", ErrGatewayPersist)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := g.cfg.Store.SaveShareState(ctx, next); err != nil {
		log.Printf("[ERROR] public shares: persist state: %v", err)
		return fmt.Errorf("%w: %v", ErrGatewayPersist, err)
	}
	g.state = next
	return nil
}

// ─── Shares ──────────────────────────────────────────────────────────────────

// Shares returns copies of all shares.
func (g *ShareGateway) Shares() []*SharedFolderLink {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return cloneState(g.state).Shares
}

// Share returns a copy of the share with the given ID.
func (g *ShareGateway) Share(id string) (*SharedFolderLink, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, s := range g.state.Shares {
		if s.ID == id {
			c := *s
			return &c, true
		}
	}
	return nil, false
}

// NewShareInput describes a share to create. Authorization is the caller's responsibility.
type NewShareInput struct {
	OwnerID    string
	NodeID     string
	NodeName   string
	FolderPath string
	Title      string
	Permission SharePermission
	Password   string // empty: generate one
}

// CreateShare creates a share and returns it with the plaintext password (shown once; only its hash is kept).
func (g *ShareGateway) CreateShare(in NewShareInput) (*SharedFolderLink, string, error) {
	cleanPath := filepath.Clean("/" + strings.TrimSpace(in.FolderPath))
	perm := in.Permission
	if !IsValidSharePermission(perm) {
		perm = SharePermRead
	}
	pwd := strings.TrimSpace(in.Password)
	if pwd == "" {
		pwd = GenerateSharePassword()
	} else if err := ValidateSharePassword(pwd); err != nil {
		return nil, "", err
	}
	pwdHash, err := platform.HashPassword(pwd) // before taking the lock: bcrypt is slow
	if err != nil {
		return nil, "", fmt.Errorf("hash share password: %w", err)
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		if cleanPath == "/" {
			title = fmt.Sprintf("Archivos de %s", in.NodeName)
		} else {
			title = filepath.Base(cleanPath)
		}
	}

	now := time.Now().UTC()
	share := &SharedFolderLink{
		ID: generateShortID("sh_"), OwnerID: in.OwnerID, NodeID: in.NodeID, NodeName: in.NodeName,
		FolderPath: cleanPath, Title: title, Permission: perm, PasswordHash: pwdHash,
		CreatedAt: now, UpdatedAt: now,
	}
	err = g.mutate(func(st *ShareState) error {
		c := *share
		st.Shares = append(st.Shares, &c)
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return share, pwd, nil
}

// ShareUpdate lists the fields to change (nil = unchanged).
type ShareUpdate struct {
	Title              *string
	Permission         *SharePermission
	Password           *string
	RegeneratePassword bool
}

// UpdateShare applies upd and returns the updated share plus the new plaintext password, if one was set.
func (g *ShareGateway) UpdateShare(id string, upd ShareUpdate) (*SharedFolderLink, string, error) {
	newPassword := ""
	if upd.RegeneratePassword {
		newPassword = GenerateSharePassword()
	} else if upd.Password != nil && strings.TrimSpace(*upd.Password) != "" {
		newPassword = strings.TrimSpace(*upd.Password)
		if err := ValidateSharePassword(newPassword); err != nil {
			return nil, "", err
		}
	}
	newHash := ""
	if newPassword != "" {
		h, err := platform.HashPassword(newPassword)
		if err != nil {
			return nil, "", fmt.Errorf("hash share password: %w", err)
		}
		newHash = h
	}

	var updated SharedFolderLink
	err := g.mutate(func(st *ShareState) error {
		for _, s := range st.Shares {
			if s.ID != id {
				continue
			}
			if upd.Title != nil && strings.TrimSpace(*upd.Title) != "" {
				s.Title = strings.TrimSpace(*upd.Title)
			}
			if upd.Permission != nil && IsValidSharePermission(*upd.Permission) {
				s.Permission = *upd.Permission
			}
			if newHash != "" {
				s.PasswordHash = newHash
			}
			s.UpdatedAt = time.Now().UTC()
			updated = *s
			return nil
		}
		return ErrShareNotFound
	})
	if err != nil {
		return nil, "", err
	}
	return &updated, newPassword, nil
}

// DeleteShare removes a share (its visitor tokens stop working immediately).
func (g *ShareGateway) DeleteShare(id string) error {
	return g.mutate(func(st *ShareState) error {
		for i, s := range st.Shares {
			if s.ID == id {
				st.Shares = append(st.Shares[:i], st.Shares[i+1:]...)
				return nil
			}
		}
		return ErrShareNotFound
	})
}

// Unlock checks a visitor's password and returns a share session token.
func (g *ShareGateway) Unlock(id, password string) (string, *SharedFolderLink, error) {
	share, ok := g.Share(id)
	if !ok {
		return "", nil, ErrShareNotFound
	}
	pwd := strings.TrimSpace(password)
	if pwd == "" || share.PasswordHash == "" || platform.CheckPassword(share.PasswordHash, pwd) != nil {
		return "", nil, ErrWrongSharePassword
	}
	token, err := g.issueToken(share, time.Now().Add(shareTokenTTL))
	if err != nil {
		return "", nil, err
	}
	return token, share, nil
}

type shareTokenClaims struct {
	ShareID    string          `json:"sid"`
	NodeID     string          `json:"nid"`
	FolderPath string          `json:"fp"`
	Permission SharePermission `json:"perm"`
	ExpiresAt  int64           `json:"exp"`
}

func (g *ShareGateway) issueToken(share *SharedFolderLink, expiresAt time.Time) (string, error) {
	payload, err := json.Marshal(shareTokenClaims{
		ShareID: share.ID, NodeID: share.NodeID, FolderPath: share.FolderPath,
		Permission: share.Permission, ExpiresAt: expiresAt.Unix(),
	})
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, g.signingKey)
	mac.Write([]byte(payloadB64))
	return payloadB64 + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyToken validates a visitor token for shareID and returns the share's current state (so a revoked
// share or a downgraded permission takes effect immediately).
func (g *ShareGateway) VerifyToken(token, shareID string) (*SharedFolderLink, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid share token format")
	}
	mac := hmac.New(sha256.New, g.signingKey)
	mac.Write([]byte(parts[0]))
	actualSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || subtle.ConstantTimeCompare(mac.Sum(nil), actualSig) != 1 {
		return nil, fmt.Errorf("invalid share token signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid share token payload")
	}
	var claims shareTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("malformed share token claims")
	}
	if time.Now().Unix() > claims.ExpiresAt {
		return nil, fmt.Errorf("share session expired, please re-enter password")
	}
	if claims.ShareID != shareID {
		return nil, fmt.Errorf("share token mismatch")
	}
	share, ok := g.Share(shareID)
	if !ok {
		return nil, fmt.Errorf("share link has been revoked")
	}
	return share, nil
}

// ResolveJailedPath maps a visitor's path inside a shared folder to the real node path, guaranteeing it never
// escapes above shareRoot. It returns the node path and the cleaned visitor path.
func ResolveJailedPath(shareRoot, requestedSubPath string) (string, string, error) {
	cleanRoot := filepath.Clean("/" + strings.TrimSpace(shareRoot))
	cleanSub := filepath.Clean("/" + strings.TrimSpace(requestedSubPath))
	if cleanRoot == "/" {
		return cleanSub, cleanSub, nil
	}
	full := filepath.Clean(filepath.Join(cleanRoot, cleanSub))
	if full != cleanRoot && !strings.HasPrefix(full, cleanRoot+"/") {
		return "", "", fmt.Errorf("access denied: path outside shared folder")
	}
	return full, cleanSub, nil
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

// IsValidSharePermission reports whether p is a known share permission.
func IsValidSharePermission(p SharePermission) bool {
	return p == SharePermRead || p == SharePermWrite || p == SharePermEditor
}

// ValidateSharePassword enforces the length limits for custom share passwords (bcrypt uses at most 72 bytes).
func ValidateSharePassword(p string) error {
	if len(p) < MinSharePasswordLen {
		return fmt.Errorf("%w: must be at least %d characters", ErrInvalidSharePasswd, MinSharePasswordLen)
	}
	if len(p) > 72 {
		return fmt.Errorf("%w: must be at most 72 characters", ErrInvalidSharePasswd)
	}
	return nil
}

// GenerateSharePassword returns a random password like "AH-7KQ2-M9XP".
func GenerateSharePassword() string {
	const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	var sb strings.Builder
	sb.WriteString("AH-")
	for i := 0; i < 8; i++ {
		if i == 4 {
			sb.WriteByte('-')
		}
		sb.WriteByte(chars[int(b[i])%len(chars)])
	}
	return sb.String()
}

func generateShortID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
