package agentauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

const (
	// DefaultClockSkewTolerance is the maximum allowed clock drift between Connector Agent and Public Relay (±60s).
	DefaultClockSkewTolerance = 60 * time.Second

	// DefaultNonceCacheSize caps tracked challenge/client nonces to prevent unbounded memory growth.
	DefaultNonceCacheSize = 8192
)

var (
	ErrInvalidChallenge   = errors.New("agentauth: invalid or mismatched challenge nonce")
	ErrReplayDetected     = errors.New("agentauth: replayed authentication nonce rejected")
	ErrClockSkewExceeded  = errors.New("agentauth: authentication timestamp outside allowed clock skew window")
	ErrInvalidSignature   = errors.New("agentauth: challenge-response HMAC signature verification failed")
	ErrConnectorRevoked   = errors.New("agentauth: connector credential has been revoked")
	ErrConnectorNotFound  = errors.New("agentauth: connector not found or not enrolled")
	ErrCrossOrgMismatch   = errors.New("agentauth: connector does not belong to claimed organization")
	ErrMissingCredentials = errors.New("agentauth: missing agent credential token")
)

// SHA256Hex returns the lowercase hex-encoded SHA-256 digest of raw.
func SHA256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateNonce creates a 24-byte (48 hex char) cryptographic random nonce.
func GenerateNonce() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// ComputeAuthSignature calculates HMAC-SHA256(key = credentialHashHex, message = challengeNonce|clientNonce|timestamp|connectorID|orgID).
// Because the key is the lowercase hex SHA-256 digest of the raw agentToken, the Relay can verify the signature
// using the stored SHA-256 credential_hash from PostgreSQL without ever storing or transmitting the raw agent token over the wire!
func ComputeAuthSignature(credentialHashHex, challengeNonce, clientNonce, timestamp, connectorID, orgID string) string {
	key := []byte(strings.ToLower(strings.TrimSpace(credentialHashHex)))
	mac := hmac.New(sha256.New, key)
	msg := strings.Join([]string{
		strings.TrimSpace(challengeNonce),
		strings.TrimSpace(clientNonce),
		strings.TrimSpace(timestamp),
		strings.TrimSpace(connectorID),
		strings.TrimSpace(orgID),
	}, "|")
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// BuildAuthRequest constructs a signed protocol.AuthRequestPayload from a raw agentToken and relay challenge.
func BuildAuthRequest(
	rawAgentToken, connectorID, orgID, challengeNonce, version, hostname, osLabel, archLabel, platformLabel string,
	now time.Time,
) (protocol.AuthRequestPayload, error) {
	trimmedToken := strings.TrimSpace(rawAgentToken)
	if trimmedToken == "" {
		return protocol.AuthRequestPayload{}, ErrMissingCredentials
	}
	clientNonce, err := GenerateNonce()
	if err != nil {
		return protocol.AuthRequestPayload{}, err
	}
	credHash := SHA256Hex(trimmedToken)
	ts := now.UTC().Format(time.RFC3339Nano)
	prefix := trimmedToken
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}

	sig := ComputeAuthSignature(credHash, challengeNonce, clientNonce, ts, connectorID, orgID)
	return protocol.AuthRequestPayload{
		ConnectorID:    strings.TrimSpace(connectorID),
		OrganizationID: strings.TrimSpace(orgID),
		TokenPrefix:    prefix,
		ClientNonce:    clientNonce,
		ChallengeNonce: strings.TrimSpace(challengeNonce),
		Timestamp:      ts,
		SignatureHex:   sig,
		AgentVersion:   strings.TrimSpace(version),
		Hostname:       strings.TrimSpace(hostname),
		OS:             strings.TrimSpace(osLabel),
		Arch:           strings.TrimSpace(archLabel),
		Platform:       strings.TrimSpace(platformLabel),
	}, nil
}

// Verifier validates Connector Agent challenge-response handshakes against repositories.Store
// and enforces replay protection via a bounded TTL nonce cache.
type Verifier struct {
	store          repositories.Store
	clockSkew      time.Duration
	maxNonces      int
	nowFunc        func() time.Time
	mu             sync.Mutex
	usedNonces     map[string]time.Time
}

// NewVerifier creates a replay-resistant agent authentication verifier backed by store.
func NewVerifier(store repositories.Store) *Verifier {
	return &Verifier{
		store:      store,
		clockSkew:  DefaultClockSkewTolerance,
		maxNonces:  DefaultNonceCacheSize,
		nowFunc:    func() time.Time { return time.Now().UTC() },
		usedNonces: make(map[string]time.Time),
	}
}

// SetClock overrides the verifier's clock for deterministic unit/E2E testing.
func (v *Verifier) SetClock(fn func() time.Time) {
	if fn != nil {
		v.nowFunc = fn
	}
}

// VerifyAuthRequest validates the challenge nonce, timestamp skew, replay cache, connector revocation status,
// organization ownership, and HMAC-SHA256 signature, then records a verified heartbeat in the store.
func (v *Verifier) VerifyAuthRequest(
	ctx context.Context,
	expectedChallengeNonce string,
	req protocol.AuthRequestPayload,
	remoteIP string,
) (*models.Connector, error) {
	if strings.TrimSpace(expectedChallengeNonce) == "" || req.ChallengeNonce != expectedChallengeNonce {
		return nil, ErrInvalidChallenge
	}
	if strings.TrimSpace(req.ClientNonce) == "" || len(req.ClientNonce) < 16 {
		return nil, ErrInvalidChallenge
	}

	now := v.nowFunc().UTC()
	parsedTS, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(req.Timestamp))
	if err != nil {
		parsedTS, err = time.Parse(time.RFC3339, strings.TrimSpace(req.Timestamp))
		if err != nil {
			return nil, ErrClockSkewExceeded
		}
	}
	drift := now.Sub(parsedTS.UTC())
	if drift < 0 {
		drift = -drift
	}
	if drift > v.clockSkew {
		return nil, ErrClockSkewExceeded
	}

	nonceKey := req.ChallengeNonce + ":" + req.ClientNonce
	if err := v.checkAndRecordNonce(nonceKey, now); err != nil {
		return nil, err
	}

	orgID := strings.TrimSpace(req.OrganizationID)
	connectorID := strings.TrimSpace(req.ConnectorID)
	if orgID == "" || connectorID == "" {
		return nil, ErrConnectorNotFound
	}

	connector, err := v.store.GetConnector(ctx, orgID, connectorID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, ErrConnectorNotFound
		}
		return nil, err
	}
	if connector.OrganizationID != orgID {
		return nil, ErrCrossOrgMismatch
	}
	if connector.Status == "Revoked" || connector.RevokedAt != "" {
		return nil, ErrConnectorRevoked
	}
	if strings.TrimSpace(connector.CredentialHash) == "" {
		return nil, ErrConnectorNotFound
	}

	expectedSig := ComputeAuthSignature(
		connector.CredentialHash,
		req.ChallengeNonce,
		req.ClientNonce,
		req.Timestamp,
		connector.ID,
		connector.OrganizationID,
	)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(req.SignatureHex)), []byte(expectedSig)) != 1 {
		return nil, ErrInvalidSignature
	}

	// Record verified agent heartbeat in storage so control plane marks connector Online truthfully.
	updated, hbErr := v.store.RecordAgentHeartbeat(
		ctx,
		connector.CredentialHash,
		connector.OrganizationID,
		connector.ID,
		req.AgentVersion,
		req.Hostname,
		req.OS,
		req.Arch,
		req.Platform,
		remoteIP,
		now,
	)
	if hbErr != nil {
		if errors.Is(hbErr, repositories.ErrConnectorRevoked) {
			return nil, ErrConnectorRevoked
		}
		if errors.Is(hbErr, repositories.ErrCrossOrgAccess) {
			return nil, ErrCrossOrgMismatch
		}
		return nil, hbErr
	}
	return updated, nil
}

func (v *Verifier) checkAndRecordNonce(key string, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	// Evict expired nonces outside 2 * clockSkew
	cutoff := now.Add(-2 * v.clockSkew)
	for k, seenAt := range v.usedNonces {
		if seenAt.Before(cutoff) {
			delete(v.usedNonces, k)
		}
	}
	if _, exists := v.usedNonces[key]; exists {
		return ErrReplayDetected
	}
	if len(v.usedNonces) >= v.maxNonces {
		for k := range v.usedNonces {
			delete(v.usedNonces, k)
			break
		}
	}
	v.usedNonces[key] = now
	return nil
}

// StoredAgentCredentials represents the on-disk credential file written after successful agent enrollment.
// Never log AgentToken; RedactedSummary() returns safe diagnostics.
type StoredAgentCredentials struct {
	OrganizationID string `json:"organizationId"`
	ConnectorID    string `json:"connectorId"`
	TokenPrefix    string `json:"tokenPrefix"`
	AgentToken     string `json:"agentToken"`
	ControlAPIURL  string `json:"controlApiUrl"`
	RelayAddress   string `json:"relayAddress"`
	EnrolledAt     string `json:"enrolledAt"`
}

// RedactedSummary returns a safe map suitable for structured logging without exposing AgentToken.
func (c StoredAgentCredentials) RedactedSummary() map[string]any {
	return map[string]any{
		"organizationId": c.OrganizationID,
		"connectorId":    c.ConnectorID,
		"tokenPrefix":    c.TokenPrefix,
		"controlApiUrl":  c.ControlAPIURL,
		"relayAddress":   c.RelayAddress,
		"enrolledAt":     c.EnrolledAt,
	}
}

// DefaultCredentialFilePath returns the platform-appropriate default credential file path for Linux or Windows.
func DefaultCredentialFilePath(goos string) string {
	if goos == "" {
		goos = runtime.GOOS
	}
	if strings.EqualFold(goos, "windows") {
		progData := os.Getenv("ProgramData")
		if strings.TrimSpace(progData) == "" {
			progData = `C:\ProgramData`
		}
		return filepath.Join(progData, "MCQueenLink", "agent-credentials.json")
	}
	return "/etc/mcqueenlink/agent-credentials.json"
}

// SaveAgentCredentials writes creds atomically with strict 0600 file permissions (owner read/write only).
func SaveAgentCredentials(path string, creds StoredAgentCredentials) error {
	cleaned := filepath.Clean(path)
	dir := filepath.Dir(cleaned)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("agentauth: create credential directory: %w", err)
	}

	raw, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("agentauth: marshal credentials: %w", err)
	}

	tmpPath := cleaned + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0600); err != nil {
		return fmt.Errorf("agentauth: write temp credential file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("agentauth: chmod credential file: %w", err)
	}
	if err := os.Rename(tmpPath, cleaned); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("agentauth: commit credential file: %w", err)
	}
	return nil
}

// LoadAgentCredentials reads StoredAgentCredentials from disk and verifies the required fields are present.
func LoadAgentCredentials(path string) (*StoredAgentCredentials, error) {
	cleaned := filepath.Clean(path)
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, err
	}
	var creds StoredAgentCredentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return nil, fmt.Errorf("agentauth: invalid credential file JSON: %w", err)
	}
	if strings.TrimSpace(creds.AgentToken) == "" || strings.TrimSpace(creds.ConnectorID) == "" {
		return nil, ErrMissingCredentials
	}
	return &creds, nil
}
