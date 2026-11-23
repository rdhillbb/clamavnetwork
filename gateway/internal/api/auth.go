// Package api implements the REST HTTP and gRPC surface adapters plus shared
// bearer-token and tenant validation helpers over the gateway scan pipeline.
package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	// HeaderAuthorization is the HTTP/metadata header carrying bearer credentials.
	HeaderAuthorization = "Authorization"

	bearerScheme  = "Bearer"
	localhostHost = "localhost"
	maxTenantLen  = 64
	dotSegment    = "."
	parentSegment = ".."
)

// AuthConfig controls listener bind address and runtime bearer API key enforcement.
type AuthConfig struct {
	BindAddr string
	APIKey   string
}

// RequiresAuth reports whether API calls must carry a valid bearer token.
// Authentication is required whenever an APIKey is configured or the listener
// binds outside loopback addresses.
func (c AuthConfig) RequiresAuth() bool {
	return c.APIKey != "" || !IsLoopbackAddr(c.BindAddr)
}

// Validate fails closed when a non-loopback listener is configured without an API key.
func (c AuthConfig) Validate() error {
	if c.RequiresAuth() && strings.TrimSpace(c.APIKey) == "" {
		return fmt.Errorf("validate auth config: authentication for bind address %q requires non-blank APIKey", c.BindAddr)
	}
	return nil
}

// IsLoopbackAddr reports whether addr resolves to a loopback host or IP (127.0.0.0/8, ::1, localhost).
// Empty or wildcard addresses (e.g. "", ":8080", "0.0.0.0:8080") fail closed as non-loopback.
func IsLoopbackAddr(addr string) bool {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return false
	}

	host := trimmed
	if splitHost, _, err := net.SplitHostPort(trimmed); err == nil {
		host = splitHost
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	}

	if host == "" {
		return false
	}
	if strings.EqualFold(host, localhostHost) {
		return true
	}

	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateBearerToken verifies Authorization header credentials using constant-time comparison
// whenever AuthConfig requires authentication. Loopback listeners with empty APIKey allow
// unauthenticated local testing.
func ValidateBearerToken(headerValue string, cfg AuthConfig) error {
	if !cfg.RequiresAuth() {
		return nil
	}

	expectedKey := strings.TrimSpace(cfg.APIKey)
	if expectedKey == "" {
		return errors.New("validate bearer token: required API key is empty or blank")
	}

	trimmedHeader := strings.TrimSpace(headerValue)
	if trimmedHeader == "" {
		return errors.New("validate bearer token: missing Authorization header")
	}

	parts := strings.SplitN(trimmedHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], bearerScheme) {
		return errors.New("validate bearer token: expected Bearer authorization scheme")
	}

	token := strings.TrimSpace(parts[1])
	if token == "" {
		return errors.New("validate bearer token: empty bearer token")
	}

	tokenDigest := sha256.Sum256([]byte(token))
	expectedDigest := sha256.Sum256([]byte(expectedKey))
	if subtle.ConstantTimeCompare(tokenDigest[:], expectedDigest[:]) != 1 {
		return errors.New("validate bearer token: invalid bearer token")
	}
	return nil
}

// ValidateTenant validates and normalizes a caller-supplied tenant identifier.
// Valid tenants begin with an ASCII alphanumeric character, contain only [a-zA-Z0-9._-],
// exclude ".." traversal sequences, and are at most 64 characters long.
func ValidateTenant(raw string) (string, error) {
	tenant := strings.TrimSpace(raw)
	if tenant == "" {
		return "", errors.New("validate tenant: tenant must not be empty")
	}
	if len(tenant) > maxTenantLen {
		return "", fmt.Errorf("validate tenant: tenant length %d exceeds max %d", len(tenant), maxTenantLen)
	}
	if tenant == dotSegment || tenant == parentSegment || strings.Contains(tenant, parentSegment) {
		return "", fmt.Errorf("validate tenant %q: path traversal sequences are not permitted", tenant)
	}

	for i := 0; i < len(tenant); i++ {
		c := tenant[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return "", fmt.Errorf("validate tenant %q: must start with ASCII letter or digit", tenant)
		}
		if !isAlnum && c != '.' && c != '_' && c != '-' {
			return "", fmt.Errorf("validate tenant %q: invalid character %q", tenant, c)
		}
	}
	return tenant, nil
}
