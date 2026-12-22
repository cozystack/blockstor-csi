// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Package tenantkey turns the tenant key Secret that kubelet hands to the node
// plugin into a KEK. The Secret names its source by the keys it holds: "kek"
// is the KEK itself, "wrapped-kek" is the KEK encrypted by the tenant's KMS,
// which the node asks to decrypt it on every stage.
package tenantkey

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
)

// Data keys of a Secret for the KMS source, next to luks.SecretKeyKEKID.
const (
	// SecretKeyWrappedKEK is the ciphertext of the KEK exactly as the KMS
	// returned it, such as "vault:v1:...".
	SecretKeyWrappedKEK = "wrapped-kek"
	// SecretKeyKMSAddress is the base URL of a transit-compatible KMS. Only
	// https is accepted.
	SecretKeyKMSAddress = "kms-address"
	// SecretKeyKMSKey is the name of the transit key.
	SecretKeyKMSKey = "kms-key"
	// SecretKeyKMSToken is a token allowed to decrypt with that key.
	SecretKeyKMSToken = "kms-token"
	// SecretKeyKMSMount is the path the transit engine is mounted at,
	// DefaultMount when absent.
	SecretKeyKMSMount = "kms-mount"
	// SecretKeyKMSNamespace is sent as X-Vault-Namespace when present.
	SecretKeyKMSNamespace = "kms-namespace"
	// SecretKeyKMSCA is PEM of the CAs to trust for the KMS; the system
	// roots when absent.
	SecretKeyKMSCA = "kms-ca"
)

// DefaultMount is where the transit engine is mounted unless the Secret says
// otherwise.
const DefaultMount = "transit"

// DefaultTimeout bounds one decrypt call.
const DefaultTimeout = 10 * time.Second

// maxResponseBytes caps what is read of a KMS response.
const maxResponseBytes = 1 << 20

var (
	// ErrKMSAddressNotAllowed is a Secret naming a KMS the operator did not
	// list.
	ErrKMSAddressNotAllowed = errors.New("the KMS address is not on the operator's list")
	// ErrKMSAccessDenied is the KMS refusing the token: revoked, expired, or
	// without decrypt on the key. A tenant locks its volumes this way.
	ErrKMSAccessDenied = errors.New("the KMS denied access to the key")
	// ErrKMSDecrypt is any other failure to get the KEK from the KMS.
	ErrKMSDecrypt = errors.New("the KMS did not decrypt the key")
)

// Loader reads the KEK from a tenant key Secret.
type Loader struct {
	// Timeout bounds a KMS call; DefaultTimeout when zero.
	Timeout time.Duration
	// AllowedAddresses are the KMS base URLs a Secret may name, as the
	// operator lists them. The Secret is written in the tenant's namespace,
	// so without the list a tenant could make every node send its token, and
	// the requests, wherever it likes. Empty allows no KMS at all.
	AllowedAddresses []string
}

// NormalizeAddress returns the form KMS addresses are compared in: https
// only, the host in lower case, the port explicit, no trailing slash.
func NormalizeAddress(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q is not an https URL with a host and nothing after the path", address)
	}

	port := u.Port()
	if port == "" {
		port = "443"
	}

	return "https://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port) + strings.TrimRight(u.EscapedPath(), "/"), nil
}

func (l *Loader) allowed(address string) bool {
	want, err := NormalizeAddress(address)
	if err != nil {
		return false
	}

	for _, a := range l.AllowedAddresses {
		if got, err := NormalizeAddress(a); err == nil && got == want {
			return true
		}
	}

	return false
}

// Load returns the KEK the Secret data names and, for the KMS source, the
// token to record in the volume's header. The caller wipes the KEK. Errors
// wrap luks.ErrInvalidSecret, ErrKMSAddressNotAllowed, ErrKMSAccessDenied or
// ErrKMSDecrypt and never carry Secret data or what the KMS answered.
func (l *Loader) Load(ctx context.Context, data map[string]string) (*luks.KEK, *luks.KEKToken, error) {
	_, hasKEK := data[luks.SecretKeyKEK]
	_, hasWrapped := data[SecretKeyWrappedKEK]

	switch {
	case hasKEK && hasWrapped:
		return nil, nil, fmt.Errorf("%w: it holds both %q and %q; a key has one source", luks.ErrInvalidSecret, luks.SecretKeyKEK, SecretKeyWrappedKEK)
	case hasKEK || len(data) == 0:
		kek, err := luks.KEKFromSecret(data)
		return kek, nil, err
	case !hasWrapped:
		return nil, nil, fmt.Errorf("%w: it holds neither %q nor %q", luks.ErrInvalidSecret, luks.SecretKeyKEK, SecretKeyWrappedKEK)
	}

	req, err := parseKMS(data)
	if err != nil {
		return nil, nil, err
	}

	if l == nil || !l.allowed(data[SecretKeyKMSAddress]) {
		return nil, nil, fmt.Errorf("%w: %s; the node plugin's --kms-allowed-addresses must list it", ErrKMSAddressNotAllowed, data[SecretKeyKMSAddress])
	}

	key, err := l.decrypt(ctx, req)
	if err != nil {
		return nil, nil, err
	}

	defer clear(key)

	return luks.NewKEK(req.kekID, key), &luks.KEKToken{KEKID: req.kekID, WrappedKEK: req.ciphertext}, nil
}

type kmsRequest struct {
	kekID      string
	ciphertext string
	url        string
	token      string
	namespace  string
	roots      *x509.CertPool
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", luks.ErrInvalidSecret, fmt.Sprintf(format, args...))
}

func validSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/?#%\\")
}

func parseKMS(data map[string]string) (*kmsRequest, error) {
	r := &kmsRequest{
		kekID:      data[luks.SecretKeyKEKID],
		ciphertext: data[SecretKeyWrappedKEK],
		token:      data[SecretKeyKMSToken],
		namespace:  data[SecretKeyKMSNamespace],
	}

	if !luks.ValidKEKID(r.kekID) {
		return nil, invalid("%q is missing or not a valid key ID", luks.SecretKeyKEKID)
	}

	if r.ciphertext == "" {
		return nil, invalid("%q is empty", SecretKeyWrappedKEK)
	}

	if r.token == "" {
		return nil, invalid("%q is missing", SecretKeyKMSToken)
	}

	base, err := url.Parse(data[SecretKeyKMSAddress])
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, invalid("%q must be an https URL with a host and nothing after the path", SecretKeyKMSAddress)
	}

	key := data[SecretKeyKMSKey]
	if !validSegment(key) {
		return nil, invalid("%q is missing or not a single path segment", SecretKeyKMSKey)
	}

	mount := DefaultMount

	if m, ok := data[SecretKeyKMSMount]; ok {
		mount = strings.Trim(m, "/")
	}

	for _, seg := range strings.Split(mount, "/") {
		if !validSegment(seg) {
			return nil, invalid("%q must be a path of plain segments", SecretKeyKMSMount)
		}
	}

	r.url = strings.TrimRight(base.String(), "/") + "/v1/" + mount + "/decrypt/" + key

	if pem, ok := data[SecretKeyKMSCA]; ok {
		r.roots = x509.NewCertPool()
		if !r.roots.AppendCertsFromPEM([]byte(pem)) {
			return nil, invalid("%q holds no PEM certificate", SecretKeyKMSCA)
		}
	}

	return r, nil
}

func (l *Loader) timeout() time.Duration {
	if l == nil || l.Timeout <= 0 {
		return DefaultTimeout
	}

	return l.Timeout
}

// decrypt runs the transit decrypt call and returns the KEK.
func (l *Loader) decrypt(ctx context.Context, r *kmsRequest) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, l.timeout())
	defer cancel()

	body, err := json.Marshal(map[string]string{"ciphertext": r.ciphertext})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		return nil, invalid("%q does not make a request URL", SecretKeyKMSAddress)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", r.token)

	if r.namespace != "" {
		req.Header.Set("X-Vault-Namespace", r.namespace)
	}

	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: r.roots},
		TLSHandshakeTimeout: l.timeout(),
		ForceAttemptHTTP2:   true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		// A redirect would carry the token to wherever it points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKMSDecrypt, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	defer clear(raw)

	if err != nil {
		return nil, fmt.Errorf("%w: reading the response failed: %w", ErrKMSDecrypt, err)
	}

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden || deniesPermission(raw) {
			return nil, fmt.Errorf("%w: HTTP %d", ErrKMSAccessDenied, resp.StatusCode)
		}

		return nil, fmt.Errorf("%w: HTTP %d", ErrKMSDecrypt, resp.StatusCode)
	}

	return plaintext(raw)
}

// deniesPermission reports whether a transit-compatible API refused the
// token. Only the classification is taken from the body; none of it goes
// into an error, a log line or an Event.
func deniesPermission(raw []byte) bool {
	var e struct {
		Errors []string `json:"errors"`
	}

	if json.Unmarshal(raw, &e) != nil {
		return false
	}

	for _, msg := range e.Errors {
		if strings.Contains(strings.ToLower(msg), "permission denied") {
			return true
		}
	}

	return false
}

// plaintext reads data.plaintext out of a decrypt response without ever
// holding the key in a string, which could not be wiped.
func plaintext(raw []byte) ([]byte, error) {
	var resp struct {
		Data struct {
			Plaintext json.RawMessage `json:"plaintext"`
		} `json:"data"`
	}

	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("%w: the response is not JSON", ErrKMSDecrypt)
	}

	field := resp.Data.Plaintext
	defer clear(field)

	if len(field) < 2 || field[0] != '"' || field[len(field)-1] != '"' {
		return nil, fmt.Errorf("%w: the response has no data.plaintext string", ErrKMSDecrypt)
	}

	enc := field[1 : len(field)-1]
	key := make([]byte, base64.StdEncoding.DecodedLen(len(enc)))

	n, err := base64.StdEncoding.Decode(key, enc)
	if err != nil || n != luks.KEKSize {
		clear(key)
		return nil, fmt.Errorf("%w: data.plaintext is not base64 of %d bytes", ErrKMSDecrypt, luks.KEKSize)
	}

	return key[:n], nil
}
