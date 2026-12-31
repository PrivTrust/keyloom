// Package keyloom implements the customer v1 API. It never sends operator keys,
// retries requests, logs payloads, or uploads documents through privacy helpers.
package keyloom

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

type Object map[string]any

var ErrProtocol = errors.New("keyloom: invalid or unsupported protocol data")
var ErrAuthentication = fmt.Errorf("%w: authentication failed", ErrProtocol)
var ErrRandomness = errors.New("keyloom: randomness unavailable")

type APIError struct {
	Status int
	Code   string
	cause  error
}

func (e *APIError) Error() string {
	return fmt.Sprintf("keyloom request failed (%d, %s)", e.Status, e.Code)
}

var serviceErrorCodes = []string{"forbidden", "invalid_request", "key_disabled", "not_found", "operation_failed", "overloaded", "payload_too_large", "randomness_unavailable", "rate_limited", "request_timeout", "sealed", "unauthorized", "unavailable"}

func transportError(err error) *APIError {
	code := "transport_error"
	var cause error
	switch {
	case errors.Is(err, context.Canceled):
		code = "canceled"
		cause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		code = "timeout"
		cause = context.DeadlineExceeded
	default:
		var timeout net.Error
		var cert *tls.CertificateVerificationError
		var authority x509.UnknownAuthorityError
		var hostname x509.HostnameError
		var invalid x509.CertificateInvalidError
		var op *net.OpError
		if errors.As(err, &cert) || errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &invalid) {
			code = "tls_failed"
		} else if errors.As(err, &timeout) && timeout.Timeout() {
			code = "timeout"
		} else if errors.As(err, &op) && op.Op == "dial" {
			code = "connect_failed"
		}
	}
	return &APIError{Status: 0, Code: code, cause: cause}
}
func (e *APIError) Unwrap() error { return e.cause }
func ServiceErrorCodes() []string { return append([]string(nil), serviceErrorCodes...) }
func (c *Client) Close()          { c.http.CloseIdleConnections() }

type Options struct {
	TokenProvider       func(context.Context) (string, error)
	UnixSocket          string
	Timeout             time.Duration
	AllowInsecureHTTP   bool
	AllowMessageSigning bool
}
type Client struct {
	tokenProvider func(context.Context) (string, error)
	base          string
	token         string
	http          *http.Client
	message       bool
}

func (c *Client) String() string   { return "keyloom.Client" }
func (c *Client) GoString() string { return c.String() }

var keyPattern = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)

func NewClient(baseURL, token string, options Options) (*Client, error) {
	if options.TokenProvider != nil {
		token = "credential-provider"
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && (options.AllowInsecureHTTP || options.UnixSocket != ""))) || len(token) == 0 || len(token) > 16384 {
		return nil, ErrProtocol
	}
	for _, b := range []byte(token) {
		if b < 33 || b > 126 {
			return nil, ErrProtocol
		}
	}
	transport := &http.Transport{MaxResponseHeaderBytes: 16384, MaxIdleConns: 8, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second}
	if options.UnixSocket != "" {
		if !strings.HasPrefix(options.UnixSocket, "/") {
			return nil, ErrProtocol
		}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", options.UnixSocket)
		}
		// Unix sockets carry HTTP directly, regardless of the nominal base URL.
		u.Scheme = "http"
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	if timeout < 0 {
		return nil, ErrProtocol
	}
	return &Client{options.TokenProvider, strings.TrimRight(u.String(), "/"), token, &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, options.AllowMessageSigning}, nil
}
func (c *Client) request(ctx context.Context, method, path string, body Object) (Object, error) {
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil || len(data) > 100000 {
			return nil, ErrProtocol
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/v1"+path, bytes.NewReader(data))
	if err != nil {
		return nil, ErrProtocol
	}
	token := c.token
	if c.tokenProvider != nil {
		token, err = c.tokenProvider(ctx)
		if err != nil {
			return nil, ErrProtocol
		}
	}
	if len(token) == 0 || len(token) > 16384 {
		return nil, ErrProtocol
	}
	for _, b := range []byte(token) {
		if b < 33 || b > 126 {
			return nil, ErrProtocol
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, transportError(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, transportError(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1048577))
	if err != nil {
		return nil, transportError(err)
	}
	if len(raw) > 1048576 {
		return nil, ErrProtocol
	}
	var value Object
	err = json.Unmarshal(raw, &value)
	if res.StatusCode != 200 {
		code := "http_error"
		for _, v := range serviceErrorCodes {
			if str(value, "error") == v {
				code = v
			}
		}
		return nil, &APIError{Status: res.StatusCode, Code: code}
	}
	if err != nil || str(value, "api_version") != "v1" {
		return nil, ErrProtocol
	}
	return value, nil
}
func profileBody(profile string, revision uint32) Object {
	b := Object{"profile_id": profile}
	if revision != 0 {
		b["profile_revision"] = revision
	}
	return b
}
func pathFor(id, suffix string) (string, error) {
	if !keyPattern.MatchString(id) {
		return "", ErrProtocol
	}
	return "/keys/" + id + suffix, nil
}
func (c *Client) keyRequest(ctx context.Context, method, id, suffix string, body Object) (Object, error) {
	p, e := pathFor(id, suffix)
	if e != nil {
		return nil, e
	}
	return c.request(ctx, method, p, body)
}
func (c *Client) Profiles(ctx context.Context) (Object, error) {
	return c.request(ctx, "GET", "/profiles", nil)
}
func (c *Client) CreateKey(ctx context.Context, profile string, revision uint32) (Object, error) {
	return c.request(ctx, "POST", "/keys", profileBody(profile, revision))
}
func (c *Client) RegisterPublic(ctx context.Context, profile string, revision uint32, publicKey []byte, replaces string) (Object, error) {
	if len(publicKey) != 1568 {
		return nil, ErrProtocol
	}
	b := profileBody(profile, revision)
	b["public_key"] = b64(publicKey)
	if replaces != "" {
		if !keyPattern.MatchString(replaces) {
			return nil, ErrProtocol
		}
		b["replaces"] = replaces
	}
	return c.request(ctx, "POST", "/keys/register-public", b)
}
func (c *Client) GetKey(ctx context.Context, id string) (Object, error) {
	return c.keyRequest(ctx, "GET", id, "", nil)
}
func (c *Client) RotateKey(ctx context.Context, id, profile string, revision uint32) (Object, error) {
	return c.keyRequest(ctx, "POST", id, "/rotate", profileBody(profile, revision))
}
func (c *Client) DisableKey(ctx context.Context, id string) (Object, error) {
	return c.keyRequest(ctx, "POST", id, "/disable", nil)
}
func (c *Client) DeleteKey(ctx context.Context, id string) (Object, error) {
	return c.keyRequest(ctx, "DELETE", id, "", nil)
}
func (c *Client) SignDigest(ctx context.Context, id string, digest []byte) (Object, error) {
	if len(digest) != 48 && len(digest) != 64 {
		return nil, ErrProtocol
	}
	return c.keyRequest(ctx, "POST", id, "/sign-digest", Object{"digest": b64(digest)})
}
func (c *Client) VerifyDigest(ctx context.Context, id string, digest, signature []byte) (Object, error) {
	if (len(digest) != 48 && len(digest) != 64) || len(signature) != 4627 {
		return nil, ErrProtocol
	}
	return c.keyRequest(ctx, "POST", id, "/verify-digest", Object{"digest": b64(digest), "signature": b64(signature)})
}
func (c *Client) SignMessage(ctx context.Context, id string, message []byte) (Object, error) {
	if !c.message {
		return nil, ErrProtocol
	}
	return c.keyRequest(ctx, "POST", id, "/sign", Object{"message": b64(message)})
}
func (c *Client) VerifyMessage(ctx context.Context, id string, message, signature []byte) (Object, error) {
	if !c.message {
		return nil, ErrProtocol
	}
	return c.keyRequest(ctx, "POST", id, "/verify", Object{"message": b64(message), "signature": b64(signature)})
}
func (c *Client) Encapsulate(ctx context.Context, id string) (Object, error) {
	return c.keyRequest(ctx, "POST", id, "/encapsulate", nil)
}
func (c *Client) Decapsulate(ctx context.Context, id string, ciphertext []byte) (Object, error) {
	if len(ciphertext) != 1568 {
		return nil, ErrProtocol
	}
	return c.keyRequest(ctx, "POST", id, "/decapsulate", Object{"ciphertext": b64(ciphertext)})
}
func (c *Client) SignDocument(ctx context.Context, key Object, document []byte) (Object, error) {
	d, e := HashDocument(key, document)
	if e != nil {
		return nil, e
	}
	r, e := c.SignDigest(ctx, str(key, "key_id"), d)
	if e != nil {
		return nil, e
	}
	_, e = CheckSignature(key, d, r)
	return r, e
}
func (c *Client) VerifyDocument(ctx context.Context, key Object, document []byte, signature Object) (bool, error) {
	d, e := HashDocument(key, document)
	if e != nil {
		return false, e
	}
	s, e := CheckSignature(key, d, signature)
	if e != nil {
		return false, e
	}
	r, e := c.VerifyDigest(ctx, str(key, "key_id"), d, s)
	if e != nil {
		return false, e
	}
	valid, ok := r["valid"].(bool)
	if !matchOperation(key, r) || str(r, "signature_format") != "pqc-digest-envelope-v1" || !ok {
		return false, ErrProtocol
	}
	return valid, nil
}
func (c *Client) EncryptDocument(ctx context.Context, key Object, document, aad []byte) (Object, error) {
	if len(document) > MaxObjectBytes || len(aad) > 65535 {
		return nil, ErrProtocol
	}
	if _, e := ValidateKey(key, "local-encryption"); e != nil {
		return nil, e
	}
	r, e := c.Encapsulate(ctx, str(key, "key_id"))
	if e != nil {
		return nil, e
	}
	return EncryptLocal(key, r, document, aad)
}
func (c *Client) DecryptDocument(ctx context.Context, key, packet Object, expectedAAD []byte) ([]byte, error) {
	if e := CheckExpectedAAD(key, packet, expectedAAD); e != nil {
		return nil, e
	}
	if str(key, "key_custody") != "service" {
		return nil, ErrProtocol
	}
	ct, e := Decode64(str(packet, "kem_ciphertext"), 1568)
	if e != nil {
		return nil, e
	}
	r, e := c.Decapsulate(ctx, str(key, "key_id"), ct)
	if e != nil {
		return nil, e
	}
	return DecryptLocal(key, r, packet, expectedAAD)
}
func str(o Object, k string) string { s, _ := o[k].(string); return s }
func obj(o Object, k string) Object {
	switch v := o[k].(type) {
	case Object:
		return v
	case map[string]any:
		return Object(v)
	}
	return nil
}
func number(o Object, k string) float64 {
	switch v := o[k].(type) {
	case float64:
		return v
	case uint32:
		return float64(v)
	case int:
		return float64(v)
	}
	return 0
}
func b64(v []byte) string { return base64.StdEncoding.EncodeToString(v) }
func Decode64(s string, length int) ([]byte, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || b64(b) != s || (length >= 0 && len(b) != length) {
		return nil, ErrProtocol
	}
	return b, nil
}
func lp(v []byte) ([]byte, error) {
	if len(v) > 65535 {
		return nil, ErrProtocol
	}
	b := make([]byte, 2, len(v)+2)
	binary.BigEndian.PutUint16(b, uint16(len(v)))
	return append(b, v...), nil
}
func revision(n float64) ([]byte, error) {
	if n < 1 || n > 4294967295 || float64(uint32(n)) != n {
		return nil, ErrProtocol
	}
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(n))
	return b, nil
}
func appendFields(out []byte, fields ...[]byte) ([]byte, error) {
	for _, v := range fields {
		b, e := lp(v)
		if e != nil {
			return nil, e
		}
		out = append(out, b...)
	}
	return out, nil
}

var parameterFields = []string{"kem", "kdf", "cipher", "key_bytes", "hkdf_salt_bytes", "nonce_bytes", "tag_bytes", "execution", "fresh_key_per_object_required", "protocol_context_binding_required"}

func parametersMatch(a, b Object) bool {
	if a == nil || b == nil {
		return false
	}
	for _, k := range parameterFields {
		v, ok := a[k]
		w, other := b[k]
		if !ok || !other || !reflect.DeepEqual(v, w) {
			return false
		}
	}
	return true
}
func CheckExpectedAAD(key, packet Object, expectedAAD []byte) error {
	if len(expectedAAD) > 65535 {
		return ErrProtocol
	}
	if _, e := EncryptionHeader(key, packet); e != nil {
		return e
	}
	aad, e := Decode64(str(packet, "aad"), -1)
	if e != nil || !hmac.Equal(aad, expectedAAD) {
		return ErrProtocol
	}
	return nil
}
func ValidateKey(key Object, policy string) (Object, error) {
	p := obj(key, "profile_configuration")
	_, contextOK := p["context"].(string)
	_, keyContextOK := key["context"].(string)
	if !contextOK || !keyContextOK || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(str(p, "id")) {
		return nil, ErrProtocol
	}
	if str(key, "key_custody") != "service" && str(key, "key_custody") != "customer" {
		return nil, ErrProtocol
	}
	_, e := revision(number(p, "revision"))
	if str(key, "api_version") != "v1" || str(key, "data_policy") != policy || !keyPattern.MatchString(str(key, "key_id")) || p == nil || e != nil || str(p, "id") != str(key, "profile_id") || number(p, "revision") != number(key, "profile_revision") || str(p, "algorithm") != str(key, "algorithm") || str(p, "context") != str(key, "context") || len(str(p, "context")) > 255 || str(p, "data_policy") != policy || str(p, "key_custody") != str(key, "key_custody") {
		return nil, ErrProtocol
	}
	if policy == "digest-only" {
		d := str(p, "digest_algorithm")
		if str(p, "algorithm") != "ml-dsa-87" || str(key, "signature_format") != "pqc-digest-envelope-v1" || (d != "sha-384" && d != "sha-512") || d != str(key, "digest_algorithm") {
			return nil, ErrProtocol
		}
	} else if policy == "local-encryption" {
		s := obj(p, "encryption_suite")
		k := str(s, "kdf")
		expected := Object{"kem": "ml-kem-1024", "kdf": k, "cipher": str(s, "cipher"), "key_bytes": float64(32), "hkdf_salt_bytes": float64(32), "nonce_bytes": float64(12), "tag_bytes": float64(16), "execution": "customer-side", "fresh_key_per_object_required": true, "protocol_context_binding_required": true}
		if str(p, "algorithm") != "ml-kem-1024" || (k != "hkdf-sha384" && k != "hkdf-sha512") || (str(s, "cipher") != "aes-256-gcm" && str(s, "cipher") != "chacha20-poly1305") || !parametersMatch(obj(key, "encryption_parameters"), expected) {
			return nil, ErrProtocol
		}
	} else {
		return nil, ErrProtocol
	}
	return p, nil
}
func SigningInput(p Object, id string, digest []byte) ([]byte, error) {
	d := str(p, "digest_algorithm")
	if str(p, "algorithm") != "ml-dsa-87" || str(p, "data_policy") != "digest-only" || !keyPattern.MatchString(id) || !((d == "sha-384" && len(digest) == 48) || (d == "sha-512" && len(digest) == 64)) {
		return nil, ErrProtocol
	}
	r, e := revision(number(p, "revision"))
	if e != nil {
		return nil, e
	}
	out, e := appendFields([]byte("PQC-DIGEST-SIGNATURE\x00\x01"), []byte("v1"), []byte("ml-dsa-87"), []byte(str(p, "id")))
	if e != nil {
		return nil, e
	}
	return appendFields(append(out, r...), []byte(id), []byte(str(p, "context")), []byte(d), digest)
}
func HashDocument(key Object, data []byte) ([]byte, error) {
	p, e := ValidateKey(key, "digest-only")
	if e != nil {
		return nil, e
	}
	if str(p, "digest_algorithm") == "sha-384" {
		h := sha512.Sum384(data)
		return h[:], nil
	}
	h := sha512.Sum512(data)
	return h[:], nil
}
func matchOperation(key, response Object) bool {
	for _, k := range []string{"api_version", "key_id", "profile_id", "profile_revision", "profile_configuration"} {
		if !reflect.DeepEqual(key[k], response[k]) {
			return false
		}
	}
	return true
}
func CheckSignature(key Object, digest []byte, sig Object) ([]byte, error) {
	p, e := ValidateKey(key, "digest-only")
	if e != nil {
		return nil, e
	}
	input, e := SigningInput(p, str(key, "key_id"), digest)
	if e != nil {
		return nil, e
	}
	d, de := Decode64(str(sig, "digest"), len(digest))
	s, se := Decode64(str(sig, "signing_input"), len(input))
	if !matchOperation(key, sig) || str(sig, "signature_format") != "pqc-digest-envelope-v1" || str(sig, "algorithm") != "ml-dsa-87" || str(sig, "digest_algorithm") != str(p, "digest_algorithm") || de != nil || se != nil || !hmac.Equal(d, digest) || !hmac.Equal(s, input) {
		return nil, ErrProtocol
	}
	return Decode64(str(sig, "signature"), 4627)
}
func DeriveKey(kdf string, secret, salt, info []byte) ([]byte, error) {
	var h func() hash.Hash
	switch kdf {
	case "hkdf-sha384":
		h = sha512.New384
	case "hkdf-sha512":
		h = sha512.New
	default:
		return nil, ErrProtocol
	}
	if len(secret) != 32 || len(salt) != 32 || len(info) == 0 {
		return nil, ErrProtocol
	}
	extract := hmac.New(h, salt)
	extract.Write(secret)
	expand := hmac.New(h, extract.Sum(nil))
	expand.Write(info)
	expand.Write([]byte{1})
	return expand.Sum(nil)[:32], nil
}
func localFormat(name string) string {
	switch name {
	case "aes-256-gcm":
		return "keyloom-local-aes-v1"
	case "chacha20-poly1305":
		return "keyloom-local-chacha20poly1305-v1"
	default:
		return ""
	}
}
func localDomain(name string) []byte {
	if name == "aes-256-gcm" {
		return []byte("KEYLOOM-LOCAL-AES\x00\x01")
	}
	if name == "chacha20-poly1305" {
		return []byte("KEYLOOM-LOCAL-CHACHA20POLY1305\x00\x01")
	}
	return nil
}
func EncryptionHeader(key, packet Object) ([]byte, error) {
	p, e := ValidateKey(key, "local-encryption")
	if e != nil {
		return nil, e
	}
	fields := []string{"format", "key_id", "profile_id", "profile_revision", "kdf", "kem_ciphertext", "salt", "nonce", "aad", "ciphertext"}
	if len(packet) != len(fields) {
		return nil, ErrProtocol
	}
	for _, f := range fields {
		if _, ok := packet[f]; !ok {
			return nil, ErrProtocol
		}
	}
	if str(packet, "format") != localFormat(str(obj(p, "encryption_suite"), "cipher")) || str(packet, "key_id") != str(key, "key_id") || str(packet, "profile_id") != str(p, "id") || number(packet, "profile_revision") != number(p, "revision") || str(packet, "kdf") != str(obj(p, "encryption_suite"), "kdf") {
		return nil, ErrProtocol
	}
	out, e := appendFields(localDomain(str(obj(p, "encryption_suite"), "cipher")), []byte("v1"), []byte(str(key, "key_id")), []byte(str(p, "id")))
	if e != nil {
		return nil, e
	}
	r, _ := revision(number(p, "revision"))
	out, e = appendFields(append(out, r...), []byte(str(p, "context")), []byte("ml-kem-1024"), []byte(str(packet, "kdf")), []byte(str(obj(p, "encryption_suite"), "cipher")))
	if e != nil {
		return nil, e
	}
	for _, f := range []struct {
		k string
		n int
	}{{"kem_ciphertext", 1568}, {"salt", 32}, {"nonce", 12}, {"aad", -1}} {
		v, e := Decode64(str(packet, f.k), f.n)
		if e != nil {
			return nil, e
		}
		out, e = appendFields(out, v)
		if e != nil {
			return nil, e
		}
	}
	return out, nil
}
func localAEAD(key, exchange, packet Object) (cipher.AEAD, []byte, []byte, error) {
	header, e := EncryptionHeader(key, packet)
	if e != nil {
		return nil, nil, nil, e
	}
	if !matchOperation(key, exchange) || !parametersMatch(obj(key, "encryption_parameters"), obj(exchange, "encryption_parameters")) {
		return nil, nil, nil, ErrProtocol
	}
	ss, e := Decode64(str(exchange, "shared_secret"), 32)
	if e != nil {
		return nil, nil, nil, e
	}
	salt, _ := Decode64(str(packet, "salt"), 32)
	nonce, _ := Decode64(str(packet, "nonce"), 12)
	k, e := DeriveKey(str(packet, "kdf"), ss, salt, header)
	if e != nil {
		return nil, nil, nil, e
	}
	defer clear(k)
	if str(obj(key, "encryption_parameters"), "cipher") == "chacha20-poly1305" {
		a, e := chacha20poly1305.New(k)
		return a, nonce, header, e
	}
	block, e := aes.NewCipher(k)
	if e != nil {
		return nil, nil, nil, ErrProtocol
	}
	a, e := cipher.NewGCM(block)
	return a, nonce, header, e
}

const MaxObjectBytes = 16 * 1024 * 1024

func EncryptLocal(key, exchange Object, plaintext, aad []byte) (Object, error) {
	if len(plaintext) > MaxObjectBytes || len(aad) > 65535 {
		return nil, ErrProtocol
	}
	salt := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, e := rand.Read(salt); e != nil {
		return nil, ErrRandomness
	}
	if _, e := rand.Read(nonce); e != nil {
		return nil, ErrRandomness
	}
	packet := Object{"format": localFormat(str(obj(key, "encryption_parameters"), "cipher")), "key_id": key["key_id"], "profile_id": key["profile_id"], "profile_revision": key["profile_revision"], "kdf": str(obj(key, "encryption_parameters"), "kdf"), "kem_ciphertext": exchange["ciphertext"], "salt": b64(salt), "nonce": b64(nonce), "aad": b64(aad), "ciphertext": ""}
	a, n, h, e := localAEAD(key, exchange, packet)
	if e != nil {
		return nil, e
	}
	packet["ciphertext"] = b64(a.Seal(nil, n, plaintext, h))
	return packet, nil
}
func DecryptLocal(key, exchange, packet Object, expectedAAD []byte) ([]byte, error) {
	if e := CheckExpectedAAD(key, packet, expectedAAD); e != nil {
		return nil, e
	}
	a, n, h, e := localAEAD(key, exchange, packet)
	if e != nil {
		return nil, e
	}
	ct, e := Decode64(str(packet, "ciphertext"), -1)
	if e != nil || len(ct) < 16 || len(ct) > MaxObjectBytes+16 {
		return nil, ErrProtocol
	}
	plain, e := a.Open(nil, n, ct, h)
	if e != nil {
		return nil, ErrAuthentication
	}
	return plain, nil
}
