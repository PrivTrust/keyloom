package keyloom

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, path string) Object {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var o Object
	if e = json.Unmarshal(b, &o); e != nil {
		t.Fatal(e)
	}
	return o
}
func cases(t *testing.T, name string) []any { return load(t, "../fixtures/"+name)["cases"].([]any) }
func unhex(t *testing.T, v string) []byte {
	t.Helper()
	b, e := hex.DecodeString(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestVectors(t *testing.T) {
	for _, v := range cases(t, "digest-envelope-v1.json") {
		c := Object(v.(map[string]any))
		b, e := SigningInput(obj(c, "profile"), str(c, "key_id"), unhex(t, str(c, "digest_hex")))
		if e != nil || hex.EncodeToString(b) != str(c, "signing_input_hex") {
			t.Fatal("digest vector mismatch", e)
		}
	}
	for _, v := range cases(t, "encryption-kdf.json") {
		c := Object(v.(map[string]any))
		b, e := DeriveKey(str(c, "kdf"), unhex(t, str(c, "shared_secret_hex")), unhex(t, str(c, "salt_hex")), unhex(t, str(c, "info_hex")))
		if e != nil || hex.EncodeToString(b) != str(c, "derived_key_hex") {
			t.Fatal("KDF vector mismatch", e)
		}
	}
	for _, v := range append(cases(t, "local-aes-v1.json"), cases(t, "local-chacha20poly1305-v1.json")...) {
		c := Object(v.(map[string]any))
		key, exchange, packet := obj(c, "key"), obj(c, "exchange"), obj(c, "packet")
		header, e := EncryptionHeader(key, packet)
		if e != nil || hex.EncodeToString(header) != str(c, "header_hex") {
			t.Fatal("header vector mismatch", e)
		}
		b, e := DecryptLocal(key, exchange, packet, must64(t, str(packet, "aad")))
		if e != nil || hex.EncodeToString(b) != str(c, "plaintext_hex") {
			t.Fatal("AEAD vector mismatch", e)
		}
		generated, e := EncryptLocal(key, exchange, []byte("private"), []byte("context"))
		if e != nil {
			t.Fatal(e)
		}
		b, e = DecryptLocal(key, exchange, generated, []byte("context"))
		if e != nil || string(b) != "private" {
			t.Fatal("local roundtrip", e)
		}
		empty, e := EncryptLocal(key, exchange, nil, nil)
		if e != nil {
			t.Fatal(e)
		}
		plain, e := DecryptLocal(key, exchange, empty, nil)
		if e != nil || len(plain) != 0 || len(must64(t, str(empty, "ciphertext"))) != 16 {
			t.Fatal("empty packet failed", e)
		}
		swapped := Object{}
		for k, v := range packet {
			swapped[k] = v
		}
		swapped["format"] = "keyloom-local-aes-v1"
		if str(packet, "format") == "keyloom-local-aes-v1" {
			swapped["format"] = "keyloom-local-chacha20poly1305-v1"
		}
		if _, e := DecryptLocal(key, exchange, swapped, must64(t, str(packet, "aad"))); e == nil {
			t.Fatal("cross-cipher format accepted")
		}
		for _, field := range []string{"salt", "nonce", "aad", "kem_ciphertext", "ciphertext"} {
			bad := Object{}
			for k, v := range packet {
				bad[k] = v
			}
			raw, _ := Decode64(str(bad, field), -1)
			raw[0] ^= 1
			bad[field] = b64(raw)
			if _, e := DecryptLocal(key, exchange, bad, must64(t, str(packet, "aad"))); e == nil {
				t.Fatal("tamper accepted", field)
			}
		}
		for field, value := range (Object{"kdf": "unknown", "profile_revision": float64(99), "key_id": strings.Repeat("f", 32), "format": "v2", "extra": "x"}) {
			bad := Object{}
			for k, v := range packet {
				bad[k] = v
			}
			bad[field] = value
			if _, e := DecryptLocal(key, exchange, bad, must64(t, str(packet, "aad"))); e == nil {
				t.Fatal("metadata accepted", field)
			}
		}
	}
}
func TestTransport(t *testing.T) {
	if _, e := NewClient("http://localhost", "test", Options{}); e == nil {
		t.Fatal("insecure transport accepted")
	}
	c, _ := NewClient("https://example.test", "test", Options{})
	if _, e := c.SignMessage(context.Background(), strings.Repeat("0", 32), []byte("document")); e == nil {
		t.Fatal("raw message accepted")
	}
	if _, e := c.GetKey(context.Background(), "../system/unseal"); e == nil {
		t.Fatal("path injection accepted")
	}
	for _, s := range []string{"AA", "AB==", "a===", "@@=="} {
		if _, e := Decode64(s, -1); e == nil {
			t.Fatal("malformed base64 accepted")
		}
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Location", "http://127.0.0.1:1/leak")
		if calls == 1 {
			w.WriteHeader(302)
		} else {
			w.WriteHeader(503)
		}
		w.Write([]byte(`{"error":"secret-token-and-document"}`))
	}))
	defer server.Close()
	c, _ = NewClient(server.URL, "secret-token", Options{AllowInsecureHTTP: true})
	for _, status := range []int{302, 503} {
		_, e := c.Profiles(context.Background())
		var a *APIError
		if !errors.As(e, &a) || a.Status != status || strings.Contains(e.Error(), "secret") {
			t.Fatal("error handling failed")
		}
	}
	if calls != 2 {
		t.Fatal("redirect or retry")
	}
}
func TestLive(t *testing.T) {
	path := os.Getenv("KEYLOOM_TEST_CONFIG")
	if path == "" {
		t.Skip("live service fixture not requested")
	}
	cfg := load(t, path)
	c, e := NewClient("http://localhost", str(cfg, "token"), Options{TokenProvider: func(ctx context.Context) (string, error) {
		b, e := os.ReadFile(cfg["token_file"].(string))
		return strings.TrimSpace(string(b)), e
	}, UnixSocket: str(cfg, "socket")})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	doc, _ := Decode64(str(cfg, "document"), -1)
	if os.Getenv("KEYLOOM_TEST_PHASE") == "sealed" {
		_, e := c.Profiles(ctx)
		var a *APIError
		if !errors.As(e, &a) || a.Status != 503 || a.Code != "sealed" {
			t.Fatal("sealed handling failed")
		}
		return
	}
	if os.Getenv("KEYLOOM_TEST_PHASE") == "produce" {
		result := Object{}
		for _, n := range []string{"384", "512"} {
			s, e := c.SignDocument(ctx, obj(cfg, "sign"+n), doc)
			if e != nil {
				t.Fatal(e)
			}
			p, e := c.EncryptDocument(ctx, obj(cfg, "enc"+n), doc, []byte("customer=private"))
			if e != nil {
				t.Fatal(e)
			}
			result["signature"+n] = s
			result["packet"+n] = p
		}
		chacha, e := c.EncryptDocument(ctx, obj(cfg, "encchacha"), doc, []byte("customer=private"))
		if e != nil {
			t.Fatal(e)
		}
		result["packetchacha"] = chacha
		chacha512, e := c.EncryptDocument(ctx, obj(cfg, "encchacha512"), doc, []byte("customer=private"))
		if e != nil {
			t.Fatal(e)
		}
		result["packetchacha512"] = chacha512
		b, _ := json.Marshal(result)
		if e = os.WriteFile(filepath.Join(str(cfg, "output"), "go.json"), b, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = c.Profiles(ctx); e != nil {
			t.Fatal(e)
		}
		pk, _ := Decode64(cfg["public_keys"].([]any)[2].(string), 1568)
		registered, e := c.RegisterPublic(ctx, "customer-encryption-chacha20-poly1305-sha512", 1, pk, "")
		if e != nil {
			t.Fatal(e)
		}
		ex, e := c.Encapsulate(ctx, str(registered, "key_id"))
		if e != nil {
			t.Fatal(e)
		}
		ct, _ := Decode64(str(ex, "ciphertext"), 1568)
		_, e = c.Decapsulate(ctx, str(registered, "key_id"), ct)
		var denied *APIError
		if !errors.As(e, &denied) || denied.Status != 403 {
			t.Fatal("customer custody bypass")
		}
		raw, _ := NewClient("http://localhost", str(cfg, "token"), Options{UnixSocket: str(cfg, "socket"), AllowMessageSigning: true})
		mk, e := raw.CreateKey(ctx, "document-signing", 2)
		if e != nil {
			t.Fatal(e)
		}
		message, _ := json.Marshal(Object{"purpose": mk["context"], "payload": Object{"fixture": "go"}})
		ms, e := raw.SignMessage(ctx, str(mk, "key_id"), message)
		if e != nil {
			t.Fatal(e)
		}
		sig, _ := Decode64(str(ms, "signature"), 4627)
		valid, e := raw.VerifyMessage(ctx, str(mk, "key_id"), message, sig)
		if e != nil || valid["valid"] != true {
			t.Fatal("raw verify failed", e)
		}
		temp, e := c.CreateKey(ctx, "encryption-aes-sha384", 1)
		if e != nil {
			t.Fatal(e)
		}
		rot, e := c.RotateKey(ctx, str(temp, "key_id"), "encryption-aes-sha512", 1)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = c.DisableKey(ctx, str(temp, "key_id")); e != nil {
			t.Fatal(e)
		}
		if _, e = c.DeleteKey(ctx, str(temp, "key_id")); e != nil {
			t.Fatal(e)
		}
		if _, e = c.GetKey(ctx, str(rot, "key_id")); e != nil {
			t.Fatal(e)
		}
	} else {
		paths, _ := filepath.Glob(filepath.Join(str(cfg, "output"), "*.json"))
		for _, p := range paths {
			r := load(t, p)
			plain512, e := c.DecryptDocument(ctx, obj(cfg, "encchacha512"), obj(r, "packetchacha512"), []byte("customer=private"))
			if e != nil || !bytes.Equal(plain512, doc) {
				t.Fatal("cross-language ChaCha SHA512 decryption failed", e)
			}
			plain, e := c.DecryptDocument(ctx, obj(cfg, "encchacha"), obj(r, "packetchacha"), []byte("customer=private"))
			if e != nil || !bytes.Equal(plain, doc) {
				t.Fatal("cross-language ChaCha decryption failed", e)
			}
			for _, n := range []string{"384", "512"} {
				valid, e := c.VerifyDocument(ctx, obj(cfg, "sign"+n), doc, obj(r, "signature"+n))
				if e != nil || !valid {
					t.Fatal("cross-language signature failed", e)
				}
				b, e := c.DecryptDocument(ctx, obj(cfg, "enc"+n), obj(r, "packet"+n), []byte("customer=private"))
				if e != nil || !bytes.Equal(b, doc) {
					t.Fatal("cross-language decryption failed", e)
				}
			}
		}
	}
}

func must64(t *testing.T, s string) []byte {
	t.Helper()
	b, e := Decode64(s, -1)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestRotatingCredentialProvider(t *testing.T) {
	token := "first-credential"
	seen := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		w.Write([]byte(`{"api_version":"v1","profiles":[]}`))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "", Options{AllowInsecureHTTP: true, TokenProvider: func(ctx context.Context) (string, error) { return token, nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"first-credential", "second-credential"} {
		token = value
		if _, err = client.Profiles(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	token = "invalid\ncredential"
	if _, err = client.Profiles(context.Background()); !errors.Is(err, ErrProtocol) {
		t.Fatal("invalid credential accepted")
	}
	if len(seen) != 2 || seen[0] != "Bearer first-credential" || seen[1] != "Bearer second-credential" {
		t.Fatal("credential not refreshed")
	}
}
