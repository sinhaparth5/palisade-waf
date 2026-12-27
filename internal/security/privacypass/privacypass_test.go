package privacypass

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func issuerKey(t testing.TB) (*rsa.PrivateKey, []byte) {
	keyOnce.Do(func() {
		var err error
		if testKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	spki, err := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}}, asn1.BitString{Bytes: x509.MarshalPKCS1PublicKey(&testKey.PublicKey), BitLength: 8 * len(x509.MarshalPKCS1PublicKey(&testKey.PublicKey))}})
	if err != nil {
		t.Fatal(err)
	}
	return testKey, spki
}

// fakeIssuer serves a directory with the test key and points the package at it.
func fakeIssuer(t *testing.T) (*rsa.PrivateKey, []byte) {
	priv, spki := issuerKey(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer-request-uri":"/token-request","token-keys":[{"token-type":1,"token-key":"AAAA"},{"token-type":2,"token-key":%q}]}`, base64.URLEncoding.EncodeToString(spki))
	}))
	t.Cleanup(srv.Close)
	oldURL, oldClient := directoryURL, client
	directoryURL, client = func(string) string { return srv.URL }, srv.Client()
	t.Cleanup(func() { directoryURL, client = oldURL, oldClient })
	return priv, spki
}

var challengeRe = regexp.MustCompile(`challenge="([^"]+)"`)

// redeem plays the client: a token for the first challenge in header.
func redeem(t *testing.T, priv *rsa.PrivateKey, spki []byte, header string) string {
	m := challengeRe.FindStringSubmatch(header)
	if m == nil {
		t.Fatalf("no challenge in %q", header)
	}
	ch, err := base64.URLEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	tok := binary.BigEndian.AppendUint16(nil, tokenType)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	d, id := sha256.Sum256(ch), sha256.Sum256(spki)
	tok = append(append(append(tok, nonce...), d[:]...), id[:]...)
	h := sha512.Sum384(tok)
	sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA384, h[:], &rsa.PSSOptions{SaltLength: 48})
	if err != nil {
		t.Fatal(err)
	}
	return `PrivateToken token="` + base64.URLEncoding.EncodeToString(append(tok, sig...)) + `"`
}

func ready(t *testing.T) *Verifier {
	v := New("secret")
	v.SetIssuers([]string{"issuer.example"})
	v.refresh(context.Background())
	if !v.Enabled() {
		t.Fatal("issuer keys not loaded")
	}
	return v
}

func TestVerify(t *testing.T) {
	priv, spki := fakeIssuer(t)
	now := time.Unix(1e9, 0)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, tc := range []struct {
		name   string
		auth   func(v *Verifier) string
		origin string
		at     time.Time
		err    error
	}{
		{name: "valid", auth: func(v *Verifier) string { return redeem(t, priv, spki, v.Challenge("shop.example", now)) }},
		{name: "previous window", auth: func(v *Verifier) string { return redeem(t, priv, spki, v.Challenge("shop.example", now)) }, at: now.Add(window)},
		{name: "two windows later", auth: func(v *Verifier) string { return redeem(t, priv, spki, v.Challenge("shop.example", now)) }, at: now.Add(2 * window), err: errChallenge},
		{name: "other origin", auth: func(v *Verifier) string { return redeem(t, priv, spki, v.Challenge("evil.example", now)) }, err: errChallenge},
		{name: "other key signed", auth: func(v *Verifier) string { return redeem(t, other, spki, v.Challenge("shop.example", now)) }, err: errSignature},
		{name: "unknown key", auth: func(v *Verifier) string { return redeem(t, priv, []byte("x"), v.Challenge("shop.example", now)) }, err: errKey},
		{name: "short token", auth: func(*Verifier) string { return `PrivateToken token="AAIA"` }, err: errMalformed},
		{name: "basic auth", auth: func(*Verifier) string { return "Basic dXNlcjpwYXNz" }, err: errNoToken},
	} {
		v := ready(t)
		at := tc.at
		if at.IsZero() {
			at = now
		}
		if err := v.Verify(tc.auth(v), "shop.example", at); err != tc.err { //nolint:errorlint // sentinel values
			t.Errorf("%s: %v, want %v", tc.name, err, tc.err)
		}
	}

	v := ready(t)
	auth := redeem(t, priv, spki, v.Challenge("shop.example", now))
	if err := v.Verify(auth, "shop.example", now); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(auth, "shop.example", now); err != errReplay { //nolint:errorlint // sentinel
		t.Errorf("replay: %v", err)
	}
}

func TestIssuers(t *testing.T) {
	_, spki := fakeIssuer(t)
	v := ready(t)
	if c := v.Challenge("shop.example", time.Now()); !strings.Contains(c, base64.URLEncoding.EncodeToString(spki)) {
		t.Errorf("challenge lacks the token key: %s", c)
	}
	// A failed refetch keeps the last good keys.
	directoryURL = func(string) string { return "https://127.0.0.1:1/" }
	v.refresh(context.Background())
	if !v.Enabled() {
		t.Error("keys lost on a failed fetch")
	}
	v.SetIssuers(nil)
	if v.Enabled() || v.Challenge("shop.example", time.Now()) != "" {
		t.Error("still on with no issuers")
	}
}

func TestParseDirectory(t *testing.T) {
	_, spki := issuerKey(t)
	k := base64.RawURLEncoding.EncodeToString(spki)
	now := time.Unix(1e9, 0)
	for _, tc := range []struct {
		body string
		n    int
	}{
		{fmt.Sprintf(`{"token-keys":[{"token-type":2,"token-key":%q}]}`, k), 1},
		{fmt.Sprintf(`{"token-keys":[{"token-type":2,"token-key":%q,"not-before":%d}]}`, k, now.Unix()+1), 0},
		{fmt.Sprintf(`{"token-keys":[{"token-type":1,"token-key":%q}]}`, k), 0},
		{`{"token-keys":[{"token-type":2,"token-key":"AAAA"}]}`, 0},
		{`nope`, 0},
	} {
		keys, err := parseDirectory([]byte(tc.body), now)
		if len(keys) != tc.n || (tc.n == 0) != (err != nil) {
			t.Errorf("%s: %d keys, %v", tc.body, len(keys), err)
		}
	}
}

func TestValidIssuerAndOrigin(t *testing.T) {
	for name, want := range map[string]bool{"pat-issuer.cloudflare.com": true, "localhost": false, "a..b": false, "A.example": false, "a.example/x": false, ".a.b": false} {
		if ValidIssuer(name) != want {
			t.Errorf("ValidIssuer(%q) != %v", name, want)
		}
	}
	if o := Origin("Shop.Example:8443"); o != "shop.example" {
		t.Errorf("Origin = %q", o)
	}
}

func FuzzAuthorization(f *testing.F) {
	f.Add(`PrivateToken token="AAIA"`)
	f.Add("privatetoken a=b, token=" + strings.Repeat("A", 472))
	f.Fuzz(func(t *testing.T, h string) {
		tok, err := parseAuthorization(h)
		if err == nil && (len(tok) != tokenLen || binary.BigEndian.Uint16(tok) != tokenType) {
			t.Fatalf("accepted %d bytes", len(tok))
		}
		_ = New("s").Verify(h, "o", time.Now())
	})
}

func FuzzDirectory(f *testing.F) {
	f.Add([]byte(`{"token-keys":[{"token-type":2,"token-key":"MIIB"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		keys, err := parseDirectory(b, time.Now())
		for _, k := range keys {
			if err != nil || k.pub.Size() != nk {
				t.Fatal("bad key accepted")
			}
		}
	})
}
