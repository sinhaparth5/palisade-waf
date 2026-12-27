package challenge

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"palisade/internal/security/privacypass"
)

// TestPrivateToken pins issue #405: /_cz/pat answers 401 with a PrivateToken
// challenge, and a valid token for it gets the normal pass cookie.
func TestPrivateToken(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pk := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
	spki, _ := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}}, asn1.BitString{Bytes: pk, BitLength: 8 * len(pk)}})
	pp := privacypass.New("secret")
	if err := pp.Pin("issuer.example", spki); err != nil {
		t.Fatal(err)
	}

	off := New("secret", 3600, 5)
	rec := httptest.NewRecorder()
	if off.ServePrivateToken(rec, httptest.NewRequest(http.MethodGet, "/_cz/pat", nil), testIP) || rec.Code != http.StatusNotFound {
		t.Fatalf("without issuers: %d", rec.Code)
	}

	c := New("secret", 3600, 5).WithPrivacyPass(pp)
	page := httptest.NewRecorder()
	c.ServePage(page, httptest.NewRequest(http.MethodGet, c.ChallengeURL("/"), nil))
	if !strings.Contains(page.Body.String(), `"pat":true`) {
		t.Error("challenge page does not ask for a token")
	}

	req := httptest.NewRequest(http.MethodGet, "/_cz/pat", nil)
	req.Host = "shop.example"
	rec = httptest.NewRecorder()
	if c.ServePrivateToken(rec, req, testIP) || rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}
	m := regexp.MustCompile(`challenge="([^"]+)"`).FindStringSubmatch(rec.Header().Get("WWW-Authenticate"))
	if m == nil {
		t.Fatalf("no challenge: %q", rec.Header().Get("WWW-Authenticate"))
	}
	ch, _ := base64.URLEncoding.DecodeString(m[1])
	d, id := sha256.Sum256(ch), sha256.Sum256(spki)
	tok := append(append(append([]byte{0, 2}, make([]byte, 32)...), d[:]...), id[:]...)
	h := sha512.Sum384(tok)
	sig, _ := rsa.SignPSS(rand.Reader, priv, crypto.SHA384, h[:], &rsa.PSSOptions{SaltLength: 48})
	auth := "PrivateToken token=" + base64.RawURLEncoding.EncodeToString(append(tok, sig...))

	var cookies []*http.Cookie
	for i, want := range []int{http.StatusNoContent, http.StatusUnauthorized} { // the second is a replay
		req.Header.Set("Authorization", auth)
		rec = httptest.NewRecorder()
		if ok := c.ServePrivateToken(rec, req, testIP); ok != (i == 0) || rec.Code != want {
			t.Fatalf("token %d: %v %d, want %d", i, ok, rec.Code, want)
		}
		if i == 0 {
			cookies = rec.Result().Cookies()
		}
	}
	if len(cookies) != 1 {
		t.Fatalf("%d cookies", len(cookies))
	}
	follow := httptest.NewRequest(http.MethodGet, "/", nil)
	follow.AddCookie(cookies[0])
	if !c.PassedChallenge(follow, testIP) {
		t.Error("the pass cookie from a token does not pass")
	}
}
