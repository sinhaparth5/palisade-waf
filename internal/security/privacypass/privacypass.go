// Package privacypass verifies Privacy Pass tokens (RFC 9576/9577/9578),
// publicly verifiable type 2 (blind RSA 2048), so a browser that holds a
// token from a trusted issuer (Apple's Private Access Tokens) skips the PoW
// challenge (issue #405). Issuer keys are fetched in the background from
// each issuer's directory, never on the request path.
package privacypass

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"palisade/internal/security/egress"
)

const (
	tokenType = 0x0002
	nk        = 256 // RSA-2048 signature size
	tokenLen  = 2 + 32 + 32 + 32 + nk
	// window is how long one redemption context is offered; a token for
	// the previous window is still accepted.
	window = 5 * time.Minute
	// MaxIssuers caps the operator's list.
	MaxIssuers = 8
)

var (
	errNoToken   = errors.New("no PrivateToken credential")
	errMalformed = errors.New("malformed token")
	errKey       = errors.New("unknown token key")
	errChallenge = errors.New("token is for another challenge")
	errSignature = errors.New("bad token signature")
	errReplay    = errors.New("token already redeemed")
)

// key is one issuer public key; id is SHA-256 of its SPKI encoding.
type key struct {
	id   [32]byte
	spki []byte
	pub  *rsa.PublicKey
}

type issuer struct {
	name string
	keys []key // newest last; the challenge offers the last one
}

// Verifier holds the issuers' keys and the redeemed token nonces.
type Verifier struct {
	secret []byte

	mu      sync.RWMutex
	names   []string
	issuers []issuer
	kick    chan struct{}

	usedMu sync.Mutex
	used   map[[32]byte]time.Time // nonce -> when it stops mattering
}

// New returns a Verifier with no issuers. secret keys the redemption
// contexts; the challenge secret is fine.
func New(secret string) *Verifier {
	return &Verifier{secret: []byte(secret), kick: make(chan struct{}, 1), used: map[[32]byte]time.Time{}}
}

// ValidIssuer reports whether name looks like an issuer host name.
func ValidIssuer(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// SetIssuers replaces the issuer list and fetches its keys in the background.
// An empty list turns Privacy Pass off. Names must pass ValidIssuer.
func (v *Verifier) SetIssuers(names []string) {
	v.mu.Lock()
	v.names = names
	keep := v.issuers[:0:0]
	for _, is := range v.issuers {
		for _, n := range names {
			if n == is.name {
				keep = append(keep, is)
			}
		}
	}
	v.issuers = keep
	v.mu.Unlock()
	select {
	case v.kick <- struct{}{}:
	default:
	}
}

// Run fetches every issuer's keys when the list changes and every hour,
// keeping the last good keys of an issuer whose fetch fails.
func (v *Verifier) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-v.kick:
		case <-t.C:
		}
		v.refresh(ctx)
	}
}

func (v *Verifier) refresh(ctx context.Context) {
	v.mu.RLock()
	names := v.names
	v.mu.RUnlock()
	fetched := map[string][]key{}
	for _, n := range names {
		keys, err := fetchKeys(ctx, n, time.Now())
		if err != nil {
			log.Printf("privacy pass: issuer %s: %v", n, err)
			continue
		}
		fetched[n] = keys
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	old := map[string][]key{}
	for _, is := range v.issuers {
		old[is.name] = is.keys
	}
	var out []issuer
	for _, n := range v.names { // the list may have changed during the fetch
		keys, ok := fetched[n]
		if !ok {
			keys = old[n]
		}
		if len(keys) > 0 {
			out = append(out, issuer{n, keys})
		}
	}
	v.issuers = out
}

// directoryURL and client are vars so tests can point them at a fake issuer.
var (
	directoryURL = func(name string) string { return "https://" + name + "/.well-known/private-token-issuer-directory" }
	client       = egress.Client(10 * time.Second)
)

func fetchKeys(ctx context.Context, name string, now time.Time) ([]key, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, directoryURL(name), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/private-token-issuer-directory")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return parseDirectory(body, now)
}

// parseDirectory reads the type 2 keys of an issuer directory that are in
// effect at now.
func parseDirectory(body []byte, now time.Time) ([]key, error) {
	var d struct {
		Keys []struct {
			Type      int    `json:"token-type"`
			Key       string `json:"token-key"`
			NotBefore int64  `json:"not-before"`
		} `json:"token-keys"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	var out []key
	for _, k := range d.Keys {
		if k.Type != tokenType || k.NotBefore > now.Unix() {
			continue
		}
		spki, err := decodeB64(k.Key)
		if err != nil {
			continue
		}
		pub, err := parseSPKI(spki)
		if err != nil {
			continue
		}
		out = append(out, key{id: sha256.Sum256(spki), spki: spki, pub: pub})
	}
	if len(out) == 0 {
		return nil, errors.New("no usable type 2 keys")
	}
	return out, nil
}

// parseSPKI reads an RSA-2048 key from SubjectPublicKeyInfo. Issuers use the
// RSASSA-PSS OID (RFC 9578 section 6.5), which x509.ParsePKIXPublicKey
// refuses, so the algorithm is checked here and the key read as PKCS #1.
func parseSPKI(der []byte) (*rsa.PublicKey, error) {
	var s struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &s)
	if err != nil || len(rest) > 0 {
		return nil, errMalformed
	}
	if !s.Algo.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}) && !s.Algo.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}) {
		return nil, errors.New("not an RSA key")
	}
	pub, err := x509.ParsePKCS1PublicKey(s.Key.RightAlign())
	if err != nil {
		return nil, err
	}
	if pub.Size() != nk {
		return nil, errors.New("not a 2048-bit key")
	}
	return pub, nil
}

func decodeB64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// Origin is the origin_info for a request's Host: the name without a port.
func Origin(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host)
}

// redemptionContext binds a challenge to a time window, so a token is good
// for at most two windows; the nonce set stops reuse inside them.
func (v *Verifier) redemptionContext(w int64) []byte {
	m := hmac.New(sha256.New, v.secret)
	m.Write([]byte("cz-privacypass:" + strconv.FormatInt(w, 10)))
	return m.Sum(nil)
}

// tokenChallenge encodes the RFC 9577 TokenChallenge.
func tokenChallenge(issuer string, rctx []byte, origin string) []byte {
	var b bytes.Buffer
	b.Write(binary.BigEndian.AppendUint16(nil, tokenType))
	b.Write(binary.BigEndian.AppendUint16(nil, uint16(len(issuer)))) //nolint:gosec // G115: issuer names are at most 253 bytes (ValidIssuer)
	b.WriteString(issuer)
	b.WriteByte(byte(len(rctx))) //nolint:gosec // G115: always 32 bytes (an HMAC-SHA256)
	b.Write(rctx)
	b.Write(binary.BigEndian.AppendUint16(nil, uint16(min(len(origin), 0xffff)))) //nolint:gosec // G115: clamped
	b.WriteString(origin[:min(len(origin), 0xffff)])
	return b.Bytes()
}

// Challenge is the WWW-Authenticate value offering every issuer with keys
// for origin, "" when none has any.
func (v *Verifier) Challenge(origin string, now time.Time) string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	rctx := v.redemptionContext(now.Unix() / int64(window/time.Second))
	var parts []string
	for _, is := range v.issuers {
		k := is.keys[len(is.keys)-1]
		parts = append(parts, fmt.Sprintf(`PrivateToken challenge="%s", token-key="%s"`,
			base64.URLEncoding.EncodeToString(tokenChallenge(is.name, rctx, origin)), base64.URLEncoding.EncodeToString(k.spki)))
	}
	return strings.Join(parts, ", ")
}

// Enabled reports whether any issuer has keys.
func (v *Verifier) Enabled() bool {
	if v == nil {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.issuers) > 0
}

// parseAuthorization returns the token of an "Authorization: PrivateToken
// token=..." header.
func parseAuthorization(h string) ([]byte, error) {
	scheme, params, _ := strings.Cut(strings.TrimSpace(h), " ")
	if !strings.EqualFold(scheme, "PrivateToken") {
		return nil, errNoToken
	}
	for p := range strings.SplitSeq(params, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "token") {
			tok, err := decodeB64(strings.Trim(strings.TrimSpace(val), `"`))
			if err != nil || len(tok) != tokenLen || binary.BigEndian.Uint16(tok) != tokenType {
				return nil, errMalformed
			}
			return tok, nil
		}
	}
	return nil, errNoToken
}

// Verify checks an Authorization header for origin: a type 2 token signed by
// a configured issuer, for a challenge this Verifier offered in this window
// or the previous one, not redeemed before.
func (v *Verifier) Verify(authorization, origin string, now time.Time) error {
	tok, err := parseAuthorization(authorization)
	if err != nil {
		return err
	}
	nonce, digest, keyID, sig := [32]byte(tok[2:34]), tok[34:66], [32]byte(tok[66:98]), tok[98:]
	v.mu.RLock()
	var is string
	var pub *rsa.PublicKey
	for _, i := range v.issuers {
		for _, k := range i.keys {
			if k.id == keyID {
				is, pub = i.name, k.pub
			}
		}
	}
	v.mu.RUnlock()
	if pub == nil {
		return errKey
	}
	w := now.Unix() / int64(window/time.Second)
	match := false
	for _, ww := range []int64{w, w - 1} {
		d := sha256.Sum256(tokenChallenge(is, v.redemptionContext(ww), origin))
		match = match || hmac.Equal(d[:], digest)
	}
	if !match {
		return errChallenge
	}
	h := sha512.Sum384(tok[:98])
	if rsa.VerifyPSS(pub, crypto.SHA384, h[:], sig, &rsa.PSSOptions{SaltLength: 48, Hash: crypto.SHA384}) != nil {
		return errSignature
	}
	if !v.redeem(nonce, now) {
		return errReplay
	}
	return nil
}

// maxUsed bounds the redeemed-nonce set; past it, expired nonces are swept
// and, if that frees nothing, the token is refused (the PoW still works).
const maxUsed = 100000

func (v *Verifier) redeem(nonce [32]byte, now time.Time) bool {
	v.usedMu.Lock()
	defer v.usedMu.Unlock()
	if _, dup := v.used[nonce]; dup {
		return false
	}
	if len(v.used) >= maxUsed {
		for n, until := range v.used {
			if now.After(until) {
				delete(v.used, n)
			}
		}
		if len(v.used) >= maxUsed {
			return false
		}
	}
	v.used[nonce] = now.Add(2 * window)
	return true
}

// Pin adds an issuer key from its SPKI encoding without a directory fetch,
// for tests of the packages that use a Verifier. A later SetIssuers that
// leaves name out, or a refresh that fetches name, replaces it.
func (v *Verifier) Pin(name string, spki []byte) error {
	pub, err := parseSPKI(spki)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.names = append(v.names, name)
	v.issuers = append(v.issuers, issuer{name, []key{{id: sha256.Sum256(spki), spki: spki, pub: pub}}})
	return nil
}
