package h2fp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// client writes a client preface with fr and returns the bytes.
func client(t *testing.T, write func(fr *http2.Framer, block []byte)) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(http2.ClientPreface)
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range [][2]string{{":method", "GET"}, {":authority", "example.com"}, {":scheme", "https"}, {":path", "/"}, {"user-agent", "x"}} {
		if err := enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
			t.Fatal(err)
		}
	}
	write(http2.NewFramer(&buf, nil), hb.Bytes())
	return buf.Bytes()
}

func TestParser(t *testing.T) {
	chrome := func(fr *http2.Framer, block []byte) {
		_ = fr.WriteSettings(http2.Setting{ID: 1, Val: 65536}, http2.Setting{ID: 2, Val: 0}, http2.Setting{ID: 4, Val: 6291456}, http2.Setting{ID: 6, Val: 262144})
		_ = fr.WriteWindowUpdate(0, 15663105)
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true, EndStream: true,
			Priority: http2.PriorityParam{StreamDep: 0, Exclusive: true, Weight: 255}})
	}
	for _, tc := range []struct {
		name  string
		write func(fr *http2.Framer, block []byte)
		bad   []byte // sent instead, when set
		want  string
	}{
		{"chrome-like, priority on HEADERS ignored", chrome, nil, "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"},
		{"priority frames, padded headers, continuation, no window update", func(fr *http2.Framer, block []byte) {
			_ = fr.WriteSettings(http2.Setting{ID: 1, Val: 65536}, http2.Setting{ID: 4, Val: 131072})
			_ = fr.WriteSettingsAck() // ignored
			_ = fr.WritePriority(3, http2.PriorityParam{StreamDep: 0, Weight: 200})
			_ = fr.WritePriority(5, http2.PriorityParam{StreamDep: 3, Exclusive: true, Weight: 100})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block[:3], PadLength: 4})
			_ = fr.WriteContinuation(1, true, block[3:])
		}, nil, "1:65536;4:131072|00|3:0:0:201,5:1:3:101|m,a,s,p"},
		{"not http2", nil, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ""},
		{"garbage header block", func(fr *http2.Framer, _ []byte) {
			_ = fr.WriteSettings()
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0xff, 0xff, 0xff}, EndHeaders: true})
		}, nil, ""},
		{"other frame between headers and continuation", func(fr *http2.Framer, block []byte) {
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block[:3]})
			_ = fr.WritePing(false, [8]byte{})
		}, nil, ""},
	} {
		in := tc.bad
		if in == nil {
			in = client(t, tc.write)
		}
		for _, step := range []int{1, 7, len(in)} { // the server reads in pieces of any size
			var p Parser
			for i := 0; i < len(in) && !p.Done(); i += step {
				p.Feed(in[i:min(i+step, len(in))])
			}
			if !p.Done() || p.FP != tc.want {
				t.Errorf("%s (step %d): done %v, fp %q, want %q", tc.name, step, p.Done(), p.FP, tc.want)
			}
		}
	}

	// A preface that never sends headers stops once it passes maxRead.
	var p Parser
	p.Feed([]byte(http2.ClientPreface))
	for i := 0; i < 100 && !p.Done(); i++ {
		p.Feed(make([]byte, 1024))
	}
	if !p.Done() || p.FP != "" {
		t.Errorf("unbounded read: done %v fp %q", p.Done(), p.FP)
	}
}

func FuzzParser(f *testing.F) {
	f.Add([]byte(http2.ClientPreface + "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00"))
	f.Add([]byte("GET / HTTP/1.1\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var p Parser
		p.Feed(b)
		if len(p.buf) > maxRead {
			t.Fatalf("held %d bytes", len(p.buf))
		}
	})
}

// selfSigned is a throwaway certificate for 127.0.0.1.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestListener: through Listener, a real HTTP/2 client gets a fingerprint
// and r.TLS, net/http's own HTTP/2 settings and graceful shutdown still
// apply, and an HTTP/1.1 client on the same server gets none.
func TestListener(t *testing.T) {
	type seen struct {
		fp    string
		proto int
		tls   bool
	}
	got := make(chan seen, 2)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got <- seen{Get(r.RemoteAddr), r.ProtoMajor, r.TLS != nil}
		}),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"h2", "http/1.1"}},
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: 7},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(Listener(tls.NewListener(ln, srv.TLSConfig))) }()
	defer srv.Close()
	url := "https://" + ln.Addr().String() + "/"

	for _, h2 := range []bool{true, false} {
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2} //nolint:gosec // test server
		if !h2 {
			tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
		}
		resp, err := (&http.Client{Transport: tr}).Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		s := <-got
		if !s.tls {
			t.Errorf("h2=%v: r.TLS nil", h2)
		}
		parts := strings.Split(s.fp, "|")
		if h2 && (s.proto != 2 || len(parts) != 4 || parts[0] == "" || parts[3] == "") {
			t.Errorf("h2 request: proto %d fp %q", s.proto, s.fp)
		}
		if !h2 && (s.proto != 1 || s.fp != "") {
			t.Errorf("h1 request: proto %d fp %q", s.proto, s.fp)
		}
		t.Logf("h2=%v fp %q", h2, s.fp)
	}

	// The server's own settings still apply.
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // test server
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte(http2.ClientPreface))
	fr := http2.NewFramer(conn, conn)
	_ = fr.WriteSettings()
	f, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if sf, ok := f.(*http2.SettingsFrame); !ok {
		t.Errorf("first frame %v", f)
	} else if v, ok := sf.Value(http2.SettingMaxConcurrentStreams); !ok || v != 7 {
		t.Errorf("max concurrent streams = %d, %v; want 7", v, ok)
	}
	conn.Close()

	// The HTTP/2 client's connection is still open and idle: Shutdown
	// must close it gracefully, not wait for the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := srv.Shutdown(ctx); err != nil || time.Since(start) > 2*time.Second {
		t.Errorf("shutdown: %v after %s", err, time.Since(start))
	}
}

func TestMismatch(t *testing.T) {
	fp := func(order string) string { return "1:65536|00|0|" + order }
	for _, tc := range []struct {
		ua, fp string
		want   bool
	}{
		{"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0", fp("m,a,s,p"), false},
		{"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36", fp("a,m,p,s"), true},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", fp("m,p,a,s"), false},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", fp("m,a,s,p"), true},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", fp("m,s,a,p"), false},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", fp("m,s,p,a"), false},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1", fp("m,s,p,a"), false},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1", fp("m,a,s,p"), true},
		{"python-httpx/0.27", fp("m,s,a,p"), false},
		{"Mozilla/5.0 Chrome/140.0", "", false},
		{"Mozilla/5.0 Chrome/140.0", "1:1|00|0|", false},
	} {
		if got := Mismatch(tc.ua, tc.fp); got != tc.want {
			t.Errorf("Mismatch(%q, %q) = %v, want %v", tc.ua, tc.fp, got, tc.want)
		}
	}
	if k := PairKey("t13d", "x"); !strings.HasPrefix(k, "t13d|h2:") || len(k) != len("t13d|h2:")+16 || k == PairKey("t13d", "y") {
		t.Errorf("PairKey = %q", k)
	}
}
