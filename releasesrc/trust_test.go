package releasesrc

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTrustClientRejectsInsecureConfiguration(t *testing.T) {
	insecure := new(tls.Config)
	insecure.InsecureSkipVerify = true
	for name, tr := range map[string]http.RoundTripper{
		"insecure TLS": &http.Transport{TLSClientConfig: insecure},
		"wrong name":   &http.Transport{TLSClientConfig: &tls.Config{ServerName: "elsewhere.example"}},
		"custom":       transport(nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Direct(Templates{File: "https://files.example/{file}", SHA256: "https://files.example/{file}.sum"},
				Config{Client: &http.Client{}, TrustClient: &http.Client{Transport: tr}})
			var field *FieldError
			if !errors.Is(err, ErrInvalid) || !errors.As(err, &field) || field.Field != "TrustClient" {
				t.Fatalf("insecure TrustClient: %v", err)
			}
		})
	}
}

func TestTrustClientRejectsPlainHTTP(t *testing.T) {
	s, err := Direct(Templates{File: "http://files.example/{file}", SHA256: "http://files.example/{file}.sum"}, Config{Client: scripted(t)})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := asset(fileName)
	if r := s.Pull(t.Context(), []Asset{a})[0]; !errors.Is(r.Err, ErrInvalid) {
		t.Fatalf("plain HTTP checksum: %+v", r)
	}
	if _, err := s.Fetch(t.Context()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("plain HTTP manifest: %v", err)
	}
}

func TestTrustClientSeparatesMirrorChecksumAndMetadata(t *testing.T) {
	switch runtime.GOOS {
	case "js", "wasip1", "plan9":
		t.Skip("requires a local TLS listener")
	}
	var metadataRequests, checksumRequests atomic.Int32
	const sumPath = "/mirror/v1/file.sha256sum"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/org/data/releases/tags/v1":
			metadataRequests.Add(1)
			http.NotFound(w, r)
		case "/mirror/v1/manifest.json":
			_, _ = fmt.Fprint(w, "signed")
		case sumPath:
			checksumRequests.Add(1)
			_, _ = fmt.Fprintln(w, digest("good"))
		default:
			t.Errorf("unexpected trust request: %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	e := Endpoints{API: server.URL, Tag: "v1", Mirrors: []string{server.URL + "/mirror/{tag}/{file}"}}
	a, got := asset(fileName)
	// Both untrusted requests fail before reaching either the mirror or the
	// artifact client. The artifact client could supply a matching fake pair.
	s, err := Release(testRepo, e, Config{Client: scripted(t)})
	if err != nil {
		t.Fatal(err)
	}
	if r := s.Pull(t.Context(), []Asset{a})[0]; r.Err == nil || !strings.Contains(r.Err.Error(), "certificate") {
		t.Fatalf("default trust accepted a test certificate: %+v", r)
	}
	if metadataRequests.Load() != 0 || checksumRequests.Load() != 0 {
		t.Fatalf("trust endpoints reached before verification")
	}
	s, err = Release(testRepo, e, Config{
		Client:      scripted(t, reply{"/mirror/v1/file", "good", http.StatusOK}),
		TrustClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if manifest, err := s.Fetch(t.Context()); err != nil || string(manifest) != "signed" {
		t.Fatalf("trusted manifest: %q, %v", manifest, err)
	}
	r := s.Pull(t.Context(), []Asset{a})[0]
	if r.Err != nil || r.Version != "v1" || string(got.Bytes()) != "good" ||
		metadataRequests.Load() != 1 || checksumRequests.Load() != 1 {
		t.Fatalf("mirror pull: %+v, data %q, metadata %d, checksums %d",
			r, got.Bytes(), metadataRequests.Load(), checksumRequests.Load())
	}
}

func TestTrustClientRedirects(t *testing.T) {
	switch runtime.GOOS {
	case "js", "wasip1", "plan9":
		t.Skip("requires a local TLS listener")
	}
	cleartext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("trust request reached a cleartext server")
		w.WriteHeader(http.StatusOK)
	}))
	defer cleartext.Close()
	trusted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downgrade/file":
			http.Redirect(w, r, cleartext.URL, http.StatusFound)
		case "/secure/file":
			http.Redirect(w, r, "/checksum", http.StatusFound)
		case "/checksum":
			_, _ = fmt.Fprintln(w, digest("good"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer trusted.Close()
	for _, prefix := range []string{"downgrade", "secure", "rewrite"} {
		t.Run(prefix, func(t *testing.T) {
			client := *trusted.Client()
			if prefix == "rewrite" {
				client.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
					r.URL.Scheme = "http"
					return nil
				}
				prefix = "secure"
			}
			files := scripted(t)
			if prefix == "secure" && client.CheckRedirect == nil {
				files = scripted(t, reply{"/file", "good", http.StatusOK})
			}
			s, err := Direct(Templates{File: "http://files.example/{file}", SHA256: trusted.URL + "/" + prefix + "/{file}"},
				Config{Client: files, TrustClient: &client})
			if err != nil {
				t.Fatal(err)
			}
			a, _ := asset(fileName)
			r := s.Pull(t.Context(), []Asset{a})[0]
			if prefix == "secure" && client.CheckRedirect == nil {
				if r.Err != nil || r.Digest != digest("good") {
					t.Fatalf("HTTPS redirect: %+v", r)
				}
			} else if !errors.Is(r.Err, ErrInvalid) {
				t.Fatalf("redirect downgrade: %+v", r)
			}
		})
	}
}
