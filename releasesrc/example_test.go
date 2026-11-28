//go:build !js && !wasip1 && !plan9

package releasesrc_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/djylb/selfupdate"
	"github.com/djylb/selfupdate/releasesrc"
)

func ExampleSource_Pull() {
	const content = "hello"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/owner/data/releases/tags/v1.2.3":
			_, _ = fmt.Fprintf(w, `{"tag_name":"v1.2.3","assets":[{"name":"words.txt","size":%d,"digest":"sha256:%x"}]}`,
				len(content), sha256.Sum256([]byte(content)))
		case "/owner/data/releases/download/v1.2.3/words.txt":
			_, _ = fmt.Fprint(w, content)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	src, err := releasesrc.Release("owner/data", releasesrc.Endpoints{
		Tag: "v1.2.3", API: server.URL, Download: server.URL, Mirrors: []string{},
	}, releasesrc.Config{Client: server.Client(), TrustClient: server.Client()})
	if err != nil {
		fmt.Println(err)
		return
	}
	var buf selfupdate.Buffer
	r := src.Pull(context.Background(), []releasesrc.Asset{
		{Name: "words.txt", Dest: &buf, Limit: 1 << 20},
	})[0]
	if r.Err != nil {
		fmt.Println(r.Err)
		return
	}
	fmt.Printf("%s %s %q\n", r.Name, r.Version, buf.Bytes())
	// Output: words.txt v1.2.3 "hello"
}
