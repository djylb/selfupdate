package releasesrc_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/djylb/selfupdate"
	"github.com/djylb/selfupdate/releasesrc"
)

func ExampleSource_Pull() {
	// Serve the publisher's file and checksum through an in-memory transport.
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		content := "hello"
		if strings.HasSuffix(r.URL.Path, ".sha256sum") {
			content = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  words.txt"
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(content)), Request: r}, nil
	})}
	src, err := releasesrc.Direct(releasesrc.Templates{
		File:   "https://release.example/{file}",
		SHA256: "https://release.example/{file}.sha256sum",
	}, releasesrc.Config{Client: client})
	if err != nil {
		fmt.Println(err)
		return
	}
	held := ""
	for range 2 {
		var buf selfupdate.Buffer
		r := src.Pull(context.Background(), []releasesrc.Asset{{Name: "words.txt", Dest: &buf, HaveDigest: held, Limit: 1 << 20}})[0]
		switch {
		case r.Err != nil:
			fmt.Println(r.Err)
		case r.Unchanged:
			fmt.Println(r.Name, "unchanged")
		default:
			fmt.Printf("%s %s %q\n", r.Name, r.Version, buf.Bytes())
			held = r.Digest
		}
	}
	// Output:
	// words.txt 2cf24dba5fb0 "hello"
	// words.txt unchanged
}
