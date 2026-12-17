//go:build go1.27
// +build go1.27

package cryptolens

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHostedMLDSARequestTimesOutWhileReadingBody(t *testing.T) {
	flushed := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "{")
		w.(http.Flusher).Flush()
		close(flushed)
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer server.Close()

	body, err := postHostedMLDSA(server.URL, url.Values{}, time.Second)
	if body != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a deadline error reading the body, got %v", err)
	}
	select {
	case <-flushed:
	default:
		t.Fatal("request expired before the server sent the response headers")
	}
}

func TestHostedMLDSARejectsOversizedStreamingResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Flush headers without a Content-Length so the limit is enforced while reading.
		w.(http.Flusher).Flush()
		io.WriteString(w, strings.Repeat("x", maxHostedMLDSAResponseBytes+1))
	}))
	defer server.Close()

	body, err := postHostedMLDSA(server.URL, url.Values{}, hostedMLDSATimeout)
	if body != nil || err == nil || err.Error() != "hosted ML-DSA response exceeds 8 MiB" {
		t.Fatalf("expected the response size error, got %v", err)
	}
}
