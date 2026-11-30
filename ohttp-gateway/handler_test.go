// Columbia - regression tests for response-side error status mapping.
// SPDX-License-Identifier: BSD-3-Clause
//
// A target response body that fails MID-READ (e.g. the target resets the
// connection while streaming) is an upstream/server problem. The inner
// (encapsulated) status must be 500, NOT 400: clients fail open on 5xx but
// treat 4xx as a hard error, so mapping this to 400 turned transient upstream
// hiccups into user-visible failures.

package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chris-wood/ohttp-go"
	"google.golang.org/protobuf/proto"
)

// midReadErrorBody yields a few bytes, then fails, like a connection reset
// partway through a target response.
type midReadErrorBody struct {
	sent bool
}

func (b *midReadErrorBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, []byte("partial")), nil
	}
	return 0, errors.New("mid-stream body read failure")
}

// BrokenBodyHTTPRequestHandler returns a 200 whose body errors mid-read.
type BrokenBodyHTTPRequestHandler struct{}

func (d BrokenBodyHTTPRequestHandler) Handle(req *http.Request, metrics Metrics) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(&midReadErrorBody{}),
	}, nil
}

func TestBinaryHTTPHandlerBodyReadErrorYields500(t *testing.T) {
	factory := &MockMetricsFactory{}
	handler := BinaryHTTPAppHandler{httpHandler: BrokenBodyHTTPRequestHandler{}}

	httpRequest, err := http.NewRequest(http.MethodGet, "https://allowed.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	binaryRequest := ohttp.BinaryRequest(*httpRequest)
	encodedRequest, err := binaryRequest.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	respEnc, err := handler.Handle(encodedRequest, factory.Create(metricsEventGatewayRequest))
	if err != nil {
		t.Fatal(err)
	}

	resp, err := ohttp.UnmarshalBinaryResponse(respEnc)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("body read failure yielded inner status %d, want %d", resp.StatusCode, http.StatusInternalServerError)
	}
}

func TestProtoHTTPHandlerBodyReadErrorYields500(t *testing.T) {
	factory := &MockMetricsFactory{}
	handler := ProtoHTTPAppHandler{httpHandler: BrokenBodyHTTPRequestHandler{}}

	httpRequest, err := http.NewRequest(http.MethodGet, "https://allowed.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	protoRequest, err := requestToProtoHTTP(httpRequest)
	if err != nil {
		t.Fatal(err)
	}
	encodedRequest, err := proto.Marshal(protoRequest)
	if err != nil {
		t.Fatal(err)
	}

	respEnc, err := handler.Handle(encodedRequest, factory.Create(metricsEventGatewayRequest))
	if err != nil {
		t.Fatal(err)
	}

	resp := &Response{}
	if err := proto.Unmarshal(respEnc, resp); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("body read failure yielded inner status %d, want %d", resp.StatusCode, http.StatusInternalServerError)
	}
}

// A redirect is followed only to the host just fetched or to an allowed origin;
// any other hop is never sent, and the client gets an inner 500.
func TestRedirectOffAllowListIsRefused(t *testing.T) {
	var offListHits int
	offList := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offListHits++
		w.Write([]byte("<html>login</html>"))
	}))
	defer offList.Close()
	var target *httptest.Server
	target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, offList.URL+"/login", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/ok", http.StatusMovedPermanently)
		default:
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer target.Close()

	host := strings.TrimPrefix(target.URL, "http://")
	allowed := map[string]bool{host: true}
	handler := BinaryHTTPAppHandler{httpHandler: FilteredHttpRequestHandler{
		client:         HTTPClientRequestHandler{client: &http.Client{CheckRedirect: RedirectPolicy(allowed)}},
		allowedOrigins: allowed,
	}}
	status := func(path string) int {
		httpRequest, err := http.NewRequest(http.MethodGet, target.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		binaryRequest := ohttp.BinaryRequest(*httpRequest)
		encoded, err := binaryRequest.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		respEnc, err := handler.Handle(encoded, (&MockMetricsFactory{}).Create(metricsEventGatewayRequest))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ohttp.UnmarshalBinaryResponse(respEnc)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	if got := status("/same"); got != http.StatusOK {
		t.Fatalf("same-host redirect yielded %d, want 200", got)
	}
	if got := status("/away"); got != http.StatusInternalServerError {
		t.Fatalf("off-list redirect yielded %d, want 500", got)
	}
	if offListHits != 0 {
		t.Fatalf("off-list host was fetched %d times", offListHits)
	}
}
