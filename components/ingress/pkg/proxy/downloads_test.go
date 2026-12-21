// Copyright 2025 The OpenSandbox Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type downloadTransport func(*http.Request) (*http.Response, error)

func (f downloadTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFileDownloadLifetime(t *testing.T) {
	p := NewProxy(context.Background(), stubNoSecureProvider{}, ModeHeader, nil, nil, nil, WithFileDownloadLimit(2))
	started := make(chan struct{}, 2)
	done := make(chan int, 2)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	p.httpTransport = downloadTransport(func(r *http.Request) (*http.Response, error) {
		body := io.NopCloser(strings.NewReader("ok"))
		if r.URL.Query().Get("token") == "hold" {
			pr, pw := io.Pipe()
			body = pr
			go func() {
				started <- struct{}{}
				<-release
				_ = pw.Close()
			}()
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body}, nil
	})
	get := func(host, method, uri string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(method, "http://"+host+".example.com"+uri, nil)
		req.Header.Set("Range", "bytes=1-100")
		p.ServeHTTP(rr, req)
		return rr
	}
	const host = "example-18923"
	const path = "/v1/files/content?path=%2Fdemo.zip"
	for range 2 {
		go func() { done <- get(host, "GET", path+"&token=hold").Code }()
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("did not start upstream download")
		}
	}
	response := get(host, "GET", "/v1/files/content?token=other&path=/./demo.zip")
	require.Equal(t, 429, response.Code)
	require.Equal(t, "5", response.Header().Get("Retry-After"))
	require.Equal(t, 200, get(host, "GET", path+"2").Code)
	require.Equal(t, 200, get("other-18923", "GET", path).Code)
	require.Equal(t, 200, get("example-3000", "GET", path).Code)
	require.Equal(t, 200, get(host, "HEAD", path).Code)
	require.Equal(t, 200, get(host, "GET", "/v1/ready").Code)
	close(release)
	for range 2 {
		require.Equal(t, 200, <-done)
	}
	require.Equal(t, 200, get(host, "GET", path).Code)
	require.Empty(t, p.downloads.active)
}

func TestDownloadLoggingAndDisabledLimit(t *testing.T) {
	require.Equal(t, "/v1/files/content", withoutQuery("/v1/files/content?path=file&token=example"))
	require.Equal(t, "/v1/ready", withoutQuery("/v1/ready"))
	var d downloadLimiter
	u := httptest.NewRequest("GET", "/v1/files/content?path=a", nil).URL
	_, ok := d.key(&sandboxHost{port: 18923}, u, "GET")
	require.False(t, ok)
}

func TestCanceledDownloadReleasesSlot(t *testing.T) {
	p := NewProxy(context.Background(), stubNoSecureProvider{}, ModeHeader, nil, nil, nil, WithFileDownloadLimit(1))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const uri = "http://example-18923.example.com/v1/files/content?path=%2Fdemo.zip"
	started := make(chan struct{})
	done := make(chan struct{})
	p.httpTransport = downloadTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("token") == "hold" {
			close(started)
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	})
	go func() {
		defer close(done)
		p.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, uri+"&token=hold", nil))
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not receive the original query")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("canceled download did not finish")
	}
	recorder := httptest.NewRecorder()
	p.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, uri, nil))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Empty(t, p.downloads.active)
}
