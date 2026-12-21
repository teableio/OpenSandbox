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
	"net/http"
	"net/url"
	"path"
	"sync"
)

type downloadKey struct {
	namespace, sandbox, file string
}

type downloadLimiter struct {
	mu     sync.Mutex
	limit  int
	active map[downloadKey]int
}

// Different credentials and Range headers can refer to the same file.
// Only the workspace file service uses this convention. Leave app previews alone.
func (d *downloadLimiter) key(host *sandboxHost, target *url.URL, method string) (downloadKey, bool) {
	if d.limit <= 0 || method != http.MethodGet || host.port != 18923 || path.Clean(target.Path) != "/v1/files/content" {
		return downloadKey{}, false
	}
	file := target.Query().Get("path")
	if file == "" {
		return downloadKey{}, false
	}
	return downloadKey{host.namespace, host.ingressKey, path.Clean(file)}, true
}

func (d *downloadLimiter) acquire(key downloadKey) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active[key] >= d.limit {
		return false
	}
	if d.active == nil {
		d.active = make(map[downloadKey]int)
	}
	d.active[key]++
	return true
}

func (d *downloadLimiter) release(key downloadKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active[key] <= 1 {
		delete(d.active, key)
		return
	}
	d.active[key]--
}
