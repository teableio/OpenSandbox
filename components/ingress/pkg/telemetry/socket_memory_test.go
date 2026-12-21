// Copyright 2026 The OpenSandbox Authors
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

package telemetry

import "testing"

func TestSocketMemory(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want int64
		ok   bool
	}{
		{"anon 31358976\nfile 176128\nsock 505020416\nshmem 0\n", 505020416, true},
		{"sock 0", 0, true},
		{"anon 1024\n", 0, false},
		{"sock bad", 0, false},
		{"sock -1", -1, false},
	} {
		n, ok := socketMemory(tt.raw)
		if ok != tt.ok || ok && n != tt.want {
			t.Errorf("socketMemory(%q) = %d, %v", tt.raw, n, ok)
		}
	}
}
