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

import (
	"context"
	"os"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/metric"
)

// Socket buffers are charged to the cgroup but do not appear in process RSS.
func socketMemory(stat string) (int64, bool) {
	for line := range strings.SplitSeq(stat, "\n") {
		key, value, _ := strings.Cut(line, " ")
		if key == "sock" {
			n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			return n, err == nil && n >= 0
		}
	}
	return 0, false
}

func registerSocketMemory() error {
	_, err := meter.Int64ObservableGauge("ingress.memory.socket.bytes",
		metric.WithUnit("By"),
		metric.WithDescription("Socket buffer memory charged to the gateway cgroup"),
		metric.WithInt64Callback(func(_ context.Context, observer metric.Int64Observer) error {
			// Omit the observation on systems without a readable cgroup v2 memory.stat.
			stat, err := os.ReadFile("/sys/fs/cgroup/memory.stat")
			if err == nil {
				if bytes, ok := socketMemory(string(stat)); ok {
					observer.Observe(bytes)
				}
			}
			return nil
		}),
	)
	return err
}
