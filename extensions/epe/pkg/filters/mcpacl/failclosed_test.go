// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package mcpacl

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"

	"istio.io/istio/extensions/epe/pkg/engine/filter"
)

// Exercise final body decisions under both defaults and version policies.
func TestMalformedBodyFailClosed(t *testing.T) {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write([]byte(deniedCall)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	fw, err := flate.NewWriter(&raw, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(deniedCall)); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	oversized := []byte(`{"method":"tools/call","params":{"name":"unlisted","arguments":{"padding":"` + strings.Repeat("a", maxDecodedBodyBytes) + `"}}}`)
	gzipBody := gzipped(t, deniedCall)
	corruptGzip := bytes.Clone(gzipBody)
	corruptGzip[len(corruptGzip)-1] ^= 255
	corruptZlib := bytes.Clone(z.Bytes())
	corruptZlib[len(corruptZlib)-1] ^= 255
	cases := []struct {
		name, encoding string
		body           []byte
	}{
		{"invalid JSON", "", []byte(`{`)},
		{"batch", "", []byte(`[` + deniedCall + `]`)},
		{"multiple documents", "", []byte(`{"method":"ping"}` + deniedCall)},
		{"invalid method", "", []byte(`{"method":42}`)},
		{"missing params", "", []byte(`{"method":"tools/call"}`)},
		{"missing name", "", []byte(`{"method":"tools/call","params":{}}`)},
		{"empty name", "", []byte(`{"method":"tools/call","params":{"name":""}}`)},
		{"null name", "", []byte(`{"method":"tools/call","params":{"name":null}}`)},
		{"numeric name", "", []byte(`{"method":"tools/call","params":{"name":42}}`)},
		{"object name", "", []byte(`{"method":"tools/call","params":{"name":{}}}`)},
		{"array name", "", []byte(`{"method":"tools/call","params":{"name":[]}}`)},
		{"gzip invalid", "gzip", []byte("bad")},
		{"gzip truncated", "gzip", gzipBody[:len(gzipBody)-4]},
		{"gzip checksum", "gzip", corruptGzip},
		{"deflate invalid", "deflate", []byte("bad")},
		{"deflate truncated", "deflate", z.Bytes()[:z.Len()-2]},
		{"deflate checksum", "deflate", corruptZlib},
		{"raw deflate truncated", "deflate", raw.Bytes()[:raw.Len()-2]},
		{"deflate decoded limit", "deflate", deflated(t, oversized)},
		{"decoded limit", "gzip", gzipped(t, string(oversized))},
		{"coding layers", "gzip, gzip, gzip", nestedGzip(t, []byte(deniedCall), 3)},
		{"unsupported coding", "br", []byte(allowedCall)},
	}
	for _, defaultAction := range []string{"allow", "deny"} {
		for _, version := range []string{"2025-06-18", "2025-11-25", gaMCPVersion, "unknown", ""} {
			for _, tc := range cases {
				t.Run(fmt.Sprintf("%s/%s/%s", defaultAction, version, tc.name), func(t *testing.T) {
					cfg := blacklistCfg()
					cfg.DefaultAction = defaultAction
					cfg.UnsupportedVersionAction = "passthrough"
					act := runRawBody(t, cfg, map[string]string{mcpProtocolVersionHeader: version, contentEncodingHeader: tc.encoding}, tc.body)
					if act.Kind() != filter.KindStop {
						t.Fatalf("got %v, want Stop", act.Kind())
					}
				})
			}
		}
	}
}

func TestUntrustedRoutingHeaderNeedsBody(t *testing.T) {
	for _, method := range []string{"tools/list", "ping", "server/discover"} {
		t.Run(method, func(t *testing.T) {
			act := runHeaders(t, blacklistCfg(), streamWithHeaders(gaMCPVersion, method, ""))
			if act.Kind() != filter.KindNeedBody {
				t.Fatalf("got %v, want NeedBody", act.Kind())
			}
		})
	}
}

func deflated(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestValidBodyPreservesPolicy(t *testing.T) {
	for _, defaultAction := range []string{"allow", "deny"} {
		for _, version := range []string{"2025-06-18", "2025-11-25", gaMCPVersion, "unknown"} {
			for _, tc := range []struct {
				name string
				body []byte
				tool bool
			}{
				{"transport without message", nil, false},
				{"whitespace", []byte(" \r\n\t"), false},
				{"null", []byte(`null`), false},
				{"no method", []byte(`{"id":1}`), false},
				{"response", []byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`), false},
				{"empty method", []byte(`{"method":""}`), false},
				{"future method", []byte(`{"method":"future/operation"}`), false},
				{"non tool", []byte(`{"method":"tools/list"}`), false},
				{"notification", []byte(`{"method":"notifications/initialized"}`), false},
				{"tool without jsonrpc or id", []byte(`{"method":"tools/call","params":{"name":"unlisted"}}`), true},
				{"compressed tool", deflated(t, []byte(`{"method":"tools/call","params":{"name":"unlisted"}}`)), true},
			} {
				t.Run(defaultAction+"/"+version+"/"+tc.name, func(t *testing.T) {
					cfg := blacklistCfg()
					cfg.DefaultAction = defaultAction
					cfg.UnsupportedVersionAction = "passthrough"
					headers := map[string]string{mcpProtocolVersionHeader: version}
					if tc.name == "compressed tool" {
						headers[contentEncodingHeader] = "deflate"
					}
					want := filter.KindContinue
					if tc.tool && defaultAction == "deny" && supportedMCPVersions[version] {
						want = filter.KindStop
					}
					if got := runRawBody(t, cfg, headers, tc.body).Kind(); got != want {
						t.Fatalf("got %v, want %v", got, want)
					}
				})
			}
		}
	}
}

// Names are opaque strings to the ACL, not constrained by a protocol schema.
func TestOpaqueToolNamesPreserveMatching(t *testing.T) {
	for _, name := range []string{" \t", "future tool/名"} {
		body := []byte(fmt.Sprintf(`{"method":"tools/call","params":{"name":%q}}`, name))
		cfg := blacklistCfg()
		if got := runRawBody(t, cfg, nil, body).Kind(); got != filter.KindContinue {
			t.Fatalf("opaque name %q: got %v", name, got)
		}
		cfg.Rules = []RuleEntry{{Method: "tools/call", ToolNames: []string{name}, Action: actionDeny}}
		if got := runRawBody(t, cfg, nil, body).Kind(); got != filter.KindStop {
			t.Fatalf("matching opaque name %q: got %v", name, got)
		}
	}
}

func TestDecodedEmptyBodyPreservesBehavior(t *testing.T) {
	for _, body := range []string{"", " \r\n\t"} {
		for _, encoding := range []string{"gzip", "deflate"} {
			raw := gzipped(t, body)
			if encoding == "deflate" {
				raw = deflated(t, []byte(body))
			}
			if got := runRawBody(t, whitelistCfg(), map[string]string{contentEncodingHeader: encoding}, raw).Kind(); got != filter.KindContinue {
				t.Fatalf("%s empty body: got %v", encoding, got)
			}
		}
	}
}
