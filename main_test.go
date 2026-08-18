package main

import (
	"os"
	"reflect"
	"sort"
	"testing"
)

func assertStringSet(t *testing.T, got, want []string) {
	t.Helper()

	gotSorted := append([]string(nil), got...)
	wantSorted := append([]string(nil), want...)
	sort.Strings(gotSorted)
	sort.Strings(wantSorted)
	if !reflect.DeepEqual(gotSorted, wantSorted) {
		t.Fatalf("got %v, want %v", gotSorted, wantSorted)
	}
}

func writeTestFile(t *testing.T, contents string) string {
	t.Helper()

	filename := t.TempDir() + "/input"
	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatalf("writing test file: %v", err)
	}
	return filename
}

func TestUnique(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  []string
	}{
		{
			name:  "deduplicates repeated values",
			input: []string{"one", "two", "one", "three", "two"},
			want:  []string{"one", "two", "three"},
		},
		{
			name:  "empty input",
			input: nil,
			want:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertStringSet(t, unique(tt.input), tt.want)
		})
	}
}

func TestGenerateURL(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		port    string
		service string
		want    string
	}{
		{
			name:    "http on port 80 omits port",
			host:    "example.com",
			port:    "80",
			service: "http",
			want:    "http://example.com",
		},
		{
			name:    "https on port 443 omits port",
			host:    "example.com",
			port:    "443",
			service: "https",
			want:    "https://example.com",
		},
		{
			name:    "http on 8080 keeps port",
			host:    "example.com",
			port:    "8080",
			service: "http",
			want:    "http://example.com:8080",
		},
		{
			name:    "http on 8443 derives https from port",
			host:    "example.com",
			port:    "8443",
			service: "http",
			want:    "https://example.com:8443",
		},
		{
			name:    "https on 8443 derives https from port",
			host:    "example.com",
			port:    "8443",
			service: "https",
			want:    "https://example.com:8443",
		},
		{
			name:    "http on 3000 uses default http scheme",
			host:    "example.com",
			port:    "3000",
			service: "http",
			want:    "http://example.com:3000",
		},
		{
			name:    "8081 contains 80 and derives http",
			host:    "example.com",
			port:    "8081",
			service: "http-alt",
			want:    "http://example.com:8081",
		},
		{
			name:    "port 443 with http service keeps port",
			host:    "example.com",
			port:    "443",
			service: "http",
			want:    "https://example.com:443",
		},
		{
			name:    "non-http ssh service is omitted",
			host:    "example.com",
			port:    "22",
			service: "ssh",
			want:    "",
		},
		{
			name:    "non-http domain service is omitted",
			host:    "example.com",
			port:    "53",
			service: "domain",
			want:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generateURL(tt.host, tt.port, tt.service); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProcessData(t *testing.T) {
	index := map[string][]string{
		"192.0.2.1": {"alpha.example", "beta.example"},
	}

	tests := []struct {
		name    string
		vhost   bool
		urls    bool
		ip      string
		port    string
		service string
		index   map[string][]string
		want    []string
	}{
		{
			name:    "ip port output ignores index without vhost",
			vhost:   false,
			urls:    false,
			ip:      "192.0.2.1",
			port:    "80",
			service: "http",
			index:   index,
			want:    []string{"192.0.2.1:80"},
		},
		{
			name:    "url output ignores index without vhost",
			vhost:   false,
			urls:    true,
			ip:      "192.0.2.1",
			port:    "443",
			service: "https",
			index:   index,
			want:    []string{"https://192.0.2.1"},
		},
		{
			name:    "vhost ip port output expands every domain",
			vhost:   true,
			urls:    false,
			ip:      "192.0.2.1",
			port:    "80",
			service: "http",
			index:   index,
			want:    []string{"alpha.example:80", "beta.example:80"},
		},
		{
			name:    "vhost url output expands every domain",
			vhost:   true,
			urls:    true,
			ip:      "192.0.2.1",
			port:    "443",
			service: "https",
			index:   index,
			want:    []string{"https://alpha.example", "https://beta.example"},
		},
		{
			name:    "vhost with no matching ip produces nothing",
			vhost:   true,
			urls:    false,
			ip:      "192.0.2.99",
			port:    "80",
			service: "http",
			index:   index,
			want:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertStringSet(t, processData(tt.ip, tt.port, tt.service, tt.vhost, tt.urls, tt.index), tt.want)
		})
	}
}

func TestParseDnsx(t *testing.T) {
	filename := writeTestFile(t, `{"host":"alpha.example","a":["192.0.2.1","192.0.2.2"]}
{"host":"beta.example","a":["192.0.2.1"]}
{"a":["192.0.2.3"]}
{"host":"missing-a"}
{"host":"bad-a","a":"192.0.2.4"}
not-json
`)

	want := map[string][]string{
		"192.0.2.1": {"alpha.example", "beta.example"},
		"192.0.2.2": {"alpha.example"},
	}
	if got := parseDnsx(filename); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestParseIpport(t *testing.T) {
	ipportFile := writeTestFile(t, `192.0.2.1:80
192.0.2.1:80
192.0.2.1:443
192.0.2.2:22
192.0.2.1:8081
`)
	dnsxFile := writeTestFile(t, `{"host":"alpha.example","a":["192.0.2.1"]}
{"host":"beta.example","a":["192.0.2.1"]}
{"host":"gamma.example","a":["192.0.2.2"]}
`)

	raw := []string{
		"192.0.2.1:80",
		"192.0.2.1:443",
		"192.0.2.2:22",
		"192.0.2.1:8081",
	}
	urls := []string{
		"",
		"http://192.0.2.1",
		"https://192.0.2.1",
		"http://192.0.2.1:8081",
	}
	vhosts := []string{
		"alpha.example:80",
		"beta.example:80",
		"alpha.example:443",
		"beta.example:443",
		"gamma.example:22",
		"alpha.example:8081",
		"beta.example:8081",
	}
	vhostURLs := []string{
		"",
		"http://alpha.example",
		"http://beta.example",
		"https://alpha.example",
		"https://beta.example",
		"http://alpha.example:8081",
		"http://beta.example:8081",
	}

	tests := []struct {
		name  string
		dnsx  string
		vhost bool
		urls  bool
		want  []string
	}{
		{name: "without dnsx raw output", vhost: false, urls: false, want: raw},
		{name: "without dnsx url output", vhost: false, urls: true, want: urls},
		{name: "without dnsx vhost output is empty", vhost: true, urls: false, want: nil},
		{name: "without dnsx vhost url output is empty", vhost: true, urls: true, want: nil},
		{name: "with dnsx raw output still ignores index", dnsx: dnsxFile, vhost: false, urls: false, want: raw},
		{name: "with dnsx url output still ignores index", dnsx: dnsxFile, vhost: false, urls: true, want: urls},
		{name: "with dnsx expands vhosts", dnsx: dnsxFile, vhost: true, urls: false, want: vhosts},
		{name: "with dnsx expands vhost urls", dnsx: dnsxFile, vhost: true, urls: true, want: vhostURLs},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertStringSet(t, parseIpport(ipportFile, tt.dnsx, tt.vhost, tt.urls), tt.want)
		})
	}
}

func TestParseNmap(t *testing.T) {
	tests := []struct {
		name  string
		input string
		dnsx  string
		vhost bool
		urls  bool
		want  []string
	}{
		{
			name:  "ex1 open ip ports",
			input: "data/ex1/nmap.xml",
			want: []string{
				"1.0.0.1:53",
				"1.0.0.1:80",
				"1.0.0.1:443",
				"1.1.1.1:53",
				"1.1.1.1:80",
				"1.1.1.1:443",
				"8.8.4.4:53",
				"8.8.4.4:443",
				"8.8.8.8:53",
				"8.8.8.8:443",
				"93.184.216.34:80",
				"93.184.216.34:443",
			},
		},
		{
			name:  "ex1 http urls",
			input: "data/ex1/nmap.xml",
			urls:  true,
			want: []string{
				"",
				"http://1.0.0.1",
				"https://1.0.0.1",
				"http://1.1.1.1",
				"https://1.1.1.1",
				"https://8.8.4.4",
				"https://8.8.8.8",
				"http://93.184.216.34",
				"https://93.184.216.34",
			},
		},
		{
			name:  "ex1 dnsx vhosts",
			input: "data/ex1/nmap.xml",
			dnsx:  "data/ex1/dnsx.json",
			vhost: true,
			want:  []string{"www.example.com:80", "www.example.com:443"},
		},
		{
			name:  "ex2 open ip ports",
			input: "data/ex2/nmap.xml",
			want:  []string{"93.184.216.34:80", "93.184.216.34:443"},
		},
		{
			name:  "ex2 http urls",
			input: "data/ex2/nmap.xml",
			urls:  true,
			want:  []string{"http://93.184.216.34", "https://93.184.216.34"},
		},
		{
			name:  "ex2 dnsx vhosts",
			input: "data/ex2/nmap.xml",
			dnsx:  "data/ex2/dns.json",
			vhost: true,
			want:  []string{"example.com:80", "example.com:443"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertStringSet(t, (parse{}).parseNmap(tt.input, tt.dnsx, tt.vhost, tt.urls), tt.want)
		})
	}
}
