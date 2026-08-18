package main

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/n0ncetonic/nmapxml"
)

type parse struct {
	nmapxml.Run
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "tew: %s\n", err)
		os.Exit(1)
	}
}

func run() error {
	var inputArg = flag.String("x", "", "Nmap XML Input File (Required)")
	var ipportArg = flag.String("i", "", "IP:Port Input File (Optional)")
	var dnsxArg = flag.String("dnsx", "", "dnsx -resp output data (Optional)")
	var vhostRep = flag.Bool("vhost", false, "Use dnsx data to insert vhosts (Optional)")
	var urlArg = flag.Bool("urls", false, "Guess HTTP URLs from input (Optional)")
	var outputArg = flag.String("o", "", "Output filename (Optional)")

	flag.Parse()
	var results []string
	var err error

	input := *inputArg
	ipport := *ipportArg
	output := *outputArg
	dnsx := *dnsxArg
	vhost := *vhostRep
	urls := *urlArg

	if (input == "") && (ipport == "") {
		flag.PrintDefaults()
		os.Exit(1)
	}

	if input != "" {
		results, err = parse{}.parseNmap(input, dnsx, vhost, urls)
	} else {
		results, err = parseIpport(ipport, dnsx, vhost, urls)
	}
	if err != nil {
		return err
	}

	for _, line := range results {
		fmt.Println(line)
	}

	if output != "" {
		if err := writeResults(output, results); err != nil {
			return err
		}
	}

	return nil
}

func writeResults(output string, results []string) error {
	file, err := os.OpenFile(output, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("opening output file %q: %w", output, err)
	}
	defer file.Close()

	datawriter := bufio.NewWriter(file)
	for _, data := range results {
		if _, err := datawriter.WriteString(data + "\n"); err != nil {
			return fmt.Errorf("writing to %q: %w", output, err)
		}
	}

	if err := datawriter.Flush(); err != nil {
		return fmt.Errorf("flushing %q: %w", output, err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("closing %q: %w", output, err)
	}

	return nil
}

func unique(slice []string) []string {
	uniqMap := make(map[string]struct{})
	for _, v := range slice {
		uniqMap[v] = struct{}{}
	}

	uniqSlice := make([]string, 0, len(uniqMap))
	for v := range uniqMap {
		uniqSlice = append(uniqSlice, v)
	}
	return uniqSlice
}

// openInput returns a reader for input, reading from stdin when input is "-".
// The returned closer is a no-op for stdin.
func openInput(input string) (io.Reader, io.Closer, error) {
	if input == "-" {
		return os.Stdin, io.NopCloser(nil), nil
	}

	file, err := os.Open(input)
	if err != nil {
		return nil, nil, fmt.Errorf("opening input file %q: %w", input, err)
	}
	return file, file, nil
}

func parseIpport(input string, dnsx string, vhost bool, urls bool) ([]string, error) {
	var index map[string][]string
	var output []string
	var err error

	if dnsx != "" {
		index, err = parseDnsx(dnsx)
		if err != nil {
			return nil, err
		}
	}

	reader, closer, err := openInput(input)
	if err != nil {
		return nil, err
	}
	defer closer.Close()

	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		ip, port, found := splitLast(line, ":")
		if !found {
			fmt.Fprintf(os.Stderr, "tew: skipping malformed line (expected IP:Port): %q\n", line)
			continue
		}

		service := ""
		if strings.Contains(port, "80") {
			service = "http"
		} else if strings.Contains(port, "443") {
			service = "https"
		}

		resp := processData(ip, port, service, vhost, urls, index)
		output = append(output, resp...)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading %q: %w", input, err)
	}

	return unique(output), nil
}

// splitLast splits s around the last instance of sep.
func splitLast(s string, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func (p parse) parseNmap(input string, dnsx string, vhost bool, urls bool) ([]string, error) {
	var index map[string][]string
	var output []string
	var err error

	if input != "-" {
		p.Run, err = nmapxml.Readfile(input)
		if err != nil {
			return nil, fmt.Errorf("parsing nmap XML %q: %w", input, err)
		}
	} else {
		bytes, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("reading nmap XML from stdin: %w", err)
		}
		if err := xml.Unmarshal(bytes, &p.Run); err != nil {
			return nil, fmt.Errorf("parsing nmap XML from stdin: %w", err)
		}
	}

	if dnsx != "" {
		index, err = parseDnsx(dnsx)
		if err != nil {
			return nil, err
		}
	}

	for _, host := range p.Host {
		ipAddr := host.Address.Addr
		if host.Ports.Port != nil {
			for _, portData := range *host.Ports.Port {
				if portData.State.State == "open" {
					portID := portData.PortID
					service := portData.Service.Name
					resp := processData(ipAddr, portID, service, vhost, urls, index)
					output = append(output, resp...)
				}
			}
		}
	}

	return unique(output), nil
}

func processData(ipAddr string, port string, service string, vhost bool, urls bool, index map[string][]string) []string {
	var output []string
	if vhost {
		indexed := index[ipAddr]
		for _, dom := range indexed {
			line := ""
			if urls {
				line = generateURL(dom, port, service)
			} else {
				line = dom + ":" + port
			}
			output = append(output, line)
		}
	} else {
		line := ""
		if urls {
			line = generateURL(ipAddr, port, service)
		} else {
			line = ipAddr + ":" + port
		}
		output = append(output, line)
	}
	return output
}

func generateURL(host string, port string, service string) string {
	url := ""
	if (port == "80" && service == "http") || (port == "443" && service == "https") {
		url = service + "://" + host
	} else if strings.Contains(service, "http") {
		if strings.Contains(port, "80") {
			service = "http"
		} else if strings.Contains(port, "443") {
			service = "https"
		} else {
			service = "http"
		}
		url = service + "://" + host + ":" + port
	}
	return url
}

func parseDnsx(filename string) (map[string][]string, error) {
	var data = map[string][]string{}
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("opening dnsx file %q: %w", filename, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var result map[string]interface{}
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			return nil, fmt.Errorf("parsing dnsx file %q line %d: %w", filename, lineNo, err)
		}

		host, ok := result["host"].(string)
		if !ok {
			continue
		}

		if val, ok := result["a"]; ok {
			aRecords, ok := val.([]interface{})
			if !ok {
				continue
			}

			for _, record := range aRecords {
				ip, ok := record.(string)
				if ok {
					data[ip] = append(data[ip], host)
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading dnsx file %q: %w", filename, err)
	}

	return data, nil
}
