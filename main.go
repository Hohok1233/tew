package main

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/n0ncetonic/nmapxml"
)

type parse struct {
	nmapxml.Run
}

func main() {
	var inputArg = flag.String("x", "", "Nmap XML Input File (Required)")
	var ipportArg = flag.String("i", "", "IP:Port Input File (Optional)")
	var dnsxArg = flag.String("dnsx", "", "dnsx -resp output data (Optional)")
	var vhostRep = flag.Bool("vhost", false, "Use dnsx data to insert vhosts (Optional)")
	var urlArg = flag.Bool("urls", false, "Guess HTTP URLs from input (Optional)")
	var outputArg = flag.String("o", "", "Output filename (Optional)")

	flag.Parse()
	var results []string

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
		results = parse{}.parseNmap(input, dnsx, vhost, urls)
	} else if ipport != "" {
		results = parseIpport(ipport, dnsx, vhost, urls)
	}

	for _, line := range results {
		fmt.Println(line)
	}

	if output != "" {
		if err := writeOutput(output, results); err != nil {
			log.Fatal(err)
		}
	}
}

func writeOutput(filename string, results []string) error {
	file, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("failed creating file: %w", err)
	}

	datawriter := bufio.NewWriter(file)
	var writeErr error
	for _, data := range results {
		if _, err := datawriter.WriteString(data + "\n"); err != nil {
			writeErr = fmt.Errorf("failed writing output: %w", err)
			break
		}
	}

	if writeErr == nil {
		if err := datawriter.Flush(); err != nil {
			writeErr = fmt.Errorf("failed flushing output: %w", err)
		}
	}

	if err := file.Close(); err != nil && writeErr == nil {
		writeErr = fmt.Errorf("failed closing output: %w", err)
	}

	return writeErr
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

func parseIpport(input string, dnsx string, vhost bool, urls bool) []string {
	var index map[string][]string
	var output []string

	if input != "-" {
		if _, err := os.Stat(input); err != nil {
			fmt.Fprintln(os.Stderr, "File does not exist")
			os.Exit(1)
		}
	}

	if dnsx != "" {
		if _, err := os.Stat(dnsx); err != nil {
			log.Fatal("dnsx file does not exist")
		}
		index = parseDnsx(dnsx)
	}

	var inputFile io.Reader
	if input == "-" {
		inputFile = os.Stdin
	} else {
		file, err := os.Open(input)
		if err != nil {
			log.Fatal(err)
		}
		defer file.Close()
		inputFile = file
	}

	scanner := bufio.NewScanner(inputFile)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		separator := strings.LastIndex(line, ":")
		if separator <= 0 || separator == len(line)-1 {
			fmt.Fprintln(os.Stderr, "warning: skipping invalid ip:port line")
			continue
		}

		ip := strings.TrimSpace(line[:separator])
		port := strings.TrimSpace(line[separator+1:])
		if ip == "" || port == "" {
			fmt.Fprintln(os.Stderr, "warning: skipping invalid ip:port line")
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
		log.Fatal(err)
	}

	return unique(output)
}

func (p parse) parseNmap(input string, dnsx string, vhost bool, urls bool) []string {
	var index map[string][]string
	var output []string

	if input != "-" {
		if _, err := os.Stat(input); err != nil {
			fmt.Printf("File does not exist\n")
			os.Exit(1)
		}

		var err error
		p.Run, err = nmapxml.Readfile(input)
		if err != nil {
			log.Fatalf("failed reading nmap XML: %s", err)
		}
	} else {
		bytes, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatalf("failed reading nmap XML from stdin: %s", err)
		}
		if err := xml.Unmarshal(bytes, &p.Run); err != nil {
			log.Fatalf("failed parsing nmap XML from stdin: %s", err)
		}
	}

	if dnsx != "" {
		if _, err := os.Stat(dnsx); err != nil {
			log.Fatal("dnsx file does not exist")
		}
		index = parseDnsx(dnsx)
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

	return unique(output)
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

func parseDnsx(filename string) map[string][]string {
	var data = map[string][]string{}
	file, err := os.Open(filename)
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var result map[string]interface{}
		if err := json.Unmarshal([]byte(scanner.Text()), &result); err != nil {
			fmt.Fprintf(os.Stderr, "warning: skipping invalid dnsx line: %s\n", err)
			continue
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
		log.Fatal(err)
	}

	return data
}
