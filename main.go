package main

import (
    "encoding/json"
    "encoding/xml"
    "flag"
    "fmt"
    "io/ioutil"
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
        writeLines(output, results)
    }
}

func parseIpport(input string, dnsx string, vhost bool, urls bool) []string {
    var output []string

    requireInputFile(input)
    index := dnsxIndex(dnsx)

    scanFileLines(input, func(line string) {
        s := strings.Split(line, ":")
        ip, port := s[0], s[1]

        resp := processData(ip, port, httpServiceForPort(port), vhost, urls, index)
        output = append(output, resp...)
    })

    return unique(output)
}

func (p parse) parseNmap(input string, dnsx string, vhost bool, urls bool) []string {
    var output []string

    requireInputFile(input)

    if input != "-" {
        p.Run, _ = nmapxml.Readfile(input)
    } else {
        bytes, _ := ioutil.ReadAll(os.Stdin)
        xml.Unmarshal(bytes, &p.Run)
    }

    index := dnsxIndex(dnsx)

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
    hosts := []string{ipAddr}
    if vhost {
        hosts = index[ipAddr]
    }

    var output []string
    for _, host := range hosts {
        if urls {
            output = append(output, generateURL(host, port, service))
        } else {
            output = append(output, host+":"+port)
        }
    }
    return output
}

func generateURL(host string, port string, service string) string {
    url := ""
    if (port == "80" && service == "http") || (port == "443" && service == "https") {
        url = service + "://" + host
    } else if strings.Contains(service, "http") {
        service = httpServiceForPort(port)
        if service == "" {
            service = "http"
        }
        url = service + "://" + host + ":" + port
    }
    return url
}

func parseDnsx(filename string) map[string][]string {
    var data = map[string][]string{}

    scanFileLines(filename, func(line string) {
        var result map[string]interface{}
        json.Unmarshal([]byte(line), &result)

        host, ok := result["host"].(string)
        if !ok {
            return
        }

        if val, ok := result["a"]; ok {
            aRecords, ok := val.([]interface{})
            if !ok {
                return
            }

            for _, record := range aRecords {
                ip, ok := record.(string)
                if ok {
                    data[ip] = append(data[ip], host)
                }
            }
        }
    })

    return data
}