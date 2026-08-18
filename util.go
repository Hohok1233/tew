package main

import (
    "bufio"
    "fmt"
    "log"
    "os"
    "strings"
)

// requireInputFile exits unless path is stdin or an existing file.
func requireInputFile(path string) {
    if path == "-" {
        return
    }

    if _, err := os.Stat(path); err != nil {
        fmt.Printf("File does not exist\n")
        os.Exit(1)
    }
}

// dnsxIndex maps IP addresses to hostnames found in a dnsx -resp file, and is
// nil when no usable file was given.
func dnsxIndex(path string) map[string][]string {
    if path == "" {
        return nil
    }

    if _, err := os.Stat(path); err != nil {
        fmt.Printf("dnsx file does not exist\n")
        return nil
    }

    return parseDnsx(path)
}

// scanFileLines calls fn for every line of filename.
func scanFileLines(filename string, fn func(line string)) {
    file, err := os.Open(filename)
    if err != nil {
        log.Fatal(err)
    }
    defer file.Close()

    scanner := bufio.NewScanner(file)
    for scanner.Scan() {
        fn(scanner.Text())
    }

    if err := scanner.Err(); err != nil {
        log.Fatal(err)
    }
}

// httpServiceForPort guesses an HTTP service name from a port, returning an
// empty string when the port looks like neither http nor https.
func httpServiceForPort(port string) string {
    if strings.Contains(port, "80") {
        return "http"
    } else if strings.Contains(port, "443") {
        return "https"
    }
    return ""
}

// writeLines appends lines to filename, one per line.
func writeLines(filename string, lines []string) {
    file, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
    if err != nil {
        log.Fatalf("failed creating file: %s", err)
    }
    defer file.Close()

    datawriter := bufio.NewWriter(file)
    for _, line := range lines {
        datawriter.WriteString(line + "\n")
    }
    datawriter.Flush()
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
