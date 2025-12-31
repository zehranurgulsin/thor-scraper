package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

type ScanResult struct {
	Target     string
	OK         bool
	StatusCode int
	Err        string
	ElapsedMs  int64
	OutputFile string
}

func main() {
	var (
		inputPath   string
		socksAddr   string
		timeoutSec  int
		concurrency int
		outDir      string
	)

	flag.StringVar(&inputPath, "i", "targets.yaml", "Input file path (targets.yaml)")
	flag.StringVar(&socksAddr, "socks", "127.0.0.1:9050", "Tor SOCKS5 address")
	flag.IntVar(&timeoutSec, "t", 60, "Request timeout in seconds")
	flag.IntVar(&concurrency, "c", 1, "Concurrency (goroutines)")
	flag.StringVar(&outDir, "o", "output", "Output directory")
	flag.Parse()

	targets, err := readTargets(inputPath)
	if err != nil || len(targets) == 0 {
		fmt.Fprintf(os.Stderr, "[FATAL] targets read error\n")
		os.Exit(1)
	}

	htmlDir := filepath.Join(outDir, "html")
	logDir := filepath.Join(outDir, "logs")
	mustMkdir(htmlDir)
	mustMkdir(logDir)

	client, err := newTorHTTPClient(socksAddr, time.Duration(timeoutSec)*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] Tor client error: %v\n", err)
		os.Exit(1)
	}

	checkTorIP(client)

	results := runScan(client, targets, concurrency, htmlDir)

	reportPath := filepath.Join(logDir, "scan_report.log")
	_ = writeReport(reportPath, results)

	fmt.Printf("[OK] Report written: %s\n", reportPath)
	fmt.Printf("[OK] HTML outputs: %s\n", htmlDir)
}

func readTargets(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var targets []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "http") {
			line = "http://" + line
		}
		targets = append(targets, line)
	}
	return targets, sc.Err()
}

func newTorHTTPClient(socksAddr string, timeout time.Duration) (*http.Client, error) {
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

func runScan(client *http.Client, targets []string, concurrency int, htmlDir string) []ScanResult {
	jobs := make(chan string)
	results := make(chan ScanResult)

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				results <- scanOne(client, t, htmlDir)
			}
		}()
	}

	go func() {
		for _, t := range targets {
			jobs <- t
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	var out []ScanResult
	for r := range results {
		out = append(out, r)
		if r.OK {
			fmt.Printf("[INFO] Scanning: %s -> SUCCESS (%d) %dms\n", r.Target, r.StatusCode, r.ElapsedMs)
		} else {
			fmt.Printf("[ERR]  Scanning: %s -> %s (%dms)\n", r.Target, r.Err, r.ElapsedMs)
		}
	}
	return out
}

func scanOne(client *http.Client, target, htmlDir string) ScanResult {
	start := time.Now()

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return fail(target, "REQ_BUILD_FAIL", start)
	}
	req.Header.Set("User-Agent", "ThorScraper/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return fail(target, classifyErr(err), start)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ScanResult{
			Target:     target,
			OK:         false,
			StatusCode: resp.StatusCode,
			Err:        fmt.Sprintf("HTTP_%d", resp.StatusCode),
			ElapsedMs:  time.Since(start).Milliseconds(),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return fail(target, "READ_FAIL", start)
	}

	filename := makeOutputName(target)
	outPath := filepath.Join(htmlDir, filename+".html")
	_ = os.WriteFile(outPath, body, 0644)

	return ScanResult{
		Target:     target,
		OK:         true,
		StatusCode: resp.StatusCode,
		ElapsedMs:  time.Since(start).Milliseconds(),
		OutputFile: outPath,
	}
}

func fail(target, err string, start time.Time) ScanResult {
	return ScanResult{
		Target:    target,
		OK:        false,
		Err:       err,
		ElapsedMs: time.Since(start).Milliseconds(),
	}
}

func writeReport(path string, results []ScanResult) error {
	var b strings.Builder
	b.WriteString("Thor'un Scraperi - scan_report.log\n")
	b.WriteString("====================================\n")
	ok := 0
	for _, r := range results {
		if r.OK {
			ok++
			b.WriteString(fmt.Sprintf("[ACTIVE] %s | %dms | %s\n", r.Target, r.ElapsedMs, r.OutputFile))
		} else {
			b.WriteString(fmt.Sprintf("[DEAD]   %s | %s\n", r.Target, r.Err))
		}
	}
	b.WriteString(fmt.Sprintf("Summary: total=%d active=%d dead=%d\n", len(results), ok, len(results)-ok))
	return os.WriteFile(path, []byte(b.String()), 0644)
}

func mustMkdir(p string) {
	_ = os.MkdirAll(p, 0755)
}

var nonFileSafe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func makeOutputName(target string) string {
	u, _ := url.Parse(target)
	host := nonFileSafe.ReplaceAllString(strings.ReplaceAll(u.Host, ".onion", ""), "_")
	ts := time.Now().Format("2006-01-02_15-04-05")
	return fmt.Sprintf("%s__SUCCESS__%s", host, ts)
}

func classifyErr(err error) string {
	e := strings.ToLower(err.Error())
	switch {
	case strings.Contains(e, "timeout"):
		return "TIMEOUT"
	case strings.Contains(e, "socks"):
		return "SOCKS_FAIL"
	default:
		return "REQUEST_FAIL"
	}
}

func checkTorIP(client *http.Client) {
	fmt.Println("[INFO] Tor IP check: https://check.torproject.org")
	resp, err := client.Get("https://check.torproject.org")
	if err != nil {
		fmt.Println("[WARN] Tor IP check failed")
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(strings.ToLower(string(body)), "congratulations") {
		fmt.Println("[OK] Tor doğrulaması: Tor üzerinden çıkış yapıyorsun.")
	}
}
