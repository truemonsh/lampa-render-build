package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var secretFormat = regexp.MustCompile(`^[a-f0-9]{64}$`)
var hostFormat = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.onrender\.com$`)

type obj = map[string]any

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func runtimeConfig(secret string) ([]byte, error) {
	return json.Marshal(obj{
		"listen":        obj{"ip": "127.0.0.1", "port": 9118, "scheme": "https", "version": false},
		"BaseModule":    obj{"LoadModules": []string{"Online", "RutubeMovie", "VkMovie"}, "ValidateIdentity": true},
		"lowMemoryMode": true, "chromium": obj{"enable": false}, "firefox": obj{"enable": false}, "rch": obj{"enable": false},
		"accsdb":      obj{"enable": true, "users": []obj{{"id": secret, "expires": "2030-01-01"}}},
		"WAF":         obj{"enable": true, "bruteForceProtection": true},
		"serverproxy": obj{"enable": false, "image": obj{"enable": false}},
		"RutubeMovie": obj{"enable": true, "streamproxy": false}, "VkMovie": obj{"enable": true, "streamproxy": false},
	})
}

func handler(secret, externalHost string, upstream *url.URL, ready func() bool) http.HandlerFunc {
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(upstream)
		pr.Out.Host = externalHost
		pr.Out.Header.Del("Cookie")
		pr.Out.Header.Del("Authorization")
		pr.Out.Header.Del("Lcrqpasswd")
		pr.Out.Header.Del("X-Client-Ip")
		pr.Out.Header.Set("X-Forwarded-Proto", "https")
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
		http.Error(w, "Unavailable", http.StatusBadGateway)
	}}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != "GET" && r.Method != "HEAD" {
			http.NotFound(w, r)
			return
		}
		p := r.URL.Path
		if p == "/healthz" {
			if !ready() {
				http.Error(w, "Starting", 503)
				return
			}
			w.WriteHeader(204)
			return
		}
		allowed := equal(p, "/online/js/"+secret)
		if !allowed && !strings.Contains(p, "..") && !strings.Contains(p, "\\") && (strings.HasPrefix(p, "/lite/") || p == "/externalids" || p == "/lifeevents") {
			q, err := url.ParseQuery(r.URL.RawQuery)
			allowed = err == nil && len(q["token"]) == 1 && equal(q.Get("token"), secret)
		}
		if !allowed {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	}
}

func main() {
	secret := os.Getenv("LAMPA_TOKEN")
	ext, err := url.Parse(os.Getenv("RENDER_EXTERNAL_URL"))
	if !secretFormat.MatchString(secret) || err != nil || ext.Scheme != "https" || !hostFormat.MatchString(ext.Host) || ext.User != nil || ext.Path != "" || ext.RawQuery != "" || ext.Fragment != "" {
		log.Fatal("Valid LAMPA_TOKEN and RENDER_EXTERNAL_URL are required before the listener starts")
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "10000"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 || n == 9118 {
		log.Fatal("Invalid public port")
	}
	os.Chdir("/lampac")
	b, err := runtimeConfig(secret)
	if err != nil {
		log.Fatal(err)
	}
	pass := make([]byte, 32)
	if _, err = rand.Read(pass); err != nil {
		log.Fatal(err)
	}
	if err = os.WriteFile("passwd", []byte(hex.EncodeToString(pass)), 0600); err != nil {
		log.Fatal(err)
	}
	if err = os.WriteFile("init.conf", b, 0600); err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	cmd := exec.CommandContext(ctx, "/usr/share/dotnet/dotnet", "Core.dll")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		log.Fatal(err)
	}
	child := make(chan error, 1)
	go func() { child <- cmd.Wait() }()
	upstream := &url.URL{Scheme: "http", Host: "127.0.0.1:9118"}
	ready := func() bool {
		c, e := net.DialTimeout("tcp", upstream.Host, 500*time.Millisecond)
		if e != nil {
			return false
		}
		c.Close()
		return true
	}
	s := &http.Server{Addr: fmt.Sprintf("0.0.0.0:%d", n), Handler: handler(secret, ext.Host, upstream, ready), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 32768}
	server := make(chan error, 1)
	go func() { server <- s.ListenAndServe() }()
	select {
	case <-ctx.Done():
		end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(end)
	case err := <-child:
		log.Fatalf("Lampac stopped: %v", err)
	case err := <-server:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}
}
