package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"proxyharbor/internal/domain"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type sessionResolverResponse func(*http.Request) (*http.Response, error)

func (f sessionResolverResponse) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestSessionDestinationUsesOnlyFixedResolver(t *testing.T) {
	calls := 0
	resolver := &http.Client{Transport: sessionResolverResponse(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Host != "cloudflare-dns.com" || req.URL.Path != "/dns-query" ||
			req.URL.Query().Get("name") != "example.com" || req.URL.Query().Get("type") != "A" {
			t.Fatalf("unexpected DNS request %s", req.URL)
		}
		if calls > 1 {
			return nil, errors.New("resolver unavailable")
		}
		body := `{"Status":0,"Answer":[{"type":1,"data":"127.0.0.1"},{"type":1,"data":"1.1.1.1"}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	if ip, err := sessionDestination(ctx, resolver, "example.com"); ip != "1.1.1.1" || err != nil {
		t.Fatalf("resolved to %q, %v", ip, err)
	}
	if _, err := sessionDestination(ctx, resolver, "example.com"); err == nil {
		t.Fatal("resolver unavailable but lookup succeeded")
	}
	if _, err := sessionDestination(ctx, resolver, "127.0.0.1"); err == nil || calls != 2 {
		t.Fatal("accepted a local literal or performed an unexpected lookup")
	}
}

func TestSessionConnectRejectsNonHTTPSPaths(t *testing.T) {
	for _, target := range []string{"example.com:53", "example.com:853", "example.com:22", "127.0.0.1:443", "[::1]:443"} {
		response := httptest.NewRecorder()
		serveSessionConnect(response, httptest.NewRequest(http.MethodConnect, target, nil), Upstream{}, nil)
		if response.Code != http.StatusForbidden && response.Code != http.StatusBadGateway {
			t.Errorf("CONNECT %s returned %d", target, response.Code)
		}
	}
}

func TestSessionConnectRelaysBufferedDataAndHalfClose(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodConnect || req.RequestURI != "1.1.1.1:443" {
			t.Errorf("unexpected gateway request %s %s", req.Method, req.RequestURI)
			http.Error(w, "invalid tunnel", http.StatusBadRequest)
			return
		}
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(buffered, "HTTP/1.1 200 Connection Established\r\n\r\n")
		buffered.Flush()
		if _, err := io.Copy(conn, buffered); err != nil {
			t.Error(err)
		}
	}))
	defer gateway.Close()
	host, portText, err := net.SplitHostPort(gateway.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	upstream := Upstream{Profile: domain.ProxyProfile{Name: "test", Protocol: "http", Host: host, Port: port}}
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		serveSessionConnect(w, req, upstream, nil)
	}))
	defer relay.Close()
	conn, err := net.DialTCP("tcp", nil, relay.Listener.Addr().(*net.TCPAddr))
	if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10013)) {
		t.Skip("Windows execution environment denied the loopback connection")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = io.WriteString(conn, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\nhello"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response: %v, %v", response, err)
	}
	if err = conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(reader)
	if err != nil || string(body) != "hello" {
		t.Fatalf("tunnel response: %q, %v", body, err)
	}
}
