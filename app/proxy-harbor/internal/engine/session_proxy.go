package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"proxyharbor/internal/domain"
	"strings"
	"time"
)

// ServeSessionProxy runs in the dedicated worker. Closing the worker closes
// every tunnel, including connections already hijacked from the HTTP server.
func ServeSessionProxy(parent io.Reader, ready io.Writer, profile domain.ProxyProfile) error {
	if err := domain.ValidateSessionGateway(profile); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()

	upstream := Upstream{Profile: profile}
	resolverTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return upstream.DialContext(ctx, "tcp4", "1.1.1.1:443")
		},
		TLSHandshakeTimeout: 5 * time.Second,
	}
	defer resolverTransport.CloseIdleConnections()
	resolver := &http.Client{
		Transport: resolverTransport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	slots := make(chan struct{}, 64)
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    8192,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
				serveSessionConnect(w, req, upstream, resolver)
			default:
				http.Error(w, "proxy capacity exceeded", http.StatusServiceUnavailable)
			}
		}),
	}
	if _, err := fmt.Fprintln(ready, listener.Addr().(*net.TCPAddr).Port); err != nil {
		return err
	}
	go func() {
		io.Copy(io.Discard, parent)
		listener.Close()
	}()
	return server.Serve(listener)
}

func serveSessionConnect(w http.ResponseWriter, req *http.Request, upstream Upstream, resolver *http.Client) {
	host, port, err := net.SplitHostPort(req.RequestURI)
	if req.Method != http.MethodConnect || err != nil || port != "443" || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		http.Error(w, "HTTPS CONNECT on port 443 required", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
	defer cancel()
	ip, err := sessionDestination(ctx, resolver, host)
	if err != nil {
		http.Error(w, "destination unavailable", http.StatusBadGateway)
		return
	}
	remote, err := upstream.DialContext(ctx, "tcp4", net.JoinHostPort(ip, port))
	if err != nil {
		http.Error(w, "gateway unavailable", http.StatusBadGateway)
		return
	}
	defer remote.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buffered.Flush() != nil {
		return
	}
	done := make(chan struct{}, 2)
	copyStream := func(destination net.Conn, source io.Reader) {
		_, copyErr := io.Copy(destination, source)
		if copyErr == nil {
			if half, ok := destination.(interface{ CloseWrite() error }); ok {
				copyErr = half.CloseWrite()
			}
		}
		if copyErr != nil {
			client.Close()
			remote.Close()
		}
		done <- struct{}{}
	}
	go copyStream(remote, buffered)
	copyStream(client, remote)
	<-done
	<-done
}

func sessionDestination(ctx context.Context, resolver *http.Client, host string) (string, error) {
	if net.ParseIP(host) != nil {
		return host, domain.ValidateExpectedProxyIPv4(host)
	}
	if err := domain.ValidateProfile(domain.ProxyProfile{Name: "destination", Protocol: "https", Host: host, Port: 443}); err != nil {
		return "", err
	}
	if !strings.Contains(host, ".") {
		return "", errors.New("public DNS name required")
	}
	query := url.Values{"name": {host}, "type": {"A"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloudflare-dns.com/dns-query?"+query.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := resolver.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result struct {
		Status *int
		TC     bool
		Answer []struct {
			Type int
			Data string
		}
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&result) != nil ||
		result.Status == nil || *result.Status != 0 || result.TC {
		return "", errors.New("fixed resolver failed")
	}
	for _, answer := range result.Answer {
		if answer.Type == 1 && domain.ValidateExpectedProxyIPv4(answer.Data) == nil {
			return answer.Data, nil
		}
	}
	return "", errors.New("fixed resolver returned no public IPv4 address")
}
