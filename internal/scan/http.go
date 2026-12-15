package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// errHTTPOnTLS is returned when a cleartext request was answered with the
// usual "this port expects TLS" message, so the caller can retry over HTTPS.
var errHTTPOnTLS = errors.New("port expects TLS")

type page struct {
	Scheme string
	Status int
	Header http.Header
}

// fetch requests GET / and returns response headers.
// Ports 443 and 8443 are tried as HTTPS first. Any other port is tried as
// HTTP first, then HTTPS, so a web service on a non-default TLS port is
// still recognized. Certificate verification is disabled because targets
// are raw IP addresses; the request is only a public GET /.
func fetch(ctx context.Context, ip netip.Addr, port int, serverName string, connectTimeout, httpTimeout time.Duration) (page, error) {
	schemes := []string{"http", "https"}
	if port == 443 || port == 8443 {
		schemes = []string{"https", "http"}
	}

	var errs []error
	for _, scheme := range schemes {
		if err := ctx.Err(); err != nil {
			return page{}, err
		}
		got, err := fetchScheme(ctx, scheme, ip, port, serverName, connectTimeout, httpTimeout)
		if err == nil {
			return got, nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return page{}, context.Canceled
		}
		errs = append(errs, fmt.Errorf("%s: %w", scheme, err))
	}
	return page{}, errors.Join(errs...)
}

func fetchScheme(ctx context.Context, scheme string, ip netip.Addr, port int, serverName string, connectTimeout, httpTimeout time.Duration) (page, error) {
	ctx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()

	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	transport := &http.Transport{
		Proxy: nil, // direct to the target; ignore HTTP_PROXY
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: connectTimeout}
			return d.DialContext(ctx, network, addr)
		},
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      false,
		TLSHandshakeTimeout:    httpTimeout,
		ResponseHeaderTimeout:  httpTimeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		// IP scans do not have a name that matches the certificate.
		TLSClientConfig: &tls.Config{
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS10,
			InsecureSkipVerify: true, //nolint:gosec // fingerprint by IP, GET / only
		},
		// Keep the fingerprint on HTTP/1.1.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	endpoint := (&url.URL{Scheme: scheme, Host: addr, Path: "/"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return page{}, err
	}
	if serverName != "" {
		// A hostname target is a virtual host: send its name, not the dialed IP.
		req.Host = hostHeaderFor(serverName, port, scheme)
	}
	req.Header.Set("User-Agent", "nemesscan/1.0")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Connection", "close")

	resp, err := client.Do(req)
	if err != nil {
		return page{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if scheme == "http" && httpOnTLS(resp.StatusCode, body) {
		return page{}, errHTTPOnTLS
	}

	return page{
		Scheme: scheme,
		Status: resp.StatusCode,
		Header: resp.Header.Clone(),
	}, nil
}

func httpOnTLS(status int, body []byte) bool {
	if status != http.StatusBadRequest {
		return false
	}
	text := strings.ToLower(string(body))
	return strings.Contains(text, "client sent an http request to an https server") ||
		strings.Contains(text, "plain http request was sent to https")
}

// hostHeaderFor builds the Host header value for a hostname target. The port
// is omitted when it is the default for the scheme.
func hostHeaderFor(name string, port int, scheme string) string {
	if scheme == "http" && port == 80 || scheme == "https" && port == 443 {
		return name
	}
	return net.JoinHostPort(name, strconv.Itoa(port))
}
