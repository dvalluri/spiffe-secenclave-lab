// Command mtls-demo is a minimal SPIFFE mutual-TLS client/server used by
// Milestone 3 to prove the plumbing: two namespace nodes get X.509-SVIDs
// from the local SPIRE agent and talk over mTLS.
//
// Security-relevant choices:
//   - Both sides authorize the peer by exact SPIFFE ID (tlsconfig.AuthorizeID),
//     not merely "any cert that chains to the trust bundle". Chain validity
//     says only that SPIRE issued the cert; the ID says WHO it was issued to.
//   - The client and server use an X509Source to rotate SVIDs and bundles
//     in memory. The one-shot whoami command reports Workload API denials.
//
// Usage:
//
//	mtls-demo server -listen :8443 -allow spiffe://lab.internal/ns-node/0001
//	mtls-demo client -connect 10.77.0.12:8443 -expect spiffe://lab.internal/ns-node/0002
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	defaultSocket = "unix:///run/spire-lab/agent/public/api.sock"
	fetchTimeout  = 15 * time.Second
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "server":
		err = runServer(os.Args[2:])
	case "client":
		err = runClient(os.Args[2:])
	case "whoami":
		err = runWhoami(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		log.Fatalf("mtls-demo: %v", err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: mtls-demo server|client|whoami [flags]  (-h for flags)")
	os.Exit(2)
}

// newSource connects to the SPIRE agent's Workload API. The agent identifies
// this process by its kernel-reported UID (SO_PEERCRED); we present nothing.
func newSource(socket, role string) (*workloadapi.X509Source, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	src, err := workloadapi.NewX509Source(ctx,
		workloadapi.WithClientOptions(workloadapi.WithAddr(socket)))
	if err != nil {
		return nil, fmt.Errorf("fetching SVID from %s (is this UID registered?): %w", socket, err)
	}
	svid, err := src.GetX509SVID()
	if err != nil {
		src.Close()
		return nil, err
	}
	log.Printf("%s: I am %s", role, describe(svid))
	return src, nil
}

func describe(svid *x509svid.SVID) string {
	leaf := svid.Certificates[0]
	return fmt.Sprintf("%s (expires %s, in %s)", svid.ID,
		leaf.NotAfter.UTC().Format(time.RFC3339),
		time.Until(leaf.NotAfter).Round(time.Second))
}

func runWhoami(args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Workload API address")
	_ = fs.Parse(args)

	// A watch retries PermissionDenied until its deadline. For this probe,
	// return the agent's first response so a timeout cannot look like a denial.
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	svid, err := workloadapi.FetchX509SVID(ctx, workloadapi.WithAddr(*socket))
	if err != nil {
		return fmt.Errorf("fetching SVID from %s: %w", *socket, err)
	}
	fmt.Println(describe(svid))
	return nil
}

func runServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Workload API address")
	listen := fs.String("listen", ":8443", "TCP listen address")
	allow := fs.String("allow", "", "SPIFFE ID of the only client allowed (required)")
	timeout := fs.Duration("timeout", 0, "exit after this long (0 = run forever)")
	_ = fs.Parse(args)

	allowed, err := spiffeid.FromString(*allow)
	if err != nil {
		return fmt.Errorf("-allow: %w", err)
	}
	src, err := newSource(*socket, "server")
	if err != nil {
		return err
	}
	defer src.Close()
	cfg := tlsconfig.MTLSServerConfig(src, src, tlsconfig.AuthorizeID(allowed))
	ln, err := tls.Listen("tcp", *listen, cfg)
	if err != nil {
		return err
	}
	defer ln.Close()
	log.Printf("server: accepting only %s on %s", allowed, ln.Addr())
	if *timeout > 0 {
		timer := time.AfterFunc(*timeout, func() { _ = ln.Close() })
		defer timer.Stop()
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go handle(conn.(*tls.Conn))
	}
}

func handle(conn *tls.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	// Force the handshake here so an unauthorized peer is logged explicitly.
	if err := conn.Handshake(); err != nil {
		log.Printf("server: REJECTED %s: %v", conn.RemoteAddr(), err)
		return
	}
	peer, err := x509svid.IDFromCert(conn.ConnectionState().PeerCertificates[0])
	if err != nil {
		log.Printf("server: bad peer cert: %v", err)
		return
	}
	log.Printf("server: accepted %s from %s", peer, conn.RemoteAddr())
	// Bound the line to the reader's buffer and reject incomplete requests.
	line, err := bufio.NewReader(conn).ReadSlice('\n')
	if err != nil {
		log.Printf("server: reading request from %s: %v", peer, err)
		return
	}
	if _, err := fmt.Fprintf(conn, "hello %s, you said %q\n", peer, strings.TrimSpace(string(line))); err != nil {
		log.Printf("server: writing reply to %s: %v", peer, err)
	}
}

func runClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Workload API address")
	addr := fs.String("connect", "", "server host:port (required)")
	expect := fs.String("expect", "", "SPIFFE ID the server must have (required)")
	_ = fs.Parse(args)

	want, err := spiffeid.FromString(*expect)
	if err != nil {
		return fmt.Errorf("-expect: %w", err)
	}
	if *addr == "" {
		return errors.New("-connect is required")
	}
	src, err := newSource(*socket, "client")
	if err != nil {
		return err
	}
	defer src.Close()
	cfg := tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(want))
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", *addr, cfg)
	if err != nil {
		return fmt.Errorf("dial %s: %w", *addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	// With TLS 1.3 the server verifies our cert after the client's handshake
	// completes, so a rejection may surface on the first write or read.
	if _, err := fmt.Fprintln(conn, "ping"); err != nil {
		return fmt.Errorf("sending ping: %w", err)
	}
	reply, err := bufio.NewReader(conn).ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("reading reply: %w", err)
	}
	log.Printf("client: server %s replied: %s", want, strings.TrimSpace(string(reply)))
	return nil
}
