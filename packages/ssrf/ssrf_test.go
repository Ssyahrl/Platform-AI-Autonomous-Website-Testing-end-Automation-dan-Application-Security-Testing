package ssrf

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type staticResolver map[string][]netip.Addr

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ips, ok := r[host]; ok {
		return ips, nil
	}
	return nil, errors.New("not found")
}

func TestValidateExactLabEndpointAndPinnedDialer(t *testing.T) {
	pol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}

	endpoints := []LabEndpoint{
		{Host: "dummy-shop.lab", IP: "172.29.0.10", Port: 3000},
	}

	if err := pol.ValidateExactLabEndpoint("dummy-shop.lab", netip.MustParseAddr("172.29.0.10"), 3000, endpoints); err != nil {
		t.Fatalf("exact match failed: %v", err)
	}
	// IP-only literal must not match when ep.Host is dummy-shop.lab.
	if err := pol.ValidateExactLabEndpoint("172.29.0.10", netip.MustParseAddr("172.29.0.10"), 3000, endpoints); !errors.Is(err, ErrPrivateLabPolicy) {
		t.Fatalf("expected ErrPrivateLabPolicy on IP literal host mismatch, got %v", err)
	}
	// Wrong port or wrong IP rejected.
	if err := pol.ValidateExactLabEndpoint("dummy-shop.lab", netip.MustParseAddr("172.29.0.10"), 8080, endpoints); !errors.Is(err, ErrPrivateLabPolicy) {
		t.Fatalf("expected ErrPrivateLabPolicy on port mismatch, got %v", err)
	}
	if err := pol.ValidateExactLabEndpoint("dummy-shop.lab", netip.MustParseAddr("172.29.0.11"), 3000, endpoints); !errors.Is(err, ErrPrivateLabPolicy) {
		t.Fatalf("expected ErrPrivateLabPolicy on IP mismatch, got %v", err)
	}
	// Gateway .1 and egress bridge subnet rejected.
	if err := pol.ValidatePrivateLabIP(netip.MustParseAddr("172.29.0.1")); !errors.Is(err, ErrPrivateLabPolicy) {
		t.Fatalf("expected gateway IP rejected, got %v", err)
	}
	if err := pol.ValidatePublicIP(netip.MustParseAddr("172.30.0.10")); !errors.Is(err, ErrForbiddenIP) {
		t.Fatalf("expected egress subnet rejected as public IP, got %v", err)
	}

	// Verify DialPinned rejects multi-record DNS where any record is private/rebinding.
	_, _, _, err = DialPinned(context.Background(), PinnedDialConfig{
		Policy: pol,
		Resolver: staticResolver{
			"rebind.example": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("127.0.0.1"),
			},
		},
		DialRawForTest: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("must not dial when any DNS record is forbidden")
			return nil, nil
		},
	}, "tcp", "rebind.example:443")
	if !errors.Is(err, ErrForbiddenIP) {
		t.Fatalf("expected ErrForbiddenIP on mixed DNS answer, got %v", err)
	}
}

type localDNSFixture struct {
	pc      net.PacketConn
	mu      sync.Mutex
	records map[string][]netip.Addr
	calls   atomic.Int64
}

func startLocalDNSFixture(t *testing.T) (*localDNSFixture, *net.Resolver) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local DNS UDP socket: %v", err)
	}
	fix := &localDNSFixture{
		pc:      pc,
		records: make(map[string][]netip.Addr),
	}
	go fix.serve()
	t.Cleanup(func() { _ = pc.Close() })

	dnsAddr := pc.LocalAddr().String()
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", dnsAddr)
		},
	}
	return fix, res
}

func (f *localDNSFixture) setRecords(host string, addrs ...netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]netip.Addr, len(addrs))
	copy(cp, addrs)
	f.records[host] = cp
}

func (f *localDNSFixture) serve() {
	buf := make([]byte, 1500)
	for {
		n, peer, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		resp := f.buildResponse(buf[:n])
		if len(resp) > 0 {
			_, _ = f.pc.WriteTo(resp, peer)
		}
	}
}

func (f *localDNSFixture) buildResponse(req []byte) []byte {
	qdCount := binary.BigEndian.Uint16(req[4:6])
	if qdCount == 0 {
		return nil
	}
	qname, qEnd, ok := parseDNSQName(req, 12)
	if !ok || qEnd+4 > len(req) {
		return nil
	}
	qType := binary.BigEndian.Uint16(req[qEnd : qEnd+2])
	qClass := binary.BigEndian.Uint16(req[qEnd+2 : qEnd+4])
	if qClass != 1 {
		return nil
	}
	f.calls.Add(1)

	f.mu.Lock()
	addrs := append([]netip.Addr(nil), f.records[qname]...)
	f.mu.Unlock()

	var rrs []byte
	var anCount uint16
	for _, a := range addrs {
		unmapped := a.Unmap()
		if qType == 1 && unmapped.Is4() {
			v4 := unmapped.As4()
			rrs = append(rrs, 0xC0, 0x0C)               // pointer to QNAME at offset 12
			rrs = binary.BigEndian.AppendUint16(rrs, 1) // TYPE A
			rrs = binary.BigEndian.AppendUint16(rrs, 1) // CLASS IN
			rrs = binary.BigEndian.AppendUint32(rrs, 0) // TTL 0 (rebinding scenario)
			rrs = binary.BigEndian.AppendUint16(rrs, 4) // RDLENGTH 4
			rrs = append(rrs, v4[:]...)
			anCount++
		} else if qType == 28 && unmapped.Is6() {
			v6 := unmapped.As16()
			rrs = append(rrs, 0xC0, 0x0C)                // pointer to QNAME at offset 12
			rrs = binary.BigEndian.AppendUint16(rrs, 28) // TYPE AAAA
			rrs = binary.BigEndian.AppendUint16(rrs, 1)  // CLASS IN
			rrs = binary.BigEndian.AppendUint32(rrs, 0)  // TTL 0
			rrs = binary.BigEndian.AppendUint16(rrs, 16) // RDLENGTH 16
			rrs = append(rrs, v6[:]...)
			anCount++
		}
	}

	out := make([]byte, 0, 12+(qEnd+4-12)+len(rrs))
	out = append(out, req[0], req[1]) // Transaction ID
	out = append(out, 0x81, 0x80)     // Standard response, recursion desired/available, NOERROR
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint16(out, anCount)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = append(out, req[12:qEnd+4]...) // Question section verbatim
	out = append(out, rrs...)
	return out
}

func parseDNSQName(pkt []byte, offset int) (string, int, bool) {
	pos := offset
	var host string
	for pos < len(pkt) {
		l := int(pkt[pos])
		pos++
		if l == 0 {
			return host, pos, host != ""
		}
		if l >= 64 || pos+l > len(pkt) {
			return "", 0, false
		}
		if host != "" {
			host += "."
		}
		host += string(pkt[pos : pos+l])
		pos += l
	}
	return "", 0, false
}

func TestDNSRebindingLocalFixtureAndSocketControl(t *testing.T) {
	pol, err := NewIPPolicy(DefaultLabSubnetCIDR, DefaultWorkerInternalSubnetCIDR)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	fix, goResolver := startLocalDNSFixture(t)
	resolver := StdResolver{Inner: goResolver}

	// Real TCP trap listener on 127.0.0.1 verifying zero handshakes ever reach loopback.
	trapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen trap: %v", err)
	}
	defer func() { _ = trapLn.Close() }()
	var trapHits atomic.Int64
	go func() {
		for {
			c, aErr := trapLn.Accept()
			if aErr != nil {
				return
			}
			trapHits.Add(1)
			_ = c.Close()
		}
	}()
	_, trapPortStr, _ := net.SplitHostPort(trapLn.Addr().String())
	if _, err := strconv.ParseUint(trapPortStr, 10, 16); err != nil {
		t.Fatalf("parse trap port %q: %v", trapPortStr, err)
	}

	cases := []struct {
		name  string
		host  string
		addrs []netip.Addr
	}{
		{
			name:  "public_rebound_to_loopback",
			host:  "rebind-loopback.sentriq.test",
			addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		},
		{
			name:  "public_rebound_to_metadata",
			host:  "rebind-meta.sentriq.test",
			addrs: []netip.Addr{netip.MustParseAddr("169.254.169.254")},
		},
		{
			name:  "public_rebound_to_rfc1918",
			host:  "rebind-rfc1918.sentriq.test",
			addrs: []netip.Addr{netip.MustParseAddr("10.10.20.30")},
		},
		{
			name: "safe_A_with_forbidden_AAAA_loopback",
			host: "rebind-aaaa-v6.sentriq.test",
			addrs: []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("::1"),
			},
		},
		{
			name: "safe_A_with_forbidden_AAAA_link_local",
			host: "rebind-aaaa-fe80.sentriq.test",
			addrs: []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("fe80::1"),
			},
		},
		{
			name: "mixed_safe_and_rfc1918",
			host: "rebind-mixed-rfc1918.sentriq.test",
			addrs: []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("192.168.1.10"),
			},
		},
		{
			name: "mixed_safe_and_metadata",
			host: "rebind-mixed-meta.sentriq.test",
			addrs: []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("169.254.169.254"),
			},
		},
	}

	// Sequential flip: initially safe public IP resolves, then flips to each forbidden vector.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fix.setRecords(tc.host, netip.MustParseAddr("93.184.216.34"))
			var dialedTarget string
			conn, pinnedIP, port, dErr := DialPinned(context.Background(), PinnedDialConfig{
				Policy:   pol,
				Resolver: resolver,
				DialRawForTest: func(_ context.Context, _, pinnedIPPort string) (net.Conn, error) {
					dialedTarget = pinnedIPPort
					return nil, errors.New("simulated transport stop after pin")
				},
			}, "tcp", net.JoinHostPort(tc.host, trapPortStr))
			if conn != nil {
				_ = conn.Close()
			}
			_ = pinnedIP
			_ = port
			if dialedTarget != net.JoinHostPort("93.184.216.34", trapPortStr) {
				t.Fatalf("initial safe phase dialed %q, want pinned 93.184.216.34:%s (err=%v)", dialedTarget, trapPortStr, dErr)
			}

			// Flip DNS records to forbidden rebinding answer -> real DialPinned (NO DialRawForTest!) MUST reject.
			fix.setRecords(tc.host, tc.addrs...)
			_, _, _, rebindErr := DialPinned(context.Background(), PinnedDialConfig{
				Policy:   pol,
				Resolver: resolver,
			}, "tcp", net.JoinHostPort(tc.host, trapPortStr))
			if !errors.Is(rebindErr, ErrForbiddenIP) {
				t.Fatalf("expected ErrForbiddenIP after DNS rebind to %v, got %v", tc.addrs, rebindErr)
			}
		})
	}

	// Direct net.Dialer.Control test: simulate TOCTOU socket address change right before connect().
	toctouDialer := &net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(_ string, socketAddr string, _ syscall.RawConn) error {
			return VerifySocketAddr(socketAddr, "flip.example", pol, false, nil, false)
		},
	}
	if _, dErr := toctouDialer.DialContext(context.Background(), "tcp", trapLn.Addr().String()); !errors.Is(dErr, ErrForbiddenIP) {
		t.Fatalf("expected net.Dialer.Control to block connect() to 127.0.0.1 with ErrForbiddenIP, got %v", dErr)
	}
	if hits := trapHits.Load(); hits != 0 {
		t.Fatalf("forbidden loopback listener accepted %d connections, want 0", hits)
	}

	// Missing DNS records must fail closed with ErrDNSResolution.
	_, _, _, dnsErr := DialPinned(context.Background(), PinnedDialConfig{
		Policy:   pol,
		Resolver: resolver,
	}, "tcp", "nonexistent.sentriq.invalid:443")
	if !errors.Is(dnsErr, ErrDNSResolution) {
		t.Fatalf("expected ErrDNSResolution on missing domain, got %v", dnsErr)
	}
}
