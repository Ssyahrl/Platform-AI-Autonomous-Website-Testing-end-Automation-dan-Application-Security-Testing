package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/sentriq/sentriq/packages/ssrf"
)

const (
	tlsRecordHeaderLen    = 5
	tlsContentHandshake   = 0x16
	tlsHandshakeClientHel = 0x01
	tlsExtServerName      = 0x0000
	tlsSNIHostNameType    = 0x00
	maxClientHelloRecord  = 16 * 1024
)

var (
	// ErrInvalidTLSClientHello indicates non-TLS traffic or malformed ClientHello on HTTPS CONNECT.
	ErrInvalidTLSClientHello = errors.New("proxy: invalid TLS ClientHello")
	// ErrSNIMismatch indicates ClientHello SNI is missing or differs from the CONNECT host.
	ErrSNIMismatch = errors.New("proxy: TLS SNI does not match approved CONNECT target host")
)

// readAndValidateClientHello reads the initial TLS record from clientConn without decrypting
// or terminating TLS, verifies SNI matches expectedHost, and returns the exact raw record bytes
// so they can be forwarded verbatim to the upstream target.
func readAndValidateClientHello(clientConn io.Reader, setDeadline func(time.Time) error, timeout time.Duration, expectedHost string, isPrivateLab bool) ([]byte, string, error) {
	if setDeadline != nil && timeout > 0 {
		_ = setDeadline(time.Now().Add(timeout))
		defer func() {
			_ = setDeadline(time.Time{})
		}()
	}

	hdr := make([]byte, tlsRecordHeaderLen)
	if _, err := io.ReadFull(clientConn, hdr); err != nil {
		return nil, "", fmt.Errorf("%w: read TLS record header: %v", ErrInvalidTLSClientHello, err)
	}
	if hdr[0] != tlsContentHandshake {
		return nil, "", fmt.Errorf("%w: expected TLS handshake record (0x16), got 0x%02x", ErrInvalidTLSClientHello, hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 4 || recLen > maxClientHelloRecord {
		return nil, "", fmt.Errorf("%w: invalid TLS record length %d", ErrInvalidTLSClientHello, recLen)
	}

	body := make([]byte, recLen)
	if _, err := io.ReadFull(clientConn, body); err != nil {
		return nil, "", fmt.Errorf("%w: read TLS ClientHello body: %v", ErrInvalidTLSClientHello, err)
	}

	rawRecord := make([]byte, tlsRecordHeaderLen+recLen)
	copy(rawRecord[:tlsRecordHeaderLen], hdr)
	copy(rawRecord[tlsRecordHeaderLen:], body)

	sni, err := extractSNIFromHandshake(body)
	if err != nil {
		return nil, "", err
	}

	if _, ipErr := netip.ParseAddr(strings.TrimSpace(expectedHost)); ipErr == nil {
		// RFC 6066 prohibits IP literals in SNI; if a client omits SNI for an IP-literal CONNECT, allow.
		if sni == "" {
			return rawRecord, "", nil
		}
		return nil, sni, fmt.Errorf("%w: unexpected SNI %q for IP-literal CONNECT %q", ErrSNIMismatch, sni, expectedHost)
	}

	if sni == "" {
		return nil, "", fmt.Errorf("%w: TLS ClientHello omitted SNI for host %q", ErrSNIMismatch, expectedHost)
	}
	normSNI, err := ssrf.ValidateAndNormalizeHostname(sni, isPrivateLab)
	if err != nil {
		return nil, sni, fmt.Errorf("%w: invalid SNI hostname %q: %v", ErrSNIMismatch, sni, err)
	}
	if !strings.EqualFold(normSNI, strings.TrimSpace(expectedHost)) {
		return nil, normSNI, fmt.Errorf("%w: SNI %q differs from CONNECT host %q", ErrSNIMismatch, normSNI, expectedHost)
	}
	return rawRecord, normSNI, nil
}

func extractSNIFromHandshake(hs []byte) (string, error) {
	if len(hs) < 4 || hs[0] != tlsHandshakeClientHel {
		return "", fmt.Errorf("%w: expected ClientHello (0x01)", ErrInvalidTLSClientHello)
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen+4 > len(hs) {
		return "", fmt.Errorf("%w: truncated ClientHello handshake", ErrInvalidTLSClientHello)
	}
	p := hs[4 : 4+hsLen]
	// Legacy version (2) + Random (32) + SessionID len (1)
	if len(p) < 35 {
		return "", fmt.Errorf("%w: ClientHello too short", ErrInvalidTLSClientHello)
	}
	p = p[34:]

	sessLen := int(p[0])
	if len(p) < 1+sessLen+2 {
		return "", fmt.Errorf("%w: invalid SessionID length", ErrInvalidTLSClientHello)
	}
	p = p[1+sessLen:]

	csLen := int(binary.BigEndian.Uint16(p[:2]))
	if csLen < 2 || len(p) < 2+csLen+1 {
		return "", fmt.Errorf("%w: invalid CipherSuites length", ErrInvalidTLSClientHello)
	}
	p = p[2+csLen:]

	compLen := int(p[0])
	if compLen < 1 || len(p) < 1+compLen {
		return "", fmt.Errorf("%w: invalid CompressionMethods length", ErrInvalidTLSClientHello)
	}
	p = p[1+compLen:]

	if len(p) == 0 {
		return "", nil
	}
	if len(p) < 2 {
		return "", fmt.Errorf("%w: truncated Extensions length", ErrInvalidTLSClientHello)
	}
	extTotal := int(binary.BigEndian.Uint16(p[:2]))
	if len(p) < 2+extTotal {
		return "", fmt.Errorf("%w: truncated Extensions payload", ErrInvalidTLSClientHello)
	}
	exts := p[2 : 2+extTotal]

	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if len(exts) < extLen {
			return "", fmt.Errorf("%w: truncated extension %d", ErrInvalidTLSClientHello, extType)
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		if extType != tlsExtServerName {
			continue
		}
		if len(extData) < 2 {
			return "", fmt.Errorf("%w: invalid SNI list header", ErrInvalidTLSClientHello)
		}
		listLen := int(binary.BigEndian.Uint16(extData[:2]))
		if listLen+2 > len(extData) {
			return "", fmt.Errorf("%w: truncated SNI list", ErrInvalidTLSClientHello)
		}
		list := extData[2 : 2+listLen]
		for len(list) >= 3 {
			nameType := list[0]
			nameLen := int(binary.BigEndian.Uint16(list[1:3]))
			list = list[3:]
			if len(list) < nameLen {
				return "", fmt.Errorf("%w: truncated SNI entry", ErrInvalidTLSClientHello)
			}
			nameBytes := list[:nameLen]
			list = list[nameLen:]
			if nameType == tlsSNIHostNameType {
				return strings.TrimSpace(string(nameBytes)), nil
			}
		}
	}
	return "", nil
}
