package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/adedayo/vantage/pkg/observation"
)

const (
	protocolSSH         = "ssh"
	sshClientBanner     = "SSH-2.0-VantageCryptoAudit\r\n"
	sshMsgKexInit       = 20
	sshMaxBannerLines   = 16
	sshMaxPacketBytes   = 64 * 1024
	sshMaxNameListItems = 128
)

// SSHOptions configures a bounded, non-authenticating SSH KEXINIT probe.
type SSHOptions struct {
	Dialer  Dialer
	Timeout time.Duration
	Profile string
	Now     func() time.Time
}

// IsPQCSSHKex reports whether an SSH key-exchange algorithm name is a
// post-quantum hybrid or pure PQC key exchange (e.g. ML-KEM or sntrup761).
func IsPQCSSHKex(alg string) bool {
	lower := strings.ToLower(strings.TrimSpace(alg))
	return strings.HasPrefix(lower, "mlkem") ||
		strings.HasPrefix(lower, "sntrup761") ||
		strings.Contains(lower, "kyber") ||
		strings.Contains(lower, "ml-kem")
}

// SSH connects to an SSH endpoint, exchanges the RFC 4253 version banner, and
// parses the server's SSH_MSG_KEXINIT packet to record offered cryptographic
// algorithms without authenticating or requesting a session.
func SSH(ctx context.Context, target Target, opts SSHOptions) observation.ServiceObservation {
	observedAt := time.Now
	if opts.Now != nil {
		observedAt = opts.Now
	}
	profile := opts.Profile
	if profile == "" {
		profile = DefaultProfile
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	result := observation.ServiceObservation{
		Host: target.Host, Port: target.Port, Transport: transportTCP,
		Protocol: protocolSSH, Service: target.Service, Layer: observation.ServiceLayerSSH,
		State: observation.ServiceUnknown, ObservedAt: observedAt(),
		ProbeProfile: profile,
	}
	if result.Service == "" {
		result.Service = protocolSSH
	}
	if target.Host == "" || target.Port == 0 {
		result.Evidence.Error = errInvalidServiceTarget
		return result
	}
	if opts.Dialer == nil {
		opts.Dialer = &net.Dialer{}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := opts.Dialer.DialContext(probeCtx, transportTCP, net.JoinHostPort(target.Host, portString(target.Port)))
	if err != nil {
		result.Evidence.Error = boundedError(err)
		if connectionRefused(err) {
			result.State = observation.ServiceNotResponding
			result.Evidence.ResponseClass = responseTCPRefused
		}
		return result
	}
	defer conn.Close()
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	reader := bufio.NewReader(io.LimitReader(conn, sshMaxPacketBytes*2))
	banner, err := readSSHBanner(reader)
	if err != nil {
		result.Evidence.Error = boundedError(err)
		result.Evidence.ResponseClass = "ssh_banner_failed"
		return result
	}
	result.State = observation.ServiceResponding
	result.Evidence.Address = conn.RemoteAddr().String()
	result.Evidence.Banner = printable(banner, 256)
	result.Evidence.ResponseClass = "ssh_banner"

	if _, err := conn.Write([]byte(sshClientBanner)); err != nil {
		result.Evidence.Error = boundedError(err)
		return result
	}

	payload, err := readSSHPacketPayload(reader)
	if err != nil {
		result.Evidence.Error = boundedError(err)
		return result
	}
	if len(payload) == 0 || payload[0] != sshMsgKexInit {
		result.Evidence.Error = "unexpected ssh packet before kexinit"
		return result
	}

	kex, err := parseSSHKexInit(payload)
	if err != nil {
		result.Evidence.Error = boundedError(err)
		return result
	}
	result.Evidence.ResponseClass = "ssh_kexinit"
	result.Evidence.SSHKexAlgorithms = kex.kexAlgorithms
	result.Evidence.SSHHostKeyAlgorithms = kex.hostKeyAlgorithms
	result.Evidence.SSHEncryptionAlgorithms = kex.encryptionServerToClient
	result.Evidence.SSHMACAlgorithms = kex.macServerToClient

	pqcSupported := false
	for _, alg := range kex.kexAlgorithms {
		if IsPQCSSHKex(alg) {
			pqcSupported = true
			break
		}
	}
	result.Evidence.SSHPQCSupported = &pqcSupported
	return result
}

func readSSHBanner(r *bufio.Reader) (string, error) {
	for i := 0; i < sshMaxBannerLines; i++ {
		line, err := r.ReadString('\n')
		if err != nil && len(line) == 0 {
			return "", err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			return trimmed, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("ssh version banner not received")
}

// readSSHPacketPayload reads one unencrypted RFC 4253 §6 binary packet and
// returns its payload bytes (excluding padding).
func readSSHPacketPayload(r io.Reader) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	packetLen := binary.BigEndian.Uint32(header[0:4])
	paddingLen := uint32(header[4])
	if packetLen < 2 || packetLen > sshMaxPacketBytes {
		return nil, errors.New("ssh packet length out of bounds")
	}
	if paddingLen+1 >= packetLen {
		return nil, errors.New("ssh padding length invalid")
	}
	remaining := int(packetLen - 1)
	buf := make([]byte, remaining)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	payloadLen := remaining - int(paddingLen)
	return buf[:payloadLen], nil
}

type sshKexInit struct {
	kexAlgorithms            []string
	hostKeyAlgorithms        []string
	encryptionClientToServer []string
	encryptionServerToClient []string
	macClientToServer        []string
	macServerToClient        []string
}

// parseSSHKexInit parses RFC 4253 §7.1 SSH_MSG_KEXINIT payload:
// 1 byte message code + 16 byte cookie + 10 name-lists.
func parseSSHKexInit(payload []byte) (sshKexInit, error) {
	if len(payload) < 17 {
		return sshKexInit{}, errors.New("truncated ssh kexinit payload")
	}
	offset := 17
	var lists [10][]string
	for i := 0; i < 10; i++ {
		if offset+4 > len(payload) {
			return sshKexInit{}, errors.New("truncated ssh kexinit name-list length")
		}
		n := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
		offset += 4
		if n < 0 || offset+n > len(payload) {
			return sshKexInit{}, errors.New("truncated ssh kexinit name-list data")
		}
		raw := string(payload[offset : offset+n])
		offset += n
		if raw != "" {
			parts := strings.Split(raw, ",")
			if len(parts) > sshMaxNameListItems {
				parts = parts[:sshMaxNameListItems]
			}
			clean := make([]string, 0, len(parts))
			for _, p := range parts {
				p = printable(strings.TrimSpace(p), 128)
				if p != "" {
					clean = append(clean, p)
				}
			}
			lists[i] = clean
		}
	}
	return sshKexInit{
		kexAlgorithms:            lists[0],
		hostKeyAlgorithms:        lists[1],
		encryptionClientToServer: lists[2],
		encryptionServerToClient: lists[3],
		macClientToServer:        lists[4],
		macServerToClient:        lists[5],
	}, nil
}
