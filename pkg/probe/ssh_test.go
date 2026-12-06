package probe_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/probe"
)

func buildMockKexInitPacket(kex, hostKeys, ciphers, macs []string) []byte {
	var payload bytes.Buffer
	payload.WriteByte(20) // SSH_MSG_KEXINIT
	payload.Write(make([]byte, 16))
	lists := [][]string{
		kex,
		hostKeys,
		ciphers,
		ciphers,
		macs,
		macs,
		{"none"},
		{"none"},
		{},
		{},
	}
	for _, list := range lists {
		raw := strings.Join(list, ",")
		_ = binary.Write(&payload, binary.BigEndian, uint32(len(raw)))
		payload.WriteString(raw)
	}
	payload.WriteByte(0) // first_kex_packet_follows
	_ = binary.Write(&payload, binary.BigEndian, uint32(0))

	pLen := payload.Len()
	padLen := 8 - ((5 + pLen) % 8)
	if padLen < 4 {
		padLen += 8
	}
	var pkt bytes.Buffer
	_ = binary.Write(&pkt, binary.BigEndian, uint32(1+pLen+padLen))
	pkt.WriteByte(byte(padLen))
	pkt.Write(payload.Bytes())
	pkt.Write(make([]byte, padLen))
	return pkt.Bytes()
}

func startMockSSHServer(t *testing.T, banner string, pkt []byte) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte(banner + "\r\n"))
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				_, _ = c.Write(pkt)
			}(conn)
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr type %T", ln.Addr())
	}
	return "127.0.0.1", uint16(addr.Port), func() {
		_ = ln.Close()
		<-done
	}
}

func TestSSHProbeDetectsPQCHybridKex(t *testing.T) {
	pkt := buildMockKexInitPacket(
		[]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
		[]string{"ssh-ed25519", "rsa-sha2-512"},
		[]string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		[]string{"hmac-sha2-256-etm@openssh.com"},
	)
	host, port, stop := startMockSSHServer(t, "SSH-2.0-OpenSSH_9.9", pkt)
	defer stop()

	prober := probe.ServiceProber{}
	obs := prober.Probe(context.Background(), probe.Request{
		Target: probe.Target{Host: host, Port: port, Protocol: "ssh", Service: "ssh"},
		Layer:  observation.ServiceLayerSSH,
	})
	if obs.State != observation.ServiceResponding {
		t.Fatalf("state = %q, err = %q", obs.State, obs.Evidence.Error)
	}
	if obs.Evidence.ResponseClass != "ssh_kexinit" {
		t.Fatalf("response class = %q, want ssh_kexinit", obs.Evidence.ResponseClass)
	}
	if obs.Evidence.SSHPQCSupported == nil || !*obs.Evidence.SSHPQCSupported {
		t.Fatalf("SSHPQCSupported = %v, want true", obs.Evidence.SSHPQCSupported)
	}
	if len(obs.Evidence.SSHKexAlgorithms) != 3 {
		t.Fatalf("kex algorithms = %v", obs.Evidence.SSHKexAlgorithms)
	}
}

func TestSSHProbeDetectsClassicalOnlyKex(t *testing.T) {
	pkt := buildMockKexInitPacket(
		[]string{"curve25519-sha256", "diffie-hellman-group14-sha1"},
		[]string{"ssh-rsa", "ssh-ed25519"},
		[]string{"aes128-ctr"},
		[]string{"hmac-sha1"},
	)
	host, port, stop := startMockSSHServer(t, "SSH-2.0-OpenSSH_8.4", pkt)
	defer stop()

	obs := probe.SSH(context.Background(), probe.Target{Host: host, Port: port}, probe.SSHOptions{})
	if obs.State != observation.ServiceResponding {
		t.Fatalf("state = %q, err = %q", obs.State, obs.Evidence.Error)
	}
	if obs.Evidence.SSHPQCSupported == nil || *obs.Evidence.SSHPQCSupported {
		t.Fatalf("SSHPQCSupported = %v, want false", obs.Evidence.SSHPQCSupported)
	}
}
