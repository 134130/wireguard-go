/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package netstack

import (
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// closedPortSYN returns a TCP SYN from 10.0.0.2:4000 to 10.0.0.1:81. Nobody
// listens on that port, so the stack answers with a RST.
func closedPortSYN() []byte {
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), DstAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	seg := header.TCP(b[header.IPv4MinimumSize:])
	seg.Encode(&header.TCPFields{
		SrcPort: 4000, DstPort: 81, SeqNum: 1, DataOffset: header.TCPMinimumSize,
		Flags: header.TCPFlagSyn, WindowSize: 65535,
	})
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(),
		header.TCPMinimumSize)
	seg.SetChecksum(^seg.CalculateChecksum(sum))
	return b
}

// TestCloseWhileReplyBlocked writes a SYN to a closed port while nobody reads
// the TUN. The stack sends its RST reply from inside Write, through
// WriteNotify, which blocks on the unbuffered incomingPacket channel. Close
// then closes that channel under the blocked send.
func TestCloseWhileReplyBlocked(t *testing.T) {
	dev, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = dev.Write([][]byte{closedPortSYN()}, 0)
	}()
	time.Sleep(20 * time.Millisecond) // let the reply block in WriteNotify

	closed := make(chan error, 1)
	go func() { closed <- dev.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not return within 1 s")
	}
	select {
	case <-written:
	case <-time.After(time.Second):
		t.Fatal("Write did not return after Close")
	}
}
