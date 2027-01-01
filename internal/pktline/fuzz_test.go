package pktline

import (
	"bytes"
	"io"
	"strconv"
	"testing"
)

// checkPacket asserts the invariant both fuzz targets rely on: a packet is at
// least a length prefix, its prefix parses as hexadecimal, a magic packet is
// exactly four bytes, and any other packet's length matches its prefix.
func checkPacket(t *testing.T, pkt []byte) {
	t.Helper()
	if len(pkt) < 4 {
		t.Fatalf("packet shorter than a length prefix: %q", pkt)
	}
	length, err := strconv.ParseUint(string(pkt[:4]), 16, 32)
	if err != nil {
		t.Fatalf("unparseable length prefix: %q", pkt)
	}
	if length < 4 {
		if len(pkt) != 4 {
			t.Fatalf("magic packet with length %d has %d bytes", length, len(pkt))
		}
		return
	}
	if uint64(len(pkt)) != length {
		t.Fatalf("prefix says %d bytes, packet is %d bytes: %q", length, len(pkt), pkt)
	}
}

// FuzzScanner checks the invariant that every packet the scanner returns
// carries a length prefix that matches its own length, or is one of the
// magic packets 0000-0003, which are exactly four bytes.
func FuzzScanner(f *testing.F) {
	seeds := [][]byte{
		[]byte("0000"),
		[]byte("0009done\n"),
		[]byte("0014abc"),
		[]byte("ffff"),
		[]byte("0001" + "0009done\n"),
		[]byte("zzzz"),
		[]byte("0010"),
		[]byte("+00000000"),
		[]byte("+009done\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		scanner := NewScanner(bytes.NewReader(data))
		var framed []byte
		for scanner.Scan() {
			checkPacket(t, scanner.Bytes())
			framed = append(framed, scanner.Bytes()...)
		}

		// Framing: the packets joined back together are a prefix of the
		// input, and the whole input when the scanner finished without error.
		// This catches skipped or duplicated bytes that checkPacket cannot.
		if !bytes.HasPrefix(data, framed) {
			t.Fatalf("framed packets %q are not a prefix of input %q", framed, data)
		}
		if scanner.Err() == nil && !bytes.Equal(framed, data) {
			t.Fatalf("scanner finished cleanly but framed %q from input %q", framed, data)
		}
	})
}

// FuzzReadPacket checks that ReadPacket either fails or returns a packet whose
// prefix matches its length, and never consumes the following packet.
func FuzzReadPacket(f *testing.F) {
	f.Add([]byte("0009done\n0000"))
	f.Add([]byte("0004"))
	f.Add([]byte("0000"))
	f.Add([]byte("ffff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		reader := bytes.NewReader(data)
		pkt, err := ReadPacket(reader)
		if err != nil {
			return
		}
		if consumed := len(data) - reader.Len(); consumed != len(pkt) || !bytes.HasPrefix(data, pkt) {
			t.Fatalf("ReadPacket consumed %d bytes for a %d-byte packet %q", consumed, len(pkt), pkt)
		}
		checkPacket(t, pkt)
	})
}

// FuzzScannerMatchesReadPacket runs the scanner and ReadPacket over the same
// input and checks that they frame it into the same packets and agree on
// whether the input is well formed. The scanner reports a clean end of input
// through scanner.Err() == nil, which ReadPacket reports as io.EOF at a packet
// boundary.
func FuzzScannerMatchesReadPacket(f *testing.F) {
	f.Add([]byte("0009done\n0000"))
	f.Add([]byte("+00000000"))
	f.Add([]byte("+009done\n"))
	f.Add([]byte("0014abc"))
	f.Add([]byte("00"))
	f.Add([]byte("zzzz"))
	f.Add([]byte("0003"))

	f.Fuzz(func(t *testing.T, data []byte) {
		var scanned [][]byte
		scanner := NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			scanned = append(scanned, append([]byte(nil), scanner.Bytes()...))
		}
		scanErr := scanner.Err()

		var read [][]byte
		var readErr error
		reader := bytes.NewReader(data)
		for {
			pkt, err := ReadPacket(reader)
			if err != nil {
				if err != io.EOF {
					readErr = err
				}
				break
			}
			read = append(read, pkt)
		}

		if len(scanned) != len(read) {
			t.Fatalf("scanner framed %d packets, ReadPacket %d, for %q", len(scanned), len(read), data)
		}
		for i := range scanned {
			if !bytes.Equal(scanned[i], read[i]) {
				t.Fatalf("packet %d differs: scanner %q, ReadPacket %q, for %q", i, scanned[i], read[i], data)
			}
		}
		if (scanErr == nil) != (readErr == nil) {
			t.Fatalf("error disagreement for %q: scanner %v, ReadPacket %v", data, scanErr, readErr)
		}
	})
}
