package netsim

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func findNetsim(t *testing.T) string {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		for _, name := range []string{"netsim.exe", "netsim"} {
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
		dir = filepath.Dir(dir)
	}
	t.Skip("netsim binary not found")
	return ""
}

func arpRequest() []byte {
	mac := []byte{0x02, 0, 0, 0, 0, 0x99}
	b := make([]byte, 42)
	copy(b[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(b[6:12], mac)
	binary.BigEndian.PutUint16(b[12:14], 0x0806)
	binary.BigEndian.PutUint16(b[14:16], 1)
	binary.BigEndian.PutUint16(b[16:18], 0x0800)
	b[18] = 6
	b[19] = 4
	binary.BigEndian.PutUint16(b[20:22], 1)
	copy(b[22:28], mac)
	copy(b[28:32], []byte{10, 0, 0, 99})
	copy(b[38:42], []byte{10, 0, 0, 1})
	return b
}

func TestLiveARP(t *testing.T) {
	exe := findNetsim(t)
	scene := filepath.Join(t.TempDir(), "live.txt")
	body := "add-device PC1 end\nadd-port PC1 aa:aa:aa:aa:aa:01 10.0.0.1/24\n"
	if err := os.WriteFile(scene, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	live, err := Start(exe, scene, "PC1:0", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()

	if err := live.Send(arpRequest()); err != nil {
		t.Fatal(err)
	}

	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := live.Receive()
		ch <- result{b, err}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if len(r.b) < 42 || binary.BigEndian.Uint16(r.b[12:14]) != 0x0806 {
			t.Fatalf("not an ARP reply: %x", r.b)
		}
		if binary.BigEndian.Uint16(r.b[20:22]) != 2 {
			t.Fatalf("ARP op is not reply: %x", r.b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ARP reply")
	}
}
