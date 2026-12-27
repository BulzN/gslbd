package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/BulzN/gslbd/internal/dnsserver"
	"github.com/BulzN/gslbd/internal/xdpfilter"
)

// Zero-loss upgrade (SIGUSR2), the model pingora and gdnsd's replace use:
// the running process starts the binary on disk and passes it its listening
// sockets. Both processes serve the same sockets until the new one is ready;
// then the old one exits. No socket is ever closed or re-bound, so nothing
// queued in a socket buffer is lost and no TCP handshake is reset.

const inheritEnv = "GSLBD_INHERIT"

// handover is the JSON in GSLBD_INHERIT: file descriptor numbers in the new
// process (ExtraFiles start at 3).
type handover struct {
	Admin int               `json:"admin"`
	Ready int               `json:"ready"`
	DNS   map[string]sockFD `json:"dns"`
	XDP   *xdpFD            `json:"xdp,omitempty"`
}

type xdpFD struct {
	FD   int    `json:"fd"`
	Mode string `json:"mode"`
}

type sockFD struct {
	UDP []int `json:"udp"`
	TCP int   `json:"tcp"`
}

// inheritance is what a process started by an upgrade received.
type inheritance struct {
	admin net.Listener
	dns   map[string]dnsserver.Sockets
	xdp   *xdpfilter.Attachment
	ready *os.File
}

// inherit returns the sockets passed by an upgrading parent, or nil when the
// process was started normally.
func inherit() (*inheritance, error) {
	spec, ok := os.LookupEnv(inheritEnv)
	if !ok {
		return nil, nil
	}
	_ = os.Unsetenv(inheritEnv) // never leak into a later upgrade
	var h handover
	if err := json.Unmarshal([]byte(spec), &h); err != nil {
		return nil, fmt.Errorf("%s: %w", inheritEnv, err)
	}
	in := &inheritance{dns: map[string]dnsserver.Sockets{}, ready: os.NewFile(uintptr(h.Ready), "ready")} //nolint:gosec // fd numbers are small
	var err error
	if in.admin, err = fileListener(h.Admin); err != nil {
		return nil, err
	}
	for addr, fds := range h.DNS {
		var socks dnsserver.Sockets
		for _, fd := range fds.UDP {
			f := os.NewFile(uintptr(fd), "udp") //nolint:gosec // fd numbers are small
			pc, err := net.FilePacketConn(f)
			_ = f.Close() // FilePacketConn holds its own duplicate
			if err != nil {
				return nil, fmt.Errorf("inherit udp %s: %w", addr, err)
			}
			u, err := dnsserver.NewUDPSocket(pc.(*net.UDPConn)) //nolint:forcetypeassert // a UDP socket was passed
			if err != nil {
				return nil, fmt.Errorf("inherit udp %s: %w", addr, err)
			}
			socks.UDP = append(socks.UDP, u)
		}
		l, err := fileListener(fds.TCP)
		if err != nil {
			return nil, fmt.Errorf("inherit tcp %s: %w", addr, err)
		}
		socks.TCP = l.(*net.TCPListener) //nolint:forcetypeassert // a TCP socket was passed
		in.dns[addr] = socks
	}
	if h.XDP != nil {
		in.xdp = &xdpfilter.Attachment{File: os.NewFile(uintptr(h.XDP.FD), "xdp"), Mode: h.XDP.Mode} //nolint:gosec // fd numbers are small
	}
	return in, nil
}

func fileListener(fd int) (net.Listener, error) {
	f := os.NewFile(uintptr(fd), "listener") //nolint:gosec // fd numbers are small
	defer func() { _ = f.Close() }()         // FileListener holds its own duplicate
	return net.FileListener(f)
}

// signalReady tells the upgrading parent this process is serving.
func (in *inheritance) signalReady() {
	if in == nil || in.ready == nil {
		return
	}
	_, _ = in.ready.Write([]byte{1})
	_ = in.ready.Close()
}

// upgrade starts the binary on disk with this process's sockets and waits
// until it reports ready. On error the caller keeps serving.
func upgrade(dns *dnsserver.Server, admin net.Listener, xdp *xdpfilter.Filter, timeout time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close() // the child has its own copies
		}
	}()
	add := func(f *os.File) int {
		files = append(files, f)
		return 2 + len(files) // ExtraFiles[i] is fd 3+i
	}
	h := handover{DNS: map[string]sockFD{}}

	af, err := admin.(*net.TCPListener).File() //nolint:forcetypeassert // main creates a TCP listener
	if err != nil {
		return err
	}
	h.Admin = add(af)
	for addr, socks := range dns.Sockets() {
		var fds sockFD
		for _, c := range socks.UDP {
			f, err := c.File()
			if err != nil {
				return err
			}
			fds.UDP = append(fds.UDP, add(f))
		}
		f, err := socks.TCP.File()
		if err != nil {
			return err
		}
		fds.TCP = add(f)
		h.DNS[addr] = fds
	}
	if xdp != nil {
		a, err := xdp.Attachment()
		if err != nil {
			return err
		}
		h.XDP = &xdpFD{FD: add(a.File), Mode: a.Mode}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	h.Ready = add(w)
	spec, err := json.Marshal(h)
	if err != nil {
		return err
	}

	// Background: the child must outlive this process, never be killed by it.
	cmd := exec.CommandContext(context.Background(), exe, os.Args[1:]...) //nolint:gosec // re-executes this same daemon
	cmd.Env = append(os.Environ(), inheritEnv+"="+string(spec))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.ExtraFiles = files
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = w.Close() // keep only the child's write end, so EOF means it died

	ready := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := r.Read(b[:])
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			_ = cmd.Wait()
			return errors.New("new process exited before it was ready")
		}
		return nil // the child outlives us; init reaps it
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("new process not ready after %v", timeout)
	}
}
