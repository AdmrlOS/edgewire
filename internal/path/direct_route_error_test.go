package path

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

// A device whose uplink address or route changes gets ENETUNREACH (and friends)
// from the kernel on the old selected socket. quic-go treats any send error as
// fatal and the session dies on the idle timeout, so while the path is open
// these must be dropped like a lossy link until ICE restarts onto the new
// address. Real kernel sockets only: vnet never produces these errors.
func TestDroppedWhileRetiringClassifiesRoutingErrors(t *testing.T) {
	for _, e := range []error{
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EADDRNOTAVAIL, syscall.EPERM,
		net.ErrClosed, os.ErrDeadlineExceeded,
		&net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", syscall.ENETUNREACH)},
		fmt.Errorf("wrapped: %w", &net.OpError{Op: "write", Err: os.NewSyscallError("sendmsg", syscall.EADDRNOTAVAIL)}),
	} {
		if !droppedWhileRetiring(e) {
			t.Errorf("droppedWhileRetiring(%v)=false, want true", e)
		}
	}
	for _, e := range []error{nil, errors.New("boom"), syscall.EINVAL, syscall.EMSGSIZE, syscall.EBADF} {
		if droppedWhileRetiring(e) {
			t.Errorf("droppedWhileRetiring(%v)=true, want false", e)
		}
	}
}
