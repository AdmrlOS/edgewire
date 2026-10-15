//go:build unix

package forward

import (
	"bufio"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/edgewire/session"
)

func sessionsWith(t *testing.T, ids []string, ts Targets, o ServeOptions) (cli *session.Conn) {
	t.Helper()
	env := testkit.NewEnv(ids, nil)
	cp, dp := testkit.NATSPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type r struct {
		c   *session.Conn
		err error
	}
	dch := make(chan r, 1)
	go func() {
		c, err := session.Listen(ctx, session.Config{Key: env.DeviceKey, Signed: env.Signed, Grant: env.Grant, Path: dp, Allow: ts.Allow})
		dch <- r{c, err}
	}()
	cli, err := session.Dial(ctx, session.Config{Key: env.ClientKey, Signed: env.Signed, Grant: env.Grant, Path: cp})
	d := <-dch
	if err != nil || d.err != nil {
		t.Fatal(err, d.err)
	}
	t.Cleanup(func() { cli.Close(0, ""); d.c.Close(0, "") })
	// As server.Accept does: the serve context ends with the session, which
	// is what makes CommandContext kill a stuck target.
	sctx, stop := context.WithCancel(context.Background())
	go func() { <-d.c.Done(); stop() }()
	go ServeWith(sctx, d.c, ts, o)
	return cli
}

func gone(pid int) bool {
	for i := 0; i < 100; i++ {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
		// An unreaped zombie (no init reaper in a container) is dead too.
		if out, _ := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output(); strings.HasPrefix(strings.TrimSpace(string(out)), "Z") || len(strings.TrimSpace(string(out))) == 0 {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// L8: ending the session kills the whole process group, including
// children the target forked, instead of hanging on the inherited pipe.
func TestStdioCloseKillsProcessGroup(t *testing.T) {
	ts := Targets{"sh": {ID: "sh", Kind: KindStdio, Cmd: func(ctx context.Context) *exec.Cmd {
		// The background sleep inherits stdout; the shell then waits on it.
		return exec.CommandContext(ctx, "sh", "-c", "sleep 300 & echo $!; wait")
	}}}
	cli := sessionsWith(t, []string{"sh"}, ts, ServeOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := cli.OpenStream(ctx, "sh")
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("pid %q: %v", line, err)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("grandchild not running: %v", err)
	}
	// The client vanishes: the session ends, the serve context is cancelled
	// and the target must die with everything it forked.
	cli.Close(0, "")
	if !gone(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Fatal("grandchild survived the session")
	}
}

// A shell that exits on its own while a child holds stdout must still end
// the stream within the wait delay.
func TestStdioExitWithEscapedPipeHolderEnds(t *testing.T) {
	ts := Targets{"sh": {ID: "sh", Kind: KindStdio, Cmd: func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "sleep 300 & echo $!; exit 0")
	}}}
	cli := sessionsWith(t, []string{"sh"}, ts, ServeOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := cli.OpenStream(ctx, "sh")
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	line, _ := r.ReadString('\n')
	pid, _ := strconv.Atoi(strings.TrimSpace(line))
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("unexpected data")
	} else if time.Since(start) > 5*time.Second {
		t.Fatalf("stream took %v to end", time.Since(start))
	}
	if pid > 0 && !gone(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Fatal("child outlived the stream")
	}
}

func TestStdioConcurrencyCap(t *testing.T) {
	ts := Targets{"cat": {ID: "cat", Kind: KindStdio, Cmd: func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "cat") }}}
	cli := sessionsWith(t, []string{"cat"}, ts, ServeOptions{MaxStdio: 2})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var held []interface{ Close() error }
	for i := 0; i < 2; i++ {
		c, err := cli.OpenStream(ctx, "cat")
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		held = append(held, c)
	}
	_, err := cli.OpenStream(ctx, "cat")
	var se *session.Error
	if !errors.As(err, &se) || se.Code != session.Busy {
		t.Fatalf("third stream: %v, want Busy", err)
	}
	// Releasing a slot lets a new one in.
	held[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := cli.OpenStream(ctx, "cat")
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot never freed: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	held[1].Close()
}

func TestStdioDefaultCap(t *testing.T) {
	if DefaultMaxStdio != 8 {
		t.Fatal(DefaultMaxStdio)
	}
}
