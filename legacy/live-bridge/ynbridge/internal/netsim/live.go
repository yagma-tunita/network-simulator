package netsim

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"

	"yanas/ynbridge/internal/frame"
)

type Live struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   io.Reader
}

func Start(exe, scene, dev string, scaleMs int) (*Live, error) {
	args := []string{"--live", dev, "--live-scale", strconv.Itoa(scaleMs), scene}
	cmd := exec.Command(exe, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &Live{cmd: cmd, stdin: stdin, out: stdout}, nil
}

func (l *Live) Send(data []byte) error {
	return frame.Write(l.stdin, data)
}

func (l *Live) Receive() ([]byte, error) {
	return frame.Read(l.out)
}

func (l *Live) Close() error {
	if err := l.stdin.Close(); err != nil {
		return err
	}
	if err := l.cmd.Wait(); err != nil {
		return fmt.Errorf("netsim: %w", err)
	}
	return nil
}
