package session

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"proxyharbor/internal/domain"
	"strconv"
	"time"
)

const ProxyWorkerArgument = "--session-proxy-worker"

func startIsolatedProxy(ip string, gateway domain.ProxyProfile) (ProxyEndpoint, *os.Process, <-chan struct{}, error) {
	executable, err := os.Executable()
	if err != nil {
		return ProxyEndpoint{}, nil, nil, err
	}
	cmd := exec.Command(executable, ProxyWorkerArgument, gateway.Host, strconv.Itoa(gateway.Port))
	parent, err := cmd.StdinPipe()
	if err != nil {
		return ProxyEndpoint{}, nil, nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		parent.Close()
		return ProxyEndpoint{}, nil, nil, err
	}
	if err = cmd.Start(); err != nil {
		parent.Close()
		output.Close()
		return ProxyEndpoint{}, nil, nil, err
	}
	ready := make(chan int, 1)
	go func() {
		line, _ := bufio.NewReaderSize(output, 32).ReadSlice('\n')
		port := 0
		if len(line) >= 2 && len(line) <= 7 {
			port, _ = strconv.Atoi(string(line[:len(line)-1]))
		}
		ready <- port
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	var port int
	select {
	case port = <-ready:
	case <-timer.C:
		cmd.Process.Kill()
		<-ready
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		parent.Close()
		close(done)
	}()
	pid := uint32(cmd.Process.Pid)
	created, err := isolatedProxyCreation(pid)
	endpoint := ProxyEndpoint{IPv4: ip, Port: port, PID: pid, Created: created}
	if err != nil || !endpoint.valid() {
		cmd.Process.Kill()
		return ProxyEndpoint{}, nil, nil, errors.New("无法启动专用 HTTPS 代理入口")
	}
	return endpoint, cmd.Process, done, nil
}

// The guardian owns the attached worker's Job. This also reaps a worker if
// startup aborts before the guardian can attach it.
func watchIsolatedProxy(folder string, worker *os.Process, done <-chan struct{}) {
	startup := time.Now().Add(90 * time.Second)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			state := readSessionState(folder)
			if state.State == "stopped" || state.State == "failed" || state.State == "cleanup_required" ||
				(state.GuardianPID == 0 && time.Now().After(startup)) {
				worker.Kill()
				return
			}
		}
	}
}
