package desktop

import (
	"fmt"
	"github.com/wailsapp/wails/v3/pkg/application"
	"path/filepath"
	"proxyharbor/internal/control"
	"proxyharbor/internal/domain"
	"proxyharbor/internal/session"
)

type DesktopService struct {
	client  control.Client
	managed *session.Runtime
}

const desktopSessionRequired = "会话保护仅在 Windows x64 桌面版开放。"

func New(client control.Client) *DesktopService {
	return &DesktopService{client: client, managed: session.New(filepath.Dir(client.Snapshot().ConfigPath))}
}
func (s *DesktopService) ManagedStatus() domain.ManagedSession {
	status := s.managed.Status()
	if !nativeSessionsAllowed() {
		status.Available = false
		status.TakeoverAvailable = false
		switch status.State {
		case "monitoring", "preparing", "blocking", "holding":
			status.State, status.Reason = "unavailable", "desktop_locked"
		}
		status.Detail = desktopSessionRequired
	}
	return status
}
func (s *DesktopService) StartManagedApplication(id string) (domain.ManagedSession, error) {
	return s.startManagedApplication(id, false)
}

func (s *DesktopService) StartManagedApplicationWithGateway(id string) (domain.ManagedSession, error) {
	return s.startManagedApplication(id, true)
}

func (s *DesktopService) startManagedApplication(id string, useGateway bool) (domain.ManagedSession, error) {
	if !nativeSessionsAllowed() {
		return s.ManagedStatus(), fmt.Errorf("%s", desktopSessionRequired)
	}
	if id != "claude" || !session.DesktopAdmitted() {
		return s.ManagedStatus(), fmt.Errorf("当前版本未开放该应用的会话保护")
	}
	status := s.managed.Status()
	if !status.Available {
		return status, fmt.Errorf("%s", status.Detail)
	}
	snapshot := s.client.Snapshot()
	if snapshot.Startup.Error != "" {
		return s.managed.Status(), fmt.Errorf("请先恢复配置")
	}
	for _, app := range snapshot.Config.Applications {
		if app.ID == id {
			if !useGateway {
				return s.managed.StartClaudeV2rayN(snapshot.Config.ExpectedProxyIPv4, snapshot.Config.V2rayNHTTPPort)
			}
			for _, profile := range snapshot.Config.Profiles {
				if profile.ID == snapshot.Config.SelectedProfileID {
					return s.managed.StartClaude(snapshot.Config.ExpectedProxyIPv4, profile)
				}
			}
			return status, fmt.Errorf("请先选定一个使用公网 IPv4 的 HTTPS 网关")
		}
	}
	return s.managed.Status(), fmt.Errorf("目标应用未登记")
}
func (s *DesktopService) StopManagedApplication() (domain.ManagedSession, error) {
	if !nativeSessionsAllowed() {
		return s.ManagedStatus(), fmt.Errorf("%s", desktopSessionRequired)
	}
	return s.managed.Stop()
}
func (s *DesktopService) RecoverManagedSession() (domain.ManagedSession, error) {
	if !nativeSessionsAllowed() {
		return s.ManagedStatus(), fmt.Errorf("%s", desktopSessionRequired)
	}
	return s.managed.Recover()
}
func (s *DesktopService) Snapshot() domain.Snapshot            { return s.client.Snapshot() }
func (s *DesktopService) ReloadConfiguration() domain.Snapshot { return s.client.ReloadConfiguration() }
func (s *DesktopService) ResetConfiguration(confirmed bool) (domain.Snapshot, error) {
	return s.client.ResetConfiguration(confirmed)
}
func (s *DesktopService) OpenConfigDirectory() error {
	return application.Get().Env.OpenFileManager(filepath.Dir(s.client.Snapshot().ConfigPath), false)
}
func (s *DesktopService) SaveProxy(p domain.ProxyProfile) (domain.Snapshot, error) {
	return s.client.SaveProxy(p)
}
func (s *DesktopService) SaveSessionNetwork(ip string, port int) (domain.Snapshot, error) {
	return s.client.SaveSessionNetwork(ip, port)
}
func (s *DesktopService) DeleteProxy(id string) (domain.Snapshot, error) {
	return s.client.DeleteProxy(id)
}
func (s *DesktopService) SelectProxy(id string) (domain.Snapshot, error) {
	return s.client.SelectProxy(id)
}
func (s *DesktopService) RefreshEnvironment() domain.Snapshot { return s.client.RefreshEnvironment() }
func (s *DesktopService) StartProtection() error              { return s.client.StartProtection() }
