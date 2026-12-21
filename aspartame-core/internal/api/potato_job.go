package api

import (
	"aspartame/internal/engine/potato"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"
)

type potatoProbeRequest struct {
	Name string `json:"name"`
}

type potatoProbeResponse struct {
	Success bool              `json:"success"`
	Message string            `json:"message,omitempty"`
	Env     potato.Env        `json:"env"`
	Tools   []potato.ToolView `json:"tools"`
	WebRoot string            `json:"webRoot,omitempty"`
}

type potatoRequest struct {
	Name       string `json:"name"`
	Tool       string `json:"tool"`
	Dir        string `json:"dir"`
	ListenPort int    `json:"listenPort"`
	CLSID      string `json:"clsid"`
	Redirector string `json:"redirector"`
	// TransferID 只由 exec 处理器从请求头填入，用于上传进度；start 任务自己从 header 取。
	TransferID string `json:"transferId,omitempty"`

	PersistIIS  bool   `json:"persistIIS"`
	CreateShell bool   `json:"createShell"`
	ShellName   string `json:"shellName"`
	ShellURL    string `json:"shellURL"`
	ShellDir    string `json:"shellDir"`
}

type potatoJob struct {
	mu sync.Mutex

	ID      string
	Card    string
	Tool    string
	Stage   string
	Message string
	// TransferID 由前端发起任务时带上，工具/批处理/新壳上传都复用，
	// 前端任务卡据此显示实时上传进度。
	TransferID string
	Output     string
	WhoAmI     string
	Env        potato.Env

	Dir          string
	RemoteTool   string
	BatPath      string
	ToolLog      string
	WhoFile      string
	OutFile      string
	ExitFile     string
	PersistOut   string
	PersistDone  string
	PersistOrig  string
	PersistUser  string
	PersistBat   string
	PersistLog   string
	AppPool      string
	OriginalID   string
	OriginalUser string
	Persisted    bool

	NewCard     string
	NewURL      string
	NewPath     string
	NewPassword string
	Warning     string

	StartedAt time.Time
	EndedAt   time.Time
	LastLog   string
}

type potatoSnapshot struct {
	Success bool   `json:"success"`
	JobID   string `json:"jobId"`
	Stage   string `json:"stage"`
	Message string `json:"message,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Output  string `json:"output,omitempty"`
	WhoAmI  string `json:"whoami,omitempty"`

	Windows       bool   `json:"windows"`
	OS            string `json:"os,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Build         int    `json:"build,omitempty"`
	User          string `json:"user,omitempty"`
	IsSystem      bool   `json:"isSystem"`
	Impersonate   bool   `json:"impersonate"`
	AssignPrimary bool   `json:"assignPrimary"`

	AppPool          string `json:"appPool,omitempty"`
	OriginalIdentity string `json:"originalIdentity,omitempty"`
	OriginalUser     string `json:"originalUser,omitempty"`
	Persisted        bool   `json:"persisted"`

	NewCard     string `json:"newCard,omitempty"`
	NewURL      string `json:"newURL,omitempty"`
	NewPath     string `json:"newPath,omitempty"`
	NewPassword string `json:"newPassword,omitempty"`
	Warning     string `json:"warning,omitempty"`

	RemoteTool string `json:"remoteTool,omitempty"`
	BatPath    string `json:"batPath,omitempty"`
	TransferID string `json:"transferId,omitempty"`
	ElapsedSec int64  `json:"elapsedSec"`
}

func (j *potatoJob) snapshot() potatoSnapshot {
	end := j.EndedAt
	if end.IsZero() {
		end = time.Now()
	}
	return potatoSnapshot{
		Success: true, JobID: j.ID, Stage: j.Stage, Message: j.Message,
		Tool: j.Tool, Output: j.Output, WhoAmI: j.WhoAmI,
		Windows: j.Env.Windows, OS: j.Env.OS, Arch: j.Env.Arch, Build: j.Env.Build,
		User: j.Env.User, IsSystem: j.Env.IsSystem,
		Impersonate: j.Env.Impersonate, AssignPrimary: j.Env.AssignPrimary,
		AppPool: j.AppPool, OriginalIdentity: j.OriginalID, OriginalUser: j.OriginalUser,
		Persisted: j.Persisted,
		NewCard:   j.NewCard, NewURL: j.NewURL, NewPath: j.NewPath, NewPassword: j.NewPassword,
		Warning: j.Warning, RemoteTool: j.RemoteTool, BatPath: j.BatPath, TransferID: j.TransferID,
		ElapsedSec: int64(end.Sub(j.StartedAt).Seconds()),
	}
}

func (j *potatoJob) snapshotAndLog() potatoSnapshot {
	j.mu.Lock()
	snap := j.snapshot()
	changed := snap.Stage+"|"+snap.Message+"|"+strconv.Itoa(len(snap.Output)) != j.LastLog
	if changed {
		j.LastLog = snap.Stage + "|" + snap.Message + "|" + strconv.Itoa(len(snap.Output))
	}
	j.mu.Unlock()
	if changed {
		slog.Debug("potato: 任务状态", "job", snap.JobID, "stage", snap.Stage,
			"message", clipText(snap.Message, 300), "whoami", snap.WhoAmI,
			"bytes", len(snap.Output), "warning", clipText(snap.Warning, 300))
	}
	return snap
}

func (j *potatoJob) setStage(stage, message string) {
	j.mu.Lock()
	j.Stage = stage
	j.Message = message
	j.mu.Unlock()
}

func (j *potatoJob) currentTransferID() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.TransferID
}

func (j *potatoJob) fail(message string) {
	j.mu.Lock()
	j.Stage = potatoStageFailed
	j.Message = message
	j.EndedAt = time.Now()
	j.mu.Unlock()
	slog.Warn("potato: 任务失败", "job", j.ID, "message", message)
}

func (s *Server) potatoJobAdd(j *potatoJob) {
	s.potatoMu.Lock()
	defer s.potatoMu.Unlock()
	if s.potatoJobs == nil {
		s.potatoJobs = map[string]*potatoJob{}
	}
	s.potatoJobs[j.ID] = j
	if len(s.potatoJobs) <= potatoMaxJobs {
		return
	}
	var finished []*potatoJob
	for _, old := range s.potatoJobs {
		old.mu.Lock()
		done := old.Stage == potatoStageDone || old.Stage == potatoStageFailed
		old.mu.Unlock()
		if done {
			finished = append(finished, old)
		}
	}
	sort.Slice(finished, func(i, k int) bool { return finished[i].StartedAt.Before(finished[k].StartedAt) })
	for _, old := range finished {
		if len(s.potatoJobs) <= potatoMaxJobs {
			break
		}
		delete(s.potatoJobs, old.ID)
	}
}

func (s *Server) potatoJobGet(id string) *potatoJob {
	s.potatoMu.Lock()
	defer s.potatoMu.Unlock()
	return s.potatoJobs[id]
}
