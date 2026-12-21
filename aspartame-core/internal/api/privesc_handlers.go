package api

import (
	"aspartame/internal/engine/privesc"
	"aspartame/internal/engine/scope"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// handlePrivescProbe 处理 POST /api/privesc/probe：只识别系统，不下载/上传。
func (s *Server) handlePrivescProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	req, ok := decodeSysRequest(w, r)
	if !ok {
		return
	}
	card := s.cardByName(w, r, req.Name)
	if card == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	info := privesc.Detect(ctx, s.toolRunner(card, 12*time.Second), s.ensureCardOS(ctx, card))
	if info.OS == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "无法确定目标系统 OS，请先在卡片上执行“测试连接”"})
		return
	}
	liteLocal, hasLite := privesc.LocalAsset(s.opts.DataDir, info, true)
	exeLocal, hasExe := privesc.LocalAsset(s.opts.DataDir, info, false)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":   true,
		"os":        info.OS,
		"arch":      info.Arch,
		"windows":   info.Windows,
		"asset":     privesc.AssetName(info, false),
		"liteAsset": privesc.AssetName(info, true),
		"remoteDir": privesc.DefaultDir(info.Windows),
		"assetDir":  privesc.AssetDir(s.opts.DataDir),
		"assetPath": privesc.AssetPath(s.opts.DataDir, info, true),
		// 默认（lite/winPEAS.bat）是否存在；同时返回 exe 状态供界面切换判断。
		"local":     hasLite,
		"localSize": localSize(liteLocal),
		"localLite": hasLite,
		"liteSize":  localSize(liteLocal),
		"localExe":  hasExe,
		"exeSize":   localSize(exeLocal),
		"message":   "目标系统：" + info.OS + " / " + info.Arch,
	})
}

// handlePrivescStart 处理 POST /api/privesc/start：后台准备并启动脚本。
func (s *Server) handlePrivescStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.toolReady(w) {
		return
	}
	var req privescRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "请求体不是合法 JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "缺少 name 参数"})
		return
	}
	card, err := s.store.GetCardByName(r.Context(), req.Name)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "卡片不存在: " + req.Name})
		return
	}
	req.Dir = strings.TrimSpace(req.Dir)
	if len(req.Dir) > privescRemoteDirMaxLen {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "message": "远端目录过长"})
		return
	}

	job := &privescJob{
		ID:         newJobID("pe"),
		Card:       card.Name,
		Stage:      privescStageQueued,
		Message:    "任务已创建，准备检测目标系统…",
		TransferID: transferID(r),
		CreatedAt:  time.Now(),
	}
	s.privescJobAdd(job)
	go s.runPrivescJob(job, req)

	job.mu.Lock()
	snap := job.snapshot()
	job.mu.Unlock()
	writeJSON(w, http.StatusOK, snap)
}

// handlePrivescStatus 处理 GET /api/privesc/status?id=…：轮询任务状态/输出。
func (s *Server) handlePrivescStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.toolReady(w) {
		return
	}
	job := s.privescJobGet(strings.TrimSpace(r.URL.Query().Get("id")))
	if job == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"success": false, "message": "任务不存在或服务已重启"})
		return
	}

	// 增量协议：前端带上本地缓冲长度 since 和缓冲代次 epoch，
	// 服务端只回传新增部分（outputBase=since）；代次不一致或任务结束则回全量，
	// 前端据此整体替换。这样每轮轮询不再重传整个 256KB 尾部窗口。
	since, epoch := -1, -1
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			since = n
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("epoch")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			epoch = n
		}
	}
	respond := func() {
		snap := job.snapshotAndLog()
		if snap.Stage == privescStageRunning && since > 0 && epoch == snap.OutputEpoch && since <= len(snap.Output) {
			snap.Output = snap.Output[since:]
			snap.OutputBase = since
		}
		writeJSON(w, http.StatusOK, snap)
	}

	job.mu.Lock()
	stage := job.Stage
	outputPath, donePath, cardName := job.Output, job.Done, job.Card
	job.mu.Unlock()
	if stage == privescStageDone || stage == privescStageFailed {
		respond()
		return
	}

	// 只有真正开始跑之后才去查完成标记；下载/上传阶段直接返回进度。
	// done 标记的检查按 privescDoneEvery 节流：它每轮都要打一趟远端，
	// 而前端每 3 秒轮一次，慢目标（ASP/ASPX 单次 2s）会积压请求。
	if stage == privescStageRunning && outputPath != "" && donePath != "" {
		due := false
		job.mu.Lock()
		if time.Since(job.LastDoneCheck) >= privescDoneEvery {
			job.LastDoneCheck = time.Now()
			due = true
		}
		job.mu.Unlock()
		if due {
			// 后台状态查询用独立 MAGIC 会话 scope：避免每 3 秒一次的轮询占住
			// 用户前台操作（工具上传/文件管理等）的会话锁，导致它们排队在 0%。
			base := r.Context()
			if sc := scope.From(base); sc != "" {
				base = scope.With(base, sc+":privesc")
			}
			ctx, cancel := context.WithTimeout(base, 25*time.Second)
			defer cancel()
			card, err := s.engine.Card(ctx, cardName)
			if err != nil {
				job.fail("读取卡片失败: " + err.Error())
			} else {
				exists, _ := s.engine.Files().Exists(ctx, card, donePath)
				if exists {
					s.collectPrivescOutput(ctx, job, card)
				} else if s.privescProcessGone(ctx, job, card) {
					// 进程已经没了但没写 done：可能被目标端杀软/管理员结束，或脚本崩溃。
					// 直接收尾，别让界面一直显示“后台运行”。
					s.finishPrivescWithoutDone(ctx, job, card, "脚本进程已结束（未检测到完成标记），显示已生成的结果")
				} else {
					// 还没结束：节流读取远端输出尾部，让页面能看到实时进度。
					s.readPrivescPartial(ctx, job, card)
				}
			}
		}
	}

	respond()
}
