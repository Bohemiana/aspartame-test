package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// writeJSON 输出 JSON 响应（统一 UTF-8、不转义 HTML）。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// 头已发出，只能记录日志
		slog.Error("http: JSON 编码失败", "err", err)
	}
}

// errorBody 是统一错误响应体：{"error":{"code":"...","message":"..."}}。
type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// writeError 输出统一格式的 JSON 错误。
func writeError(w http.ResponseWriter, status int, code, message string) {
	var body errorBody
	body.Error.Code = code
	body.Error.Message = message
	writeJSON(w, status, body)
}
