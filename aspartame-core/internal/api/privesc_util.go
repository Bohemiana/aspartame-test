package api

import (
	"aspartame/internal/engine/privesc"
	"aspartame/internal/model"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

func privescDirCandidates(explicit string, card *model.Card, windows bool) []string {
	if strings.TrimSpace(explicit) != "" {
		return []string{strings.ReplaceAll(strings.TrimSpace(explicit), `\`, "/")}
	}
	out := []string{privesc.DefaultDir(windows)}
	fallback := strings.TrimSpace(strings.ReplaceAll(card.WebshellDir, `\`, "/"))
	if fallback != "" && !strings.EqualFold(strings.TrimRight(fallback, "/"), strings.TrimRight(out[0], "/")) {
		out = append(out, fallback)
	}
	return out
}

func newJobID(prefix string) string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return prefix + "-" + strconv.Itoa(int(time.Now().UnixNano()))
	}
	return prefix + "-" + hex.EncodeToString(buf[:])
}

func localSize(a *privesc.Asset) int64 {
	if a == nil {
		return 0
	}
	return a.Size
}

func joinWarnings(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "；" + b
	}
}

func clipText(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func tailText(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	start := len(s) - n
	for start < len(s) && s[start]&0xC0 == 0x80 {
		start++
	}
	return "…" + s[start:]
}
