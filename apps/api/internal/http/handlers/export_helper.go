package handlers

import (
	"bytes"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/export"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
)

func parseExportFormat(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("format"))
	fmtNorm, err := export.NormalizeFormat(raw)
	if err != nil {
		return "", false
	}
	return fmtNorm, true
}

func writeTableExport(
	w http.ResponseWriter,
	r *http.Request,
	logger *slog.Logger,
	format string,
	filePrefix string,
	tbl export.Table,
	truncated bool,
) {
	var buf bytes.Buffer
	if err := export.Write(&buf, format, tbl); err != nil {
		if logger != nil {
			logger.Error("export_render_failed",
				slog.String("request_id", chimw.GetReqID(r.Context())),
				slog.String("format", format),
				slog.Any("error", err),
			)
		}
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to render export file", nil)
		return
	}

	safePrefix := strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			return c
		}
		return '-'
	}, strings.TrimSpace(filePrefix))
	if safePrefix == "" {
		safePrefix = "sentriq-export"
	}

	contentType := "text/csv; charset=utf-8"
	if format == export.FormatXLSX {
		contentType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+safePrefix+`.`+format+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Export-Row-Limit", strconv.Itoa(export.DefaultMaxExportRows))
	w.Header().Set("X-Export-Truncated", strconv.FormatBool(truncated))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
