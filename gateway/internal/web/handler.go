// Package web embeds and serves the self-contained Web scan, path-check,
// and status console without external network asset dependencies.
package web

import (
	_ "embed"
	"log/slog"
	"net/http"
)

const (
	rootRoutePath = "/"

	headerContentType   = "Content-Type"
	headerNoSniff       = "X-Content-Type-Options"
	headerCacheControl  = "Cache-Control"
	headerAllow         = "Allow"
	headerFrameOptions  = "X-Frame-Options"
	headerReferrer      = "Referrer-Policy"
	headerCSP           = "Content-Security-Policy"
	contentTypeHTML     = "text/html; charset=utf-8"
	noSniffValue        = "nosniff"
	cacheNoStoreValue   = "no-store"
	frameDenyValue      = "DENY"
	referrerNoValue     = "no-referrer"
	selfContainedCSPStr = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)

//go:embed page.html
var pageHTML []byte

// NewHandler returns an http.Handler that serves the embedded self-contained
// Web console at GET / and rejects unknown paths with 404 and non-GET methods
// with 405 Method Not Allowed.
func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r == nil || r.URL == nil || r.URL.Path != rootRoutePath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set(headerAllow, http.MethodGet)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set(headerContentType, contentTypeHTML)
		w.Header().Set(headerNoSniff, noSniffValue)
		w.Header().Set(headerCacheControl, cacheNoStoreValue)
		w.Header().Set(headerFrameOptions, frameDenyValue)
		w.Header().Set(headerReferrer, referrerNoValue)
		w.Header().Set(headerCSP, selfContainedCSPStr)
		w.WriteHeader(http.StatusOK)

		if _, err := w.Write(pageHTML); err != nil {
			slog.Warn("write embedded web console response failed", "error", err)
		}
	})
}
