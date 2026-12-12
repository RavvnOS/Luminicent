package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardAndStaticAssets(t *testing.T) {
	handler, err := newHandler("http://127.0.0.1:5000")
	if err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Luminicent Static Security Scanner") {
		t.Fatalf("dashboard response = %d, body %q", page.Code, page.Body.String())
	}
	for _, content := range []string{
		`id="application-status"`,
		`id="authentication-status"`,
		`id="zip-file"`,
		`id="scan-upload"`,
		`Run static analysis`,
		`id="deploy-repo" type="button" disabled`,
		`id="saved-report-refresh"`,
		`id="saved-report-status"`,
		`id="saved-report-list"`,
		`Runtime scanning · deployment`,
	} {
		if !strings.Contains(page.Body.String(), content) {
			t.Errorf("dashboard is missing disabled-state content %q", content)
		}
	}
	if strings.Contains(page.Body.String(), `ZIP upload unavailable`) {
		t.Error("dashboard still labels the static upload route as disabled")
	}

	asset := httptest.NewRecorder()
	handler.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, "/static/js/app.js", nil))
	if asset.Code != http.StatusOK ||
		!strings.Contains(asset.Body.String(), "joinSession") ||
		strings.Contains(asset.Body.String(), "new XMLHttpRequest") ||
		!strings.Contains(asset.Body.String(), "new FormData()") ||
		!strings.Contains(asset.Body.String(), "dataTransfer?.files?.[0]") ||
		!strings.Contains(asset.Body.String(), "'/api/upload'") ||
		!strings.Contains(asset.Body.String(), "validateStaticReport") ||
		strings.Contains(asset.Body.String(), "'/api/github/deploy'") {
		t.Fatalf("app asset response = %d", asset.Code)
	}
}

func TestAPIAndSocketIOProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path+"?"+r.URL.RawQuery)
	}))
	defer backend.Close()

	handler, err := newHandler(backend.URL)
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/api/github/repos?page=1&per_page=100", "/socket.io/?EIO=4&transport=polling"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), strings.SplitN(path, "?", 2)[0]) {
			t.Errorf("proxy %s response = %d, body %q", path, response.Code, response.Body.String())
		}
	}
}

func TestRejectsBackendURLWithPath(t *testing.T) {
	if _, err := newHandler("http://localhost:5000/api"); err == nil {
		t.Fatal("expected backend URL path to be rejected")
	}
}
