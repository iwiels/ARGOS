package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iwiels/ARGOS/argos-bin/internal/mcp"
)

func TestFilterParamsByBaselineDropsSameLengthEcho(t *testing.T) {
	baseline := map[int]paramBaseline{
		paramBaselineKey("id"):            {Status: 200, Length: 1000, Words: 100, Lines: 40},
		paramBaselineKey("longparamname"): {Status: 200, Length: 1013, Words: 100, Lines: 40},
	}
	hits := []ffufResult{
		// Same length as "id" and identical signature to its canary: pure echo.
		{Input: map[string]string{"FUZZ": "ab"}, Status: 200, Length: 1000, Words: 100, Lines: 40},
		// Same length bucket as "id" but a different signature: real signal.
		{Input: map[string]string{"FUZZ": "xy"}, Status: 200, Length: 1050, Words: 100, Lines: 40},
		// Different parameter length with no baseline: kept conservatively.
		{Input: map[string]string{"FUZZ": "unbaselined"}, Status: 200, Length: 1000, Words: 100, Lines: 40},
		// Long name echoing its own length away: matches its canary, dropped.
		{Input: map[string]string{"FUZZ": "longparamname"}, Status: 200, Length: 1013, Words: 100, Lines: 40},
	}

	filtered := filterParamsByBaseline(hits, baseline)
	if len(filtered) != 2 {
		t.Fatalf("filtered = %d hits, want 2: %+v", len(filtered), filtered)
	}
	if filtered[0].Input["FUZZ"] != "xy" || filtered[1].Input["FUZZ"] != "unbaselined" {
		t.Fatalf("filtered params = %q, %q; want xy and unbaselined", filtered[0].Input["FUZZ"], filtered[1].Input["FUZZ"])
	}

	unfiltered := filterParamsByBaseline(hits, nil)
	if len(unfiltered) != len(hits) {
		t.Fatalf("nil baseline must keep every hit, got %d of %d", len(unfiltered), len(hits))
	}
}

func TestCrawlHeadlessRequiresBrowserWorker(t *testing.T) {
	server := mcp.NewServer(mcp.ServerInfo{Name: "argos-web-test"})
	RegisterCrawl(server, &Env{BrowserWorkerAvailable: false})
	handler := server.GetToolHandler("web.crawl")
	if handler == nil {
		t.Fatal("web.crawl was not registered")
	}
	call := controllerScopeCall("ses_crawl_gate", "call_crawl_gate", nil, []string{"app.example.test"})
	_, errObj := handler(call, json.RawMessage(`{"target":"https://app.example.test","headless":true}`))
	if errObj == nil || !strings.Contains(errObj.Message, "headless unavailable") {
		t.Fatalf("headless crawl error = %v, want an explicit browser-worker limitation", errObj)
	}
}

func TestCanaryNameForLengthMatchesRequestedLength(t *testing.T) {
	for _, length := range []int{1, 2, 5, 12, 13, 30} {
		name := canaryNameForLength(length)
		if len(name) != length {
			t.Fatalf("canaryNameForLength(%d) = %q (len %d)", length, name, len(name))
		}
		if paramBaselineKey(name) != length {
			t.Fatalf("baseline key for canary %q = %d, want %d", name, paramBaselineKey(name), length)
		}
	}
}
