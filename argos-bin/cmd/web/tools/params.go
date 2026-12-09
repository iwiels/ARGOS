package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iwiels/ARGOS/argos-bin/internal/mcp"
)

var paramNames = []string{
	"id", "user", "user_id", "username", "email", "token", "key", "api_key",
	"file", "path", "url", "redirect", "next", "return", "callback", "host",
	"page", "view", "action", "cmd", "command", "query", "q", "search", "name",
	"dir", "download", "img", "image", "ref", "source", "dest", "password",
	"pass", "debug", "test", "admin", "role", "type", "format", "lang",
}

func RegisterParams(s *mcp.Server, env *Env) {
	s.RegisterTool(
		mcp.ToolDefinition{
			Name: "web.params",
			Description: "Hidden parameter discovery (ffuf). Fuzzes the parameter names of a wordlist (default: the SecLists parameter names) " +
				"and reports those that change the response (potential reflection/processing).",
			InputSchema: mcp.ToolInputSchema{
				Type: "object",
				Properties: map[string]mcp.Property{
					"target":   {Type: "string", Description: "Target URL, e.g. https://example.com/search"},
					"method":   {Type: "string", Description: "GET (default) or POST"},
					"timeout":  {Type: "integer", Description: "Scan timeout in seconds (default 120, max 300)"},
					"wordlist": {Type: "string", Description: "Wordlist profile: params (default), small, common or an explicit wordlist name. See web.wordlists."},
				},
				Required: []string{"target"},
			},
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: mcp.BoolPtr(true)},
		},
		func(ctx mcp.ToolContext, params json.RawMessage) (interface{}, *mcp.ErrorObj) {
			var input struct {
				Target   string `json:"target"`
				Method   string `json:"method"`
				Timeout  int    `json:"timeout"`
				Wordlist string `json:"wordlist"`
			}
			if err := json.Unmarshal(params, &input); err != nil {
				return nil, invalidParams(err)
			}
			target, e := validateWebTargetWithToolContext(env, ctx, input.Target)
			if e != nil {
				return nil, e
			}
			method := strings.ToUpper(input.Method)
			if method == "" {
				method = "GET"
			}
			timeout := clampTimeout(input.Timeout, 120)

			bin, installed, e := env.Binary(toolContext(ctx), "ffuf")
			if e != nil {
				return nil, e
			}
			profile := strings.TrimSpace(input.Wordlist)
			if profile == "" {
				profile = "params"
			}
			if _, ok := ResolveWordlist(profile); !ok {
				return nil, invalidParams(fmt.Errorf("unknown wordlist %q: available %s", profile, strings.Join(WordlistNames(), ", ")))
			}
			wl, wlSpec, err := EnsureWordlistIn(toolContext(ctx), wordlistToolsDir(env), profile)
			if err != nil {
				return nil, &mcp.ErrorObj{Code: -32603, Message: "cannot prepare param wordlist: " + err.Error()}
			}
			entries, _ := countWordlistEntries(wl)
			baseline := runParamBaseline(toolContext(ctx), bin, target, method, wl)

			args := paramsArgs(target, method, wl)

			r := run(toolContext(ctx), bin, runOptions{Args: args, Timeout: time.Duration(timeout) * time.Second})
			hits := parseFfuf(r.Output)
			totalHits := len(hits)
			hits = filterParamsByBaseline(hits, baseline)
			paramsFound := make([]map[string]interface{}, 0, len(hits))
			for _, h := range hits {
				paramsFound = append(paramsFound, map[string]interface{}{
					"param":  h.Input["FUZZ"],
					"status": h.Status,
					"length": h.Length,
					"words":  h.Words,
					"lines":  h.Lines,
					"url":    h.URL,
				})
			}

			res := baseResult("web.params", target, r)
			res["method"] = method
			res["wordlist"] = wlSpec.Name
			res["wordlist_profile"] = profile
			res["wordlist_source"] = wlSpec.Source
			res["wordlist_entries"] = entries
			res["params"] = paramsFound
			summary := fmt.Sprintf("%d parámetros candidatos", len(paramsFound))
			if len(baseline) > 0 {
				res["baseline_lengths"] = len(baseline)
				res["params_filtered_by_baseline"] = totalHits - len(hits)
				summary = fmt.Sprintf("%d parámetros candidatos (%d descartados por baseline canario de igual longitud)", len(paramsFound), totalHits-len(hits))
			}
			res["summary"] = markInconclusive(res, r, summary)
			if installed {
				res["installed"] = "ffuf " + env.Spec("ffuf").Version
			}
			return res, nil
		},
	)
}

// paramsArgs builds the ffuf command line that probes a target with the
// parameter names of the resolved wordlist.
func paramsArgs(target, method, wordlistPath string) []string {
	args := []string{"-w", wordlistPath + ":FUZZ", "-json", "-t", "20", "-timeout", "10", "-mc", "all", "-fc", "404"}
	if method == "POST" {
		args = append(args, "-X", "POST", "-d", "FUZZ=argos-probe")
		args = append(args, "-u", target)
		return args
	}
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return append(args, "-u", target+sep+"FUZZ=argos-probe")
}

type paramBaseline struct {
	Status int
	Length int
	Words  int
	Lines  int
}

func paramBaselineKey(param string) int {
	return len(url.QueryEscape(param))
}

func canaryNameForLength(length int) string {
	const stem = "zzargosanary"
	if length <= len(stem) {
		return strings.Repeat("z", length)
	}
	return stem + strings.Repeat("z", length-len(stem))
}

func readWordlistEntries(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var entries []string
	for sc.Scan() {
		if entry := strings.TrimSpace(sc.Text()); entry != "" {
			entries = append(entries, entry)
		}
	}
	return entries, sc.Err()
}

func runParamBaseline(ctx context.Context, bin, target, method, wordlistPath string) map[int]paramBaseline {
	entries, err := readWordlistEntries(wordlistPath)
	if err != nil || len(entries) == 0 {
		return nil
	}
	lengthSet := map[int]bool{}
	for _, entry := range entries {
		lengthSet[paramBaselineKey(entry)] = true
	}
	lengths := make([]int, 0, len(lengthSet))
	for length := range lengthSet {
		lengths = append(lengths, length)
	}
	sort.Ints(lengths)
	canaryPath := filepath.Join(filepath.Dir(wordlistPath), fmt.Sprintf("param-canary-%d.txt", os.Getpid()))
	var lines []string
	for _, length := range lengths {
		lines = append(lines, canaryNameForLength(length))
	}
	if err := os.WriteFile(canaryPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return nil
	}
	defer os.Remove(canaryPath)
	r := run(ctx, bin, runOptions{Args: paramsArgs(target, method, canaryPath), Timeout: 15 * time.Second})
	baseline := map[int]paramBaseline{}
	for _, hit := range parseFfuf(r.Output) {
		baseline[paramBaselineKey(hit.Input["FUZZ"])] = paramBaseline{
			Status: hit.Status,
			Length: hit.Length,
			Words:  hit.Words,
			Lines:  hit.Lines,
		}
	}
	if len(baseline) == 0 {
		return nil
	}
	return baseline
}

func filterParamsByBaseline(hits []ffufResult, baseline map[int]paramBaseline) []ffufResult {
	if len(baseline) == 0 {
		return hits
	}
	filtered := make([]ffufResult, 0, len(hits))
	for _, hit := range hits {
		base, ok := baseline[paramBaselineKey(hit.Input["FUZZ"])]
		if !ok || hit.Status != base.Status || hit.Length != base.Length || hit.Words != base.Words || hit.Lines != base.Lines {
			filtered = append(filtered, hit)
		}
	}
	return filtered
}
