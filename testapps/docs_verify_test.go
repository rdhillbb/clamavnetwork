package testapps_test

import (
	"bytes"
	"context"
	"html"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"testapps/internal/fixtures"

	htmlparse "golang.org/x/net/html"
)

const (
	buildTimeout = 120 * time.Second

	pathAPIGuide       = "gateway/docs/API-AND-INTERFACE-GUIDE.md"
	pathEndUserGuide   = "gateway/docs/END-USER-API-CLI-GUIDE.md"
	pathUserGuideMD    = "testapps/USER-GUIDE.md"
	pathUserGuideHTML  = "reports/scangate-test-suite-user-guide.html"
	pathQuickStartHTML = "reports/Tonight-Testing-Quick-Start.html"
	pathWireClient     = "testapps/internal/wire/client.go"
	pathRunTestsSH     = "testapps/run-tests.sh"

	emDashRune       = "\u2014"
	emDashHTMLEntity = "&mdash;"
	emDashHTMLNum    = "&#8212;"
	eicarXORMask     = byte(0x5A)

	forbiddenCrossImport = `"gateway/internal/api"`
)

var (
	samplePackageDirs = []string{
		"fixtures",
		"rest/status",
		"rest/scan",
		"rest/scan-path",
		"rest/scans",
		"rest/clean-download",
		"grpc/status",
		"grpc/scan-stream",
		"grpc/scan-path",
		"cli/status",
		"cli/scan-path",
		"cli/scan-stdin",
		"web/verify",
		"web/demo",
		"scandir",
	}

	requiredRunnerModes = []string{
		"all",
		"rest",
		"grpc",
		"cli",
		"web",
		"scan-dir",
		"fixtures",
		"demo",
	}

	externalResourceTagPattern = regexp.MustCompile(`(?is)<(script|link|img|iframe|source|audio|video|embed)\b[^>]*\b(src|href|data)\s*=`)
	protocolRelativePattern    = regexp.MustCompile(`(?i)\b(src|href|action|data)\s*=\s*["']?\s*//`)
	cssURLPattern              = regexp.MustCompile(`(?i)(?:url\s*\(|@import\b)`)
	httpURLPattern             = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	guideMarkupPattern         = regexp.MustCompile(`<[^>]*>`)
	cssAssetPattern            = regexp.MustCompile(`(?is)url\s*\(\s*["']?([^"')]+)["']?\s*\)|@import\s+["']([^"']+)["']`)
	requiredScanExitStatements = []string{
		"Exit 0: Full REST/gRPC/CLI parity and zero ERROR verdicts.",
		"Exit 1: Parity mismatch, ERROR verdict, or stack/scan failure.",
		"Exit 2: Invalid flags, missing/non-dir/symlink/empty directory, or invalid --tenant.",
	}
	goRunPattern         = regexp.MustCompile(`go -C testapps run \./([\w/-]+)([^\n]*)`)
	localPathFlagPattern = regexp.MustCompile(`--(file|out|runtime-dir|staging-root)\s+("[^"]+"|[^\s<]+)`)
	markdownLinkPattern  = regexp.MustCompile(`\]\(([^)]+)\)`)
	goSnippetPattern     = regexp.MustCompile("(?s)```go\n(.*?)\n```")
)

func repoRootDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("resolve working directory: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, ".."))
	if _, err := os.Stat(filepath.Join(root, pathWireClient)); err != nil {
		t.Fatalf("resolve repo root from %q: missing %s: %v", wd, pathWireClient, err)
	}
	return root
}

func readRepoFile(t *testing.T, root, rel string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	data, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

func eicarTestPrefix() string {
	masked := []byte{0x02, 0x6f, 0x15, 0x7b, 0x0a, 0x7f, 0x1a, 0x1b, 0x0a, 0x01, 0x6e, 0x06}
	out := make([]byte, len(masked))
	for i, b := range masked {
		out[i] = b ^ eicarXORMask
	}
	return string(out)
}

func TestDocsExternalGRPCContractAndPathsExist(t *testing.T) {
	root := repoRootDir(t)

	apiGuide := readRepoFile(t, root, pathAPIGuide)
	endUserGuide := readRepoFile(t, root, pathEndUserGuide)
	userGuideMD := readRepoFile(t, root, pathUserGuideMD)
	userGuideHTML := readRepoFile(t, root, pathUserGuideHTML)
	quickStartHTML := readRepoFile(t, root, pathQuickStartHTML)
	wireClient := readRepoFile(t, root, pathWireClient)
	runTestsSH := readRepoFile(t, root, pathRunTestsSH)

	// Cross-check wire implementation symbols against documented gRPC wire guidance.
	wireMarkers := []string{
		`GRPCServiceName      = "scangate.v1.ScanGateway"`,
		`JSONCodecName        = "json"`,
		`GRPCAuthMetadataKey = "authorization"`,
		`encoding.RegisterCodec(jsonCodec{})`,
		`grpc.CallContentSubtype(JSONCodecName)`,
	}
	for _, marker := range wireMarkers {
		if !strings.Contains(wireClient, marker) {
			t.Fatalf("%s missing expected marker %q", pathWireClient, marker)
		}
	}

	// External Go gRPC docs must teach application/grpc+json without cross-module internal imports,
	// and distinguish GET /api/status 503 vs POST /api/scan* HTTP 200 ERROR/stale_signatures.
	for name, doc := range map[string]string{
		pathAPIGuide:     apiGuide,
		pathEndUserGuide: endUserGuide,
	} {
		if strings.Contains(doc, forbiddenCrossImport) {
			t.Fatalf("%s must not instruct external modules to import %s", name, forbiddenCrossImport)
		}
		for _, req := range []string{
			"encoding.RegisterCodec",
			`grpc.CallContentSubtype("json")`,
			"application/grpc+json",
			"metadata.AppendToOutgoingContext",
			"/scangate.v1.ScanGateway/Status",
			"/scangate.v1.ScanGateway/ScanStream",
			"GET /api/status",
			"503",
			"POST /api/scan",
			"POST /api/scan-path",
			"200",
			"stale_signatures",
		} {
			if !strings.Contains(doc, req) {
				t.Fatalf("%s missing required doc token %q", name, req)
			}
		}
	}
	if !strings.Contains(apiGuide, "/scangate.v1.ScanGateway/ScanPath") {
		t.Fatalf("%s missing /scangate.v1.ScanGateway/ScanPath", pathAPIGuide)
	}

	allGuides := map[string]string{
		pathUserGuideMD:    userGuideMD,
		pathUserGuideHTML:  userGuideHTML,
		pathQuickStartHTML: quickStartHTML,
	}

	// Verify every documented sample directory exists on disk with main.go and appears in all three guides.
	for _, dir := range samplePackageDirs {
		mainPath := filepath.Join(root, "testapps", filepath.FromSlash(dir), "main.go")
		if _, err := os.Stat(mainPath); err != nil {
			t.Fatalf("sample directory %s missing main.go at %s: %v", dir, mainPath, err)
		}
		for name, doc := range allGuides {
			if !strings.Contains(doc, dir) {
				t.Fatalf("%s missing reference to sample %q", name, dir)
			}
		}
	}

	// Verify run-tests.sh modes exist in the launcher and in all three user guides.
	for _, mode := range requiredRunnerModes {
		if !strings.Contains(runTestsSH, mode) {
			t.Fatalf("%s missing expected mode %q", pathRunTestsSH, mode)
		}
		if !regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(mode) + `\)`).MatchString(runTestsSH) {
			t.Fatalf("%s has no dispatch branch for %q", pathRunTestsSH, mode)
		}
		for name, doc := range allGuides {
			if !strings.Contains(doc, "./testapps/run-tests.sh "+mode) {
				t.Fatalf("%s missing executable runner example for %q", name, mode)
			}
		}
	}

	// Verify prerequisites, freshclam, Chrome demo, and all three verified advisories appear in both core guides.
	requiredGuideTokens := []string{
		"clamd",
		"freshclam",
		"PORTS.md",
		"TZ=UTC",
		"./testapps/run-tests.sh",
		"--out",
		"--limit 0",
		"ScansResponse",
		"go -C testapps build",
		"--staging-root",
		"--open-chrome",
		"--auth",
		"#apiToken",
		"#tenantId",
		"#refreshScansBtn",
		"Download Clean File",
	}
	for name, doc := range map[string]string{
		pathUserGuideMD:   userGuideMD,
		pathUserGuideHTML: userGuideHTML,
	} {
		for _, tok := range requiredGuideTokens {
			if !strings.Contains(doc, tok) {
				t.Fatalf("%s missing required guide guidance %q", name, tok)
			}
		}
	}

	// Verify custom-docs parity runner, --docs-dir, Web Console fields, streaming output, and reuse rule across all three guides.
	requiredCustomDocsTokens := []string{
		"scan-dir",
		"--dir",
		"--tenant",
		"--json",
		"--runtime-dir",
		"Verdict",
		"Reason",
		"FileType",
		"scandir summary:",
		"ScanDirReport",
		"parity=OK|MISMATCH",
		"$RUNTIME_DIR/bin/scandir",
		"--docs-dir",
		"-v -p 1",
		"[run-tests]",
		"Tenant ID",
		"Bearer Token",
		"Direct File Upload",
		"Scan Staged Path",
		"custom/",
		"already exists",
		"staging/custom",
		"bearer_token",
		"StageCustomDocs",
		"OriginalSHA256",
		"SHA-256",
		"PARITY",
	}
	for name, doc := range allGuides {
		for _, tok := range requiredCustomDocsTokens {
			if !strings.Contains(doc, tok) {
				t.Fatalf("%s missing required custom-docs guidance %q", name, tok)
			}
		}
		text := strings.Join(strings.Fields(strings.NewReplacer("`", "", "*", "").Replace(html.UnescapeString(guideMarkupPattern.ReplaceAllString(doc, "")))), " ")
		for _, statement := range requiredScanExitStatements {
			if !strings.Contains(text, statement) {
				t.Errorf("%s missing exact scan-dir exit guidance %q", name, statement)
			}
		}
		if strings.Contains(doc, emDashRune) || strings.Contains(strings.ToLower(doc), emDashHTMLEntity) || strings.Contains(doc, emDashHTMLNum) {
			t.Fatalf("%s must not contain em dashes", name)
		}
	}

	// Ensure no raw EICAR test signature string appears in any guide or API doc.
	eicarPrefix := eicarTestPrefix()
	for name, doc := range map[string]string{
		pathAPIGuide:       apiGuide,
		pathEndUserGuide:   endUserGuide,
		pathUserGuideMD:    userGuideMD,
		pathUserGuideHTML:  userGuideHTML,
		pathQuickStartHTML: quickStartHTML,
	} {
		if strings.Contains(doc, eicarPrefix) {
			t.Fatalf("%s must never contain raw EICAR strings", name)
		}
	}
}

func TestDocumentedCommandsAndPaths(t *testing.T) {
	root := repoRootDir(t)
	manifest, err := fixtures.GenerateAll(t.TempDir())
	if err != nil {
		t.Fatalf("generate isolated fixtures for documented paths: %v", err)
	}
	for _, guide := range []string{pathUserGuideMD, pathUserGuideHTML} {
		doc := readRepoFile(t, root, guide)
		// Shell continuations are one command; HTML entities encode shell operators.
		doc = html.UnescapeString(strings.ReplaceAll(doc, "\\\n", " "))
		commands := goRunPattern.FindAllStringSubmatch(doc, -1)
		if len(commands) == 0 {
			t.Fatalf("%s has no Go sample commands", guide)
		}
		for _, command := range commands {
			sourcePath := filepath.Join("testapps", command[1], "main.go")
			source := readRepoFile(t, root, sourcePath)
			for _, arg := range localPathFlagPattern.FindAllStringSubmatch(command[2], -1) {
				if !strings.Contains(source, `fs.String("`+arg[1]+`",`) {
					t.Errorf("%s: %s does not define --%s", guide, sourcePath, arg[1])
				}
				value := strings.Trim(arg[2], `"`)
				value = strings.ReplaceAll(value, "$(pwd)", root)
				if !filepath.IsAbs(value) {
					value = filepath.Join(root, "testapps", value)
				}
				rel, err := filepath.Rel(filepath.Join(root, "testapps", ".runtime"), value)
				if err != nil {
					t.Fatalf("resolve %s --%s: %v", guide, arg[1], err)
				}
				switch arg[1] {
				case "file":
					prefix := "fixtures" + string(filepath.Separator)
					if !strings.HasPrefix(rel, prefix) {
						t.Errorf("%s: --file resolves outside generated fixtures: %s", guide, value)
						continue
					}
					fixture := filepath.Join(manifest.RootDir, strings.TrimPrefix(rel, prefix))
					if info, err := os.Stat(fixture); err != nil || !info.Mode().IsRegular() {
						t.Errorf("%s: documented fixture %s is not generated: %v", guide, rel, err)
					}
				case "runtime-dir":
					if rel != "demo" {
						t.Errorf("%s: demo runtime resolves to %s, want testapps/.runtime/demo", guide, value)
					}
				case "staging-root":
					if rel != filepath.Join("demo", "staging") {
						t.Errorf("%s: verifier staging does not match demo: %s", guide, value)
					}
				case "out":
					if command[1] == "fixtures" && rel != "fixtures" {
						t.Errorf("%s: fixture output resolves to %s, want testapps/.runtime/fixtures", guide, value)
					}
				}
			}
		}
	}
	md := readRepoFile(t, root, pathUserGuideMD)
	for _, link := range markdownLinkPattern.FindAllStringSubmatch(md, -1) {
		if _, err := os.Stat(filepath.Join(root, "testapps", link[1])); err != nil {
			t.Errorf("%s: broken companion link %s: %v", pathUserGuideMD, link[1], err)
		}
	}
}

func TestDocumentedGoSnippetsBuild(t *testing.T) {
	root := repoRootDir(t)
	for _, guide := range []string{pathAPIGuide, pathEndUserGuide} {
		t.Run(filepath.Base(guide), func(t *testing.T) {
			snippets := goSnippetPattern.FindAllStringSubmatch(readRepoFile(t, root, guide), -1)
			if len(snippets) == 0 {
				t.Fatal("no external Go snippet found")
			}
			for _, snippet := range snippets {
				dir := t.TempDir()
				for _, name := range []string{"go.mod", "go.sum"} {
					data := readRepoFile(t, root, "testapps/"+name)
					data = strings.Replace(data, "module testapps", "module externaldoccheck", 1)
					if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
						t.Fatalf("write external snippet module %s: %v", name, err)
					}
				}
				if err := os.WriteFile(filepath.Join(dir, "snippet.go"), []byte(snippet[1]), 0600); err != nil {
					t.Fatalf("write snippet: %v", err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
				defer cancel()
				cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", filepath.Join(dir, "built"), ".")
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("build %s external snippet: %v\n%s", guide, err, out)
				}
			}
		})
	}
}

func assertHTMLSelfContained(t *testing.T, root, relPath string, themeMarkers []string) {
	t.Helper()
	doc := readRepoFile(t, root, relPath)

	if relPath == pathUserGuideHTML {
		// This guide's stricter legacy checks are a protected TO invariant.
		if match := externalResourceTagPattern.FindString(doc); match != "" {
			t.Fatalf("%s contains external resource tag %q", relPath, match)
		}
		if match := protocolRelativePattern.FindString(doc); match != "" {
			t.Fatalf("%s contains protocol-relative URL %q", relPath, match)
		}
		if match := cssURLPattern.FindString(doc); match != "" {
			t.Fatalf("%s contains CSS url() or @import %q", relPath, match)
		}
		for _, match := range httpURLPattern.FindAllString(doc, -1) {
			lower := strings.ToLower(match)
			if !strings.HasPrefix(lower, "http://127.0.0.1") && !strings.HasPrefix(lower, "http://localhost") {
				t.Fatalf("%s contains non-loopback external URL %q", relPath, match)
			}
		}
	} else if asset := externalHTMLAsset(doc); asset != "" {
		t.Fatalf("%s contains external asset %q", relPath, asset)
	}
	if strings.Contains(doc, emDashRune) || strings.Contains(strings.ToLower(doc), emDashHTMLEntity) || strings.Contains(doc, emDashHTMLNum) {
		t.Fatalf("%s must not contain em dashes", relPath)
	}
	if strings.Contains(doc, eicarTestPrefix()) {
		t.Fatalf("%s must never contain raw EICAR strings", relPath)
	}

	// Verify light/dark theme toggle support is wired locally.
	for _, marker := range themeMarkers {
		if !strings.Contains(doc, marker) {
			t.Fatalf("%s missing self-contained theme toggle marker %q", relPath, marker)
		}
	}
}

// Only loaded resources matter here; citations and prose URLs do not load assets.
func externalHTMLAsset(doc string) string {
	z := htmlparse.NewTokenizer(strings.NewReader(doc))
	inStyle := false
	for {
		switch z.Next() {
		case htmlparse.ErrorToken:
			if err := z.Err(); err != io.EOF {
				return "HTML parse: " + err.Error()
			}
			return ""
		case htmlparse.StartTagToken, htmlparse.SelfClosingTagToken:
			tag := z.Token()
			inStyle = tag.Data == "style"
			for _, attr := range tag.Attr {
				if attr.Key == "style" {
					if asset := externalCSSAsset(attr.Val); asset != "" {
						return asset
					}
				}
				switch tag.Data {
				case "script", "link", "img", "iframe", "source", "audio", "video", "embed", "object":
					if (attr.Key == "src" || attr.Key == "href" || attr.Key == "data" || attr.Key == "poster") && isExternalAssetURL(attr.Val) {
						return attr.Val
					}
				}
			}
		case htmlparse.EndTagToken:
			inStyle = false
		case htmlparse.TextToken:
			if inStyle {
				if asset := externalCSSAsset(string(z.Text())); asset != "" {
					return asset
				}
			}
		}
	}
}

func externalCSSAsset(css string) string {
	for _, match := range cssAssetPattern.FindAllStringSubmatch(css, -1) {
		for _, value := range match[1:] {
			if isExternalAssetURL(value) {
				return value
			}
		}
	}
	return ""
}

func isExternalAssetURL(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "#") || strings.HasPrefix(strings.ToLower(value), "data:") {
		return false
	}
	u, err := url.Parse(value)
	if err != nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	return host != "localhost" && !net.ParseIP(host).IsLoopback()
}

func TestQuickStartAssetChecks(t *testing.T) {
	for _, tc := range []struct {
		name, doc    string
		wantExternal bool
	}{
		{"prose", `<p>Read https://example.org and CSS url(https://example.org).</p>`, false},
		{"link", `<a href="https://example.org/guide">Reference</a>`, false},
		{"protocol-relative-link", `<a href="//example.org/guide">Reference</a>`, false},
		{"escaped-example", `<code>&lt;script src="https://example.org/app.js"&gt;</code>`, false},
		{"inline", `<script>var x = "https://example.org";</script><style>body { color: red; }</style>`, false},
		{"loopback", `<img src="http://127.0.0.1/a"><style>body {background:url(http://localhost/a)}</style>`, false},
		{"script", `<script src="https://example.org/a.js"></script>`, true},
		{"stylesheet", `<link href='https://example.org/a.css' rel=stylesheet>`, true},
		{"image", `<img src=//example.org/a.png>`, true},
		{"encoded-image", `<img src="https:&#47;&#47;example.org/a.png">`, true},
		{"local-file", `<img src="a.png">`, true},
		{"fake-loopback", `<img src="http://localhost.example.org/a.png">`, true},
		{"css-block", `<style>body {background: url("https://example.org/a.png")}</style>`, true},
		{"css-attribute", `<p style="background:url(//example.org/a.png)">hello</p>`, true},
		{"css-import", `<style>@import "https://example.org/a.css";</style>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := externalHTMLAsset(tc.doc); (got != "") != tc.wantExternal {
				t.Fatalf("external asset = %q, want external=%v", got, tc.wantExternal)
			}
		})
	}
}

func TestHTMLUserGuideSelfContained(t *testing.T) {
	root := repoRootDir(t)
	assertHTMLSelfContained(t, root, pathUserGuideHTML, []string{
		`data-theme="dark"`,
		"prefers-color-scheme: dark",
		"themeToggleBtn",
	})
	t.Run("Tonight-Testing-Quick-Start", func(t *testing.T) {
		assertHTMLSelfContained(t, root, pathQuickStartHTML, []string{
			`data-theme="dark"`,
			`id="themeToggle"`,
		})
	})
}

func TestAllSamplePackagesBuild(t *testing.T) {
	root := repoRootDir(t)
	testappsDir := filepath.Join(root, "testapps")

	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()

	listCmd := exec.CommandContext(ctx, "go", "list", "./...")
	listCmd.Dir = testappsDir
	listCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	listOut, err := listCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CGO_ENABLED=0 go list ./... failed: %v\n%s", err, string(listOut))
	}
	listed := string(listOut)
	for _, dir := range samplePackageDirs {
		wantPkg := "testapps/" + dir
		if !strings.Contains(listed, wantPkg) {
			t.Fatalf("go list ./... missing sample package %q\nlisted:\n%s", wantPkg, listed)
		}
	}

	buildCmd := exec.CommandContext(ctx, "go", "build", "./...")
	buildCmd.Dir = testappsDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	var buildOut bytes.Buffer
	buildCmd.Stdout = &buildOut
	buildCmd.Stderr = &buildOut
	if err := buildCmd.Run(); err != nil {
		t.Fatalf("CGO_ENABLED=0 go build ./... failed: %v\n%s", err, buildOut.String())
	}
}
