package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"gateway/internal/model"
	"gateway/internal/store"
)

func randomAESKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatalf("generate random key: %v", err)
	}
	return key
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestSQLiteAndJSONLAuditRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit", "scans.db")
	jsonlPath := filepath.Join(tmpDir, "audit", "scans.jsonl")

	auditStore, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore failed: %v", err)
	}
	defer func() {
		if err := auditStore.Close(); err != nil {
			t.Errorf("auditStore.Close failed: %v", err)
		}
	}()

	// Verify interface satisfaction at compile time and runtime.
	var iface store.AuditStore = auditStore

	t0 := time.Date(2026, 11, 16, 1, 30, 0, 123456000, time.UTC)
	recClean := model.AuditRecord{
		ScanID:          "scan-001",
		Timestamp:       t0.Format(time.RFC3339Nano),
		Tenant:          "tenant-alpha",
		InputName:       "report.html",
		FileType:        model.FileTypeHTML,
		SizeBytes:       512,
		OriginalSHA256:  sha256Hex([]byte("orig-html")),
		DeliveredSHA256: sha256Hex([]byte("orig-html")),
		Verdict:         model.VerdictClean,
		Reason:          model.ReasonNone,
		ThreatRule:      "",
		EngineVersions: []model.EngineVersion{
			{Engine: "clamd", Version: "1.5.4", Verdict: model.VerdictClean},
		},
		SignatureVersions: []string{"main:62", "daily:27450", "bytecode:335"},
		StorageRef:        "tenant-alpha/scan-001",
		QuarantineRef:     "",
		Headers: map[string]string{
			"Content-Disposition":    "attachment; filename=\"report.html\"",
			"X-Content-Type-Options": "nosniff",
		},
		DurationMS: 12,
		Detail:     "clean html upload",
	}

	recBlocked := model.AuditRecord{
		ScanID:          "scan-002",
		Timestamp:       t0.Add(time.Second).Format(time.RFC3339Nano),
		Tenant:          "tenant-beta",
		InputName:       "macro.docx",
		FileType:        model.FileTypeDOCX,
		SizeBytes:       4096,
		OriginalSHA256:  sha256Hex([]byte("macro-docx")),
		DeliveredSHA256: "",
		Verdict:         model.VerdictBlocked,
		Reason:          model.ReasonMacros,
		ThreatRule:      "DOCX.vbaProject.bin",
		EngineVersions: []model.EngineVersion{
			{Engine: "clamd", Version: "1.5.4", Verdict: model.VerdictClean},
			{Engine: "docx-inspect", Version: "1.0.0", Verdict: model.VerdictBlocked},
		},
		SignatureVersions: []string{"main:62", "daily:27450"},
		StorageRef:        "",
		QuarantineRef:     "quarantine/tenant-beta/scan-002.enc",
		Headers:           map[string]string{},
		DurationMS:        19,
		Detail:            "blocked macro-enabled docx",
	}

	recError := model.AuditRecord{
		ScanID:            "scan-003",
		Timestamp:         t0.Add(2 * time.Second).Format(time.RFC3339Nano),
		Tenant:            "tenant-alpha",
		InputName:         "unknown.bin",
		FileType:          "",
		SizeBytes:         0,
		OriginalSHA256:    "",
		DeliveredSHA256:   "",
		Verdict:           model.VerdictError,
		Reason:            model.ReasonStaleSignatures,
		ThreatRule:        "signatures_older_than_7d",
		EngineVersions:    []model.EngineVersion{},
		SignatureVersions: []string{"daily:27000"},
		StorageRef:        "",
		QuarantineRef:     "",
		Headers:           map[string]string{},
		DurationMS:        3,
		Detail:            "refused fail-closed due to stale signatures",
	}

	for _, rec := range []model.AuditRecord{recClean, recBlocked, recError} {
		if err := iface.Record(ctx, rec); err != nil {
			t.Fatalf("Record(%q) failed: %v", rec.ScanID, err)
		}
	}

	// Reject invalid record fail-closed without writing partial SQLite/JSONL state.
	invalidRec := recClean
	invalidRec.ScanID = "scan-invalid"
	invalidRec.Verdict = model.Verdict("ALLOW")
	if err := iface.Record(ctx, invalidRec); err == nil {
		t.Fatalf("Record with invalid verdict succeeded, want error")
	}

	// Verify ListRecent ordering (newest first) and tenant filtering.
	all, err := iface.ListRecent(ctx, 10, "")
	if err != nil {
		t.Fatalf("ListRecent(all) failed: %v", err)
	}
	wantAll := []model.AuditRecord{recError, recBlocked, recClean}
	if !reflect.DeepEqual(all, wantAll) {
		t.Fatalf("ListRecent(all) mismatch:\n got: %+v\nwant: %+v", all, wantAll)
	}

	alphaOnly, err := iface.ListRecent(ctx, 10, "tenant-alpha")
	if err != nil {
		t.Fatalf("ListRecent(tenant-alpha) failed: %v", err)
	}
	wantAlpha := []model.AuditRecord{recError, recClean}
	if !reflect.DeepEqual(alphaOnly, wantAlpha) {
		t.Fatalf("ListRecent(tenant-alpha) mismatch:\n got: %+v\nwant: %+v", alphaOnly, wantAlpha)
	}

	limited, err := iface.ListRecent(ctx, 1, "")
	if err != nil {
		t.Fatalf("ListRecent(limit=1) failed: %v", err)
	}
	if len(limited) != 1 || !reflect.DeepEqual(limited[0], recError) {
		t.Fatalf("ListRecent(limit=1) = %+v, want [%+v]", limited, recError)
	}

	// Verify SQLite WAL pragma state and raw row fields directly.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open verification db failed: %v", err)
	}
	defer rawDB.Close()

	var journalMode string
	if err := rawDB.QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode query failed: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Errorf("SQLite journal_mode = %q, want %q", journalMode, "wal")
	}

	var rowCount int
	if err := rawDB.QueryRow("SELECT COUNT(*) FROM scans").Scan(&rowCount); err != nil {
		t.Fatalf("SELECT COUNT(*) FROM scans failed: %v", err)
	}
	if rowCount != 3 {
		t.Errorf("scans row count = %d, want 3", rowCount)
	}

	var gotOrigHash, gotDelivHash, gotVerdict, gotReason, gotEngineJSON string
	if err := rawDB.QueryRow(
		"SELECT original_sha256, delivered_sha256, verdict, reason, engine_versions_json FROM scans WHERE scan_id = ?",
		"scan-002",
	).Scan(&gotOrigHash, &gotDelivHash, &gotVerdict, &gotReason, &gotEngineJSON); err != nil {
		t.Fatalf("SELECT scan-002 failed: %v", err)
	}
	if gotOrigHash != recBlocked.OriginalSHA256 || gotDelivHash != "" || gotVerdict != "BLOCKED" || gotReason != "macros" {
		t.Errorf("SQLite row scan-002 mismatch: orig=%q deliv=%q verdict=%q reason=%q", gotOrigHash, gotDelivHash, gotVerdict, gotReason)
	}
	if !strings.Contains(gotEngineJSON, `"docx-inspect"`) {
		t.Errorf("engine_versions_json = %q, want docx-inspect entry", gotEngineJSON)
	}

	// Verify JSONL file lines match the exact AuditRecords written to SQLite.
	jsonlData, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", jsonlPath, err)
	}
	lines := strings.Split(strings.TrimSuffix(string(jsonlData), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("JSONL line count = %d, want 3", len(lines))
	}
	wantInOrder := []model.AuditRecord{recClean, recBlocked, recError}
	for i, line := range lines {
		var decoded model.AuditRecord
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("JSONL line %d invalid JSON: %v", i, err)
		}
		if !reflect.DeepEqual(decoded, wantInOrder[i]) {
			t.Errorf("JSONL line %d mismatch:\n got: %+v\nwant: %+v", i, decoded, wantInOrder[i])
		}
	}
}

func TestLocalObjectStoreIsolationAndEncryption(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	cleanDir := filepath.Join(tmpDir, "clean")
	quarantineDir := filepath.Join(tmpDir, "quarantine")

	// Key length validation must fail closed for any key != 32 bytes.
	for _, badLen := range []int{0, 16, 31, 33} {
		if _, err := store.NewLocalObjectStore(cleanDir, quarantineDir, make([]byte, badLen)); err == nil {
			t.Fatalf("NewLocalObjectStore accepted invalid key length %d, want error", badLen)
		}
	}

	// Clean and quarantine directories must be disjoint.
	if _, err := store.NewLocalObjectStore(cleanDir, cleanDir, randomAESKey(t)); err == nil {
		t.Fatalf("NewLocalObjectStore accepted identical clean and quarantine dirs")
	}
	if _, err := store.NewLocalObjectStore(cleanDir, filepath.Join(cleanDir, "nested"), randomAESKey(t)); err == nil {
		t.Fatalf("NewLocalObjectStore accepted nested quarantine dir inside clean dir")
	}

	key := randomAESKey(t)
	objStore, err := store.NewLocalObjectStore(cleanDir, quarantineDir, key)
	if err != nil {
		t.Fatalf("NewLocalObjectStore failed: %v", err)
	}
	var iface store.ObjectStore = objStore

	// Clean storage + CleanMeta headers round-trip.
	cleanBytes := []byte("<!doctype html><html><body>safe download</body></html>")
	wantMeta := store.CleanMeta{
		ContentType: "text/html; charset=utf-8",
		Filename:    "notice.html",
		SHA256:      sha256Hex(cleanBytes),
		Headers: map[string]string{
			"Content-Disposition":    "attachment; filename=\"notice.html\"",
			"X-Content-Type-Options": "nosniff",
		},
	}
	cleanRef, err := iface.PutClean(ctx, "tenant-a/scan-101", cleanBytes, wantMeta)
	if err != nil {
		t.Fatalf("PutClean failed: %v", err)
	}
	rc, gotMeta, err := iface.OpenClean(ctx, cleanRef)
	if err != nil {
		t.Fatalf("OpenClean(%q) failed: %v", cleanRef, err)
	}
	gotCleanBytes, err := io.ReadAll(rc)
	closeErr := rc.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("read/close clean object failed: read=%v close=%v", err, closeErr)
	}
	if !bytes.Equal(gotCleanBytes, cleanBytes) {
		t.Errorf("clean bytes mismatch: got %q, want %q", gotCleanBytes, cleanBytes)
	}
	if !reflect.DeepEqual(gotMeta, wantMeta) {
		t.Errorf("CleanMeta mismatch:\n got: %+v\nwant: %+v", gotMeta, wantMeta)
	}

	// Quarantine storage: encrypted at rest (0600, .enc, unique nonce, no plaintext on disk).
	secretMalware := []byte("CONFIDENTIAL-CUI-QUARANTINE-PAYLOAD-EICAR-TEST-MARKER")
	qRef, err := iface.PutQuarantine(ctx, "tenant-a/scan-102", secretMalware)
	if err != nil {
		t.Fatalf("PutQuarantine failed: %v", err)
	}
	if !strings.HasPrefix(qRef, "quarantine/") || !strings.HasSuffix(qRef, ".enc") {
		t.Fatalf("unexpected quarantine ref %q", qRef)
	}

	rawEncPath := filepath.Join(quarantineDir, "tenant-a", "scan-102.enc")
	info, err := os.Stat(rawEncPath)
	if err != nil {
		t.Fatalf("Stat(%s) failed: %v", rawEncPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("quarantine file %s permissions = %04o, want 0600", rawEncPath, perm)
	}

	rawCiphertext, err := os.ReadFile(rawEncPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", rawEncPath, err)
	}
	if bytes.Equal(rawCiphertext, secretMalware) || bytes.Contains(rawCiphertext, []byte("CONFIDENTIAL-CUI-QUARANTINE-PAYLOAD")) {
		t.Fatalf("quarantine file on disk contains plaintext!")
	}

	// Separate quarantine write with identical payload must use a fresh random nonce.
	qRef2, err := iface.PutQuarantine(ctx, "tenant-a/scan-102-copy", secretMalware)
	if err != nil {
		t.Fatalf("PutQuarantine second copy failed: %v", err)
	}
	rawCiphertext2, err := os.ReadFile(filepath.Join(quarantineDir, "tenant-a", "scan-102-copy.enc"))
	if err != nil {
		t.Fatalf("ReadFile second quarantine copy failed: %v", err)
	}
	if bytes.Equal(rawCiphertext, rawCiphertext2) {
		t.Errorf("identical quarantine payloads produced identical ciphertext (nonce reuse)")
	}
	if _, err := objStore.OpenQuarantine(ctx, qRef2); err != nil {
		t.Fatalf("OpenQuarantine(%q) failed: %v", qRef2, err)
	}

	// Wrong key cannot decrypt quarantined bytes.
	wrongStore, err := store.NewLocalObjectStore(cleanDir, quarantineDir, randomAESKey(t))
	if err != nil {
		t.Fatalf("NewLocalObjectStore(wrongKey) failed: %v", err)
	}
	if _, err := wrongStore.OpenQuarantine(ctx, qRef); err == nil {
		t.Fatalf("OpenQuarantine succeeded with wrong key, want AEAD error")
	}

	// Correct key decrypts quarantined bytes cleanly.
	decrypted, err := objStore.OpenQuarantine(ctx, qRef)
	if err != nil {
		t.Fatalf("OpenQuarantine(%q) with right key failed: %v", qRef, err)
	}
	if !bytes.Equal(decrypted, secretMalware) {
		t.Errorf("decrypted quarantine mismatch: got %q, want %q", decrypted, secretMalware)
	}

	// OpenClean must reject quarantine keys, path escapes, symlinks, and missing quarantine keys.
	rejectedCleanKeys := []string{
		qRef,
		"quarantine/tenant-a/scan-102.enc",
		"quarantine/tenant-a/scan-102",
		"../quarantine/tenant-a/scan-102.enc",
		"tenant-a/../../quarantine/tenant-a/scan-102.enc",
		"/etc/passwd",
		"",
		"tenant-a/scan-101.meta.json",
	}
	for _, badKey := range rejectedCleanKeys {
		if rc, _, err := iface.OpenClean(ctx, badKey); err == nil {
			_ = rc.Close()
			t.Errorf("OpenClean(%q) succeeded, want rejection", badKey)
		}
	}
	if rc, _, err := iface.OpenClean(ctx, "tenant-a/scan-102"); !errors.Is(err, os.ErrNotExist) {
		if rc != nil {
			_ = rc.Close()
		}
		t.Errorf("OpenClean on quarantined-only key error = %v, want os.ErrNotExist", err)
	}

	// Planted symlink inside cleanDir pointing to quarantine must also be refused.
	symlinkPath := filepath.Join(cleanDir, "tenant-a", "escape-link")
	if err := os.Symlink(rawEncPath, symlinkPath); err != nil {
		t.Fatalf("create test symlink: %v", err)
	}
	if rc, _, err := iface.OpenClean(ctx, "tenant-a/escape-link"); err == nil {
		_ = rc.Close()
		t.Errorf("OpenClean followed symlink to quarantine, want rejection")
	}

	// Clean directory must never contain quarantine files.
	if _, err := os.Stat(filepath.Join(cleanDir, "tenant-a", "scan-102.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("quarantine artifact leaked into cleanDir")
	}
}

func TestLocalObjectStoreRollbackDelete(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	cleanDir := filepath.Join(tmpDir, "clean")
	quarantineDir := filepath.Join(tmpDir, "quarantine")

	objStore, err := store.NewLocalObjectStore(cleanDir, quarantineDir, randomAESKey(t))
	if err != nil {
		t.Fatalf("NewLocalObjectStore failed: %v", err)
	}

	payload := []byte("%PDF-1.7\n%clean test document\n")
	meta := store.CleanMeta{
		ContentType: "application/pdf",
		Filename:    "contract.pdf",
		SHA256:      sha256Hex(payload),
	}
	ref, err := objStore.PutClean(ctx, "tenant-r/scan-rollback", payload, meta)
	if err != nil {
		t.Fatalf("PutClean failed: %v", err)
	}

	// Confirm staged clean object is readable before rollback.
	rc, _, err := objStore.OpenClean(ctx, ref)
	if err != nil {
		t.Fatalf("OpenClean before rollback failed: %v", err)
	}
	_ = rc.Close()

	// Rollback delete removes both clean blob and metadata sidecar.
	if err := objStore.DeleteClean(ctx, ref); err != nil {
		t.Fatalf("DeleteClean failed: %v", err)
	}

	if rc, _, err := objStore.OpenClean(ctx, ref); !errors.Is(err, os.ErrNotExist) {
		if rc != nil {
			_ = rc.Close()
		}
		t.Fatalf("OpenClean after DeleteClean error = %v, want os.ErrNotExist", err)
	}
	if _, err := os.Stat(filepath.Join(cleanDir, "tenant-r", "scan-rollback")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("clean blob still exists on disk after DeleteClean: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cleanDir, "tenant-r", "scan-rollback.meta.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("clean metadata sidecar still exists on disk after DeleteClean: %v", err)
	}

	// DeleteClean must still reject traversal or quarantine keys.
	for _, badKey := range []string{"../escape", "quarantine/tenant-r/scan-rollback"} {
		if err := objStore.DeleteClean(ctx, badKey); err == nil {
			t.Errorf("DeleteClean(%q) succeeded, want rejection", badKey)
		}
	}
}

func TestLocalObjectStoreRejectsAliasedRoots(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(fmt.Sprintf("nested=%t", nested), func(t *testing.T) {
			base := t.TempDir()
			clean := filepath.Join(base, "clean")
			if err := os.MkdirAll(clean, 0o700); err != nil {
				t.Fatal(err)
			}
			target := clean
			if nested {
				target = filepath.Join(clean, "nested")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			alias := filepath.Join(base, "quarantine-alias")
			if err := os.Symlink(target, alias); err != nil {
				t.Fatal(err)
			}
			for _, roots := range [][2]string{{clean, alias}, {alias, clean}} {
				if _, err := store.NewLocalObjectStore(roots[0], roots[1], randomAESKey(t)); err == nil {
					t.Fatalf("accepted overlapping resolved roots %v", roots)
				}
			}
		})
	}
}

func TestLocalObjectStoreSymlinkOperationsPreserveOutsideState(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	clean, quarantine, outside := filepath.Join(base, "clean"), filepath.Join(base, "quarantine"), filepath.Join(base, "outside")
	s, err := store.NewLocalObjectStore(clean, quarantine, randomAESKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("protected outside object")
	meta := []byte(`{"filename":"protected"}`)
	for name, data := range map[string][]byte{"object": payload, "object.meta.json": meta} {
		if err := os.WriteFile(filepath.Join(outside, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, root := range []string{clean, quarantine} {
		if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteClean(ctx, "escape/object"); err == nil {
		t.Error("DeleteClean accepted escaping parent symlink")
	}
	if _, err := s.PutClean(ctx, "escape/new/object", []byte("replacement"), store.CleanMeta{}); err == nil {
		t.Error("PutClean accepted escaping parent symlink")
	}
	if _, err := s.PutQuarantine(ctx, "escape/new/object", []byte("quarantine")); err == nil {
		t.Error("PutQuarantine accepted escaping parent symlink")
	}
	if rc, _, err := s.OpenClean(ctx, "escape/object"); err == nil {
		rc.Close()
		t.Error("OpenClean accepted valid object through escaping parent symlink")
	}
	for name, want := range map[string][]byte{"object": payload, "object.meta.json": meta} {
		got, err := os.ReadFile(filepath.Join(outside, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("protected %s changed: got %q, error %v", name, got, err)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("rejected write created outside directory: %v", err)
	}
}

func TestSQLiteAuditRecentFractionalSeconds(t *testing.T) {
	base := t.TempDir()
	s, err := store.OpenSQLiteAuditStore(filepath.Join(base, "audit.db"), filepath.Join(base, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// UTC normalization also makes equivalent offsets obey the same ordering.
	timestamps := []string{"2026-11-16T00:00:00Z", "2026-11-16T00:00:00.1Z", "2026-11-16T07:00:00.12+07:00", "2026-11-16T00:00:00.123456789Z"}
	for i, ts := range timestamps {
		rec := model.AuditRecord{ScanID: fmt.Sprint(i), Timestamp: ts, Tenant: "test-tenant", Verdict: model.VerdictClean}
		if err := s.Record(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}
	for _, tenant := range []string{"", "test-tenant"} {
		rows, err := s.ListRecent(context.Background(), len(timestamps), tenant)
		if err != nil || len(rows) != len(timestamps) {
			t.Fatalf("ListRecent: %v, rows=%v", err, rows)
		}
		for i, rec := range rows {
			if rec.ScanID != fmt.Sprint(len(timestamps)-1-i) {
				t.Errorf("position %d: got %s, want %d", i, rec.ScanID, len(timestamps)-1-i)
			}
		}
		if rows[1].Timestamp != "2026-11-16T00:00:00.12Z" {
			t.Errorf("timestamp not normalized to UTC: %s", rows[1].Timestamp)
		}
	}
}

func TestLocalObjectStoreMetadataFailureRollsBack(t *testing.T) {
	base := t.TempDir()
	clean := filepath.Join(base, "clean")
	s, err := store.NewLocalObjectStore(clean, filepath.Join(base, "quarantine"), randomAESKey(t))
	if err != nil {
		t.Fatal(err)
	}
	// A directory at the sidecar path deterministically rejects its atomic rename.
	if err := os.Mkdir(filepath.Join(clean, "object.meta.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutClean(context.Background(), "object", []byte("clean bytes"), store.CleanMeta{}); err == nil {
		t.Fatal("PutClean accepted unwritable metadata path")
	}
	if _, err := os.Stat(filepath.Join(clean, "object")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed metadata write left clean bytes: %v", err)
	}
}

func TestAuditStoreIncidentsAndRescanState(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit", "scans.db")
	jsonlPath := filepath.Join(tmpDir, "audit", "scans.jsonl")
	incidentsJSONLPath := filepath.Join(tmpDir, "audit", "incidents.jsonl")

	auditStore, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore failed: %v", err)
	}
	var closed bool
	defer func() {
		if !closed {
			if err := auditStore.Close(); err != nil {
				t.Errorf("auditStore.Close failed: %v", err)
			}
		}
	}()

	var iface store.IncidentStore = auditStore

	t0 := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	incAlpha1 := model.IncidentRecord{
		IncidentID:     "inc-001",
		Timestamp:      t0.Format(time.RFC3339Nano),
		Tenant:         "tenant-alpha",
		StorageRef:     "tenant-alpha/doc-1",
		QuarantineRef:  "quarantine/tenant-alpha/doc-1.enc",
		OriginalSHA256: sha256Hex([]byte("late-hit-1")),
		PrevSigVersion: "daily:27450",
		NewSigVersion:  "daily:27451",
		Verdict:        model.VerdictInfected,
		Reason:         model.ReasonMalware,
		ThreatRule:     "Custom.LateHit.Test",
		Detail:         "quarantined after signature update",
	}
	incBeta := model.IncidentRecord{
		IncidentID:     "inc-002",
		Timestamp:      "2026-11-17T09:00:01.25+07:00",
		Tenant:         "tenant-beta",
		StorageRef:     "tenant-beta/doc-2",
		QuarantineRef:  "quarantine/tenant-beta/doc-2.enc",
		OriginalSHA256: sha256Hex([]byte("late-hit-2")),
		PrevSigVersion: "daily:27450",
		NewSigVersion:  "daily:27451",
		Verdict:        model.VerdictBlocked,
		Reason:         model.ReasonActiveContent,
		ThreatRule:     "PDF.JS.LateRule",
		Detail:         "blocked by updated rule",
	}
	incAlpha2 := model.IncidentRecord{
		IncidentID:     "inc-003",
		Timestamp:      t0.Add(2 * time.Second).Format(time.RFC3339Nano),
		Tenant:         "tenant-alpha",
		StorageRef:     "tenant-alpha/doc-3",
		QuarantineRef:  "quarantine/tenant-alpha/doc-3.enc",
		OriginalSHA256: sha256Hex([]byte("late-hit-3")),
		PrevSigVersion: "daily:27451",
		NewSigVersion:  "daily:27452",
		Verdict:        model.VerdictSuspect,
		Reason:         model.ReasonUnrebuildable,
		ThreatRule:     "Structure.Anomaly",
		Detail:         "held suspect on rescan",
	}

	for _, inc := range []model.IncidentRecord{incAlpha1, incBeta, incAlpha2} {
		if err := iface.RecordIncident(ctx, inc); err != nil {
			t.Fatalf("RecordIncident(%q) failed: %v", inc.IncidentID, err)
		}
	}

	// Reject invalid incidents fail-closed without writing partial state.
	invalidCases := []struct {
		name string
		edit func(*model.IncidentRecord)
	}{
		{name: "empty_id", edit: func(r *model.IncidentRecord) { r.IncidentID = "" }},
		{name: "empty_tenant", edit: func(r *model.IncidentRecord) { r.Tenant = "  " }},
		{name: "clean_verdict", edit: func(r *model.IncidentRecord) { r.Verdict = model.VerdictClean }},
		{name: "invalid_verdict", edit: func(r *model.IncidentRecord) { r.Verdict = model.Verdict("ALLOW") }},
		{name: "invalid_reason", edit: func(r *model.IncidentRecord) { r.Reason = model.Reason("bad_reason") }},
	}
	for _, tc := range invalidCases {
		bad := incAlpha1
		bad.IncidentID = "inc-invalid-" + tc.name
		tc.edit(&bad)
		if err := iface.RecordIncident(ctx, bad); err == nil {
			t.Errorf("RecordIncident(%s) succeeded, want error", tc.name)
		}
	}
	if _, err := iface.ListIncidents(ctx, -1, ""); err == nil {
		t.Errorf("ListIncidents(limit=-1) succeeded, want error")
	}

	wantBetaNormalized := incBeta
	wantBetaNormalized.Timestamp = "2026-11-17T02:00:01.25Z"

	all, err := iface.ListIncidents(ctx, 10, "")
	if err != nil {
		t.Fatalf("ListIncidents(all) failed: %v", err)
	}
	wantAll := []model.IncidentRecord{incAlpha2, wantBetaNormalized, incAlpha1}
	if !reflect.DeepEqual(all, wantAll) {
		t.Fatalf("ListIncidents(all) mismatch:\n got: %+v\nwant: %+v", all, wantAll)
	}

	alphaOnly, err := iface.ListIncidents(ctx, 10, "tenant-alpha")
	if err != nil {
		t.Fatalf("ListIncidents(tenant-alpha) failed: %v", err)
	}
	wantAlpha := []model.IncidentRecord{incAlpha2, incAlpha1}
	if !reflect.DeepEqual(alphaOnly, wantAlpha) {
		t.Fatalf("ListIncidents(tenant-alpha) mismatch:\n got: %+v\nwant: %+v", alphaOnly, wantAlpha)
	}

	limited, err := iface.ListIncidents(ctx, 1, "")
	if err != nil {
		t.Fatalf("ListIncidents(limit=1) failed: %v", err)
	}
	if len(limited) != 1 || !reflect.DeepEqual(limited[0], incAlpha2) {
		t.Fatalf("ListIncidents(limit=1) = %+v, want [%+v]", limited, incAlpha2)
	}

	// Verify incidents.jsonl lines match the persisted incidents in write order.
	jsonlData, err := os.ReadFile(incidentsJSONLPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", incidentsJSONLPath, err)
	}
	lines := strings.Split(strings.TrimSuffix(string(jsonlData), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("incidents.jsonl line count = %d, want 3", len(lines))
	}
	wantInOrder := []model.IncidentRecord{incAlpha1, wantBetaNormalized, incAlpha2}
	for i, line := range lines {
		var decoded model.IncidentRecord
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("incidents.jsonl line %d invalid JSON: %v", i, err)
		}
		if !reflect.DeepEqual(decoded, wantInOrder[i]) {
			t.Errorf("incidents.jsonl line %d mismatch:\n got: %+v\nwant: %+v", i, decoded, wantInOrder[i])
		}
	}

	// Verify rescan_state defaults, upsert, and validation.
	initialState, err := iface.GetRescanState(ctx, "last_sig_version")
	if err != nil {
		t.Fatalf("GetRescanState(unset) failed: %v", err)
	}
	if initialState != "" {
		t.Fatalf("GetRescanState(unset) = %q, want empty string", initialState)
	}
	if err := iface.SetRescanState(ctx, "", "daily:1"); err == nil {
		t.Errorf("SetRescanState(empty key) succeeded, want error")
	}
	if _, err := iface.GetRescanState(ctx, " "); err == nil {
		t.Errorf("GetRescanState(blank key) succeeded, want error")
	}

	if err := iface.SetRescanState(ctx, "last_sig_version", "daily:27450"); err != nil {
		t.Fatalf("SetRescanState(initial) failed: %v", err)
	}
	if err := iface.SetRescanState(ctx, "last_sig_version", "daily:27452"); err != nil {
		t.Fatalf("SetRescanState(upsert) failed: %v", err)
	}

	// Close and reopen to verify SQLite persistence across restart.
	if err := auditStore.Close(); err != nil {
		t.Fatalf("auditStore.Close failed: %v", err)
	}
	closed = true

	reopened, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("reopen OpenSQLiteAuditStore failed: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("reopened.Close failed: %v", err)
		}
	}()

	gotState, err := reopened.GetRescanState(ctx, "last_sig_version")
	if err != nil {
		t.Fatalf("reopened.GetRescanState failed: %v", err)
	}
	if gotState != "daily:27452" {
		t.Errorf("reopened.GetRescanState = %q, want %q", gotState, "daily:27452")
	}

	reopenedAlpha, err := reopened.ListIncidents(ctx, 10, "tenant-alpha")
	if err != nil {
		t.Fatalf("reopened.ListIncidents failed: %v", err)
	}
	if !reflect.DeepEqual(reopenedAlpha, wantAlpha) {
		t.Errorf("reopened.ListIncidents mismatch:\n got: %+v\nwant: %+v", reopenedAlpha, wantAlpha)
	}

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open verification db failed: %v", err)
	}
	defer rawDB.Close()

	var incCount int
	if err := rawDB.QueryRow("SELECT COUNT(*) FROM incidents").Scan(&incCount); err != nil {
		t.Fatalf("SELECT COUNT(*) FROM incidents failed: %v", err)
	}
	if incCount != 3 {
		t.Errorf("incidents row count = %d, want 3", incCount)
	}
	var dbState string
	if err := rawDB.QueryRow("SELECT state_value FROM rescan_state WHERE state_key = ?", "last_sig_version").Scan(&dbState); err != nil {
		t.Fatalf("SELECT rescan_state failed: %v", err)
	}
	if dbState != "daily:27452" {
		t.Errorf("rescan_state value = %q, want %q", dbState, "daily:27452")
	}
}

func TestLocalObjectStoreListClean(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	cleanDir := filepath.Join(base, "clean")
	quarantineDir := filepath.Join(base, "quarantine")
	outsideDir := filepath.Join(base, "outside")

	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.pdf")
	if err := os.WriteFile(outsideFile, []byte("%PDF-1.7\noutside"), 0o600); err != nil {
		t.Fatal(err)
	}

	objStore, err := store.NewLocalObjectStore(cleanDir, quarantineDir, randomAESKey(t))
	if err != nil {
		t.Fatalf("NewLocalObjectStore failed: %v", err)
	}
	var lister store.CleanLister = objStore

	entries := []struct {
		key  string
		data []byte
		meta store.CleanMeta
	}{
		{
			key:  "tenant-b/doc-2",
			data: []byte("%PDF-1.7\nb2"),
			meta: store.CleanMeta{ContentType: "application/pdf", Filename: "b2.pdf", SHA256: sha256Hex([]byte("%PDF-1.7\nb2"))},
		},
		{
			key:  "tenant-a/sub/doc-3",
			data: []byte("<html>ok</html>"),
			meta: store.CleanMeta{
				ContentType: "text/html; charset=utf-8",
				Filename:    "doc3.html",
				SHA256:      sha256Hex([]byte("<html>ok</html>")),
				Headers:     map[string]string{"X-Content-Type-Options": "nosniff"},
			},
		},
		{
			key:  "tenant-a/doc-1",
			data: []byte("# safe markdown"),
			meta: store.CleanMeta{ContentType: "text/markdown; charset=utf-8", Filename: "doc1.md", SHA256: sha256Hex([]byte("# safe markdown"))},
		},
		{
			key:  "tenant-ab/doc-4",
			data: []byte("%PDF-1.7\nab4"),
			meta: store.CleanMeta{ContentType: "application/pdf", Filename: "ab4.pdf", SHA256: sha256Hex([]byte("%PDF-1.7\nab4"))},
		},
	}
	for _, e := range entries {
		if _, err := objStore.PutClean(ctx, e.key, e.data, e.meta); err != nil {
			t.Fatalf("PutClean(%q) failed: %v", e.key, err)
		}
	}
	if _, err := objStore.PutQuarantine(ctx, "tenant-a/quarantined-doc", []byte("quarantine-only")); err != nil {
		t.Fatalf("PutQuarantine failed: %v", err)
	}

	// Plant symlinks and a temp artifact inside cleanDir; all must be excluded.
	if err := os.Symlink(outsideFile, filepath.Join(cleanDir, "tenant-a", "escape-file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(cleanDir, "tenant-a", "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "tenant-a", ".tmp-inflight"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	all, err := lister.ListClean(ctx, "")
	if err != nil {
		t.Fatalf("ListClean(all) failed: %v", err)
	}
	wantAll := []model.CleanObjectInfo{
		{Key: "tenant-a/doc-1", SizeBytes: int64(len(entries[2].data)), Meta: entries[2].meta},
		{Key: "tenant-a/sub/doc-3", SizeBytes: int64(len(entries[1].data)), Meta: entries[1].meta},
		{Key: "tenant-ab/doc-4", SizeBytes: int64(len(entries[3].data)), Meta: entries[3].meta},
		{Key: "tenant-b/doc-2", SizeBytes: int64(len(entries[0].data)), Meta: entries[0].meta},
	}
	if !reflect.DeepEqual(all, wantAll) {
		t.Fatalf("ListClean(all) mismatch:\n got: %+v\nwant: %+v", all, wantAll)
	}

	tenantA, err := lister.ListClean(ctx, "tenant-a/")
	if err != nil {
		t.Fatalf("ListClean(tenant-a/) failed: %v", err)
	}
	if !reflect.DeepEqual(tenantA, wantAll[:2]) {
		t.Fatalf("ListClean(tenant-a/) mismatch:\n got: %+v\nwant: %+v", tenantA, wantAll[:2])
	}

	subOnly, err := lister.ListClean(ctx, "tenant-a/sub/")
	if err != nil {
		t.Fatalf("ListClean(tenant-a/sub/) failed: %v", err)
	}
	if !reflect.DeepEqual(subOnly, wantAll[1:2]) {
		t.Fatalf("ListClean(tenant-a/sub/) mismatch:\n got: %+v\nwant: %+v", subOnly, wantAll[1:2])
	}

	// Unsafe prefixes must be rejected fail-closed.
	for _, badPrefix := range []string{
		"../outside",
		"/etc",
		"tenant-a/../../etc",
		"quarantine/",
		"quarantine",
		"tenant-a/doc-1.meta.json",
		"tenant-a\\doc",
		"tenant-a//doc",
	} {
		if _, err := lister.ListClean(ctx, badPrefix); err == nil {
			t.Errorf("ListClean(%q) succeeded, want error", badPrefix)
		}
	}

	// A symlinked sidecar metadata file must fail closed rather than follow the link.
	badMetaPath := filepath.Join(cleanDir, "tenant-b", "doc-2.meta.json")
	if err := os.Remove(badMetaPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, badMetaPath); err != nil {
		t.Fatal(err)
	}
	if _, err := lister.ListClean(ctx, "tenant-b/"); err == nil {
		t.Errorf("ListClean followed symlinked .meta.json sidecar, want error")
	}
}

func TestSandboxJobStoreLifecycleAndClaim(t *testing.T) {
	ctx := context.Background()

	// Verify sandbox_jobs DDL and stream contract exist in audit-schema.md.
	schemaBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema", "audit-schema.md"))
	if err != nil {
		t.Fatalf("read audit-schema.md: %v", err)
	}
	schemaText := string(schemaBytes)
	for _, marker := range []string{
		"CREATE TABLE IF NOT EXISTS sandbox_jobs",
		"idx_sandbox_jobs_status_created",
		"idx_sandbox_jobs_tenant_created",
		"idx_sandbox_jobs_scan_id",
		"sandbox_jobs.jsonl",
	} {
		if !strings.Contains(schemaText, marker) {
			t.Errorf("audit-schema.md missing marker %q", marker)
		}
	}

	statuses := model.AllSandboxJobStatuses()
	if len(statuses) != 6 {
		t.Fatalf("AllSandboxJobStatuses() len = %d, want 6", len(statuses))
	}
	for _, st := range statuses {
		if !st.IsValid() {
			t.Errorf("status %q.IsValid() = false, want true", st)
		}
		if !strings.Contains(schemaText, "'"+string(st)+"'") {
			t.Errorf("audit-schema.md missing status CHECK value %q", st)
		}
		wantTerminal := st != model.SandboxJobStatusPending && st != model.SandboxJobStatusRunning
		if st.IsTerminal() != wantTerminal {
			t.Errorf("status %q.IsTerminal() = %v, want %v", st, st.IsTerminal(), wantTerminal)
		}
	}
	if model.SandboxJobStatus("queued").IsValid() || model.SandboxJobStatus("queued").IsTerminal() {
		t.Errorf("unknown SandboxJobStatus reported valid or terminal")
	}

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit", "scans.db")
	jsonlPath := filepath.Join(tmpDir, "audit", "scans.jsonl")
	sandboxJSONLPath := filepath.Join(tmpDir, "audit", "sandbox_jobs.jsonl")

	auditStore, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore failed: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			if err := auditStore.Close(); err != nil {
				t.Errorf("auditStore.Close failed: %v", err)
			}
		}
	}()

	var sandboxStore store.SandboxStore = auditStore

	// Empty queue returns (nil, nil).
	emptyClaim, err := sandboxStore.ClaimNextSandboxJob(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("ClaimNextSandboxJob on empty queue failed: %v", err)
	}
	if emptyClaim != nil {
		t.Fatalf("ClaimNextSandboxJob on empty queue = %+v, want nil", emptyClaim)
	}

	t0 := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	job1 := model.SandboxJob{
		JobID:          "job-001",
		ScanID:         "scan-101",
		Tenant:         "tenant-alpha",
		InputName:      "suspect1.pdf",
		FileType:       model.FileTypePDF,
		QuarantineRef:  "quarantine/tenant-alpha/scan-101.enc",
		OriginalSHA256: sha256Hex([]byte("suspect-1")),
		Status:         model.SandboxJobStatusPending,
		Detail:         "flagged by review feed",
		CreatedAt:      t0.Format(time.RFC3339Nano),
	}
	job2 := model.SandboxJob{
		JobID:          "job-002",
		ScanID:         "scan-102",
		Tenant:         "tenant-beta",
		InputName:      "suspect2.docx",
		FileType:       model.FileTypeDOCX,
		QuarantineRef:  "quarantine/tenant-beta/scan-102.enc",
		OriginalSHA256: sha256Hex([]byte("suspect-2")),
		Status:         model.SandboxJobStatusPending,
		Detail:         "parser anomaly",
		CreatedAt:      "2026-11-17T17:00:01.5+07:00", // 10:00:01.5Z UTC
	}
	job3 := model.SandboxJob{
		JobID:          "job-003",
		ScanID:         "scan-103",
		Tenant:         "tenant-alpha",
		InputName:      "suspect3.pdf",
		FileType:       model.FileTypePDF,
		QuarantineRef:  "quarantine/tenant-alpha/scan-103.enc",
		OriginalSHA256: sha256Hex([]byte("suspect-3")),
		Status:         model.SandboxJobStatusPending,
		Detail:         "yara review hit",
		CreatedAt:      t0.Add(2 * time.Second).Format(time.RFC3339Nano),
	}

	for _, j := range []model.SandboxJob{job1, job2, job3} {
		if err := sandboxStore.EnqueueSandboxJob(ctx, j); err != nil {
			t.Fatalf("EnqueueSandboxJob(%q) failed: %v", j.JobID, err)
		}
	}

	// Invalid enqueue payloads must fail closed without writing rows.
	invalidJobs := []struct {
		name string
		edit func(*model.SandboxJob)
	}{
		{name: "empty_job_id", edit: func(j *model.SandboxJob) { j.JobID = "" }},
		{name: "empty_scan_id", edit: func(j *model.SandboxJob) { j.ScanID = " " }},
		{name: "empty_tenant", edit: func(j *model.SandboxJob) { j.Tenant = "" }},
		{name: "invalid_file_type", edit: func(j *model.SandboxJob) { j.FileType = model.FileType("exe") }},
		{name: "invalid_status", edit: func(j *model.SandboxJob) { j.Status = model.SandboxJobStatus("queued") }},
		{name: "invalid_verdict", edit: func(j *model.SandboxJob) { j.Verdict = model.Verdict("ALLOW") }},
		{name: "invalid_reason", edit: func(j *model.SandboxJob) { j.Reason = model.Reason("bad") }},
		{name: "invalid_created_at", edit: func(j *model.SandboxJob) { j.CreatedAt = "not-a-time" }},
	}
	for _, tc := range invalidJobs {
		bad := job1
		bad.JobID = "job-invalid-" + tc.name
		tc.edit(&bad)
		if err := sandboxStore.EnqueueSandboxJob(ctx, bad); err == nil {
			t.Errorf("EnqueueSandboxJob(%s) succeeded, want error", tc.name)
		}
	}

	// Deterministic FIFO claim transitions oldest pending job (job-001) to running.
	claimTime1 := t0.Add(10 * time.Second)
	claimed1, err := sandboxStore.ClaimNextSandboxJob(ctx, claimTime1)
	if err != nil {
		t.Fatalf("ClaimNextSandboxJob #1 failed: %v", err)
	}
	if claimed1 == nil || claimed1.JobID != "job-001" {
		t.Fatalf("ClaimNextSandboxJob #1 = %+v, want job-001", claimed1)
	}
	if claimed1.Status != model.SandboxJobStatusRunning || claimed1.UpdatedAt != claimTime1.UTC().Format(time.RFC3339Nano) {
		t.Errorf("claimed1 status/updated_at = (%q, %q), want (running, %q)", claimed1.Status, claimed1.UpdatedAt, claimTime1.UTC().Format(time.RFC3339Nano))
	}

	// Concurrent workers racing for remaining 2 pending jobs must claim each exactly once.
	const workers = 4
	start := make(chan struct{})
	type claimResult struct {
		job *model.SandboxJob
		err error
	}
	results := make(chan claimResult, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			j, err := sandboxStore.ClaimNextSandboxJob(ctx, t0.Add(time.Duration(11+idx)*time.Second))
			results <- claimResult{job: j, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	claimedIDs := make(map[string]int)
	nilClaims := 0
	for res := range results {
		if res.err != nil {
			t.Fatalf("concurrent ClaimNextSandboxJob failed: %v", res.err)
		}
		if res.job == nil {
			nilClaims++
			continue
		}
		if res.job.Status != model.SandboxJobStatusRunning {
			t.Errorf("concurrently claimed job %q status = %q, want running", res.job.JobID, res.job.Status)
		}
		claimedIDs[res.job.JobID]++
	}
	if nilClaims != 2 || len(claimedIDs) != 2 || claimedIDs["job-002"] != 1 || claimedIDs["job-003"] != 1 {
		t.Fatalf("concurrent claim distribution mismatch: nilClaims=%d claimedIDs=%v", nilClaims, claimedIDs)
	}

	// Negative-path completion checks before terminal transitions.
	if err := sandboxStore.CompleteSandboxJob(ctx, model.SandboxJob{
		JobID:  "missing-job",
		Status: model.SandboxJobStatusClean,
	}); !errors.Is(err, store.ErrSandboxJobNotFound) {
		t.Errorf("CompleteSandboxJob(missing) err = %v, want ErrSandboxJobNotFound", err)
	}
	if err := sandboxStore.CompleteSandboxJob(ctx, model.SandboxJob{
		JobID:  "job-001",
		Status: model.SandboxJobStatusRunning,
	}); err == nil {
		t.Errorf("CompleteSandboxJob with non-terminal status succeeded, want error")
	}

	// Complete all three jobs with distinct terminal statuses.
	deliveredHash := sha256Hex([]byte("rebuilt-clean-1"))
	complete1At := t0.Add(20 * time.Second)
	if err := sandboxStore.CompleteSandboxJob(ctx, model.SandboxJob{
		JobID:           "job-001",
		Status:          model.SandboxJobStatusClean,
		Verdict:         model.VerdictClean,
		Reason:          model.ReasonNone,
		StorageRef:      "tenant-alpha/scan-101",
		DeliveredSHA256: deliveredHash,
		Detail:          "sandbox clean and rebuilt",
		CompletedAt:     complete1At.Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("CompleteSandboxJob(job-001) failed: %v", err)
	}
	// Re-completing an already terminal job must fail closed without mutating stored state.
	if err := sandboxStore.CompleteSandboxJob(ctx, model.SandboxJob{
		JobID:   "job-001",
		Status:  model.SandboxJobStatusMalicious,
		Verdict: model.VerdictInfected,
	}); err == nil {
		t.Errorf("re-completing terminal job-001 succeeded, want error")
	}

	if err := sandboxStore.CompleteSandboxJob(ctx, model.SandboxJob{
		JobID:       "job-002",
		Status:      model.SandboxJobStatusMalicious,
		Verdict:     model.VerdictInfected,
		Reason:      model.ReasonMalware,
		ThreatRule:  "Sandbox.Behavior.Dropper",
		Detail:      "detonated suspicious payload",
		CompletedAt: t0.Add(21 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("CompleteSandboxJob(job-002) failed: %v", err)
	}

	if err := sandboxStore.CompleteSandboxJob(ctx, model.SandboxJob{
		JobID:       "job-003",
		Status:      model.SandboxJobStatusError,
		Verdict:     model.VerdictError,
		Reason:      model.ReasonScannerError,
		ThreatRule:  "Sandbox.Timeout",
		Detail:      "detonation timed out",
		CompletedAt: t0.Add(22 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("CompleteSandboxJob(job-003) failed: %v", err)
	}

	// Verify GetSandboxJob preserved original metadata and terminal fields.
	got1, err := sandboxStore.GetSandboxJob(ctx, "job-001")
	if err != nil {
		t.Fatalf("GetSandboxJob(job-001) failed: %v", err)
	}
	if got1.ScanID != "scan-101" || got1.Tenant != "tenant-alpha" || got1.QuarantineRef != "quarantine/tenant-alpha/scan-101.enc" ||
		got1.StorageRef != "tenant-alpha/scan-101" || got1.DeliveredSHA256 != deliveredHash ||
		got1.Status != model.SandboxJobStatusClean || got1.Verdict != model.VerdictClean ||
		got1.CompletedAt != complete1At.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("GetSandboxJob(job-001) mismatch: %+v", got1)
	}
	if _, err := sandboxStore.GetSandboxJob(ctx, "does-not-exist"); !errors.Is(err, store.ErrSandboxJobNotFound) {
		t.Errorf("GetSandboxJob(missing) err = %v, want ErrSandboxJobNotFound", err)
	}

	// Verify ListSandboxJobs filtering by tenant, status, and limit, plus validation.
	if _, err := sandboxStore.ListSandboxJobs(ctx, -1, "", ""); err == nil {
		t.Errorf("ListSandboxJobs(limit=-1) succeeded, want error")
	}
	if _, err := sandboxStore.ListSandboxJobs(ctx, 10, "", model.SandboxJobStatus("bogus")); err == nil {
		t.Errorf("ListSandboxJobs(invalid status) succeeded, want error")
	}

	allJobs, err := sandboxStore.ListSandboxJobs(ctx, 10, "", "")
	if err != nil {
		t.Fatalf("ListSandboxJobs(all) failed: %v", err)
	}
	if len(allJobs) != 3 || allJobs[0].JobID != "job-003" || allJobs[1].JobID != "job-002" || allJobs[2].JobID != "job-001" {
		t.Fatalf("ListSandboxJobs(all) ordering mismatch: %+v", allJobs)
	}
	// UTC offset on job-002 must be normalized cleanly.
	if allJobs[1].CreatedAt != "2026-11-17T10:00:01.5Z" {
		t.Errorf("job-002 CreatedAt = %q, want 2026-11-17T10:00:01.5Z", allJobs[1].CreatedAt)
	}

	alphaJobs, err := sandboxStore.ListSandboxJobs(ctx, 10, "tenant-alpha", "")
	if err != nil {
		t.Fatalf("ListSandboxJobs(tenant-alpha) failed: %v", err)
	}
	if len(alphaJobs) != 2 || alphaJobs[0].JobID != "job-003" || alphaJobs[1].JobID != "job-001" {
		t.Fatalf("ListSandboxJobs(tenant-alpha) mismatch: %+v", alphaJobs)
	}

	alphaClean, err := sandboxStore.ListSandboxJobs(ctx, 10, "tenant-alpha", model.SandboxJobStatusClean)
	if err != nil {
		t.Fatalf("ListSandboxJobs(tenant-alpha, clean) failed: %v", err)
	}
	if len(alphaClean) != 1 || alphaClean[0].JobID != "job-001" {
		t.Fatalf("ListSandboxJobs(tenant-alpha, clean) mismatch: %+v", alphaClean)
	}

	betaMalicious, err := sandboxStore.ListSandboxJobs(ctx, 10, "tenant-beta", model.SandboxJobStatusMalicious)
	if err != nil {
		t.Fatalf("ListSandboxJobs(tenant-beta, malicious) failed: %v", err)
	}
	if len(betaMalicious) != 1 || betaMalicious[0].JobID != "job-002" || betaMalicious[0].StorageRef != "" {
		t.Fatalf("ListSandboxJobs(tenant-beta, malicious) mismatch: %+v", betaMalicious)
	}

	// Verify sandbox_jobs.jsonl recorded all 9 lifecycle events (3 enqueue + 3 claim + 3 complete).
	jsonlBytes, err := os.ReadFile(sandboxJSONLPath)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", sandboxJSONLPath, err)
	}
	lines := strings.Split(strings.TrimSuffix(string(jsonlBytes), "\n"), "\n")
	if len(lines) != 9 {
		t.Fatalf("sandbox_jobs.jsonl line count = %d, want 9", len(lines))
	}
	for i, line := range lines {
		var decoded model.SandboxJob
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("sandbox_jobs.jsonl line %d invalid JSON: %v", i, err)
		}
		if decoded.JobID == "" || !decoded.Status.IsValid() {
			t.Errorf("sandbox_jobs.jsonl line %d invalid record: %+v", i, decoded)
		}
	}

	// Close and reopen to verify SQLite WAL persistence across restart.
	if err := auditStore.Close(); err != nil {
		t.Fatalf("auditStore.Close failed: %v", err)
	}
	closed = true

	reopened, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("reopen OpenSQLiteAuditStore failed: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("reopened.Close failed: %v", err)
		}
	}()

	reopenedJob, err := reopened.GetSandboxJob(ctx, "job-002")
	if err != nil {
		t.Fatalf("reopened.GetSandboxJob(job-002) failed: %v", err)
	}
	if reopenedJob.Status != model.SandboxJobStatusMalicious || reopenedJob.ThreatRule != "Sandbox.Behavior.Dropper" {
		t.Errorf("reopened job-002 mismatch: %+v", reopenedJob)
	}
}

func TestQuarantineOpenerAndValidation(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	cleanDir := filepath.Join(base, "clean")
	quarantineDir := filepath.Join(base, "quarantine")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "outside-secret.bin")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE-BOUNDARY-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}

	key := randomAESKey(t)
	objStore, err := store.NewLocalObjectStore(cleanDir, quarantineDir, key)
	if err != nil {
		t.Fatalf("NewLocalObjectStore failed: %v", err)
	}
	var opener store.QuarantineOpener = objStore

	cleanPayload := []byte("%PDF-1.7\n%clean")
	cleanRef, err := objStore.PutClean(ctx, "tenant-a/clean-doc", cleanPayload, store.CleanMeta{
		ContentType: "application/pdf",
		Filename:    "clean.pdf",
		SHA256:      sha256Hex(cleanPayload),
	})
	if err != nil {
		t.Fatalf("PutClean failed: %v", err)
	}

	suspectPayload := []byte("SUSPECT-DOC-PAYLOAD-DO-NOT-RELEASE")
	qRef, err := objStore.PutQuarantine(ctx, "tenant-a/suspect-doc", suspectPayload)
	if err != nil {
		t.Fatalf("PutQuarantine failed: %v", err)
	}

	// Authorized opener decrypts both full quarantine ref and relative key cleanly.
	gotBytes, err := opener.OpenQuarantine(ctx, qRef)
	if err != nil {
		t.Fatalf("OpenQuarantine(%q) failed: %v", qRef, err)
	}
	if !bytes.Equal(gotBytes, suspectPayload) {
		t.Fatalf("OpenQuarantine bytes mismatch: got %q, want %q", gotBytes, suspectPayload)
	}
	gotShort, err := opener.OpenQuarantine(ctx, "tenant-a/suspect-doc")
	if err != nil {
		t.Fatalf("OpenQuarantine(short key) failed: %v", err)
	}
	if !bytes.Equal(gotShort, suspectPayload) {
		t.Fatalf("OpenQuarantine(short key) mismatch: got %q, want %q", gotShort, suspectPayload)
	}

	// Clean store isolation: OpenClean refuses quarantine ref and cleanDir has no quarantine artifact.
	if rc, _, err := objStore.OpenClean(ctx, qRef); err == nil {
		_ = rc.Close()
		t.Errorf("OpenClean(%q) succeeded, want rejection", qRef)
	}
	if _, err := opener.OpenQuarantine(ctx, cleanRef); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("OpenQuarantine(clean key %q) err = %v, want os.ErrNotExist", cleanRef, err)
	}
	if _, err := os.Stat(filepath.Join(cleanDir, "tenant-a", "suspect-doc.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("quarantine file leaked into cleanDir: %v", err)
	}

	// Traversal, malformed keys, and symlink escapes must fail closed.
	if err := os.Symlink(outsideFile, filepath.Join(quarantineDir, "tenant-a", "escape-link.enc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(quarantineDir, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	for _, badKey := range []string{
		"",
		".",
		"..",
		"quarantine",
		"quarantine/",
		"../clean/tenant-a/clean-doc",
		"quarantine/../../outside/outside-secret.bin",
		"/etc/passwd",
		"tenant-a\\suspect-doc",
		"tenant-a/escape-link.enc",
		"escape-dir/outside-secret.bin",
		"tenant-a/missing-doc",
	} {
		if _, err := opener.OpenQuarantine(ctx, badKey); err == nil {
			t.Errorf("OpenQuarantine(%q) succeeded, want fail-closed error", badKey)
		}
	}

	// Wrong key and tampered ciphertext must fail AEAD verification.
	wrongStore, err := store.NewLocalObjectStore(cleanDir, quarantineDir, randomAESKey(t))
	if err != nil {
		t.Fatalf("NewLocalObjectStore(wrongKey) failed: %v", err)
	}
	if _, err := wrongStore.OpenQuarantine(ctx, qRef); err == nil {
		t.Errorf("OpenQuarantine with wrong key succeeded, want AEAD error")
	}

	tamperedPath := filepath.Join(quarantineDir, "tenant-a", "suspect-doc.enc")
	sealed, err := os.ReadFile(tamperedPath)
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)-1] ^= 0xff
	if err := os.WriteFile(tamperedPath, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := opener.OpenQuarantine(ctx, qRef); err == nil {
		t.Errorf("OpenQuarantine on tampered ciphertext succeeded, want AEAD error")
	}

	// Cancelled context fails closed.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := opener.OpenQuarantine(cancelledCtx, qRef); !errors.Is(err, context.Canceled) {
		t.Errorf("OpenQuarantine(canceled ctx) err = %v, want context.Canceled", err)
	}
}

func TestAuditAndSandboxAll14FileTypes(t *testing.T) {
	ctx := context.Background()

	schemaBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema", "audit-schema.md"))
	if err != nil {
		t.Fatalf("read audit-schema.md: %v", err)
	}
	schemaText := string(schemaBytes)
	allowed := model.AllowedFileTypes()
	if len(allowed) != 14 {
		t.Fatalf("AllowedFileTypes() len = %d, want 14", len(allowed))
	}
	for _, ft := range allowed {
		if !strings.Contains(schemaText, "'"+string(ft)+"'") {
			t.Errorf("audit-schema.md missing file_type CHECK value %q", ft)
		}
	}

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit", "scans.db")
	jsonlPath := filepath.Join(tmpDir, "audit", "scans.jsonl")
	auditStore, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore failed: %v", err)
	}
	defer func() {
		if err := auditStore.Close(); err != nil {
			t.Errorf("auditStore.Close failed: %v", err)
		}
	}()

	baseTime := time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC)
	for i, ft := range allowed {
		ts := baseTime.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		scanID := fmt.Sprintf("scan-14-%02d", i)
		payloadHash := sha256Hex([]byte(string(ft)))
		rec := model.AuditRecord{
			ScanID:            scanID,
			Timestamp:         ts,
			Tenant:            "tenant-14",
			InputName:         "sample." + string(ft),
			FileType:          ft,
			SizeBytes:         int64(100 + i),
			OriginalSHA256:    payloadHash,
			DeliveredSHA256:   payloadHash,
			Verdict:           model.VerdictClean,
			Reason:            model.ReasonNone,
			EngineVersions:    []model.EngineVersion{{Engine: "clamd", Version: "1.5.4", Verdict: model.VerdictClean}},
			SignatureVersions: []string{"main:62"},
			StorageRef:        "tenant-14/" + scanID,
			Headers:           map[string]string{"X-Content-Type-Options": "nosniff"},
			DurationMS:        int64(5 + i),
		}
		if err := auditStore.Record(ctx, rec); err != nil {
			t.Fatalf("Record(%q, %q) failed: %v", scanID, ft, err)
		}

		jobID := fmt.Sprintf("job-14-%02d", i)
		job := model.SandboxJob{
			JobID:          jobID,
			ScanID:         scanID,
			Tenant:         "tenant-14",
			InputName:      "sample." + string(ft),
			FileType:       ft,
			QuarantineRef:  "quarantine/tenant-14/" + scanID + ".enc",
			OriginalSHA256: payloadHash,
			Status:         model.SandboxJobStatusPending,
			CreatedAt:      ts,
		}
		if err := auditStore.EnqueueSandboxJob(ctx, job); err != nil {
			t.Fatalf("EnqueueSandboxJob(%q, %q) failed: %v", jobID, ft, err)
		}
	}

	// Disallowed file_type must still fail closed.
	if err := auditStore.Record(ctx, model.AuditRecord{
		ScanID:    "scan-bad-type",
		Timestamp: baseTime.Format(time.RFC3339Nano),
		Tenant:    "tenant-14",
		InputName: "payload.exe",
		FileType:  model.FileType("exe"),
		Verdict:   model.VerdictBlocked,
		Reason:    model.ReasonWrongType,
	}); err == nil {
		t.Errorf("Record with disallowed file_type succeeded, want error")
	}

	recent, err := auditStore.ListRecent(ctx, 20, "tenant-14")
	if err != nil {
		t.Fatalf("ListRecent failed: %v", err)
	}
	if len(recent) != len(allowed) {
		t.Fatalf("ListRecent len = %d, want %d", len(recent), len(allowed))
	}
	for i, ft := range allowed {
		got := recent[len(allowed)-1-i]
		if got.FileType != ft {
			t.Errorf("ListRecent[%d].FileType = %q, want %q", len(allowed)-1-i, got.FileType, ft)
		}
	}

	jobs, err := auditStore.ListSandboxJobs(ctx, 20, "tenant-14", "")
	if err != nil {
		t.Fatalf("ListSandboxJobs failed: %v", err)
	}
	if len(jobs) != len(allowed) {
		t.Fatalf("ListSandboxJobs len = %d, want %d", len(jobs), len(allowed))
	}
	for i, ft := range allowed {
		got := jobs[len(allowed)-1-i]
		if got.FileType != ft {
			t.Errorf("ListSandboxJobs[%d].FileType = %q, want %q", len(allowed)-1-i, got.FileType, ft)
		}
	}
}

func TestLegacy6TypeSQLiteMigration(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit", "legacy.db")
	jsonlPath := filepath.Join(tmpDir, "audit", "scans.jsonl")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		t.Fatal(err)
	}

	// Seed a legacy 6-type SQLite database with historical rows and original indexes.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy db failed: %v", err)
	}
	if _, err := rawDB.Exec(legacy6TypeAuditDDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy 6-type db failed: %v", err)
	}

	// Discriminator: pre-migration CHECK must reject new file types such as xlsx.
	if _, err := rawDB.Exec(`
		INSERT INTO scans (scan_id, timestamp, tenant, input_name, file_type, size_bytes, verdict, duration_ms)
		VALUES ('pre-mig-fail', '2026-11-16T01:06:00Z', 'tenant-mig', 'sheet.xlsx', 'xlsx', 10, 'CLEAN', 1)
	`); err == nil {
		_ = rawDB.Close()
		t.Fatalf("legacy 6-type scans table accepted 'xlsx' before migration")
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close legacy rawDB failed: %v", err)
	}

	// OpenSQLiteAuditStore must migrate both tables cleanly in a transaction.
	auditStore, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("OpenSQLiteAuditStore on legacy db failed: %v", err)
	}

	// The migration itself (not the next open's IF NOT EXISTS DDL) must recreate the indexes.
	assertLegacyAuditIndexes(t, dbPath)

	// Historical rows must remain intact.
	legacyScans, err := auditStore.ListRecent(ctx, 10, "tenant-mig")
	if err != nil {
		t.Fatalf("ListRecent after migration failed: %v", err)
	}
	if len(legacyScans) != 2 || legacyScans[0].ScanID != "legacy-scan-2" || legacyScans[1].ScanID != "legacy-scan-1" ||
		legacyScans[1].FileType != model.FileTypePDF || legacyScans[1].StorageRef != "tenant-mig/legacy-scan-1" {
		t.Fatalf("legacy scans corrupted during migration: %+v", legacyScans)
	}
	legacyJob, err := auditStore.GetSandboxJob(ctx, "legacy-job-1")
	if err != nil {
		t.Fatalf("GetSandboxJob(legacy-job-1) after migration failed: %v", err)
	}
	if legacyJob.FileType != model.FileTypeDOCX || legacyJob.Detail != "legacy queued docx" {
		t.Fatalf("legacy sandbox_job corrupted during migration: %+v", legacyJob)
	}

	// All 8 new FileType values must persist to both scans and sandbox_jobs.
	newTypes := []model.FileType{
		model.FileTypeXLSX,
		model.FileTypeXLS,
		model.FileTypeDOC,
		model.FileTypePPT,
		model.FileTypePPTX,
		model.FileTypeTXT,
		model.FileTypeXML,
		model.FileTypeSVG,
	}
	tPost := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	for i, ft := range newTypes {
		ts := tPost.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		scanID := fmt.Sprintf("migrated-scan-%s", ft)
		if err := auditStore.Record(ctx, model.AuditRecord{
			ScanID:    scanID,
			Timestamp: ts,
			Tenant:    "tenant-mig",
			InputName: "new." + string(ft),
			FileType:  ft,
			SizeBytes: 256,
			Verdict:   model.VerdictClean,
			Reason:    model.ReasonNone,
		}); err != nil {
			t.Fatalf("Record(%q) after migration failed: %v", ft, err)
		}
		if err := auditStore.EnqueueSandboxJob(ctx, model.SandboxJob{
			JobID:     fmt.Sprintf("migrated-job-%s", ft),
			ScanID:    scanID,
			Tenant:    "tenant-mig",
			InputName: "new." + string(ft),
			FileType:  ft,
			Status:    model.SandboxJobStatusPending,
			CreatedAt: ts,
		}); err != nil {
			t.Fatalf("EnqueueSandboxJob(%q) after migration failed: %v", ft, err)
		}
	}

	if err := auditStore.Close(); err != nil {
		t.Fatalf("close migrated auditStore failed: %v", err)
	}

	// Reopening must be idempotent and preserve all legacy + new rows and indexes.
	reopened, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err != nil {
		t.Fatalf("reopen OpenSQLiteAuditStore after migration failed: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("reopened.Close failed: %v", err)
		}
	}()

	allScans, err := reopened.ListRecent(ctx, 20, "tenant-mig")
	if err != nil {
		t.Fatalf("reopened ListRecent failed: %v", err)
	}
	if len(allScans) != 10 {
		t.Fatalf("reopened ListRecent count = %d, want 10 (2 legacy + 8 new)", len(allScans))
	}
	allJobs, err := reopened.ListSandboxJobs(ctx, 20, "tenant-mig", "")
	if err != nil {
		t.Fatalf("reopened ListSandboxJobs failed: %v", err)
	}
	if len(allJobs) != 9 {
		t.Fatalf("reopened ListSandboxJobs count = %d, want 9 (1 legacy + 8 new)", len(allJobs))
	}

	verifyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open verifyDB failed: %v", err)
	}
	defer verifyDB.Close()

	for _, table := range []string{"scans", "sandbox_jobs"} {
		var tableSQL string
		if err := verifyDB.QueryRow("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&tableSQL); err != nil {
			t.Fatalf("query sqlite_master for %s failed: %v", table, err)
		}
		if !strings.Contains(tableSQL, "'xlsx'") || !strings.Contains(tableSQL, "'svg'") {
			t.Errorf("migrated %s DDL missing new file_type CHECK values: %s", table, tableSQL)
		}
	}

	var tempCount int
	if err := verifyDB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE '%\\_new' ESCAPE '\\'").Scan(&tempCount); err != nil {
		t.Fatalf("check temp tables failed: %v", err)
	}
	if tempCount != 0 {
		t.Errorf("unexpected leftover *_new tables after migration: %d", tempCount)
	}

	assertLegacyAuditIndexes(t, dbPath)
}

// legacy6TypeAuditDDL seeds an audit database as written before the 14-type
// file_type CHECK, with historical rows and the original indexes.
const legacy6TypeAuditDDL = `
CREATE TABLE scans (
    scan_id                 TEXT PRIMARY KEY,
    timestamp               TEXT NOT NULL,
    tenant                  TEXT NOT NULL,
    input_name              TEXT NOT NULL,
    file_type               TEXT NOT NULL CHECK (file_type IN ('', 'pdf', 'docx', 'html', 'markdown', 'jpeg', 'png')),
    size_bytes              INTEGER NOT NULL CHECK (size_bytes >= 0),
    original_sha256         TEXT NOT NULL DEFAULT '',
    delivered_sha256        TEXT NOT NULL DEFAULT '',
    verdict                 TEXT NOT NULL CHECK (verdict IN ('CLEAN', 'BLOCKED', 'INFECTED', 'SUSPECT', 'ERROR')),
    reason                  TEXT NOT NULL DEFAULT '' CHECK (reason IN (
                                '', 'malware', 'macros', 'active_content', 'encrypted',
                                'oversize', 'wrong_type', 'stale_signatures',
                                'path_rejected', 'unrebuildable', 'scanner_error'
                            )),
    threat_rule             TEXT NOT NULL DEFAULT '',
    engine_versions_json    TEXT NOT NULL DEFAULT '[]',
    signature_versions_json TEXT NOT NULL DEFAULT '[]',
    storage_ref             TEXT NOT NULL DEFAULT '',
    quarantine_ref          TEXT NOT NULL DEFAULT '',
    headers_json            TEXT NOT NULL DEFAULT '{}',
    duration_ms             INTEGER NOT NULL CHECK (duration_ms >= 0),
    detail                  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_scans_timestamp ON scans (timestamp DESC);
CREATE INDEX idx_scans_tenant_timestamp ON scans (tenant, timestamp DESC);
CREATE INDEX idx_scans_verdict_timestamp ON scans (verdict, timestamp DESC);
CREATE INDEX idx_scans_original_sha256 ON scans (original_sha256);

CREATE TABLE sandbox_jobs (
    job_id           TEXT PRIMARY KEY,
    scan_id          TEXT NOT NULL,
    tenant           TEXT NOT NULL,
    input_name       TEXT NOT NULL,
    file_type        TEXT NOT NULL CHECK (file_type IN ('', 'pdf', 'docx', 'html', 'markdown', 'jpeg', 'png')),
    quarantine_ref   TEXT NOT NULL DEFAULT '',
    storage_ref      TEXT NOT NULL DEFAULT '',
    original_sha256  TEXT NOT NULL DEFAULT '',
    delivered_sha256 TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL CHECK (status IN ('pending', 'running', 'clean', 'malicious', 'blocked', 'error')),
    verdict          TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('', 'CLEAN', 'BLOCKED', 'INFECTED', 'SUSPECT', 'ERROR')),
    reason           TEXT NOT NULL DEFAULT '' CHECK (reason IN (
                         '', 'malware', 'macros', 'active_content', 'encrypted',
                         'oversize', 'wrong_type', 'stale_signatures',
                         'path_rejected', 'unrebuildable', 'scanner_error'
                     )),
    threat_rule      TEXT NOT NULL DEFAULT '',
    detail           TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    completed_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_sandbox_jobs_status_created ON sandbox_jobs (status, created_at ASC);
CREATE INDEX idx_sandbox_jobs_tenant_created ON sandbox_jobs (tenant, created_at DESC);
CREATE INDEX idx_sandbox_jobs_scan_id ON sandbox_jobs (scan_id);

INSERT INTO scans (
    scan_id, timestamp, tenant, input_name, file_type, size_bytes,
    original_sha256, delivered_sha256, verdict, reason, threat_rule,
    engine_versions_json, signature_versions_json, storage_ref,
    quarantine_ref, headers_json, duration_ms, detail
) VALUES
    ('legacy-scan-1', '2026-11-16T01:00:00Z', 'tenant-mig', 'old.pdf', 'pdf', 2048, 'hash1', 'hash2', 'CLEAN', '', '', '[]', '[]', 'tenant-mig/legacy-scan-1', '', '{}', 11, 'legacy pdf'),
    ('legacy-scan-2', '2026-11-16T01:05:00Z', 'tenant-mig', 'bad.bin', '', 0, '', '', 'BLOCKED', 'wrong_type', 'Intake.Extension', '[]', '[]', '', 'quarantine/tenant-mig/legacy-scan-2.enc', '{}', 4, 'legacy unknown');

INSERT INTO sandbox_jobs (
    job_id, scan_id, tenant, input_name, file_type, quarantine_ref,
    original_sha256, status, detail, created_at, updated_at
) VALUES
    ('legacy-job-1', 'legacy-scan-1', 'tenant-mig', 'old.docx', 'docx', 'quarantine/tenant-mig/legacy-job-1.enc', 'hash3', 'pending', 'legacy queued docx', '2026-11-16T01:01:00Z', '2026-11-16T01:01:00Z');
`

var legacyAuditIndexes = []string{
	"idx_scans_timestamp",
	"idx_scans_tenant_timestamp",
	"idx_scans_verdict_timestamp",
	"idx_scans_original_sha256",
	"idx_sandbox_jobs_status_created",
	"idx_sandbox_jobs_tenant_created",
	"idx_sandbox_jobs_scan_id",
}

func assertLegacyAuditIndexes(t *testing.T, dbPath string) {
	t.Helper()
	verifyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open index verifyDB failed: %v", err)
	}
	defer verifyDB.Close()
	for _, idx := range legacyAuditIndexes {
		var found string
		if err := verifyDB.QueryRow("SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?", idx).Scan(&found); err != nil {
			t.Errorf("missing expected index %q after migration: %v", idx, err)
		}
	}
}

func TestLegacyMigrationRollsBackBothTablesOnFailure(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit", "legacy-broken.db")
	jsonlPath := filepath.Join(tmpDir, "audit", "scans.jsonl")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		t.Fatal(err)
	}

	// sandbox_jobs lacks completed_at, so its rebuild (after scans) fails mid-transaction.
	const completedAtColumn = ",\n    completed_at     TEXT NOT NULL DEFAULT ''"
	brokenDDL := strings.Replace(legacy6TypeAuditDDL, completedAtColumn, "", 1)
	if brokenDDL == legacy6TypeAuditDDL {
		t.Fatalf("test setup: completed_at column not found in legacy DDL")
	}
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy db failed: %v", err)
	}
	if _, err := rawDB.Exec(brokenDDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed broken legacy db failed: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close legacy rawDB failed: %v", err)
	}

	auditStore, err := store.OpenSQLiteAuditStore(dbPath, jsonlPath)
	if err == nil {
		_ = auditStore.Close()
		t.Fatalf("OpenSQLiteAuditStore on db with incomplete sandbox_jobs succeeded, want migration error")
	}
	if !strings.Contains(err.Error(), "migrate file_type checks") {
		t.Fatalf("OpenSQLiteAuditStore err = %v, want migrate file_type checks error", err)
	}

	verifyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open verifyDB failed: %v", err)
	}
	defer verifyDB.Close()

	// scans was rebuilt first inside the same transaction; it must be rolled back too.
	for _, table := range []string{"scans", "sandbox_jobs"} {
		var tableSQL string
		if err := verifyDB.QueryRow("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&tableSQL); err != nil {
			t.Fatalf("query sqlite_master for %s failed: %v", table, err)
		}
		if strings.Contains(tableSQL, "'xlsx'") {
			t.Errorf("%s DDL widened despite failed migration (partial commit): %s", table, tableSQL)
		}
	}
	var scanCount, jobCount, tempCount int
	if err := verifyDB.QueryRow("SELECT COUNT(*) FROM scans").Scan(&scanCount); err != nil {
		t.Fatalf("count scans failed: %v", err)
	}
	if err := verifyDB.QueryRow("SELECT COUNT(*) FROM sandbox_jobs").Scan(&jobCount); err != nil {
		t.Fatalf("count sandbox_jobs failed: %v", err)
	}
	if scanCount != 2 || jobCount != 1 {
		t.Errorf("rows after rolled-back migration: scans=%d sandbox_jobs=%d, want 2 and 1", scanCount, jobCount)
	}
	if err := verifyDB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE '%\\_new' ESCAPE '\\'").Scan(&tempCount); err != nil {
		t.Fatalf("check temp tables failed: %v", err)
	}
	if tempCount != 0 {
		t.Errorf("leftover *_new tables after rolled-back migration: %d", tempCount)
	}
	assertLegacyAuditIndexes(t, dbPath)
}
