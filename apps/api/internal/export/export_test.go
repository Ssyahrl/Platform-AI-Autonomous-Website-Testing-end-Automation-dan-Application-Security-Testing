package export

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/sentriq/sentriq/apps/api/internal/defect"
	"github.com/sentriq/sentriq/apps/api/internal/securityfinding"
	"github.com/sentriq/sentriq/apps/api/internal/sourceaudit"
	"github.com/sentriq/sentriq/apps/api/internal/testcase"
)

func TestCSVFormulaInjectionNeutralizationAndUTF8Normalization(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	items := []defect.Defect{
		{
			ID:               "11111111-1111-4111-8111-111111111111",
			ProjectID:        "22222222-2222-4222-8222-222222222222",
			SourceType:       defect.SourceManual,
			Title:            "=CMD|' /C calc'!A0",
			DefectType:       defect.DefectTypeUI,
			Priority:         defect.PriorityHigh,
			Status:           defect.StatusOpen,
			Description:      "+1+1\x00bad\xffutf8",
			ExpectedBehavior: "-2+3",
			ActualBehavior:   "  @SUM(1,2)",
			TriageNote:       "\t=1+1",
			CreatedAt:        now,
			UpdatedAt:        now,
		},
	}
	tbl := BuildDefectsTable(items)
	var buf bytes.Buffer
	if err := WriteCSV(&buf, tbl); err != nil {
		t.Fatalf("WriteCSV failed: %v", err)
	}

	r := csv.NewReader(&buf)
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse generated CSV: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 CSV rows (header + 1), got %d", len(records))
	}
	row := records[1]
	// title (col 3), description (col 11), expected (col 12), actual (col 13), triage_note (col 14)
	if !strings.HasPrefix(row[3], "'=") {
		t.Fatalf("expected leading '=' formula neutralized, got %q", row[3])
	}
	if !strings.HasPrefix(row[11], "'+") || strings.ContainsRune(row[11], 0) {
		t.Fatalf("expected leading '+' neutralized and NUL stripped, got %q", row[11])
	}
	if !strings.HasPrefix(row[12], "'-") {
		t.Fatalf("expected leading '-' neutralized, got %q", row[12])
	}
	if !strings.HasPrefix(row[13], "'  @") {
		t.Fatalf("expected leading whitespace + '@' neutralized, got %q", row[13])
	}
	if !strings.HasPrefix(row[14], "'\t") {
		t.Fatalf("expected leading tab neutralized, got %q", row[14])
	}
}

func TestXLSXWritesExplicitStringCellsNeverFormulaCells(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	tbl := BuildSecurityFindingsTable([]securityfinding.Finding{
		{
			ID:                "11111111-1111-4111-8111-111111111111",
			ProjectID:         "22222222-2222-4222-8222-222222222222",
			ExecutionResultID: "33333333-3333-4333-8333-333333333333",
			ToolSource:        securityfinding.ToolZAP,
			RuleOrTemplateID:  "10021",
			Title:             "=HYPERLINK(\"http://evil.local\",\"Click\")",
			Severity:          securityfinding.SeverityHigh,
			Confidence:        securityfinding.ConfidenceHigh,
			AffectedURL:       "https://app.example.test/?q==1+1",
			Status:            securityfinding.StatusOpen,
			EvidenceSnippet:   "+cmd|' /C calc'!A0\x00",
			CreatedAt:         now,
			UpdatedAt:         now,
		},
	})

	var buf bytes.Buffer
	if err := WriteXLSX(&buf, tbl); err != nil {
		t.Fatalf("WriteXLSX failed: %v", err)
	}

	// 1. Inspect raw OOXML zip entry for sheet1.xml to guarantee ZERO <f> formula elements!
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("open xlsx zip: %v", err)
	}
	var sheetXML string
	for _, f := range zr.File {
		if f.Name == "xl/worksheets/sheet1.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open sheet1.xml: %v", err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			sheetXML = string(b)
		}
	}
	if sheetXML == "" {
		t.Fatal("missing xl/worksheets/sheet1.xml")
	}
	if strings.Contains(sheetXML, "<f>") || strings.Contains(sheetXML, "<f ") {
		t.Fatalf("sheet1.xml unexpectedly contains formula element <f>: %s", sheetXML)
	}

	// 2. Verify Excelize reads back exact literal string without formula evaluation.
	xf, err := excelize.OpenReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("excelize OpenReader: %v", err)
	}
	defer func() { _ = xf.Close() }()

	formula, err := xf.GetCellFormula("SecurityFindings", "F2")
	if err != nil {
		t.Fatalf("GetCellFormula F2: %v", err)
	}
	if formula != "" {
		t.Fatalf("expected empty formula for F2, got %q", formula)
	}
	val, err := xf.GetCellValue("SecurityFindings", "F2")
	if err != nil {
		t.Fatalf("GetCellValue F2: %v", err)
	}
	if val != `=HYPERLINK("http://evil.local","Click")` {
		t.Fatalf("unexpected literal string cell F2: %q", val)
	}
}

func TestExportAllTablesCSVAndXLSXRoundTrip(t *testing.T) {
	now := time.Now().UTC()
	sev := sourceaudit.SeverityMedium
	ls, le := 10, 12

	tcTbl := BuildTestCasesTable([]testcase.TestCase{
		{
			ID:                    "11111111-1111-4111-8111-111111111111",
			TestCaseCode:          "TC-001",
			Title:                 "Login positive",
			Classification:        testcase.ClassificationPositive,
			SourceType:            testcase.SourceManual,
			ReviewStatus:          testcase.ReviewApproved,
			Priority:              testcase.PriorityHigh,
			LatestExecutionStatus: "PASS",
			TargetID:              "22222222-2222-4222-8222-222222222222",
			ExpectedResult:        "Redirect to dashboard",
			IsEnabled:             true,
			OrderIndex:            1,
			CreatedBy:             "33333333-3333-4333-8333-333333333333",
			CreatedAt:             now,
			UpdatedAt:             now,
		},
	})
	safTbl := BuildSourceAuditFindingsTable([]sourceaudit.Finding{
		{
			ID:                "44444444-4444-4444-8444-444444444444",
			ProjectID:         "22222222-2222-4222-8222-222222222222",
			ExecutionResultID: "33333333-3333-4333-8333-333333333333",
			CommitSHA:         "abcdef0123456789abcdef0123456789abcdef01",
			AnalyzerSource:    "semgrep",
			FindingCategory:   sourceaudit.CategoryRiskyPattern,
			Verdict:           sourceaudit.VerdictConfirmed,
			Severity:          &sev,
			Status:            sourceaudit.StatusOpen,
			Title:             "Unsafe HTML render",
			FilePath:          "src/app.ts",
			LineStart:         &ls,
			LineEnd:           &le,
			CreatedAt:         now,
			UpdatedAt:         now,
		},
	})

	for _, tbl := range []Table{tcTbl, safTbl} {
		for _, format := range []string{FormatCSV, FormatXLSX} {
			var b bytes.Buffer
			if err := Write(&b, format, tbl); err != nil {
				t.Fatalf("Write(%s, %s) failed: %v", tbl.SheetName, format, err)
			}
			if b.Len() == 0 {
				t.Fatalf("empty output for %s %s", tbl.SheetName, format)
			}
		}
	}
	if _, err := NormalizeFormat("pdf"); err == nil {
		t.Fatal("expected unsupported format error for pdf")
	}
}
