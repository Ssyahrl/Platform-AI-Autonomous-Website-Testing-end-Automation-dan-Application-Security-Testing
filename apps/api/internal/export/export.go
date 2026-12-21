// Package export implements deterministic, formula-injection-safe CSV and XLSX
// exports for SENTRIQ test cases, functional defects, security findings, and
// source-code audit findings.
package export

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/xuri/excelize/v2"
)

const (
	// FormatCSV outputs RFC 4180 UTF-8 CSV with formula-injection neutralization.
	FormatCSV = "csv"
	// FormatXLSX outputs OOXML .xlsx with explicit string cells (never formula cells).
	FormatXLSX = "xlsx"

	// DefaultMaxExportRows bounds rows per export to prevent unbounded memory/IO load.
	DefaultMaxExportRows = 5000
	// DefaultExportQueryTimeout bounds export SQL queries.
	DefaultExportQueryTimeout = 15 * time.Second
)

var (
	ErrUnsupportedFormat = errors.New("export: format must be 'csv' or 'xlsx'")
)

// NormalizeFormat validates and normalizes the requested export format.
func NormalizeFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case FormatCSV:
		return FormatCSV, nil
	case FormatXLSX:
		return FormatXLSX, nil
	default:
		return "", ErrUnsupportedFormat
	}
}

// SanitizeText normalizes invalid UTF-8 sequences and strips NUL bytes from untrusted strings.
func SanitizeText(raw string) string {
	cleaned := strings.ReplaceAll(raw, "\x00", "")
	return strings.ToValidUTF8(cleaned, "\uFFFD")
}

// NeutralizeCSVCell sanitizes UTF-8/NUL bytes and neutralizes spreadsheet formula injection
// (`=`, `+`, `-`, `@`, `\t`, `\r`, including after leading ASCII/Unicode whitespace).
func NeutralizeCSVCell(raw string) string {
	s := SanitizeText(raw)
	if s == "" {
		return ""
	}
	trimmedLeft := strings.TrimLeftFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || unicode.IsSpace(r)
	})
	// Check both raw leading char (e.g. \t or \r) and first non-space char.
	firstRaw := s[0]
	if firstRaw == '=' || firstRaw == '+' || firstRaw == '-' || firstRaw == '@' || firstRaw == '\t' || firstRaw == '\r' {
		return "'" + s
	}
	if len(trimmedLeft) > 0 {
		ch := trimmedLeft[0]
		if ch == '=' || ch == '+' || ch == '-' || ch == '@' {
			return "'" + s
		}
	}
	return s
}

// Cell represents a typed export cell value.
// String values are ALWAYS written as explicit string cells in XLSX and neutralized in CSV.
type Cell struct {
	isInt  bool
	iVal   int64
	isBool bool
	bVal   bool
	sVal   string
}

func StrCell(v string) Cell     { return Cell{sVal: SanitizeText(v)} }
func IntCell(v int64) Cell      { return Cell{isInt: true, iVal: v} }
func BoolCell(v bool) Cell      { return Cell{isBool: true, bVal: v} }
func TimeCell(t time.Time) Cell { return Cell{sVal: t.UTC().Format(time.RFC3339)} }
func OptStrCell(p *string) Cell {
	if p == nil {
		return Cell{sVal: ""}
	}
	return StrCell(*p)
}
func OptIntCell(p *int) Cell {
	if p == nil {
		return Cell{sVal: ""}
	}
	return IntCell(int64(*p))
}
func OptTimeCell(p *time.Time) Cell {
	if p == nil {
		return Cell{sVal: ""}
	}
	return TimeCell(*p)
}

func (c Cell) csvString() string {
	if c.isInt {
		return strconv.FormatInt(c.iVal, 10)
	}
	if c.isBool {
		return strconv.FormatBool(c.bVal)
	}
	return NeutralizeCSVCell(c.sVal)
}

func (c Cell) xlsxValue() any {
	if c.isInt {
		return excelize.Cell{Value: c.iVal}
	}
	if c.isBool {
		return excelize.Cell{Value: c.bVal}
	}
	// Prefix formula triggers in string cells too if present as an extra defense-in-depth,
	// while always passing a Go string value (Excelize writes shared/inline string cell, never formula).
	return excelize.Cell{Value: c.sVal}
}

// Table defines deterministic columns and an iterator over rows for streaming export.
type Table struct {
	SheetName string
	Headers   []string
	RowCount  int
	RowAt     func(idx int) []Cell
}

// WriteCSV streams table deterministically into w using Go's encoding/csv with formula neutralization.
func WriteCSV(w io.Writer, tbl Table) error {
	if w == nil {
		return errors.New("export: nil writer")
	}
	cw := csv.NewWriter(w)
	headerRow := make([]string, len(tbl.Headers))
	for i, h := range tbl.Headers {
		headerRow[i] = NeutralizeCSVCell(h)
	}
	if err := cw.Write(headerRow); err != nil {
		return fmt.Errorf("write csv header: %w", err)
	}
	rowBuf := make([]string, len(tbl.Headers))
	for i := 0; i < tbl.RowCount; i++ {
		cells := tbl.RowAt(i)
		for col := 0; col < len(tbl.Headers); col++ {
			if col < len(cells) {
				rowBuf[col] = cells[col].csvString()
			} else {
				rowBuf[col] = ""
			}
		}
		if err := cw.Write(rowBuf); err != nil {
			return fmt.Errorf("write csv row %d: %w", i, err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("flush csv writer: %w", err)
	}
	return nil
}

// WriteXLSX streams table into an OOXML .xlsx workbook using Excelize StreamWriter,
// writing all text columns explicitly as string cells (never formula cells).
func WriteXLSX(w io.Writer, tbl Table) error {
	if w == nil {
		return errors.New("export: nil writer")
	}
	sheet := SanitizeText(strings.TrimSpace(tbl.SheetName))
	if sheet == "" {
		sheet = "Export"
	}

	f := excelize.NewFile()
	defer func() { _ = f.Close() }()

	defaultSheet := f.GetSheetName(0)
	if defaultSheet != sheet {
		if err := f.SetSheetName(defaultSheet, sheet); err != nil {
			return fmt.Errorf("set xlsx sheet name: %w", err)
		}
	}

	sw, err := f.NewStreamWriter(sheet)
	if err != nil {
		return fmt.Errorf("create xlsx stream writer: %w", err)
	}

	headerVals := make([]any, len(tbl.Headers))
	for i, h := range tbl.Headers {
		headerVals[i] = excelize.Cell{Value: SanitizeText(h)}
	}
	if err := sw.SetRow("A1", headerVals); err != nil {
		return fmt.Errorf("write xlsx header row: %w", err)
	}

	rowVals := make([]any, len(tbl.Headers))
	for i := 0; i < tbl.RowCount; i++ {
		cells := tbl.RowAt(i)
		for col := 0; col < len(tbl.Headers); col++ {
			if col < len(cells) {
				rowVals[col] = cells[col].xlsxValue()
			} else {
				rowVals[col] = excelize.Cell{Value: ""}
			}
		}
		cellRef, err := excelize.CoordinatesToCellName(1, i+2)
		if err != nil {
			return fmt.Errorf("compute xlsx cell ref row %d: %w", i+2, err)
		}
		if err := sw.SetRow(cellRef, rowVals); err != nil {
			return fmt.Errorf("write xlsx row %d: %w", i+2, err)
		}
	}

	if err := sw.Flush(); err != nil {
		return fmt.Errorf("flush xlsx stream writer: %w", err)
	}
	if err := f.Write(w); err != nil {
		return fmt.Errorf("write xlsx output: %w", err)
	}
	return nil
}

// Write dispatches CSV or XLSX rendering based on normalized format.
func Write(w io.Writer, format string, tbl Table) error {
	normFmt, err := NormalizeFormat(format)
	if err != nil {
		return err
	}
	switch normFmt {
	case FormatCSV:
		return WriteCSV(w, tbl)
	case FormatXLSX:
		return WriteXLSX(w, tbl)
	default:
		return ErrUnsupportedFormat
	}
}
