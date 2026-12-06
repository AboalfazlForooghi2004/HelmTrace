package report

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// tableColumn describes one column of a terminal table. Flexible columns are
// shrunk (and their cells wrapped) to fit the available terminal width; fixed
// columns keep their natural width so short, high-signal values stay intact.
type tableColumn struct {
	header string
	min    int
	flex   bool
	align  string // "left" (default) or "right"
}

const tableGap = "  "

// renderTable writes an aligned table and reports whether it fit. When even the
// minimum column widths do not fit, renderTable writes nothing and returns
// false so the caller can fall back to a stacked layout. Cells are wrapped, never
// truncated, so identifiers and names survive narrow terminals and redirected
// output.
func renderTable(w io.Writer, columns []tableColumn, rows [][]string, maxWidth int, style func(col int, text string, header bool) string) bool {
	widths, ok := layoutTable(columns, rows, maxWidth)
	if !ok {
		return false
	}

	header := make([]string, len(columns))
	for i, c := range columns {
		header[i] = strings.ToUpper(c.header)
	}
	writeTableLine(w, columns, header, widths, style, true)

	separators := make([]string, len(columns))
	for i := range columns {
		separators[i] = strings.Repeat("-", widths[i])
	}
	writeTableLine(w, columns, separators, widths, style, false)

	for _, row := range rows {
		writeTableRow(w, columns, row, widths, style)
	}
	return true
}

// layoutTable computes per-column widths. Fixed columns keep their natural
// width; flexible columns start at their minimum and share any remaining width
// in proportion to their natural content, capped at their natural width.
func layoutTable(columns []tableColumn, rows [][]string, maxWidth int) ([]int, bool) {
	natural := make([]int, len(columns))
	for i, c := range columns {
		natural[i] = runeLen(c.header)
		if c.min > natural[i] {
			natural[i] = c.min
		}
	}
	for _, row := range rows {
		for i := range columns {
			if i < len(row) && runeLen(row[i]) > natural[i] {
				natural[i] = runeLen(row[i])
			}
		}
	}

	widths := append([]int(nil), natural...)
	if tableWidth(widths) <= maxWidth {
		return widths, true
	}

	var flex []int
	fixedTotal := 0
	for i, c := range columns {
		if c.flex {
			flex = append(flex, i)
		} else {
			fixedTotal += natural[i]
		}
	}
	if len(flex) == 0 {
		return nil, false
	}

	avail := maxWidth - fixedTotal - runeLen(tableGap)*(len(columns)-1)
	minTotal := 0
	naturalExcess := 0
	for _, i := range flex {
		minTotal += columns[i].min
		if natural[i] > columns[i].min {
			naturalExcess += natural[i] - columns[i].min
		}
	}
	if avail < minTotal {
		return nil, false
	}

	remaining := avail - minTotal
	for _, i := range flex {
		widths[i] = columns[i].min
		if naturalExcess > 0 && remaining > 0 {
			excess := natural[i] - columns[i].min
			share := excess * remaining / naturalExcess
			if share > excess {
				share = excess
			}
			widths[i] += share
		}
	}

	// Distribute integer-rounding remainders to flexible columns that are still
	// below their natural width. Extra space is harmless when no column needs it.
	leftover := maxWidth - tableWidth(widths)
	for leftover > 0 {
		grew := false
		for _, i := range flex {
			if leftover == 0 {
				break
			}
			if widths[i] < natural[i] {
				widths[i]++
				leftover--
				grew = true
			}
		}
		if !grew {
			break
		}
	}
	return widths, true
}

func tableWidth(widths []int) int {
	total := runeLen(tableGap) * (len(widths) - 1)
	for _, w := range widths {
		total += w
	}
	return total
}

func writeTableLine(w io.Writer, columns []tableColumn, cells []string, widths []int, style func(int, string, bool) string, header bool) {
	var b strings.Builder
	for i := range columns {
		if i > 0 {
			b.WriteString(tableGap)
		}
		cell := ""
		if i < len(cells) {
			cell = cells[i]
		}
		padded := padCell(cell, widths[i], columns[i].align)
		if style != nil {
			padded = style(i, padded, header)
		}
		b.WriteString(padded)
	}
	fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
}

func writeTableRow(w io.Writer, columns []tableColumn, row []string, widths []int, style func(int, string, bool) string) {
	wrapped := make([][]string, len(columns))
	height := 1
	for i := range columns {
		cell := ""
		if i < len(row) {
			cell = row[i]
		}
		wrapped[i] = wrapCell(cell, widths[i])
		if len(wrapped[i]) > height {
			height = len(wrapped[i])
		}
	}
	for line := 0; line < height; line++ {
		cells := make([]string, len(columns))
		for i := range columns {
			if line < len(wrapped[i]) {
				cells[i] = wrapped[i][line]
			}
		}
		writeTableLine(w, columns, cells, widths, style, false)
	}
}

// wrapCell word-wraps s to width, hard-splitting tokens longer than width so
// long resource names and titles never break the table or get truncated.
func wrapCell(s string, width int) []string {
	if width <= 0 {
		return []string{s}
	}
	if s == "" {
		return []string{""}
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" {
			if runeLen(line)+1+runeLen(word) <= width {
				line += " " + word
				continue
			}
			lines = append(lines, line)
			line = ""
		}
		for runeLen(word) > width {
			chunk, rest := splitRunes(word, width)
			lines = append(lines, chunk)
			word = rest
		}
		line = word
	}
	if line != "" {
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func splitRunes(s string, n int) (string, string) {
	count := 0
	for i := range s {
		if count == n {
			return s[:i], s[i:]
		}
		count++
	}
	return s, ""
}

func padRight(s string, width int) string {
	if n := width - runeLen(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

func padCell(s string, width int, align string) string {
	if n := width - runeLen(s); n > 0 {
		if align == "right" {
			return strings.Repeat(" ", n) + s
		}
		return s + strings.Repeat(" ", n)
	}
	return s
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }
