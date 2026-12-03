package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// HelpOption is one row of the --help panel. Default is rendered only when it
// changes behaviour, and Required drives the leading asterisk.
type HelpOption struct {
	Flag        string
	Meta        string
	Description string
	Default     string
	Required    bool
}

// Help is the complete description of the command surface, kept separate from
// the flag registry so the panel can group and colour entries freely.
type Help struct {
	Title     string
	Tagline   string
	Usage     string
	InputNote string
	Options   []HelpOption
	Footer    []string
}

// PrintHelp draws the coloured, boxed help panel. Colour is disabled for
// pipes, NO_COLOR, TERM=dumb, and anything that is not a terminal.
func PrintHelp(w io.Writer, help Help) {
	color := helpColorsEnabled(w)
	paint := func(style, value string) string {
		if !color || value == "" {
			return value
		}
		return style + value + ColorReset
	}

	boxWidth := terminalWidth()
	if boxWidth < 60 {
		boxWidth = 60
	}
	if boxWidth > 118 {
		boxWidth = 118
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s %s\n", paint(ColorMauve+ColorBold, help.Title), paint(ColorSubtext, help.Tagline))
	fmt.Fprintf(w, "  %s %s\n\n", paint(ColorMauve+ColorBold, "Usage:"), paint(ColorGreen, help.Usage))

	nameWidth := 0
	for _, option := range help.Options {
		width := visibleLength(option.Flag)
		if option.Meta != "" {
			width += 1 + visibleLength(option.Meta)
		}
		if width > nameWidth {
			nameWidth = width
		}
	}
	nameWidth++

	contentWidth := boxWidth - 4
	descWidth := contentWidth - nameWidth - 4
	if descWidth < 24 {
		descWidth = 24
	}

	border := func(value string) string { return paint(ColorMauve, value) }
	writeDivider := func() {
		fmt.Fprintln(w, border("├"+strings.Repeat("─", boxWidth-2)+"┤"))
	}

	topLabel := "Options"
	dashes := boxWidth - 2 - (3 + len(topLabel))
	fmt.Fprintln(w, border("╭─ ")+paint(ColorMauve+ColorBold, topLabel)+border(" "+strings.Repeat("─", dashes)+"╮"))

	if help.InputNote != "" {
		textWidth := contentWidth - 2
		lines := wrapWords(help.InputNote, textWidth)
		for i, line := range lines {
			marker := " "
			if i == 0 {
				marker = paint(ColorPeach+ColorBold, "*")
			}
			fmt.Fprintf(w, "%s %s %s%s %s\n",
				border("│"), marker, paint(ColorYellow, line),
				strings.Repeat(" ", textWidth-visibleLength(line)), border("│"))
		}
		writeDivider()
	}

	for _, option := range help.Options {
		description := option.Description
		if option.Default != "" {
			description += fmt.Sprintf(" (default: %s)", option.Default)
		}
		if option.Required {
			description += " [required]"
		}

		nameCell := option.Meta
		if nameCell != "" {
			nameCell = " " + nameCell
		}
		namePadding := nameWidth - visibleLength(option.Flag) - visibleLength(nameCell)

		lines := wrapWords(description, descWidth)
		for i, line := range lines {
			marker := " "
			flagCell := strings.Repeat(" ", nameWidth) + "  "
			if i == 0 {
				if option.Required {
					marker = paint(ColorPeach+ColorBold, "*")
				}
				flagCell = paint(ColorBlue+ColorBold, option.Flag) +
					paint(ColorSubtext, nameCell) +
					strings.Repeat(" ", namePadding) + "  "
			}
			fmt.Fprintf(w, "%s %s %s%s%s %s\n",
				border("│"), marker, flagCell, line,
				strings.Repeat(" ", descWidth-visibleLength(line)), border("│"))
		}
	}

	fmt.Fprintln(w, border("╰"+strings.Repeat("─", boxWidth-2)+"╯"))

	if len(help.Footer) > 0 {
		fmt.Fprintln(w)
		for _, line := range help.Footer {
			fmt.Fprintf(w, "  %s\n", paint(ColorSubtext, line))
		}
	}
	fmt.Fprintln(w)
}

func helpColorsEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	if os.Getenv("FORCE_COLOR") != "" {
		return true
	}
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
