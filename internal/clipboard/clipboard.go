package clipboard

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
)

var ErrUnsupported = errors.New("clipboard command not found")

// Write copies text to the operating system clipboard using common platform tools.
func Write(ctx context.Context, text string) error {
	for _, candidate := range writeCandidates() {
		if _, err := exec.LookPath(candidate.name); err != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, candidate.name, candidate.args...)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			return err
		}
		if _, err := stdin.Write([]byte(text)); err != nil {
			_ = stdin.Close()
			_ = cmd.Wait()
			return err
		}
		if err := stdin.Close(); err != nil {
			_ = cmd.Wait()
			return err
		}
		return cmd.Wait()
	}
	return ErrUnsupported
}

// Read returns text from the operating system clipboard using common platform tools.
func Read(ctx context.Context) (string, error) {
	for _, candidate := range readCandidates() {
		if _, err := exec.LookPath(candidate.name); err != nil {
			continue
		}
		output, err := exec.CommandContext(ctx, candidate.name, candidate.args...).Output()
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(output), "\r\n"), nil
	}
	return "", ErrUnsupported
}

type commandCandidate struct {
	name string
	args []string
}

func writeCandidates() []commandCandidate {
	switch runtime.GOOS {
	case "darwin":
		return []commandCandidate{{name: "pbcopy"}}
	case "windows":
		return []commandCandidate{
			{name: "clip.exe"},
			{name: "powershell.exe", args: []string{"-NoProfile", "-Command", "Set-Clipboard"}},
		}
	default:
		return []commandCandidate{
			{name: "wl-copy"},
			{name: "xclip", args: []string{"-selection", "clipboard"}},
			{name: "xsel", args: []string{"--clipboard", "--input"}},
			{name: "clip.exe"},
			{name: "powershell.exe", args: []string{"-NoProfile", "-Command", "Set-Clipboard"}},
		}
	}
}

func readCandidates() []commandCandidate {
	switch runtime.GOOS {
	case "darwin":
		return []commandCandidate{{name: "pbpaste"}}
	case "windows":
		return []commandCandidate{
			{name: "powershell.exe", args: []string{"-NoProfile", "-Command", "Get-Clipboard -Raw"}},
		}
	default:
		return []commandCandidate{
			{name: "wl-paste", args: []string{"--no-newline"}},
			{name: "xclip", args: []string{"-selection", "clipboard", "-out"}},
			{name: "xsel", args: []string{"--clipboard", "--output"}},
			{name: "powershell.exe", args: []string{"-NoProfile", "-Command", "Get-Clipboard -Raw"}},
		}
	}
}
