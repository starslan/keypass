package clipboard

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
)

var ErrUnsupported = errors.New("clipboard command not found")

// Write copies text to the operating system clipboard using common platform tools.
func Write(ctx context.Context, text string) error {
	for _, candidate := range commandCandidates() {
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

type commandCandidate struct {
	name string
	args []string
}

func commandCandidates() []commandCandidate {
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
