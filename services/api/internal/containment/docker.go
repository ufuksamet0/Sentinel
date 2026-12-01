package containment

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var targetPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func command(ctx context.Context, args ...string) *exec.Cmd {
	parts := strings.Fields(os.Getenv("DOCKER_BIN"))
	if len(parts) == 0 {
		parts = []string{"docker"}
	}
	return exec.CommandContext(ctx, parts[0], append(parts[1:], args...)...)
}

type state struct {
	ID     string
	Config struct{ Labels map[string]string }
	State  struct{ Paused bool }
}

func inspect(ctx context.Context, asset, target string) (state, error) {
	if !targetPattern.MatchString(target) {
		return state{}, fmt.Errorf("invalid runtime target")
	}
	data, err := command(ctx, "inspect", "--format", "{{json .}}", target).Output()
	if err != nil {
		return state{}, fmt.Errorf("runtime target unavailable")
	}
	var result state
	if json.Unmarshal(data, &result) != nil || result.Config.Labels["sentinel.asset"] != asset {
		return state{}, fmt.Errorf("container must carry a matching sentinel.asset enrollment label")
	}
	return result, nil
}
func Bind(ctx context.Context, asset, target string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	result, err := inspect(ctx, asset, target)
	return result.ID, err
}
func Change(ctx context.Context, asset, target, action string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	before, err := inspect(ctx, asset, target)
	if err != nil {
		return err
	}
	desired := action != "resume"
	if before.State.Paused == desired {
		return nil
	}
	verb := "pause"
	if !desired {
		verb = "unpause"
	}
	if command(ctx, verb, before.ID).Run() != nil {
		return fmt.Errorf("runtime containment failed")
	}
	after, err := inspect(ctx, asset, before.ID)
	if err != nil || after.State.Paused != desired {
		return fmt.Errorf("runtime did not confirm the requested state")
	}
	return nil
}
