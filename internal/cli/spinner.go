package cli

import (
	"fmt"
	"os"
	"sync"
	"time"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func (a *App) startSpinner(msg string) func() {
	if !a.OutTTY || a.JSON || a.InTUI || a.NoColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return func() {}
	}

	done := make(chan struct{})
	stopped := make(chan struct{})
	var once sync.Once

	go func() {
		defer close(stopped)
		select {
		case <-done:
			return
		case <-time.After(100 * time.Millisecond):
		}

		fmt.Fprint(a.Out, "\033[?25l")
		defer func() {
			fmt.Fprint(a.Out, "\r\033[K\033[?25h")
		}()

		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()

		frame := 0
		for {
			symbol := a.cyan(spinnerFrames[frame%len(spinnerFrames)])
			text := a.dim(msg)
			fmt.Fprintf(a.Out, "\r%s %s", symbol, text)
			frame++

			select {
			case <-ticker.C:
			case <-done:
				return
			}
		}
	}()

	return func() {
		once.Do(func() {
			close(done)
			<-stopped
		})
	}
}
