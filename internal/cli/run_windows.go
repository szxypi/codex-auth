//go:build windows

package cli

func runCodexProcess(a *App, binary string, args []string, env []string) (int, error) {
	return runCodexSubprocess(a, binary, args, env)
}
