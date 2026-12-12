//go:build !windows

package cli

import "syscall"

func runCodexProcess(a *App, binary string, args []string, env []string) (int, error) {
	if a.DirectStdio {
		argv := make([]string, 0, 1+len(args))
		argv = append(argv, binary)
		argv = append(argv, args...)
		if err := syscall.Exec(binary, argv, env); err != nil {
			return 1, err
		}
	}
	return runCodexSubprocess(a, binary, args, env)
}
