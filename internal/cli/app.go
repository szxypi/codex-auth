package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/registry"
	"github.com/szxypi/codex-auth/internal/usage"
	"golang.org/x/term"
)

var Version = "0.1.0"

type App struct {
	In          io.Reader
	Out         io.Writer
	Err         io.Writer
	Store       *registry.Store
	Storage     *codex.Storage
	Usage       usage.Provider
	UsageFull   usage.FullProvider
	UsageGroups usage.GroupsProvider
	Now         func() time.Time
	TTY         bool
	OutTTY      bool
	InTUI       bool
	JSON        bool
	NoColor     bool
	Width       int
	Height      int
	Command     string
	StdinFile   *os.File
	StdoutFile  *os.File
	StderrFile  *os.File
	DirectStdio bool
	ExecCodex   func(binary string, args []string, env []string) (int, error)
	reader      *bufio.Reader
}

func New() (*App, error) {
	store, err := registry.DefaultStore()
	if err != nil {
		return nil, err
	}
	storage := codex.DefaultStorage()
	storage.Backup = store.Backups
	usageClient := usage.NewClient(Version)
	return &App{
		In:          os.Stdin,
		Out:         os.Stdout,
		Err:         os.Stderr,
		Store:       store,
		Storage:     storage,
		Usage:       usage.NewCache(usageClient),
		UsageFull:   usage.NewCache(usageClient),
		UsageGroups: usageClient,
		Now:         time.Now,
		TTY:         term.IsTerminal(int(os.Stdin.Fd())),
		OutTTY:      term.IsTerminal(int(os.Stdout.Fd())),
		StdinFile:   os.Stdin,
		StdoutFile:  os.Stdout,
		StderrFile:  os.Stderr,
		DirectStdio: true,
	}, nil
}

func (a *App) Run(args []string) int {
	args = a.extractGlobals(args)
	if len(args) == 0 {
		a.Command = "help"
		if a.JSON {
			return a.usageTop("no command specified")
		}
		a.printHelp()
		return 0
	}

	command := args[0]
	a.Command = canonicalCommand(command)
	rest := args[1:]
	switch command {
	case "help", "-h", "--help":
		if len(rest) > 0 {
			a.printCommandHelp(rest[0])
		} else {
			a.printHelp()
		}
		return 0
	case "version", "--version", "-v":
		return a.cmdVersion(rest)
	case "list", "ls":
		return a.cmdList(rest)
	case "add":
		return a.cmdAdd(rest)
	case "login":
		return a.cmdLogin(rest)
	case "switch", "use":
		return a.cmdSwitch(rest)
	case "rotate":
		return a.cmdRotate(rest)
	case "run":
		return a.cmdRun(rest)
	case "remove", "rm":
		return a.cmdRemove(rest)
	case "alias":
		return a.cmdAlias(rest)
	case "status":
		return a.cmdStatus(rest)
	case "current":
		return a.cmdCurrent(rest)
	case "import":
		return a.cmdImport(rest)
	case "export":
		return a.cmdExport(rest)
	case "path", "paths":
		return a.cmdPath(rest)
	case "clean":
		return a.cmdClean(rest)
	case "config":
		return a.cmdConfig(rest)
	case "usage":
		return a.cmdUsage(rest)
	default:
		return a.usageTop("unknown command %q", command)
	}
}

func (a *App) extractGlobals(args []string) []string {
	result := make([]string, 0, len(args))
	for i, arg := range args {
		switch arg {
		case "--json":
			a.JSON = true
		case "--no-color":
			a.NoColor = true
		default:
			if arg == "run" {
				result = append(result, args[i:]...)
				return result
			}
			result = append(result, arg)
		}
	}
	return result
}

func (a *App) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

func (a *App) parseFlags(fs *flag.FlagSet, args []string) (bool, int) {
	err := fs.Parse(reorderArgs(fs, args))
	if err == nil {
		return true, 0
	}
	if errors.Is(err, flag.ErrHelp) {
		a.printCommandHelp(fs.Name())
		return false, 0
	}
	if spec := specForName(fs.Name()); spec != nil {
		return false, a.usage(spec, "%v", err)
	}
	return false, a.usageTop("%v", err)
}

func reorderArgs(fs *flag.FlagSet, args []string) []string {
	flags := make([]string, 0, len(args))
	positional := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, arg)
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' && arg != "-" {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			hasValue := false
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
				hasValue = true
			}
			definition := fs.Lookup(name)
			if definition != nil && !hasValue && !isBoolFlag(definition) && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}

func isBoolFlag(definition *flag.Flag) bool {
	type boolFlag interface{ IsBoolFlag() bool }
	value, ok := definition.Value.(boolFlag)
	return ok && value.IsBoolFlag()
}

func (a *App) failCode(code, hint, format string, args ...any) int {
	return a.errorDoc(1, ErrorDoc{
		Code:    code,
		Message: fmt.Sprintf(format, args...),
		Hint:    hint,
	})
}

func (a *App) registryFailure(err error, action string) int {
	if errors.Is(err, registry.ErrBackup) {
		return a.failCode("backup_error", "Check the backup directory permissions.", "could not back up the account registry")
	}
	return a.failCode("registry_error", "Run `codex-auth status` to check storage health.", "%s", action)
}

func (a *App) errorDoc(exit int, doc ErrorDoc) int {
	if a.JSON {
		return a.emitJSONError(exit, doc)
	}
	fmt.Fprintf(a.Err, "error: %s\n", doc.Message)
	if doc.Hint != "" {
		fmt.Fprintf(a.Err, "hint: %s\n", doc.Hint)
	}
	return exit
}

func (a *App) warn(format string, args ...any) {
	fmt.Fprintf(a.Err, "warning: "+format+"\n", args...)
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) promptWriter() io.Writer {
	if a.JSON {
		return a.Err
	}
	return a.Out
}

func (a *App) cmdVersion(args []string) int {
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			a.printCommandHelp("version")
			return 0
		default:
			return a.usageFor("version", "version takes no arguments")
		}
	}
	if a.JSON {
		_ = a.emitJSON(map[string]string{"version": Version})
		return 0
	}
	fmt.Fprintf(a.Out, "codex-auth %s\n", Version)
	return 0
}
