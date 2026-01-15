package main

import (
	"os"

	"github.com/mateod062/aos-sign/internal/cli"
)

func main() {
	if len(os.Args) < 2 {
		cli.PrintUsage()
		os.Exit(cli.ExitError)
	}

	command := os.Args[1]
	args := os.Args[2:]

	var exitCode int
	switch command {
	case "keygen":
		exitCode = cli.RunKeygen(args)
	case "sign":
		exitCode = cli.RunSign(args)
	case "verify":
		exitCode = cli.RunVerify(args)
	case "-h", "--help", "help":
		cli.PrintUsage()
		exitCode = cli.ExitOK
	default:
		cli.PrintUsage()
		exitCode = cli.ExitError
	}

	os.Exit(exitCode)
}
