package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

var (
	ErrPassphraseMismatch = errors.New("passphrases do not match")
	ErrEmptyPassphrase    = errors.New("passphrase cannot be empty")
)

func ReadPassphrase(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)

	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		pass, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, fmt.Errorf("failed to read passphrase: %w", err)
		}
		return pass, nil
	}

	return readLineFromReader(os.Stdin)
}

func ReadPassphraseFromStdin() ([]byte, error) {
	return readLineFromReader(os.Stdin)
}

func readLineFromReader(r io.Reader) ([]byte, error) {
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("failed to read passphrase: %w", err)
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return []byte(line), nil
}

func ReadPassphraseWithConfirm(prompt, confirmPrompt string) ([]byte, error) {
	pass1, err := ReadPassphrase(prompt)
	if err != nil {
		return nil, err
	}

	if len(pass1) == 0 {
		return nil, ErrEmptyPassphrase
	}

	pass2, err := ReadPassphrase(confirmPrompt)
	if err != nil {
		zeroSlice(pass1)
		return nil, err
	}

	if !equalSlices(pass1, pass2) {
		zeroSlice(pass1)
		zeroSlice(pass2)
		return nil, ErrPassphraseMismatch
	}

	zeroSlice(pass2)
	return pass1, nil
}

func equalSlices(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func zeroSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
