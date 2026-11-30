// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Amutable GmbH

package pathrsext

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"

	"cyphar.com/go-pathrs"
	"golang.org/x/sys/unix"

	"go.amutable.dev/quarry/internal/linux"
	"go.amutable.dev/quarry/internal/third_party/funchelpers"
)

var errPatternHasSeparator = errors.New("pattern contains path separator")

// splitPattern takes an [os.MkdirTemp]-style pattern string and splits into a
// (prefix, suffix) pair that can be used for generating derived paths. If the
// pattern contains "*" then (prefix, suffix) are before and after the last
// instance of "*", otherwise (pattern, "") is returned.
func splitPattern(pattern string) (prefix, suffix string, err error) {
	if strings.ContainsRune(pattern, os.PathSeparator) {
		return "", "", errPatternHasSeparator
	}
	idx := strings.LastIndex(pattern, "*")
	if idx < 0 {
		return pattern, "", nil
	}
	return pattern[:idx], pattern[idx+1:], nil
}

func nextRandom() string {
	return strconv.FormatUint(rand.Uint64(), 36)
}

func mkdirTempInDir(dirFile *os.File, pattern string) (*os.File, error) {
	prefix, suffix, err := splitPattern(pattern)
	if err != nil {
		return nil, fmt.Errorf("split MkdirTemp pattern %q: %w", pattern, err)
	}
	const maxRetries = 1024
	for range maxRetries {
		subPath := prefix + nextRandom() + suffix
		err := linux.Mkdirat(dirFile, subPath, 0o700)
		switch {
		case err == nil:
			// NOTE: This is safe to do because we are guaranteed that subPath
			// does not contain any slashes.
			// TODO: Once the kernel supports O_DIRECTORY|O_CREAT we can do this
			// opening step in one shot.
			fd, err := linux.Openat(dirFile, subPath, unix.O_DIRECTORY|unix.O_PATH|unix.O_NOFOLLOW)
			if err != nil {
				err = fmt.Errorf("open created tempdir %q: %w", subPath, err)
				if err2 := linux.Unlinkat(dirFile, subPath, unix.AT_REMOVEDIR); err2 != nil {
					err = fmt.Errorf("%w (failed to remove tempdir: %w)", err, err2)
				}
				return nil, err
			}
			return fd, nil
		case errors.Is(err, unix.EEXIST):
			continue
		default:
			return nil, fmt.Errorf("create tempdir: %w", err)
		}
	}
	return nil, fmt.Errorf("failed to create a directory after %d retries: %w", maxRetries, unix.EEXIST)
}

// MkdirTempInRoot creates a new uniquely-named empty directory with mode 0o700
// inside dir (which is created if missing) within a [pathrs.Root], analgous to
// [os.MkdirTemp]. Unlike [os.MkdirTemp], if the provided directory does not
// exist it will be created with mode 0o700.
//
// Multiple programs calling [MkdirTempInRoot] simultaneously will not choose
// the same directory. It is the caller's responsibility to remove the
// directory when no longer needed.
//
// NOTE: It is not guaranteed that the returned directory is the same one
// created, a malicious racing program could swap the directory between us
// creating it and it being opened. In practice this is usually an acceptable
// risk to take and it is not really possible to defend against.
func MkdirTempInRoot(root *pathrs.Root, dir, pattern string) (_ *os.File, Err error) {
	dirFd, err := root.MkdirAll(dir, 0o700)
	if err != nil {
		return nil, fmt.Errorf("create parent directory %q: %w", dir, err)
	}
	defer funchelpers.VerifyClose(&Err, dirFd)

	return mkdirTempInDir(dirFd.IntoFile(), pattern)
}

// TODO: CreateTempInRoot?
