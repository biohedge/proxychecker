package engine

import "errors"

var ErrBlocked = errors.New("blocked by security policy")

type policyError string

func (e policyError) Error() string { return string(e) }

func (e policyError) Unwrap() error { return ErrBlocked }

func blockedConfig(message string) error { return policyError(message) }
