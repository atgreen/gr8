package client

import (
	"errors"
	"fmt"
	"net"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// A plainError says what happened to the sandbox in words for someone who has never
// used Kubernetes. The Pod, node or API error behind it is its detail, which
// Explain shows under -v.
type plainError struct {
	message string
	detail  error
}

func (e *plainError) Error() string { return e.message }
func (e *plainError) Unwrap() error { return e.detail }

// plain returns the message format makes, with detail behind it.
func plain(detail error, format string, arguments ...any) error {
	return &plainError{fmt.Sprintf(format, arguments...), detail}
}

// verboseHint ends a plain message whose reason is all in its detail.
const verboseHint = " (gr8 -v says why)"

// Explain is err's message, followed under verbose by the cluster detail behind
// each plain message in it, one "gr8: " line each.
func Explain(err error, verbose bool) string {
	message := err.Error()
	if !verbose {
		return message
	}
	message = strings.ReplaceAll(message, verboseHint, "")
	var lines []string
	for err != nil {
		var plain *plainError
		if !errors.As(err, &plain) || plain.detail == nil {
			break
		}
		lines = append(lines, "gr8: in detail: "+plain.detail.Error())
		err = plain.detail
	}
	if len(lines) == 0 {
		return message
	}
	return message + "\n" + strings.Join(lines, "\n")
}

// unreachable is what gr8 says when it can't reach gr8s at all.
const unreachable = "can't reach gr8s, which runs the sandbox on this machine " +
	"(is it running? sudo systemctl start gr8s-server)"

// clusterTrouble says in sandbox terms why gr8s didn't do what gr8 asked of it,
// doing, for the sandbox; err is the detail.
func clusterTrouble(doing string, err error) error {
	var network *net.OpError
	switch {
	case errors.As(err, &network):
		return plain(err, "%s", unreachable)
	case apierrors.IsUnauthorized(err):
		return plain(err, "gr8s doesn't accept gr8's credential, so it couldn't %s (gr8 --setup gets a new one)", doing)
	case apierrors.IsForbidden(err), apierrors.IsInvalid(err):
		// An administrator's quota or admission policy says why in its message.
		var status apierrors.APIStatus
		if errors.As(err, &status) && status.Status().Message != "" {
			return plain(err, "gr8s refused to %s: %s", doing, status.Status().Message)
		}
		return plain(err, "gr8s refused to %s", doing)
	default:
		return plain(err, "couldn't %s"+verboseHint, doing)
	}
}
