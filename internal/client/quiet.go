// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"errors"
	"io"

	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
)

// resizeFailed is client-go's message when it can't send the terminal's size.
const resizeFailed = "Encoding terminal size failed"

func init() {
	utilruntime.ErrorHandlers = quietRunEnd(utilruntime.ErrorHandlers)
}

// quietRunEnd passes client-go's unhandled errors to handlers, except the EOF of a
// terminal size sent as the command ended: that is the end of the run, not a fault.
func quietRunEnd(handlers []utilruntime.ErrorHandler) []utilruntime.ErrorHandler {
	return []utilruntime.ErrorHandler{
		func(ctx context.Context, err error, msg string, keysAndValues ...interface{}) {
			if msg == resizeFailed && errors.Is(err, io.EOF) {
				return
			}
			for _, handle := range handlers {
				handle(ctx, err, msg, keysAndValues...)
			}
		},
	}
}
