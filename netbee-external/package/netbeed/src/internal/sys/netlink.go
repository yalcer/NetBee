// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package sys

import (
	"context"
	"errors"
	"syscall"
)

// WatchLinkEvents subscribes to Linux kernel RTMGRP_LINK Netlink notifications
// (interface up/down and carrier transitions) using Go's stdlib syscall package
// with zero external dependencies. Returns (ch, true) when Netlink is available;
// callers fall back to periodic polling when (nil, false) is returned.
func WatchLinkEvents(ctx context.Context) (<-chan struct{}, bool) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, false
	}
	// RTMGRP_LINK (bitmask 0x1 in <linux/rtnetlink.h>) subscribes to RTM_NEWLINK / RTM_DELLINK.
	const rtmgrpLink uint32 = 1
	sa := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Groups: rtmgrpLink,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return nil, false
	}
	// Bound blocking recvfrom calls to 1s so context cancellation tears down cleanly.
	tv := syscall.Timeval{Sec: 1, Usec: 0}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	ch := make(chan struct{}, 1)
	go func() {
		defer close(ch)
		defer func() { _ = syscall.Close(fd) }()

		buf := make([]byte, 8192)
		for {
			if ctx.Err() != nil {
				return
			}
			n, _, rErr := syscall.Recvfrom(fd, buf, 0)
			if rErr != nil {
				if errors.Is(rErr, syscall.EAGAIN) || errors.Is(rErr, syscall.EWOULDBLOCK) || errors.Is(rErr, syscall.EINTR) {
					continue
				}
				return
			}
			if n <= 0 {
				continue
			}
			msgs, pErr := syscall.ParseNetlinkMessage(buf[:n])
			if pErr != nil {
				continue
			}
			for _, msg := range msgs {
				if msg.Header.Type == syscall.RTM_NEWLINK || msg.Header.Type == syscall.RTM_DELLINK {
					select {
					case ch <- struct{}{}:
					default:
					}
					break
				}
			}
		}
	}()
	return ch, true
}
