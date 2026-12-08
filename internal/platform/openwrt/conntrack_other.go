//go:build !linux

package openwrt

import "errors"

func FlushConntrack() error { return errors.New("conntrack reset requires Linux") }
