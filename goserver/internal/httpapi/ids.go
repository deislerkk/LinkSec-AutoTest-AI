package httpapi

import (
	"crypto/rand"
	"fmt"
	"time"
)

func nowISO() string {
	return time.Now().Format("2006-01-02T15:04:05")
}

func shortID() string {
	return fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
}

// genID 生成类 uuid[:8] 的短 ID。
func genID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return shortID()
	}
	return fmt.Sprintf("%08x", b)
}
