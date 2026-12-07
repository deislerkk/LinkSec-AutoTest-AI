package httpapi

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// kvUnit 通用内存集合单元（对齐 Python 的 dict 存储单元：knowledge/skills/tasks/…）。
type kvUnit struct {
	mu    sync.RWMutex
	data  map[string]json.RawMessage
	dirty bool // M1-5：脏标记（Persist 只落变更单元）
}

func newKVUnit() *kvUnit {
	return &kvUnit{data: map[string]json.RawMessage{}}
}

// get 反序列化单个条目。
func (u *kvUnit) get(id string, out any) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	raw, ok := u.data[id]
	if !ok {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

// put 序列化写入（M1-5：标记脏单元，Persist 只落变更）。
func (u *kvUnit) put(id string, v any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.data[id] = mustRaw(v)
	u.dirty = true
}

// del 删除。
func (u *kvUnit) del(id string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	_, ok := u.data[id]
	delete(u.data, id)
	if ok {
		u.dirty = true
	}
	return ok
}

// list 全部条目（保持插入顺序不可保证，按 key 排序返回稳定结果）。
func (u *kvUnit) list() []json.RawMessage {
	u.mu.RLock()
	defer u.mu.RUnlock()
	keys := make([]string, 0, len(u.data))
	for k := range u.data {
		keys = append(keys, k)
	}
	sortStrings(keys)
	out := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		out = append(out, u.data[k])
	}
	return out
}

// snapshot 持久化快照。
func (u *kvUnit) snapshot() map[string]json.RawMessage {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.snapshotLocked()
}

func (u *kvUnit) snapshotLocked() map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for k, v := range u.data {
		out[k] = v
	}
	return out
}

// dirtySnapshot M1-5：是否有变更 + 变更快照（Persist 只落脏单元）。
func (u *kvUnit) dirtySnapshot() (bool, map[string]json.RawMessage) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.dirty, u.snapshotLocked()
}

// clearDirty flush 后清脏标记。
func (u *kvUnit) clearDirty() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.dirty = false
}

// load 从持久化装载。
func (u *kvUnit) load(raw map[string]json.RawMessage) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.data = raw
	if u.data == nil {
		u.data = map[string]json.RawMessage{}
	}
	u.dirty = false // 初始装载不视为变更
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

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
