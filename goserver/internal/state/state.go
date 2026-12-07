// Package state 拥有进程内状态与持久化策略。
//
// 存储接缝是记录粒度（unit + key），不是单元快照：
//   - 内存状态是读源，Put/Delete 只标记一条脏记录；
//   - Flush 只把脏记录写穿到 backend，写入量与本次变更成正比；
//   - 请求结束与后台定时器调用 Flush，handler 不再各自决定「何时写」。
//
// 单元（Unit）是同一类记录的集合，例如 knowledge、scans、scan_logs。
// 扫描日志放在独立单元里，因此改一条知识不会重写全部扫描日志。
package state

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"linksec/goserver/internal/store"
)

// Store 是记录级状态模块：它拥有内存记录、脏集合与落盘时机。
type Store struct {
	backend store.Backend

	mu    sync.Mutex
	units map[string]*Unit

	dirtyMu sync.Mutex
	dirty   map[recordID]struct{}

	flushMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error

	stopFlush chan struct{}
	flushDone chan struct{}
}

type recordID struct {
	unit string
	key  string
}

// Open 装载后端中已有的全部记录。后端适配器负责把旧版单元快照
// （kv 表中的 unit → object）迁移成记录，state 只看到 unit/key。
func Open(backend store.Backend) (*Store, error) {
	names, err := backend.Units()
	if err != nil {
		return nil, fmt.Errorf("state: list units: %w", err)
	}
	s := &Store{
		backend: backend,
		units:   make(map[string]*Unit, len(names)),
		dirty:   map[recordID]struct{}{},
	}
	for _, name := range names {
		items, err := backend.All(name)
		if err != nil {
			return nil, fmt.Errorf("state: load unit %q: %w", name, err)
		}
		if items == nil {
			items = map[string]json.RawMessage{}
		}
		s.units[name] = &Unit{store: s, name: name, data: items}
	}
	return s, nil
}

// Unit 返回单元；不存在的单元按空单元创建。
func (s *Store) Unit(name string) *Unit {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.units[name]; ok {
		return u
	}
	u := &Unit{store: s, name: name, data: map[string]json.RawMessage{}}
	s.units[name] = u
	return u
}

// Pending 返回尚未落盘的脏记录数。
func (s *Store) Pending() int {
	s.dirtyMu.Lock()
	defer s.dirtyMu.Unlock()
	return len(s.dirty)
}

// UnitCount 返回已装载的单元数。
func (s *Store) UnitCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.units)
}

func (s *Store) markDirty(unit, key string) {
	s.dirtyMu.Lock()
	s.dirty[recordID{unit: unit, key: key}] = struct{}{}
	s.dirtyMu.Unlock()
}

// Flush 把当前脏集合写穿到后端。它先取走脏集合再逐条写，因此：
//   - 写盘期间发生的新变更会留在新的脏集合里，等待下一次 Flush；
//   - 单条写失败会重新标记为脏，不会静默丢数据；
//   - 先写新增/更新，再写删除，避免旧记录在替代记录落盘前先消失。
func (s *Store) Flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.dirtyMu.Lock()
	batch := s.dirty
	s.dirty = map[recordID]struct{}{}
	s.dirtyMu.Unlock()
	if len(batch) == 0 {
		return nil
	}

	var puts, deletes []recordID
	for id := range batch {
		if _, ok := s.Unit(id.unit).getRaw(id.key); ok {
			puts = append(puts, id)
		} else {
			deletes = append(deletes, id)
		}
	}

	var firstErr error
	failed := make(map[recordID]struct{})
	write := func(id recordID) {
		raw, ok := s.Unit(id.unit).getRaw(id.key)
		var err error
		if ok {
			err = s.backend.Put(id.unit, id.key, raw)
		} else {
			err = s.backend.Delete(id.unit, id.key)
		}
		if err != nil {
			failed[id] = struct{}{}
			if firstErr == nil {
				firstErr = fmt.Errorf("state: flush %s/%s: %w", id.unit, id.key, err)
			}
		}
	}
	for _, id := range puts {
		write(id)
	}
	for _, id := range deletes {
		write(id)
	}
	if len(failed) > 0 {
		s.dirtyMu.Lock()
		for id := range failed {
			s.dirty[id] = struct{}{}
		}
		s.dirtyMu.Unlock()
	}
	return firstErr
}

// StartAutoFlush 启动后台落盘；interval <= 0 时不启动。
// 扫描 goroutine 等非请求路径产生的记录依赖这个定时器落盘。
func (s *Store) StartAutoFlush(interval time.Duration) {
	if interval <= 0 {
		return
	}
	s.mu.Lock()
	if s.stopFlush != nil {
		s.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	s.stopFlush, s.flushDone = stop, done
	s.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = s.Flush()
			}
		}
	}()
}

// Close 停止后台落盘、flush 全部脏记录，然后关闭后端。
// 可重复调用；第二次调用返回第一次的错误。
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		stop, done := s.stopFlush, s.flushDone
		s.stopFlush, s.flushDone = nil, nil
		s.mu.Unlock()
		if stop != nil {
			close(stop)
			<-done
		}
		if err := s.Flush(); err != nil {
			s.closeErr = err
		}
		if err := s.backend.Close(); err != nil && s.closeErr == nil {
			s.closeErr = err
		}
	})
	return s.closeErr
}

// Unit 是一类记录的集合。记录以原始 JSON 保存，读取方按需反序列化。
type Unit struct {
	store *Store
	name  string

	mu   sync.RWMutex
	data map[string]json.RawMessage
}

// Name 返回单元名（存储键的 unit 部分）。
func (u *Unit) Name() string { return u.name }

// Get 反序列化单条记录。
func (u *Unit) Get(key string, out any) bool {
	raw, ok := u.GetRaw(key)
	if !ok {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

// GetRaw 返回单条记录的原始 JSON。调用方不得修改返回值。
func (u *Unit) GetRaw(key string) (json.RawMessage, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	raw, ok := u.data[key]
	return raw, ok
}

// Put 序列化并标记一条记录为脏。
func (u *Unit) Put(key string, v any) {
	blob, err := json.Marshal(v)
	if err != nil {
		return
	}
	u.PutRaw(key, blob)
}

// PutRaw 写入原始 JSON 并标记一条记录为脏。
func (u *Unit) PutRaw(key string, blob json.RawMessage) {
	cp := append(json.RawMessage(nil), blob...)
	u.mu.Lock()
	u.data[key] = cp
	u.mu.Unlock()
	u.store.markDirty(u.name, key)
}

// Delete 删除一条记录；只有确实存在的记录才会被标记为脏。
func (u *Unit) Delete(key string) bool {
	u.mu.Lock()
	_, ok := u.data[key]
	if ok {
		delete(u.data, key)
	}
	u.mu.Unlock()
	if ok {
		u.store.markDirty(u.name, key)
	}
	return ok
}

// List 返回按 key 排序的全部记录（稳定输出）。
func (u *Unit) List() []json.RawMessage {
	u.mu.RLock()
	defer u.mu.RUnlock()
	keys := make([]string, 0, len(u.data))
	for k := range u.data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		out = append(out, u.data[k])
	}
	return out
}

// Keys 返回按 key 排序的记录键。
func (u *Unit) Keys() []string {
	u.mu.RLock()
	defer u.mu.RUnlock()
	keys := make([]string, 0, len(u.data))
	for k := range u.data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Len 返回记录数。
func (u *Unit) Len() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.data)
}

// Items 返回记录快照（拷贝 map，不拷贝值）。
func (u *Unit) Items() map[string]json.RawMessage {
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := make(map[string]json.RawMessage, len(u.data))
	for k, v := range u.data {
		out[k] = v
	}
	return out
}

func (u *Unit) getRaw(key string) (json.RawMessage, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	raw, ok := u.data[key]
	return raw, ok
}
