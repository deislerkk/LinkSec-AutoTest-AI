// Package records 是一类记录的深模块：拥有增删改查、可写字段、校验、
// 审计与并发安全的读改写。state.Unit 是它的存储细节，领域模块只声明
// 自己的键与不变量。
//
// 一次写入的完整语义都在这里：分配/校验键 → 补默认值 → 校验整条记录 →
// 写内存并标记脏记录 → 记审计。handler 只保留 HTTP 语义（解析请求、状态码），
// 不再各自实现「取 → 404 → 改 map → 写回」六步。
package records

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"linksec/goserver/internal/state"
)

// 记录模块的错误类别。调用方用 errors.Is 判定，不解析错误文本。
var (
	// ErrNotFound：记录不存在（HTTP 语义通常是 404）。
	ErrNotFound = errors.New("记录不存在")
	// ErrConflict：键已存在（创建冲突）。
	ErrConflict = errors.New("记录已存在")
	// ErrInvalid：记录字段或键不满足领域不变量（HTTP 语义通常是 400）。
	ErrInvalid = errors.New("记录字段非法")
)

// Record 是一条记录：JSON 对象的内存形态。它是模块的输入与输出，
// 不是存储格式；存储格式由 state.Unit 拥有。
type Record map[string]any

// Events 声明各动作对应的审计事件名。空字符串表示该动作不审计。
type Events struct {
	Create string
	Update string
	Delete string
}

// Spec 声明一类记录的领域规则。机制（加锁、脏标记、时间戳、审计）由模块
// 提供；Spec 只描述「这一类记录哪里不一样」：键怎么来、哪些字段可改、
// 创建默认值是什么、整条记录必须满足什么不变量。
type Spec struct {
	// Unit 是记录集合的持久化单元。它是本模块的内部细节，领域代码不再直接使用。
	Unit *state.Unit
	// Noun 是领域名词（"智能体"），用于生成冲突错误文案。
	Noun string
	// Key 计算记录的键（同时写入 id 字段）。nil 表示每次创建生成新 ID。
	// 需要客户端指定 ID 的记录（例如智能体）在这里校验并返回键。
	Key func(Record) (string, error)
	// Writable 是客户端可写字段白名单；nil 表示除保留字段外全部可写。
	Writable []string
	// Immutable 是额外保留字段；id / created_at / updated_at 永远保留。
	Immutable []string
	// OnCreate 补默认值与派生字段。它在键与时间戳就位之后执行。
	OnCreate func(Record) error
	// Validate 在每次写入前校验整条记录。
	Validate func(Record) error
	// Describe 生成审计详情（按事件，因为创建与删除的文案不同）；
	// nil 表示不带详情。
	Describe func(event string, rec Record) string
	// Events 声明审计事件名；Audit 为 nil 或事件名留空时不记审计。
	Events Events
	// Audit 是审计接收器。
	Audit func(event, detail string)
	// ID 生成记录键；nil 使用默认的 8 位十六进制随机 ID（测试可注入）。
	ID func() string
	// Now 返回时间戳；nil 使用 RFC3339 秒（测试可注入）。
	Now func() string
}

// Collection 是一类记录的唯一入口：它拥有记录集合、写入串行化与字段策略。
type Collection struct {
	spec Spec

	// mu 串行化本集合的全部写入。读改写（状态机、追加日志、链接漏洞）
	// 在锁内完成，因此并发更新不会互相覆盖；读取走 state.Unit 的锁，
	// 看到的是某次完整写入之后的值。
	mu sync.Mutex
}

// New 用给定的 Spec 建立记录集合。机制相关的默认值在这里补齐，
// 领域模块只关心自己的规则。
func New(spec Spec) *Collection {
	if spec.ID == nil {
		spec.ID = newID
	}
	if spec.Now == nil {
		spec.Now = now
	}
	return &Collection{spec: spec}
}

// Create 新建一条记录：分配键、补默认值、校验、写内存并标记脏记录、记审计。
// 客户端提供的 id / created_at / updated_at 会被模块覆盖。
func (c *Collection) Create(in Record) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rec := clone(in)
	key, err := c.newKey(rec)
	if err != nil {
		return nil, err
	}
	if _, exists := c.spec.Unit.GetRaw(key); exists {
		return nil, conflict(fmt.Sprintf("%s已存在", c.spec.Noun))
	}

	stamp := c.spec.Now()
	rec["id"] = key
	rec["created_at"] = stamp
	rec["updated_at"] = stamp
	if c.spec.OnCreate != nil {
		if err := c.spec.OnCreate(rec); err != nil {
			return nil, invalid(err)
		}
	}
	if err := c.validate(rec); err != nil {
		return nil, err
	}
	c.spec.Unit.Put(key, rec)
	c.audit(c.spec.Events.Create, rec)
	return rec, nil
}

// Get 读取一条记录。返回值是解码后的副本，调用方修改它不会影响集合。
func (c *Collection) Get(key string) (Record, error) {
	var rec Record
	if !c.spec.Unit.Get(key, &rec) {
		return nil, fmt.Errorf("%w：%s", ErrNotFound, key)
	}
	return rec, nil
}

// Update 按字段策略合并一个补丁：白名单外的字段、id / created_at /
// updated_at 都会被忽略；随后校验整条记录、写回并记审计。
func (c *Collection) Update(key string, patch Record) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rec, err := c.load(key)
	if err != nil {
		return nil, err
	}
	c.merge(rec, patch)
	rec["updated_at"] = c.spec.Now()
	if err := c.validate(rec); err != nil {
		return nil, err
	}
	c.spec.Unit.Put(key, rec)
	c.audit(c.spec.Events.Update, rec)
	return rec, nil
}

// Mutate 在集合锁内完成一次读改写。它给状态机迁移、追加子记录、链接漏洞
// 这类「先读再改再写」的领域动作提供 locality：并发调用不会丢字段。
// 它不自动记审计——领域动作拥有自己的事件名。
// fn 内不得调用同一集合的写入方法（Create/Update/Mutate/Delete/Save），
// 集合锁不可重入；需要先改后删时，把删除放到 Mutate 返回之后。
func (c *Collection) Mutate(key string, fn func(Record) error) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rec, err := c.load(key)
	if err != nil {
		return nil, err
	}
	if err := fn(rec); err != nil {
		return nil, err
	}
	rec["updated_at"] = c.spec.Now()
	if err := c.validate(rec); err != nil {
		return nil, err
	}
	c.spec.Unit.Put(key, rec)
	return rec, nil
}

// Delete 删除一条记录；记录不存在返回 ErrNotFound，并记删除审计。
func (c *Collection) Delete(key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	rec, err := c.load(key)
	if err != nil {
		return err
	}
	c.spec.Unit.Delete(key)
	c.audit(c.spec.Events.Delete, rec)
	return nil
}

// Save 整条写入派生记录（扫描派生的攻击链、后台作业结果）。它按键 upsert，
// 不施加字段白名单，也不记审计：调用方拥有这条记录的语义。
func (c *Collection) Save(rec Record) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	out := clone(rec)
	key, _ := out["id"].(string)
	if key == "" {
		return nil, invalid(errors.New("记录缺少 id"))
	}
	// 已有记录保留原 created_at（派生记录只替换内容，不改出生时间）。
	if cur, err := c.load(key); err == nil {
		if _, ok := out["created_at"]; !ok {
			out["created_at"] = cur["created_at"]
		}
	} else {
		out["created_at"] = c.spec.Now()
	}
	out["updated_at"] = c.spec.Now()
	if err := c.validate(out); err != nil {
		return nil, err
	}
	c.spec.Unit.Put(key, out)
	return out, nil
}

// List 返回按 key 排序的全部记录（稳定输出）。
func (c *Collection) List() []Record {
	raw := c.spec.Unit.List()
	out := make([]Record, 0, len(raw))
	for _, blob := range raw {
		var rec Record
		if json.Unmarshal(blob, &rec) == nil {
			out = append(out, rec)
		}
	}
	return out
}

// Len 返回记录数。
func (c *Collection) Len() int { return c.spec.Unit.Len() }

func (c *Collection) newKey(rec Record) (string, error) {
	if c.spec.Key != nil {
		key, err := c.spec.Key(rec)
		if err != nil {
			return "", invalid(err)
		}
		if key == "" {
			return "", invalid(errors.New("记录键不能为空"))
		}
		return key, nil
	}
	for i := 0; i < 4; i++ {
		key := c.spec.ID()
		if _, exists := c.spec.Unit.GetRaw(key); !exists {
			return key, nil
		}
	}
	return "", errors.New("records: 无法分配唯一键")
}

func (c *Collection) load(key string) (Record, error) {
	var rec Record
	if !c.spec.Unit.Get(key, &rec) {
		return nil, fmt.Errorf("%w：%s", ErrNotFound, key)
	}
	return rec, nil
}

func (c *Collection) merge(rec, patch Record) {
	for k, v := range patch {
		if c.reserved(k) {
			continue
		}
		rec[k] = v
	}
}

func (c *Collection) reserved(field string) bool {
	switch field {
	case "id", "created_at", "updated_at":
		return true
	}
	for _, f := range c.spec.Immutable {
		if f == field {
			return true
		}
	}
	if c.spec.Writable == nil {
		return false
	}
	for _, f := range c.spec.Writable {
		if f == field {
			return false
		}
	}
	return true
}

func (c *Collection) validate(rec Record) error {
	if c.spec.Validate == nil {
		return nil
	}
	if err := c.spec.Validate(rec); err != nil {
		return invalid(err)
	}
	return nil
}

func (c *Collection) audit(event string, rec Record) {
	if event == "" || c.spec.Audit == nil {
		return
	}
	detail := ""
	if c.spec.Describe != nil {
		detail = c.spec.Describe(event, rec)
	}
	c.spec.Audit(event, detail)
}

// codedError 保留领域错误文案，同时让调用方用 errors.Is 判定类别。
type codedError struct {
	kind error
	msg  string
}

func (e *codedError) Error() string   { return e.msg }
func (e *codedError) Is(t error) bool { return t == e.kind }

func invalid(err error) error {
	if err == nil || errors.Is(err, ErrInvalid) {
		return err
	}
	return &codedError{kind: ErrInvalid, msg: err.Error()}
}

func conflict(msg string) error { return &codedError{kind: ErrConflict, msg: msg} }

func clone(in Record) Record {
	out := make(Record, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func newID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
	}
	return fmt.Sprintf("%08x", b)
}

func now() string { return time.Now().Format("2006-01-02T15:04:05") }
