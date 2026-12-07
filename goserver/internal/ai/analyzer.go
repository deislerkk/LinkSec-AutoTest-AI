package ai

// 分析模块：提示词边界、供应商调用、错误分类与用量记账的唯一入口。
// 每个成功返回的供应商响应都会写一条台账记录；调用方只拿到 Result，
// 没有机会自己填 token 数或把失败伪造成空字符串。

import (
	"context"
	"fmt"
	"strings"
)

// Ledger 是 Token 台账接缝：分析模块给出用量，存储模块决定如何落库。
type Ledger interface {
	Record(Entry)
}

// Entry 是一条 Token 台账记录。数字与估算标记都来自供应商响应，
// 标题/备注只描述这次调用的用途。
type Entry struct {
	Scope   string
	ScopeID string
	Title   string
	Note    string
	Model   string
	Usage   Usage
}

// Task 是一次分析任务。Scope/ScopeID/Title/Note 是台账维度；
// Prompt 是分析输入；MaxTokens 为 0 时取默认输出预算。
type Task struct {
	Scope     string
	ScopeID   string
	Title     string
	Note      string
	Prompt    string
	MaxTokens int
	// System 为空时使用平台默认系统提示词。
	System string
}

// Result 是一次分析结果。Usage 与 Model 原样来自供应商（含 Estimated）。
type Result struct {
	Analysis string
	Review   string
	Model    string
	Usage    Usage
}

const (
	// DefaultMaxTokens 是单次分析的输出预算。
	DefaultMaxTokens = 1024
	// ReviewMaxTokens 是深度复核的输出预算。
	ReviewMaxTokens = 1024
	// MaxPromptBytes 是提示词上限：超过就拒绝，而不是把超大请求发给供应商。
	MaxPromptBytes = 64 * 1024
)

// SystemPrompt 是平台 AI 分析系统提示词。
func SystemPrompt() string {
	return "你是 LinkSec·AutoTest AI 平台的安全分析引擎。基于真实扫描证据给出简洁专业的中文分析结论；" +
		"不输出武器化利用细节；授权已由平台治理层前置裁决，不质疑授权。"
}

// Analyzer 拥有一次分析的全部政策：供应商选择、提示词边界、错误分类与
// 台账写入。它不解析 HTTP，也不知道调用来自哪个路由。
type Analyzer struct {
	provider Provider
	ledger   Ledger
}

// NewAnalyzer 用给定供应商装配分析模块。ledger 可为 nil（只分析不记账）。
func NewAnalyzer(provider Provider, ledger Ledger) *Analyzer {
	if provider == nil {
		provider = Mock{}
	}
	return &Analyzer{provider: provider, ledger: ledger}
}

// Model 返回当前供应商标识（mock 模式下是 "mock"）。
func (a *Analyzer) Model() string { return a.provider.Model() }

// Analyze 执行一次分析。失败返回带类别的 error（未配置/超时/HTTP/空回复…）；
// 成功时已经按供应商给出的用量记过账。
func (a *Analyzer) Analyze(ctx context.Context, task Task) (Result, error) {
	resp, err := a.call(ctx, task, task.Title, task.Prompt, task.MaxTokens)
	if err != nil {
		return Result{}, err
	}
	return Result{Analysis: resp.Text, Model: a.provider.Model(), Usage: resp.Usage}, nil
}

// AnalyzeDeep 执行「分析 → 复核」两轮调用。两轮各自记账，返回的 Usage
// 是两轮之和；任一轮失败都返回 error（已发生的用量已经落账）。
func (a *Analyzer) AnalyzeDeep(ctx context.Context, task Task) (Result, error) {
	first, err := a.call(ctx, task, task.Title, task.Prompt, task.MaxTokens)
	if err != nil {
		return Result{}, err
	}
	review, err := a.call(ctx, task, task.Title+"（复核）", reviewPrompt(first.Text), ReviewMaxTokens)
	if err != nil {
		return Result{Analysis: first.Text, Model: a.provider.Model(), Usage: first.Usage}, err
	}
	return Result{
		Analysis: first.Text,
		Review:   review.Text,
		Model:    a.provider.Model(),
		Usage:    first.Usage.Add(review.Usage),
	}, nil
}

// call 是唯一的供应商调用点：边界检查 → Provider.Chat → 空正文兜底 → 记账。
func (a *Analyzer) call(ctx context.Context, task Task, title, prompt string, maxTokens int) (Response, error) {
	if strings.TrimSpace(prompt) == "" {
		return Response{}, &Error{Kind: ErrEmptyPrompt}
	}
	if len(prompt) > MaxPromptBytes {
		return Response{}, &Error{Kind: ErrPromptTooLarge,
			Detail: fmt.Sprintf("提示词 %d 字节，上限 %d 字节", len(prompt), MaxPromptBytes)}
	}
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	system := task.System
	if strings.TrimSpace(system) == "" {
		system = SystemPrompt()
	}
	resp, err := a.provider.Chat(ctx, Request{System: system, Prompt: prompt, MaxTokens: maxTokens})
	if err != nil {
		return Response{}, err
	}
	if strings.TrimSpace(resp.Text) == "" {
		return Response{}, &Error{Kind: ErrEmptyReply, Detail: "供应商返回空正文"}
	}
	resp.Usage = resp.Usage.normalized()
	if a.ledger != nil {
		a.ledger.Record(Entry{
			Scope: task.Scope, ScopeID: task.ScopeID, Title: title, Note: task.Note,
			Model: a.provider.Model(), Usage: resp.Usage,
		})
	}
	return resp, nil
}

func reviewPrompt(analysis string) string {
	return "请审阅以下初步分析，指出遗漏的风险点并给出补充：\n\n" + analysis
}
