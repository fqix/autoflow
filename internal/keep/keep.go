// Package keep 实现会话保持：按 keep 条目定期执行 check，失效或临近到期时自动续期。
//
// 安全约束：
//   - 只处理配置里显式列出的 keep 条目；
//   - 凭据类失败（提示重复、命中 fail 规则）和配置错误立即停用条目，不再重试，防止锁号；
//   - 其他失败指数退避，连续 MaxFailures 次后停用；两次续期至少间隔 MinRenewGap；
//   - 同一时间只允许一个 keep 进程（flock）。
package keep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fqix/autoflow/internal/config"
	"github.com/fqix/autoflow/internal/flow"
)

// 条目状态。
const (
	StatusOK       = "ok"       // 会话有效
	StatusRenewed  = "renewed"  // 本轮已续期
	StatusWaiting  = "waiting"  // 需要续期，但距上次续期不足 min_renew_gap
	StatusFailed   = "failed"   // 本轮续期失败，退避后重试
	StatusDisabled = "disabled" // 已停用，需要人工处理后 --reset
	StatusUnknown  = "unknown"  // 还没检查过
)

// EntryState 是单个 keep 条目的持久化状态。
type EntryState struct {
	ID             string            `json:"id"`
	Flow           string            `json:"flow"`
	Params         map[string]string `json:"params,omitempty"`
	Status         string            `json:"status"`
	Reason         string            `json:"reason,omitempty"`
	Expires        time.Time         `json:"expires,omitzero"`
	LastCheck      time.Time         `json:"last_check,omitzero"`
	NextCheck      time.Time         `json:"next_check,omitzero"`
	LastRenew      time.Time         `json:"last_renew,omitzero"`
	LastError      string            `json:"last_error,omitempty"`
	Failures       int               `json:"failures"`
	DisabledReason string            `json:"disabled_reason,omitempty"`
}

// File 是状态文件的内容。
type File struct {
	PID     int          `json:"pid"`
	Config  string       `json:"config"`
	Started time.Time    `json:"started"`
	Updated time.Time    `json:"updated"`
	Entries []EntryState `json:"entries"`
}

// Keeper 执行会话保持。字段可替换，便于测试。
type Keeper struct {
	ConfigPath string
	StatePath  string
	Load       func() (*config.Config, error)               // 每轮重新加载（含 lint）
	NewRunner  func(*config.Config, io.Writer) *flow.Runner // 输出写到给定 writer
	Now        func() time.Time
	Sleep      func(context.Context, time.Duration) error
	Log        io.Writer

	cfg     *config.Config
	started time.Time
	entries map[string]*EntryState
}

const (
	minNext    = 30 * time.Second
	maxBackoff = 30 * time.Minute
)

// DefaultStatePath 返回默认状态文件路径：$XDG_STATE_HOME/autoflow/keep.json，否则 ~/.local/state/autoflow/keep.json。
func DefaultStatePath() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "keep.json"
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "autoflow", "keep.json")
}

func (k *Keeper) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *Keeper) logf(format string, a ...any) {
	if k.Log == nil {
		return
	}
	fmt.Fprintf(k.Log, "%s %s\n", k.now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
}

// Lock 获取单实例锁，返回释放函数。已有 keep 进程在运行时返回错误。
func Lock(statePath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return nil, fmt.Errorf("创建状态目录: %w", err)
	}
	f, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开锁文件: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("已有 autoflow keep 在运行（锁 %s.lock）", statePath)
		}
		return nil, fmt.Errorf("加锁: %w", err)
	}
	var once sync.Once // 释放函数可以重复调用
	return func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}

// Running 判断是否有 keep 进程持有锁（不会长期持有锁）。
func Running(statePath string) bool {
	f, err := os.OpenFile(statePath+".lock", os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// ReadState 读取状态文件；不存在时返回 os.ErrNotExist。
func ReadState(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("解析状态文件 %s: %w", path, err)
	}
	return &f, nil
}

// Init 加载配置和已有状态。reset 为 true 时清除所有条目的停用和失败计数。
func (k *Keeper) Init(reset bool) error {
	cfg, err := k.Load()
	if err != nil {
		return err
	}
	if len(cfg.Keep) == 0 {
		return errors.New("配置里没有 keep 条目，没有需要保持的会话")
	}
	k.cfg = cfg
	k.started = k.now()
	k.entries = map[string]*EntryState{}
	if old, err := ReadState(k.StatePath); err == nil {
		for i := range old.Entries {
			e := old.Entries[i]
			k.entries[e.ID] = &e
		}
		if reset {
			k.resetAll()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		k.logf("🟡 忽略无法读取的旧状态：%v", err)
	}
	k.sync()
	return nil
}

// sync 让状态条目与配置一致：新增的补上，删掉的移除。
func (k *Keeper) sync() {
	want := map[string]config.KeepEntry{}
	for _, e := range k.cfg.Keep {
		want[e.ID()] = e
	}
	for id := range k.entries {
		if _, ok := want[id]; !ok {
			delete(k.entries, id)
		}
	}
	for id, e := range want {
		if _, ok := k.entries[id]; !ok {
			k.entries[id] = &EntryState{ID: id, Flow: e.Flow, Params: e.Params, Status: StatusUnknown}
		}
	}
}

// reload 每轮重新加载配置；失败时继续用旧配置。
func (k *Keeper) reload() {
	cfg, err := k.Load()
	if err != nil {
		k.logf("🟡 重新加载配置失败，继续使用上一份配置：%v", err)
		return
	}
	k.cfg = cfg
	k.sync()
}

// ResetMarker 是请求运行中的 keep 重置停用状态的标记文件。
func ResetMarker(statePath string) string { return statePath + ".reset" }

// RequestReset 写入重置标记，运行中的 keep 会在下一轮（1 分钟内）处理。
func RequestReset(statePath string) error {
	return os.WriteFile(ResetMarker(statePath), []byte("reset\n"), 0o600)
}

func (k *Keeper) resetAll() {
	for _, e := range k.entries {
		e.Failures, e.DisabledReason, e.LastError = 0, "", ""
		e.Status, e.NextCheck = StatusUnknown, time.Time{}
	}
}

// Pass 处理到期的条目（all 为 true 时忽略计划时间，处理全部未停用条目），返回下一次需要检查的时间。
func (k *Keeper) Pass(ctx context.Context, all bool) time.Time {
	k.reload()
	if err := os.Remove(ResetMarker(k.StatePath)); err == nil {
		k.resetAll()
		k.logf("🔁 收到重置请求：已清除所有条目的停用状态和失败计数")
	}
	next := time.Time{}
	for _, entry := range k.cfg.Keep {
		if ctx.Err() != nil {
			break
		}
		e := entry.KeepDefaults()
		st := k.entries[e.ID()]
		if st.Status != StatusDisabled && (all || !k.now().Before(st.NextCheck)) {
			k.handle(ctx, e, st)
		}
		if st.Status != StatusDisabled && (next.IsZero() || st.NextCheck.Before(next)) {
			next = st.NextCheck
		}
	}
	if err := k.save(); err != nil {
		k.logf("🟡 写状态文件失败：%v", err)
	}
	return next
}

func (k *Keeper) handle(ctx context.Context, e config.KeepEntry, st *EntryState) {
	var out lineLog
	out.k, out.prefix = k, "["+e.ID()+"] "
	r := k.NewRunner(k.cfg, &out)
	defer out.flush()

	now := k.now()
	st.LastCheck = now
	state, err := r.Inspect(ctx, e.Flow, e.Params)
	if ctx.Err() != nil {
		return // 正在退出：check 被中断，结果不可信，不改状态
	}
	if err != nil {
		k.disable(st, "check 出错："+err.Error())
		return
	}
	need, why := false, ""
	switch {
	case !state.OK:
		need, why = true, "会话无效（"+state.Reason+"）"
	case state.HasExpires && state.Expires.Sub(now) < e.RenewBefore.D():
		need, why = true, fmt.Sprintf("剩余 %s，少于 renew_before %s", round(state.Expires.Sub(now)), e.RenewBefore.D())
	}
	if state.ExpiryErr != "" {
		k.logf("🟡 [%s] 无法解析到期时间：%s", e.ID(), state.ExpiryErr)
	}
	if state.HasExpires {
		st.Expires = state.Expires
	} else {
		st.Expires = time.Time{} // 会话无效或无法解析时，不再显示旧的到期时间
	}
	if !need {
		st.Failures, st.LastError = 0, "" // max_failures 统计的是「连续」失败
		st.Status, st.Reason = StatusOK, state.Reason
		st.NextCheck = k.nextAfterOK(e, state, now)
		return
	}
	if !st.LastRenew.IsZero() && now.Sub(st.LastRenew) < e.MinRenewGap.D() {
		st.Status, st.Reason = StatusWaiting, why+"；距上次续期不足 min_renew_gap，暂不续期"
		st.NextCheck = st.LastRenew.Add(e.MinRenewGap.D())
		k.logf("⏩ [%s] %s", e.ID(), st.Reason)
		return
	}

	k.logf("🔁 [%s] 续期：%s", e.ID(), why)
	r.Force = state.OK // 会话仍有效但临近到期：check 会通过，必须强制执行
	_, err = r.RunOutcome(ctx, e.Flow, e.Params)
	now = k.now()
	if ctx.Err() != nil {
		// 正在退出时续期被打断：不计入失败，下次启动立即重新检查。
		st.NextCheck = time.Time{}
		k.logf("⏩ [%s] 续期被退出信号中断，不计入失败", e.ID())
		return
	}
	if err != nil {
		st.Failures++
		st.LastError = firstLine(err.Error())
		code := flow.ExitCode(err)
		switch {
		case code == flow.ExitRepeated || code == flow.ExitFail || code == flow.ExitUsage:
			k.disable(st, fmt.Sprintf("续期失败（退出码 %d，凭据或配置问题，自动重试可能导致锁号）：%s", code, st.LastError))
		case st.Failures >= e.MaxFailures:
			k.disable(st, fmt.Sprintf("连续失败 %d 次：%s", st.Failures, st.LastError))
		default:
			backoff := min(time.Minute<<(st.Failures-1), maxBackoff, e.Interval.D())
			st.Status, st.Reason, st.NextCheck = StatusFailed, "续期失败，"+round(backoff).String()+" 后重试", now.Add(backoff)
			k.logf("❌ [%s] %s：%s", e.ID(), st.Reason, st.LastError)
		}
		return
	}
	st.LastRenew = now
	after, err := r.Inspect(ctx, e.Flow, e.Params)
	if err == nil && after.HasExpires {
		st.Expires = after.Expires
	}
	// 续期成功但到期时间没有延长（例如服务端证书有效期上限小于 renew_before）：
	// 继续按计划续期只会每隔 min_renew_gap 登录一次、白白消耗 OTP，按失败处理。
	if state.OK && state.HasExpires && err == nil && after.HasExpires && !after.Expires.After(state.Expires) {
		st.Failures++
		st.LastError = fmt.Sprintf("续期后到期时间没有延长（仍为 %s），renew_before %s 可能大于服务端允许的最长有效期",
			after.Expires.Format("2006-01-02 15:04:05"), e.RenewBefore.D())
		if st.Failures >= e.MaxFailures {
			k.disable(st, st.LastError)
			return
		}
		st.Status, st.Reason = StatusFailed, st.LastError
		st.NextCheck = now.Add(e.MinRenewGap.D())
		k.logf("🟡 [%s] %s；%s 后再试（连续 %d/%d 次）", e.ID(), st.LastError, e.MinRenewGap.D(), st.Failures, e.MaxFailures)
		return
	}
	st.Failures, st.LastError = 0, ""
	st.Status, st.Reason = StatusRenewed, why
	st.NextCheck = k.nextAfterOK(e, after, now)
	if !st.Expires.IsZero() {
		k.logf("✅ [%s] 已续期，有效期到 %s", e.ID(), st.Expires.Format("2006-01-02 15:04:05"))
	} else {
		k.logf("✅ [%s] 已续期", e.ID())
	}
}

// nextAfterOK 计算会话有效时的下一次检查时间：不晚于 interval，也不晚于「到期 - renew_before」。
func (k *Keeper) nextAfterOK(e config.KeepEntry, s flow.State, now time.Time) time.Time {
	wait := e.Interval.D()
	if s.HasExpires {
		if until := s.Expires.Sub(now) - e.RenewBefore.D(); until < wait {
			wait = until
		}
	}
	return now.Add(max(wait, minNext))
}

func (k *Keeper) disable(st *EntryState, reason string) {
	st.Status, st.DisabledReason, st.Reason = StatusDisabled, reason, reason
	st.NextCheck = time.Time{}
	k.logf("🛑 [%s] 已停用：%s。处理后运行 autoflow keep --reset", st.ID, reason)
}

func (k *Keeper) save() error {
	f := File{PID: os.Getpid(), Config: k.ConfigPath, Started: k.started, Updated: k.now()}
	for _, st := range k.entries {
		f.Entries = append(f.Entries, *st)
	}
	sort.Slice(f.Entries, func(i, j int) bool { return f.Entries[i].ID < f.Entries[j].ID })
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.StatePath), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(k.StatePath), ".keep-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), k.StatePath)
}

// Loop 持续运行直到 ctx 取消。
func (k *Keeper) Loop(ctx context.Context) error {
	k.logf("▶ autoflow keep 启动：%d 个条目，状态文件 %s", len(k.cfg.Keep), k.StatePath)
	for {
		next := k.Pass(ctx, false)
		if ctx.Err() != nil {
			k.logf("🛑 收到退出信号")
			return nil
		}
		wait := time.Minute // 全部停用时也定期醒来，以便读取修改后的配置
		if !next.IsZero() {
			wait = max(next.Sub(k.now()), time.Second)
		}
		// 睡眠最长 1 分钟：笔记本休眠唤醒后能尽快重新检查。
		wait = min(wait, time.Minute)
		sleep := k.Sleep
		if sleep == nil {
			sleep = sleepCtx
		}
		if err := sleep(ctx, wait); err != nil {
			k.logf("🛑 收到退出信号")
			return nil
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func round(d time.Duration) time.Duration { return d.Round(time.Second) }

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}

// lineLog 把续期过程的输出按行加时间戳和条目前缀写进日志。
type lineLog struct {
	mu     sync.Mutex
	k      *Keeper
	prefix string
	buf    []byte
}

func (l *lineLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		l.k.logf("%s%s", l.prefix, bytes.TrimRight(l.buf[:i], "\r"))
		l.buf = l.buf[i+1:]
	}
	return len(p), nil
}

func (l *lineLog) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 {
		l.k.logf("%s%s", l.prefix, strings.TrimRight(string(l.buf), "\r\n"))
		l.buf = nil
	}
}
