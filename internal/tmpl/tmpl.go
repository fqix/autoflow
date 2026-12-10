// Package tmpl 渲染配置中的 Go text/template 字符串。
//
// 模板数据只有 vars、params、reg（已登记的 step 输出），秘密永远不进入模板，
// 只能通过 interact 的 answers 发送，避免出现在命令行参数或日志里。
package tmpl

import (
	"fmt"
	"os"
	"strings"
	"text/template"
)

// Data 是模板可见的数据。
type Data struct {
	Vars   map[string]string
	Params map[string]string
	Reg    map[string]Reg
}

// Reg 是 register 登记的 step 结果。
type Reg struct {
	Out string
	Rc  int
}

var funcs = template.FuncMap{
	// env 读取环境变量，不存在时为空串。
	"env":       os.Getenv,
	"contains":  strings.Contains,
	"hasPrefix": strings.HasPrefix,
	"hasSuffix": strings.HasSuffix,
	"trim":      strings.TrimSpace,
	"lower":     strings.ToLower,
	"upper":     strings.ToUpper,
	// quote 生成 POSIX shell 单引号字面量，字符串形式的命令里拼接参数时使用。
	"quote": ShellQuote,
}

func parse(s string) (*template.Template, error) {
	return template.New("").Option("missingkey=error").Funcs(funcs).Parse(s)
}

// Check 只检查模板语法。
func Check(s string) error {
	if !strings.Contains(s, "{{") {
		return nil
	}
	_, err := parse(s)
	return err
}

// Render 渲染模板；不含 {{ 的字符串原样返回。
func Render(s string, d Data) (string, error) {
	if !strings.Contains(s, "{{") {
		return s, nil
	}
	t, err := parse(s)
	if err != nil {
		return "", err
	}
	reg := make(map[string]map[string]any, len(d.Reg))
	for k, v := range d.Reg {
		reg[k] = map[string]any{"out": v.Out, "rc": v.Rc}
	}
	data := map[string]any{
		"vars":   orEmpty(d.Vars),
		"params": orEmpty(d.Params),
		"reg":    reg,
	}
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return "", fmt.Errorf("渲染 %q: %w", s, err)
	}
	return b.String(), nil
}

// RenderAll 渲染字符串切片。
func RenderAll(in []string, d Data) ([]string, error) {
	out := make([]string, len(in))
	for i, s := range in {
		r, err := Render(s, d)
		if err != nil {
			return nil, err
		}
		out[i] = r
	}
	return out, nil
}

// Truthy 判断 when 渲染结果：空串、false、0、no（忽略大小写和首尾空白）为假。
func Truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "false", "0", "no":
		return false
	}
	return true
}

// ShellQuote 返回 POSIX shell 安全的单引号字面量。
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func orEmpty(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
