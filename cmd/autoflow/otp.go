package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fqix/autoflow/internal/secret"
	"github.com/fqix/autoflow/internal/term"
)

const otpUsage = `用法:
  autoflow otp add <名字> [--qr <图片>] [--force]       导入 otpauth:// 链接或 Base32 密钥，存入钥匙串
        从终端运行时会提示输入（不回显）；也可以从管道传入：pbpaste | autoflow otp add teleport
        裸 Base32 密钥可配合 --issuer --account --digits --period --algorithm
  autoflow otp list [--json]                           列出账号（只显示参数，不显示密钥）
  autoflow otp code <名字>                             打印当前验证码（stdout），剩余秒数打到 stderr
  autoflow otp rm <名字> --yes                         删除账号（不可恢复）
  autoflow otp import-cotp [--issuer <通配>] [--dry-run] [--force]
                                                       从 cotp 导入（导出的明文只在内存里，不落盘）
  通用：--keychain <路径> 使用指定钥匙串文件（默认登录钥匙串）
在 flow 里引用：secrets: {x: {otp: {name: <名字>}}}
`

// otpStdin is the input for otp add; replaceable in tests.
var otpStdin = os.Stdin

func cmdOTP(o *opts, stdout, stderr io.Writer) int {
	if len(o.args) == 0 {
		fmt.Fprint(stderr, otpUsage)
		return exitUsage
	}
	ctx := context.Background()
	store := secret.OTPStore{Run: secret.ExecRunner, Keychain: o.keychain}
	sub, args := o.args[0], o.args[1:]
	switch sub {
	case "add":
		if len(args) != 1 {
			fmt.Fprint(stderr, otpUsage)
			return exitUsage
		}
		return otpAdd(ctx, store, args[0], o, stdout, stderr)
	case "list", "ls":
		list, err := store.List(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return exitFailed
		}
		if o.json {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(list)
			return exitOK
		}
		if len(list) == 0 {
			fmt.Fprintln(stdout, "⏩ 还没有 OTP 账号（autoflow otp add <名字>）")
			return exitOK
		}
		fmt.Fprintf(stdout, "| 名字 | issuer | 账号 | 算法 | 位数 | 周期 |\n|---|---|---|---|---|---|\n")
		for _, m := range list {
			fmt.Fprintf(stdout, "| %s | %s | %s | %s | %d | %ds |\n", m.Name, m.Issuer, m.Account, m.Algorithm, m.Digits, m.Period)
		}
		return exitOK
	case "code":
		if len(args) != 1 {
			fmt.Fprint(stderr, otpUsage)
			return exitUsage
		}
		code, left, err := store.Code(ctx, args[0], time.Now())
		if err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return otpErrCode(err)
		}
		fmt.Fprintln(stdout, code)
		fmt.Fprintf(stderr, "（剩余 %ds）\n", left)
		return exitOK
	case "rm", "delete":
		if len(args) != 1 {
			fmt.Fprint(stderr, otpUsage)
			return exitUsage
		}
		if !o.yes {
			fmt.Fprintf(stderr, "❌ 删除后无法恢复（除非还有其他备份）。确认删除 %s 请加 --yes\n", args[0])
			return exitUsage
		}
		if err := store.Delete(ctx, args[0]); err != nil {
			fmt.Fprintln(stderr, "❌", err)
			return otpErrCode(err)
		}
		fmt.Fprintf(stdout, "🧹 已删除 OTP 账号 %s\n", args[0])
		return exitOK
	case "import-cotp":
		if len(args) != 0 {
			fmt.Fprint(stderr, otpUsage)
			return exitUsage
		}
		return otpImportCotp(ctx, store, o, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "❌ 未知操作 %q\n\n%s", sub, otpUsage)
		return exitUsage
	}
}

func otpErrCode(err error) int {
	if errors.Is(err, secret.ErrOTPNotFound) {
		return exitUsage
	}
	return exitFailed
}

func otpAdd(ctx context.Context, store secret.OTPStore, name string, o *opts, stdout, stderr io.Writer) int {
	if !secret.ValidOTPName(name) {
		fmt.Fprintf(stderr, "❌ 名字 %q 无效：以字母开头，只含字母、数字和 . _ -\n", name)
		return exitUsage
	}
	var raw []byte
	var err error
	if o.qr != "" {
		raw, err = decodeQR(ctx, o.qr)
	} else {
		raw, err = term.ReadSecretLine(otpStdin, stderr, "粘贴 otpauth:// 链接或 Base32 密钥（不回显），回车结束：")
	}
	defer secret.Wipe(raw)
	if err != nil {
		fmt.Fprintln(stderr, "❌ 读取输入:", err)
		return exitUsage
	}
	if bytes.HasPrefix(bytes.ToLower(bytes.TrimSpace(raw)), []byte("otpauth://")) &&
		(o.issuer != "" || o.account != "" || o.algorithm != "" || o.digits != 0 || o.period != 0) {
		fmt.Fprintln(stderr, "❌ --issuer / --account / --algorithm / --digits / --period 只用于裸 Base32 密钥；otpauth:// 链接里已经带了这些参数")
		return exitUsage
	}
	k, err := secret.ParseOTPInput(raw, secret.OTPKey{Issuer: o.issuer, Account: o.account, Algorithm: o.algorithm, Digits: o.digits, Period: o.period})
	if err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitUsage
	}
	defer secret.Wipe(k.Secret)
	if err := store.Add(ctx, name, k, o.force); err != nil {
		fmt.Fprintln(stderr, "❌", err)
		return exitFailed
	}
	code, left, err := store.Code(ctx, name, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "🟡 已保存，但读回时出错:", err)
		return exitFailed
	}
	fmt.Fprintf(stdout, "✅ 已保存 %s（%s / %s，%s，%d 位，%ds）到钥匙串 service=%s\n",
		name, orDash(k.Issuer), orDash(k.Account), k.Algorithm, k.Digits, k.Period, secret.OTPService)
	fmt.Fprintf(stdout, "🔍 当前验证码 %s（剩余 %ds），请和手机上的验证码核对\n", code, left)
	return exitOK
}

// decodeQR reads an otpauth:// URI from a QR code image with zbarimg.
func decodeQR(ctx context.Context, img string) ([]byte, error) {
	if _, err := exec.LookPath("zbarimg"); err != nil {
		return nil, errors.New("需要 zbarimg 解析二维码（brew install zbar）")
	}
	out, err := secret.ExecRunner(ctx, nil, "zbarimg", "-q", "--raw", img)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(out)
	for _, line := range bytes.Split(out, []byte("\n")) {
		if bytes.HasPrefix(bytes.ToLower(bytes.TrimSpace(line)), []byte("otpauth://")) {
			return append([]byte(nil), bytes.TrimSpace(line)...), nil
		}
	}
	return nil, errors.New("二维码里没有 otpauth:// 链接")
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		s = "otp-" + s
	}
	return strings.TrimSuffix(s, "-")
}

// otpImportCotp exports cotp's accounts as otpauth:// URIs straight into memory
// (cotp export --path /dev/stdout) and stores them in the keychain.
func otpImportCotp(ctx context.Context, store secret.OTPStore, o *opts, stdout, stderr io.Writer) int {
	master, err := secret.ExecRunner(ctx, nil, "security", "find-generic-password", "-s", o.cotpMaster, "-w")
	if err != nil {
		fmt.Fprintf(stderr, "❌ 读取 cotp 主密码（钥匙串 service=%s）: %v\n", o.cotpMaster, err)
		return exitFailed
	}
	// Copy before wiping: TrimRight returns a sub-slice of master, so appending to it
	// directly would share memory and Wipe(master) would zero the password we send.
	stdin := append(append([]byte(nil), bytes.TrimRight(master, "\r\n")...), '\n')
	secret.Wipe(master)
	out, err := secret.ExecRunner(ctx, stdin, "cotp", "--password-stdin", "export", "--otp-uri", "--path", "/dev/stdout")
	secret.Wipe(stdin)
	if err != nil {
		fmt.Fprintln(stderr, "❌ cotp export:", err)
		return exitFailed
	}
	defer secret.Wipe(out)
	start := bytes.IndexByte(out, '{')
	if start < 0 {
		fmt.Fprintln(stderr, "❌ cotp export 的输出里没有 JSON")
		return exitFailed
	}
	var doc struct {
		Items []string `json:"items"`
	}
	if err := json.NewDecoder(bytes.NewReader(out[start:])).Decode(&doc); err != nil {
		fmt.Fprintln(stderr, "❌ 解析 cotp export 输出失败（未显示内容）")
		return exitFailed
	}
	type item struct {
		name string
		key  secret.OTPKey
	}
	var items []item
	used := map[string]int{}
	for i, u := range doc.Items {
		k, err := secret.ParseOTPURI(u)
		doc.Items[i] = ""
		if err != nil {
			fmt.Fprintf(stderr, "🟡 跳过第 %d 个账号：%v\n", i+1, err)
			continue
		}
		if o.issuer != "" {
			if ok, _ := path.Match(strings.ToLower(o.issuer), strings.ToLower(k.Issuer)); !ok {
				secret.Wipe(k.Secret)
				continue
			}
		}
		items = append(items, item{key: k})
		used[slug(k.Issuer)]++
	}
	defer func() {
		for _, it := range items {
			secret.Wipe(it.key.Secret)
		}
	}()
	seen := map[string]bool{}
	for i := range items {
		k := items[i].key
		name := slug(k.Issuer)
		if k.Issuer == "" || used[name] > 1 {
			name = slug(k.Issuer + "-" + k.Account)
		}
		for base, n := name, 2; seen[name]; n++ {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		seen[name] = true
		items[i].name = name
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })
	if len(items) == 0 {
		fmt.Fprintln(stdout, "⏩ 没有匹配的 cotp 账号")
		return exitOK
	}
	failed := 0
	for _, it := range items {
		desc := fmt.Sprintf("%s ← %s / %s（%s，%d 位，%ds）", it.name, orDash(it.key.Issuer), orDash(it.key.Account), it.key.Algorithm, it.key.Digits, it.key.Period)
		if o.dryRun {
			fmt.Fprintln(stdout, "📝 将导入", desc)
			continue
		}
		if err := store.Add(ctx, it.name, it.key, o.force); err != nil {
			fmt.Fprintf(stdout, "❌ %s：%v\n", desc, err)
			failed++
			continue
		}
		fmt.Fprintln(stdout, "✅ 已导入", desc)
	}
	if o.dryRun {
		fmt.Fprintln(stdout, "（dry-run：没有写入钥匙串）")
	}
	if failed > 0 {
		return exitFailed
	}
	return exitOK
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
