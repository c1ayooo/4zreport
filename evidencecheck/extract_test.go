package evidencecheck

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Extract 的口径是引用核验的第一道关口：多提一条模型自写的命令就是一条
// 未匹配误报，漏提一条逐字原文就是一次漏报。这组表把工单口径逐条钉住。
func TestExtract(t *testing.T) {
	// 8 rune 的最小合法引用（>= 8 rune 才可核验）。
	const minimal = "curl -s http://a"
	cases := []struct {
		name string
		text string
		want []string
	}{
		{"no fences, nothing extracted", "说明文字里有 `curl -s http://a` 行内代码", []string{}},
		{"fenced line is extracted", "```\n" + minimal + "\n```", []string{minimal}},
		{"tilde fence works", "~~~\n" + minimal + "\n~~~", []string{minimal}},
		{"short lines are dropped", "```\ncurl\nls -la\n" + minimal + "\n```", []string{minimal}},
		{"lines are trimmed", "```\n  " + minimal + "  \n```", []string{minimal}},
		{"ellipsis prefix is skipped", "```\n…" + minimal + "\n" + minimal + "\n```", []string{minimal}},
		{"three-dot prefix is skipped", "```\n..." + minimal + "\n" + minimal + "\n```", []string{minimal}},
		{"ellipsis suffix is skipped", "```\n" + minimal + "…\n" + minimal + "\n```", []string{minimal}},
		{"duplicate lines dedupe within a block", "```\n" + minimal + "\n" + minimal + "\n```", []string{minimal}},
		{"unclosed fence still extracts", "开头\n```\n" + minimal + "\n没有结尾", []string{minimal}},
		{"prose between fences stays out", "```\n" + minimal + "\n```\n中间的说明\n```\ncurl\n```", []string{minimal}},
		{"order follows the text", "```\ncurl -s http://b\n```\n```\ncurl -s http://c\n```",
			[]string{"curl -s http://b", "curl -s http://c"}},
		{"cap is sixteen quotes", func() string {
			var b strings.Builder
			b.WriteString("```\n")
			for i := 1; i <= 20; i++ {
				b.WriteString("curl -s http://" + strconv.Itoa(i) + "\n")
			}
			b.WriteString("```")
			return b.String()
		}(), func() []string {
			out := make([]string, 16)
			for i := range out {
				out[i] = "curl -s http://" + strconv.Itoa(i+1)
			}
			return out
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Extract(tc.text)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Extract = %#v, want %#v", got, tc.want)
			}
		})
	}
	if got := Extract(""); got == nil || len(got) != 0 {
		t.Fatalf("empty text should yield an empty non-nil-friendly slice, got %#v", got)
	}
}
