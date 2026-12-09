package replay

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	manifestName    = "manifest.json"
	readmeName      = "README.txt"
	scriptName      = "reproduce.sh"
	manifestVersion = 1
	requestFileFmt  = "requests/%03d-%s-request.http"
)

type manifestItem struct {
	ID                string `json:"id"`
	Method            string `json:"method"`
	Target            string `json:"target"`
	Host              string `json:"host"`
	Scheme            string `json:"scheme"`
	RequestFile       string `json:"request_file"`
	RequestBodySHA256 string `json:"request_body_sha256"`
}

type manifestSkipped struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type manifest struct {
	Version     int               `json:"version"`
	GeneratedAt time.Time         `json:"generated_at"`
	Entries     []manifestItem    `json:"entries"`
	Skipped     []manifestSkipped `json:"skipped,omitempty"`
}

// Archive packs generated entries into a Burp-importable zip as bytes.
// generatedAt is written into the manifest and must be supplied by the
// caller so the function stays pure. Entries with no packet are listed in
// the manifest's skipped section with their reason. An archive without a
// single generated request is refused instead of emitted as an empty shell.
func Archive(entries []Entry, generatedAt time.Time) ([]byte, error) {
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	packed := manifest{Version: manifestVersion, GeneratedAt: generatedAt}
	index := 0
	for _, entry := range entries {
		if entry.Skipped || entry.Packet == nil {
			packed.Skipped = append(packed.Skipped, manifestSkipped{ID: entry.ID, Reason: entry.Reason})
			continue
		}
		index++
		name := fmt.Sprintf(requestFileFmt, index, safeStem(entry.ID))
		if err := writeArchiveFile(archive, name, entry.Packet); err != nil {
			return nil, errors.Join(err, archive.Close())
		}
		packed.Entries = append(packed.Entries, manifestItem{
			ID:                entry.ID,
			Method:            entry.Method,
			Target:            entry.Target,
			Host:              entry.Host,
			Scheme:            entry.Scheme,
			RequestFile:       name,
			RequestBodySHA256: bodySHA256(entry.Body),
		})
	}
	if len(packed.Entries) == 0 {
		return nil, errors.Join(errors.New("没有可复现的请求"), archive.Close())
	}
	manifestBytes, err := json.MarshalIndent(packed, "", "  ")
	if err != nil {
		return nil, errors.Join(err, archive.Close())
	}
	if err := writeArchiveFile(archive, manifestName, manifestBytes); err != nil {
		return nil, errors.Join(err, archive.Close())
	}
	if err := writeArchiveFile(archive, readmeName, []byte(readmeText)); err != nil {
		return nil, errors.Join(err, archive.Close())
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// safeStem maps an arbitrary caller ID onto a filename-safe stem. The index
// prefix keeps names unique even when sanitized stems collide.
func safeStem(id string) string {
	var stem strings.Builder
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			stem.WriteRune(r)
		default:
			stem.WriteByte('_')
		}
	}
	if stem.Len() == 0 {
		return "request"
	}
	return stem.String()
}

func writeArchiveFile(archive *zip.Writer, name string, contents []byte) error {
	writer, err := archive.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
	if err != nil {
		return err
	}
	_, err = writer.Write(contents)
	return err
}

func bodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// readmeText keeps the reference package's key statements: values are kept
// verbatim (no redaction), the material is not a Burp project file, and the
// operator is reminded to check the authorization scope.
const readmeText = `4zreport 复现包

requests/ 下的文件包含完整 HTTP 请求，可逐个复制到 Burp Suite Repeater 后复测。
请求行、请求头与请求正文来自保全的原始报文；Authorization、Cookie、业务参数等值按原件保留，不做脱敏。
为便于 Burp 重放，包内请求统一使用 CRLF，并按实际正文字节数整理 Content-Length；非 HTTP/1.x 的协议版本统一改写为 HTTP/1.1，chunked 正文按解码后的字节重新封帧。
缺失 Host、缺少请求行或正文被截断的请求不进入本包，原因见 manifest.json 的 skipped 列表。
` + scriptName + ` 为每条生成的请求给出一条可直接执行的命令，依赖 curl 与 base64 命令；命令里的 URL 按保全时记录的协议生成，未记录协议的按 http:// 生成。
这些文件不是 Burp 项目文件，也不是 TLS/TCP 层逐字节抓包；包内没有发送或执行任何请求。
运行或导入前应确认当前环境与授权测试范围一致。
`
