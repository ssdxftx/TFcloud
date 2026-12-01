package caiyun

// 数美 deviceprofile/v4 请求体的编码链（encode=5、compress=2）。
//
// 官方 SDK（fp.min.js，SDK 3.0.0）的顺序是：
//
//	字段重命名 + 敏感字段 DES 加密 → JSON → gzip → base64 → AES-CBC → hex
//
// 本文件只实现这条编码链，不做浏览器指纹采集、不执行上游脚本。
// sdk_config.json 里的字段表与 DES 密钥是随前端下发的公开协议常量，
// 不含任何账号凭据。

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

//go:embed sdk_config.json
var sdkConfigJSON []byte

// sdkIV 是官方 SDK 写死的 AES-CBC IV（CryptoJS 侧同样固定）。
const sdkIV = "0102030405060708"

type sdkField struct {
	Cipher  string `json:"cipher"`
	Encrypt int    `json:"is_encrypt"`
	Key     string `json:"key"`
	Name    string `json:"obfuscated_name"`
}

type sdkConfig struct {
	Protocol      int
	ConfusionInfo struct {
		Data map[string]sdkField `json:"data"`
	}
}

var sdkConf, sdkConfErr = loadSDKConfig()

func loadSDKConfig() (sdkConfig, error) {
	var cfg sdkConfig
	err := json.Unmarshal(sdkConfigJSON, &cfg)
	if err == nil && (cfg.Protocol != 4 || len(cfg.ConfusionInfo.Data) == 0) {
		err = fmt.Errorf("内置数美 SDK 字段表无效")
	}
	return cfg, err
}

// encodeSDKData 复刻官方 SDK 的正常编码路径。uid 是一次性的设备注册 UUID，
// AES 密钥取 MD5(uid) 的前 16 个 ASCII 字符（不是 16 字节的十六进制）。
func encodeSDKData(profile map[string]any, uid string) (string, error) {
	if sdkConfErr != nil {
		return "", sdkConfErr
	}
	if strings.TrimSpace(uid) == "" {
		return "", fmt.Errorf("设备注册 uid 为空")
	}
	if _, exists := profile["tn"]; exists {
		return "", fmt.Errorf("设备指纹字段中已存在 tn")
	}
	fields := make(map[string]any, len(profile)+1)
	for k, v := range profile {
		fields[k] = v
	}
	fields["tn"] = sdkChecksum(profile)

	obfuscated, err := obfuscateProfile(fields)
	if err != nil {
		return "", err
	}
	var serialized bytes.Buffer
	encoder := json.NewEncoder(&serialized)
	// 官方 SDK 走 JSON.stringify，不会把 < > & 转成 \u003c 等实体。
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(obfuscated); err != nil {
		return "", err
	}
	plain := bytes.TrimSuffix(serialized.Bytes(), []byte{'\n'})

	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.DefaultCompression)
	if err != nil {
		return "", err
	}
	// pako 的 gzip 头：OS=3，不写时间戳与文件名。
	writer.Header.OS = 3
	if _, err := writer.Write(plain); err != nil {
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	return aesCBCZeroPadHex(base64.StdEncoding.EncodeToString(compressed.Bytes()), md5Hex(uid)[:16])
}

func obfuscateProfile(profile map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(profile))
	for name, value := range profile {
		field, ok := sdkConf.ConfusionInfo.Data[name]
		if !ok {
			out[name] = value
			continue
		}
		if field.Encrypt != 0 && value != nil && valueString(value) != "" {
			if field.Cipher != "DES" {
				return nil, fmt.Errorf("不支持的数美字段加密算法 %s", field.Cipher)
			}
			encrypted, err := desEncryptUTF16(field.Key, valueString(value))
			if err != nil {
				return nil, err
			}
			value = encrypted
		}
		out[field.Name] = value
	}
	return out, nil
}

// sdkChecksum 复刻 SDK 的 tn 摘要：键名升序拼接，数字按 ×10000 后取十进制文本。
func sdkChecksum(profile map[string]any) string {
	keys := make([]string, 0, len(profile))
	for k := range profile {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var joined strings.Builder
	for _, k := range keys {
		if number, ok := numericValue(profile[k]); ok {
			joined.WriteString(floatString(number * 10000))
			continue
		}
		joined.WriteString(valueString(profile[k]))
	}
	return md5Hex(joined.String())
}

func numericValue(v any) (float64, bool) {
	switch value := v.(type) {
	case int:
		return float64(value), true
	case int64:
		return float64(value), true
	case float64:
		return value, true
	case json.Number:
		n, err := value.Float64()
		return n, err == nil
	default:
		return 0, false
	}
}

// floatString 对齐 JavaScript 的 Number→String 规则。
func floatString(v float64) string {
	if v == 0 {
		return "0"
	}
	if math.Abs(v) >= 1e21 || math.Abs(v) < 1e-6 {
		s := strconv.FormatFloat(v, 'e', -1, 64)
		s = strings.Replace(s, "e-0", "e-", 1)
		return strings.Replace(s, "e+0", "e+", 1)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// valueString 对齐 SDK 里 String(value) 的行为（含对象与数组）。
func valueString(v any) string {
	if v == nil {
		return "null"
	}
	if number, ok := numericValue(v); ok {
		return floatString(number)
	}
	switch value := v.(type) {
	case string:
		return value
	case bool:
		return strconv.FormatBool(value)
	case []string:
		return strings.Join(value, ",")
	case []any:
		parts := make([]string, len(value))
		for i, item := range value {
			if item != nil {
				parts[i] = valueString(item)
			}
		}
		return strings.Join(parts, ",")
	default:
		return "[object Object]"
	}
}

// desEncryptUTF16 复刻 SDK 里打包成 32 位字的 DES-ECB：charCodeAt（UTF-16 码元）
// 按大端装进字，零填充到 8 字节边界，不用 PKCS#7。
func desEncryptUTF16(key, text string) (string, error) {
	block, err := des.NewCipher([]byte(key))
	if err != nil {
		return "", err
	}
	units := utf16.Encode([]rune(text))
	if len(units) == 0 {
		return "", nil
	}
	data := make([]byte, (len(units)+7)/8*8)
	for i := 0; i < len(data); i += 4 {
		var word uint32
		for j := 0; j < 4; j++ {
			if i+j < len(units) {
				word |= uint32(units[i+j]) << (24 - 8*j)
			}
		}
		binary.BigEndian.PutUint32(data[i:], word)
	}
	for i := 0; i < len(data); i += block.BlockSize() {
		block.Encrypt(data[i:], data[i:])
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

// aesCBCZeroPadHex 复刻 CryptoJS AES-CBC + ZeroPadding（整块长度不额外补块）。
func aesCBCZeroPadHex(text, key string) (string, error) {
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", err
	}
	data := []byte(text)
	if remainder := len(data) % aes.BlockSize; remainder != 0 {
		data = append(data, make([]byte, aes.BlockSize-remainder)...)
	}
	cipher.NewCBCEncrypter(block, []byte(sdkIV)).CryptBlocks(data, data)
	return hex.EncodeToString(data), nil
}

func md5Hex(value string) string {
	sum := md5.Sum([]byte(value))
	return hex.EncodeToString(sum[:])
}
