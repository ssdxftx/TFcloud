package caiyun

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"testing"
)

// codecVectors 对应 testdata/official_codec_vectors.json：
// 数据来自上游活动页随包下发的 fp.min.js（SDK 3.0.0），
// 由隔离环境执行原 SDK 的 DES/AES/gzip/摘要函数得到，不含任何账号信息。
type codecVectors struct {
	DES []struct {
		Text   string `json:"text"`
		Key    string `json:"key"`
		Cipher string `json:"cipher"`
	} `json:"des"`
	AES []struct {
		Text   string `json:"text"`
		Key    string `json:"key"`
		Cipher string `json:"cipher"`
	} `json:"aes"`
	Full []struct {
		UID        string         `json:"uid"`
		Profile    map[string]any `json:"profile"`
		Checksum   string         `json:"checksum"`
		Obfuscated map[string]any `json:"obfuscated"`
		Data       string         `json:"data"`
	} `json:"full"`
}

func loadVectors(t *testing.T) codecVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/official_codec_vectors.json")
	if err != nil {
		t.Fatalf("读取对照数据失败: %v", err)
	}
	var vectors codecVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("解析对照数据失败: %v", err)
	}
	if len(vectors.DES) == 0 || len(vectors.AES) == 0 || len(vectors.Full) == 0 {
		t.Fatalf("对照数据不完整: des=%d aes=%d full=%d", len(vectors.DES), len(vectors.AES), len(vectors.Full))
	}
	return vectors
}

func TestDESMatchesOfficialSDK(t *testing.T) {
	for _, tc := range loadVectors(t).DES {
		got, err := desEncryptUTF16(tc.Key, tc.Text)
		if err != nil {
			t.Fatalf("DES(%q) 失败: %v", tc.Text, err)
		}
		if got != tc.Cipher {
			t.Errorf("DES(%q) = %q, 期望 %q", tc.Text, got, tc.Cipher)
		}
	}
}

func TestAESMatchesOfficialSDK(t *testing.T) {
	for _, tc := range loadVectors(t).AES {
		got, err := aesCBCZeroPadHex(tc.Text, tc.Key)
		if err != nil {
			t.Fatalf("AES(%q) 失败: %v", tc.Text, err)
		}
		if got != tc.Cipher {
			t.Errorf("AES(%q) = %q, 期望 %q", tc.Text, got, tc.Cipher)
		}
	}
}

func TestChecksumAndObfuscationMatchOfficialSDK(t *testing.T) {
	for _, tc := range loadVectors(t).Full {
		if got := sdkChecksum(tc.Profile); got != tc.Checksum {
			t.Errorf("uid=%s 摘要 = %s, 期望 %s", tc.UID, got, tc.Checksum)
		}
		fields := make(map[string]any, len(tc.Profile)+1)
		for k, v := range tc.Profile {
			fields[k] = v
		}
		fields["tn"] = tc.Checksum
		obfuscated, err := obfuscateProfile(fields)
		if err != nil {
			t.Fatalf("字段混淆失败: %v", err)
		}
		if !reflect.DeepEqual(normalizeJSON(t, obfuscated), normalizeJSON(t, tc.Obfuscated)) {
			t.Errorf("uid=%s 混淆结果不一致:\n got=%v\nwant=%v", tc.UID, obfuscated, tc.Obfuscated)
		}
	}
}

// TestEncodeRoundTrip 验证我们生成的密文能被同一套协议解回官方混淆结果。
func TestEncodeRoundTrip(t *testing.T) {
	for _, tc := range loadVectors(t).Full {
		encoded, err := encodeSDKData(tc.Profile, tc.UID)
		if err != nil {
			t.Fatalf("编码失败: %v", err)
		}
		decoded := decodeOfficialSDKData(t, encoded, tc.UID)
		if !reflect.DeepEqual(normalizeJSON(t, decoded), normalizeJSON(t, tc.Obfuscated)) {
			t.Errorf("uid=%s 解码结果不一致:\n got=%v\nwant=%v", tc.UID, decoded, tc.Obfuscated)
		}
		// 官方密文也必须解出同一个对象，证明向量本身没被改写。
		if official := decodeOfficialSDKData(t, tc.Data, tc.UID); !reflect.DeepEqual(normalizeJSON(t, official), normalizeJSON(t, tc.Obfuscated)) {
			t.Errorf("uid=%s 官方密文解码结果与 obfuscated 不一致", tc.UID)
		}
	}
}

// TestEncodeRejectsPreexistingChecksum 防止把调用方传入的 tn 当成协议字段。
func TestEncodeRejectsPreexistingChecksum(t *testing.T) {
	if _, err := encodeSDKData(map[string]any{"tn": "x"}, "uid"); err == nil {
		t.Fatal("已经带 tn 的 profile 应当报错")
	}
	if _, err := encodeSDKData(map[string]any{"ua": "x"}, ""); err == nil {
		t.Fatal("空 uid 应当报错")
	}
}

// decodeOfficialSDKData 按官方解码链还原请求体，用于断言编码正确。
func decodeOfficialSDKData(t *testing.T, data, uid string) map[string]any {
	t.Helper()
	encrypted, err := hex.DecodeString(data)
	if err != nil || len(encrypted) == 0 || len(encrypted)%aes.BlockSize != 0 {
		t.Fatalf("密文不合法: %v", err)
	}
	block, err := aes.NewCipher([]byte(md5Hex(uid)[:16]))
	if err != nil {
		t.Fatalf("构造 AES 失败: %v", err)
	}
	cipher.NewCBCDecrypter(block, []byte(sdkIV)).CryptBlocks(encrypted, encrypted)
	compressed, err := base64.StdEncoding.DecodeString(string(bytes.TrimRight(encrypted, "\x00")))
	if err != nil {
		t.Fatalf("base64 解码失败: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("gzip 解压失败: %v", err)
	}
	defer reader.Close()
	plain, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("读取解压结果失败: %v", err)
	}
	var profile map[string]any
	if err := json.Unmarshal(plain, &profile); err != nil {
		t.Fatalf("解析 JSON 失败: %v", err)
	}
	return profile
}

// normalizeJSON 归一化成可比较的通用结构：数字统一走 float64 语义。
func normalizeJSON(t *testing.T, value any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("反序列化失败: %v", err)
	}
	return out
}

// TestEncodeSDKDataPlaintextGolden 钉住编码链最终产物的明文形态与 gzip 头。
//
// 这里断言的**不是**官方密文：官方 fp.min.js 用 JSON.stringify 的插入序，
// 而 Go 的 map 序列化固定按字典序，所以两边 `data` 不可能逐字节相同（上游
// 的 Go 实现同样如此）。服务端解析 JSON 后重算 tn，键序不影响校验；这条用例
// 的作用是防止序列化层被无意改动（键序、空白、字段改名、gzip 头）。
func TestEncodeSDKDataPlaintextGolden(t *testing.T) {
	const want = `{"as":"sMIrWE2zAUMRxqRRSpv+m06C0n9cmPai3XKlhiFmXC8=","aw":"","dk":"/qWhkna6lCg=","fm":"RaRs5iWX4EU=","ir":"50HEUi4SvJ4=","jt":"PPAFZah1oNw=","lz":"5/0iJtMNRyo=","nl":"JhkgOSA8Pbou+0IlhIP03U2CVn1NrLt7","protocol":4,"pu":"RCXCeFNpxFAICfveMaAIEw==","sb":"3Dvh9X9q2+VF1sPmti1AF2B6/8CjQ2ooZBWQoneDML0kaa2E6sSskhurvm8xuDRrc9Tl4NJSslpoPKbvXVqqr+aQL7ARKIbJ","smid":"fixture-smid","um":"Jk/Rbu9WX2I=","version":"3.0.0"}`

	tc := loadVectors(t).Full[0]
	data, err := encodeSDKData(tc.Profile, tc.UID)
	if err != nil {
		t.Fatalf("编码失败: %v", err)
	}
	plain, compressed := sdkPayload(t, data, tc.UID)
	if string(plain) != want {
		t.Fatalf("编码链明文不符合预期:\n got=%s\nwant=%s", plain, want)
	}
	// gzip 头固定：mtime=0、XFL=0、OS=3（与官方 SDK 的压缩头一致）。
	if len(compressed) < 10 || !bytes.Equal(compressed[:10], []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03}) {
		t.Fatalf("gzip 头不符合预期: % x", compressed[:min(10, len(compressed))])
	}
}

// sdkPayload 解出密文里的压缩体与明文，供序列化层断言使用。
func sdkPayload(t *testing.T, data, uid string) ([]byte, []byte) {
	t.Helper()
	encrypted, err := hex.DecodeString(data)
	if err != nil || len(encrypted) == 0 || len(encrypted)%aes.BlockSize != 0 {
		t.Fatalf("密文不合法: %v", err)
	}
	block, err := aes.NewCipher([]byte(md5Hex(uid)[:16]))
	if err != nil {
		t.Fatalf("构造 AES 失败: %v", err)
	}
	cipher.NewCBCDecrypter(block, []byte(sdkIV)).CryptBlocks(encrypted, encrypted)
	compressed, err := base64.StdEncoding.DecodeString(string(bytes.TrimRight(encrypted, "\x00")))
	if err != nil {
		t.Fatalf("base64 解码失败: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("gzip 解压失败: %v", err)
	}
	plain, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("读取明文失败: %v", err)
	}
	return plain, compressed
}
