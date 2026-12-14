package launch

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"wmpfworkbench/internal/account"
	"wmpfworkbench/internal/app"
)

const (
	pcmgrNativeURL       = "http://conna.gj.qq.com/"
	pcmgrPacketHeader    = 56
	pcmgrInnerHeader     = 64
	pcmgrCmdBootstrap    = 395
	pcmgrCmdLoginBuffer  = 20138
	pcmgrCmdLaunchData   = 20158
	pcmgrService         = "thisisjustatestaccount"
	pcmgrProductVersion  = 30865
	pcmgrTicketHostAppID = "wx5cd60c5d4817a188"
	pcmgrPublicKeyBase64 = "MIGJAoGBAL6yyUhfCwUl37nvZ1Y3wqLxdIeuM1HegcWfoyWW9TJ3PF/Y8VSgdyuJjsN14F608TG5SlGagfT+i3j7JMqKI/Bq6F+nMISkgvMtrQ5NDsbGwerhop1R3MRxIjkNW4ZBtkElF3QbR41K1vpXRtl1goTbL1YTEm75EHNlFoDBIverAgMBAAE="
)

func pcmgrEndpoint(c *Client) string {
	if c != nil && strings.TrimSpace(c.PcmgrEndpoint) != "" {
		return c.PcmgrEndpoint
	}
	return pcmgrNativeURL
}

func pcmgrSessionCreds(session account.Session) (guidBytes []byte, accountID uint64, loginkey, guidText string, err error) {
	guidText = strings.ToLower(strings.TrimSpace(session.Pairs["client_guid"]))
	if len(guidText) != 32 {
		return nil, 0, "", "", errors.New("电脑管家凭据缺少客户端标识")
	}
	guidBytes, err = hex.DecodeString(guidText)
	if err != nil || len(guidBytes) != 16 {
		return nil, 0, "", "", errors.New("电脑管家客户端标识无效")
	}
	accountID, err = strconv.ParseUint(strings.TrimSpace(session.Pairs["account_id"]), 10, 64)
	if err != nil || accountID == 0 {
		return nil, 0, "", "", errors.New("电脑管家凭据缺少账号标识")
	}
	loginkey = strings.TrimSpace(session.Pairs["loginkey"])
	if loginkey == "" {
		return nil, 0, "", "", errors.New("电脑管家凭据缺少登录密钥")
	}
	return guidBytes, accountID, loginkey, guidText, nil
}

func pcmgrFetchLoginBuffer(ctx context.Context, c *Client, session account.Session) (string, error) {
	guid, accountID, loginkey, guidText, err := pcmgrSessionCreds(session)
	if err != nil {
		return "", err
	}
	request := fieldInt(1, accountID)
	request = append(request, field(2, []byte(loginkey))...)
	request = append(request, field(3, []byte(guidText))...)
	raw, err := pcmgrCallNative(ctx, c, pcmgrCmdLoginBuffer, guid, request)
	if err != nil {
		return "", err
	}
	message, err := parsePBMessage(raw)
	if err != nil {
		return "", err
	}
	if value, ok := message.int(1); ok && value != 0 {
		return "", fmt.Errorf("电脑管家取票被拒绝 (code %d)", value)
	}
	buffer := message.text(3)
	if buffer == "" {
		return "", errors.New("电脑管家取票响应没有票据")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(buffer)
	if err != nil || len(decoded) == 0 {
		return "", errors.New("电脑管家票据格式无效")
	}
	ticket, err := parsePBMessage(decoded)
	if err != nil {
		return "", errors.New("电脑管家票据解析失败")
	}
	if ticket.text(1) == "" || ticket.text(2) == "" || ticket.text(3) != pcmgrTicketHostAppID {
		return "", errors.New("电脑管家票据不属于电脑管家宿主")
	}
	return buffer, nil
}

func pcmgrFetchLaunchData(ctx context.Context, c *Client, session account.Session, appID, entry string) (map[string]any, error) {
	guid, _, _, _, err := pcmgrSessionCreds(session)
	if err != nil {
		return nil, err
	}
	request := field(1, []byte(appID))
	request = append(request, field(2, []byte(entry))...)
	raw, err := pcmgrCallNative(ctx, c, pcmgrCmdLaunchData, guid, request)
	if err != nil {
		return nil, err
	}
	message, err := parsePBMessage(raw)
	if err != nil {
		return nil, err
	}
	msg := message.text(2)
	if value, ok := message.int(1); ok && value != 0 {
		if msg == "" {
			msg = fmt.Sprintf("code %d", value)
		}
		return nil, fmt.Errorf("电脑管家启动参数被拒绝 (%s)", msg)
	}
	hostAppID := message.text(3)
	if !app.AppID.MatchString(hostAppID) {
		if msg != "" && msg != "ok" {
			return nil, fmt.Errorf("电脑管家启动参数失败: %s", msg)
		}
		return nil, errors.New("电脑管家启动参数缺少宿主标识")
	}
	launch := map[string]any{
		"appid": hostAppID, "iv": message.text(4), "data": message.text(5),
		"timestamp": message.text(6), "authtag": message.text(7),
	}
	for _, key := range []string{"iv", "data", "timestamp", "authtag"} {
		if text(launch[key]) == "" {
			return nil, errors.New("电脑管家启动参数不完整")
		}
	}
	return launch, nil
}

func pcmgrCallNative(ctx context.Context, c *Client, cmd uint16, guid, request []byte) ([]byte, error) {
	if len(guid) != 16 || len(request) > 1_000_000 {
		return nil, errors.New("电脑管家请求参数无效")
	}
	var seed [48]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, errors.New("电脑管家随机数生成失败")
	}
	var key [16]byte
	copy(key[:], seed[0:16])
	var iv [12]byte
	copy(iv[:], seed[16:28])
	seq := binary.LittleEndian.Uint32(seed[28:32]) & 0x7fff_fffe

	var auth []byte
	auth = binary.BigEndian.AppendUint32(auth, 5)
	auth = pcmgrPutBlob(auth, 1, key[:])
	auth = pcmgrPutBlob(auth, 2, iv[:])
	auth = append(auth, 3, 6, 1)
	auth = binary.LittleEndian.AppendUint32(auth, seq)
	auth = append(auth, 4, 8, 1)
	auth = append(auth, make([]byte, 8)...)
	auth = pcmgrPutBlob(auth, 5, guid)
	der, err := base64.StdEncoding.DecodeString(pcmgrPublicKeyBase64)
	if err != nil {
		return nil, errors.New("电脑管家公钥无法解码")
	}
	public, err := x509.ParsePKCS1PublicKey(der)
	if err != nil {
		return nil, errors.New("电脑管家公钥无法解析")
	}
	sealed, err := rsa.EncryptPKCS1v15(rand.Reader, public, auth)
	if err != nil {
		return nil, errors.New("电脑管家引导加密失败")
	}
	packet := pcmgrMakePacketHeader(pcmgrCmdBootstrap, seq, pcmgrPacketHeader+len(sealed))
	packet = append(packet, sealed...)
	raw, err := pcmgrPost(ctx, c, packet)
	if err != nil {
		return nil, err
	}
	plain, err := pcmgrOpenPacket(raw, key[:], iv[:], pcmgrCmdBootstrap, seq)
	if err != nil {
		return nil, err
	}
	bootstrap, err := pcmgrParseKV(plain)
	if err != nil {
		return nil, err
	}
	if ret, ok := bootstrap["ret"]; !ok || !bytes.Equal(ret, []byte{0, 0, 0, 0}) {
		return nil, errors.New("电脑管家引导被拒绝")
	}
	sessionKey := bootstrap["session_key"]
	sessionIV := bootstrap["session_aes_iv"]
	sessionID := bootstrap["session_id"]
	if len(sessionKey) != 16 || len(sessionIV) != 12 || len(sessionID) != 8 {
		return nil, errors.New("电脑管家引导响应缺少会话密钥")
	}

	seq++
	var head []byte
	head = append(head, field(1, guid)...)
	head = append(head, field(2, nil)...)
	head = append(head, field(3, []byte(pcmgrService))...)
	var body []byte
	body = append(body, fieldInt(1, uint64(seq))...)
	body = append(body, fieldInt(2, uint64(cmd))...)
	body = append(body, field(3, head)...)
	body = append(body, field(4, request)...)
	inner := make([]byte, pcmgrInnerHeader)
	binary.BigEndian.PutUint16(inner[0:2], 11)
	binary.BigEndian.PutUint16(inner[2:4], cmd)
	binary.BigEndian.PutUint32(inner[4:8], seq)
	binary.BigEndian.PutUint32(inner[8:12], uint32(pcmgrInnerHeader+len(body)))
	binary.BigEndian.PutUint32(inner[12:16], 2010)
	binary.BigEndian.PutUint32(inner[36:40], seq)
	binary.BigEndian.PutUint32(inner[40:44], pcmgrProductVersion)
	binary.BigEndian.PutUint16(inner[60:62], 1)
	sealedBody := append(inner, body...)
	sealed, err = pcmgrSeal(sessionKey, sessionIV, seq, false, sealedBody)
	if err != nil {
		return nil, err
	}
	outer := pcmgrMakePacketHeader(cmd, seq, pcmgrPacketHeader+len(sealed)-16)
	copy(outer[16:24], sessionID)
	copy(outer[24:40], sealed[len(sealed)-16:])
	outer = append(outer, sealed[:len(sealed)-16]...)
	raw, err = pcmgrPost(ctx, c, outer)
	if err != nil {
		return nil, err
	}
	plain, err = pcmgrOpenPacket(raw, sessionKey, sessionIV, cmd, seq)
	if err != nil {
		return nil, err
	}
	envelope, err := parsePBMessage(plain)
	if err != nil {
		return nil, err
	}
	if value, ok := envelope.int(2); !ok || value != uint64(cmd) {
		return nil, errors.New("电脑管家响应命令号不匹配")
	}
	responseBlob, ok := envelope.blob(3)
	if !ok {
		return nil, errors.New("电脑管家响应缺少正文")
	}
	response, err := parsePBMessage(responseBlob)
	if err != nil {
		return nil, err
	}
	if value, ok := response.int(1); !ok || value != uint64(seq) {
		return nil, errors.New("电脑管家响应序号不匹配")
	}
	for _, fieldNum := range []uint32{2, 3} {
		if value, ok := response.int(fieldNum); ok && value != 0 {
			return nil, fmt.Errorf("电脑管家命令 %d 被拒绝 (code %d)", cmd, value)
		}
	}
	data, ok := response.blob(4)
	if !ok || len(data) == 0 {
		return nil, errors.New("电脑管家响应没有数据")
	}
	return data, nil
}

func pcmgrPost(ctx context.Context, c *Client, packet []byte) ([]byte, error) {
	hc := c.HTTP
	if hc == nil {
		hc = newLaunchHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pcmgrEndpoint(c), bytes.NewReader(packet))
	if err != nil {
		return nil, errors.New("电脑管家请求地址无效")
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("电脑管家网络请求失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("电脑管家服务 HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2_000_001))
	if err != nil || len(raw) > 2_000_000 {
		return nil, errors.New("电脑管家响应读取失败")
	}
	return raw, nil
}

func pcmgrPutBlob(out []byte, tag byte, value []byte) []byte {
	out = append(out, tag, 14, 1)
	out = binary.BigEndian.AppendUint32(out, uint32(len(value)))
	return append(out, value...)
}

func pcmgrParseKV(raw []byte) (map[string][]byte, error) {
	if len(raw) < 4 {
		return nil, errors.New("电脑管家引导响应被截断")
	}
	count := binary.BigEndian.Uint32(raw[0:4])
	if count > 64 {
		return nil, errors.New("电脑管家引导响应过大")
	}
	at := 4
	widths := [20]int{0, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 20, -1, -1, -1, -1, 4, -1, 0}
	values := map[string][]byte{}
	for i := uint32(0); i < count; i++ {
		if at+2 > len(raw) {
			return nil, errors.New("电脑管家引导响应被截断")
		}
		size := int(binary.BigEndian.Uint16(raw[at : at+2]))
		at += 2
		if size < 1 || size > 128 || at+size > len(raw) {
			return nil, errors.New("电脑管家引导键名无效")
		}
		name := strings.TrimRight(string(raw[at:at+size]), "\x00")
		at += size
		if at+2 > len(raw) {
			return nil, errors.New("电脑管家引导响应被截断")
		}
		kind := raw[at]
		at += 2
		if int(kind) >= len(widths) {
			return nil, errors.New("电脑管家引导字段类型无效")
		}
		length := widths[kind]
		if length <= 0 {
			if at+4 > len(raw) {
				return nil, errors.New("电脑管家引导响应被截断")
			}
			length = int(binary.BigEndian.Uint32(raw[at : at+4]))
			at += 4
		}
		if length < 0 || at+length > len(raw) {
			return nil, errors.New("电脑管家引导响应被截断")
		}
		if _, exists := values[name]; exists {
			return nil, errors.New("电脑管家引导响应重复键")
		}
		values[name] = append([]byte(nil), raw[at:at+length]...)
		at += length
	}
	if at != len(raw) {
		return nil, errors.New("电脑管家引导响应有多余数据")
	}
	return values, nil
}

func pcmgrMakePacketHeader(cmd uint16, seq uint32, size int) []byte {
	header := make([]byte, pcmgrPacketHeader)
	binary.BigEndian.PutUint16(header[0:2], 11)
	binary.BigEndian.PutUint16(header[2:4], cmd)
	binary.BigEndian.PutUint16(header[4:6], pcmgrPacketHeader)
	binary.BigEndian.PutUint16(header[6:8], 0x5200)
	binary.BigEndian.PutUint32(header[8:12], uint32(size))
	binary.BigEndian.PutUint32(header[12:16], seq)
	binary.BigEndian.PutUint16(header[40:42], 1)
	return header
}

func pcmgrOpenPacket(raw, key, iv []byte, cmd uint16, seq uint32) ([]byte, error) {
	if len(raw) < pcmgrPacketHeader || len(raw) > 2_000_000 {
		return nil, errors.New("电脑管家响应不是有效数据包")
	}
	if binary.BigEndian.Uint16(raw[0:2]) != 11 ||
		binary.BigEndian.Uint16(raw[2:4]) != cmd ||
		binary.BigEndian.Uint16(raw[4:6]) != pcmgrPacketHeader ||
		int(binary.BigEndian.Uint32(raw[8:12])) != len(raw) ||
		binary.BigEndian.Uint32(raw[12:16]) != seq {
		return nil, errors.New("电脑管家响应包头不匹配")
	}
	ciphertext := append([]byte(nil), raw[pcmgrPacketHeader:]...)
	ciphertext = append(ciphertext, raw[24:40]...)
	plain, err := pcmgrCipherOpen(key, iv, seq, true, ciphertext)
	if err != nil {
		return nil, err
	}
	if len(plain) < pcmgrInnerHeader ||
		binary.BigEndian.Uint16(plain[0:2]) != 11 ||
		binary.BigEndian.Uint16(plain[2:4]) != cmd ||
		binary.BigEndian.Uint32(plain[4:8]) != seq {
		return nil, errors.New("电脑管家响应内层包头不匹配")
	}
	return plain[pcmgrInnerHeader:], nil
}

func pcmgrCipherOpen(key, iv []byte, seq uint32, response bool, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("电脑管家会话密钥无效")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("电脑管家解密初始化失败")
	}
	plain, err := gcm.Open(nil, pcmgrNonce(iv, seq, response), ciphertext, nil)
	if err != nil {
		return nil, errors.New("电脑管家响应解密失败")
	}
	return plain, nil
}

func pcmgrSeal(key, iv []byte, seq uint32, response bool, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("电脑管家会话密钥无效")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("电脑管家加密初始化失败")
	}
	return gcm.Seal(nil, pcmgrNonce(iv, seq, response), plain, nil), nil
}

func pcmgrNonce(iv []byte, seq uint32, response bool) []byte {
	nonce := append([]byte(nil), iv...)
	offset := 0
	if response {
		offset = 4
	}
	current := binary.LittleEndian.Uint32(nonce[offset : offset+4])
	binary.LittleEndian.PutUint32(nonce[offset:offset+4], current+seq)
	return nonce
}

func fieldInt(num uint64, value uint64) []byte {
	out := binary.AppendUvarint(nil, num<<3|0)
	return binary.AppendUvarint(out, value)
}

type pbMessage struct {
	ints  map[uint32]uint64
	blobs map[uint32][]byte
}

func parsePBMessage(raw []byte) (*pbMessage, error) {
	message := &pbMessage{ints: map[uint32]uint64{}, blobs: map[uint32][]byte{}}
	at := 0
	for at < len(raw) {
		key, n := binary.Uvarint(raw[at:])
		if n <= 0 {
			return nil, errors.New("电脑管家消息字段无效")
		}
		at += n
		fieldNum := uint32(key >> 3)
		wire := byte(key & 7)
		if fieldNum == 0 {
			return nil, errors.New("电脑管家消息字段为零")
		}
		switch wire {
		case 0:
			value, m := binary.Uvarint(raw[at:])
			if m <= 0 {
				return nil, errors.New("电脑管家消息被截断")
			}
			at += m
			if _, exists := message.ints[fieldNum]; exists {
				return nil, fmt.Errorf("电脑管家消息重复字段 %d", fieldNum)
			}
			message.ints[fieldNum] = value
		case 2:
			length, m := binary.Uvarint(raw[at:])
			if m <= 0 || length > uint64(len(raw)-at-m) {
				return nil, errors.New("电脑管家消息被截断")
			}
			at += m
			if _, exists := message.blobs[fieldNum]; exists {
				return nil, fmt.Errorf("电脑管家消息重复字段 %d", fieldNum)
			}
			message.blobs[fieldNum] = append([]byte(nil), raw[at:at+int(length)]...)
			at += int(length)
		default:
			return nil, fmt.Errorf("电脑管家消息不支持的类型 %d", wire)
		}
	}
	return message, nil
}

func (m *pbMessage) int(fieldNum uint32) (uint64, bool) {
	value, ok := m.ints[fieldNum]
	return value, ok
}

func (m *pbMessage) blob(fieldNum uint32) ([]byte, bool) {
	value, ok := m.blobs[fieldNum]
	return value, ok
}

func (m *pbMessage) text(fieldNum uint32) string {
	value, ok := m.blobs[fieldNum]
	if !ok {
		return ""
	}
	return string(value)
}
