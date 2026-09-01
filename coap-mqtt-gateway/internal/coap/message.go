// Package coap implements a minimal CoAP (RFC 7252) message encoder/decoder.
// Copied from coap-iot-simulator with additional helpers for the MQTT gateway.
package coap

import (
	"encoding/binary"
	"fmt"
)

// CoAP message types (T field, 2 bits)
const (
	TypeCON = 0 // Confirmable
	TypeNON = 1 // Non-confirmable
	TypeACK = 2 // Acknowledgement
	TypeRST = 3 // Reset
)

// CoAP method/response codes (single byte: class<<5 | detail)
const (
	CodeGET    = 0x01 // 0.01 GET
	CodePOST   = 0x02 // 0.02 POST
	CodePUT    = 0x03 // 0.03 PUT
	CodeDELETE = 0x04 // 0.04 DELETE

	Code201 = 0x41 // 2.01 Created
	Code204 = 0x44 // 2.04 Changed
	Code205 = 0x45 // 2.05 Content
	Code400 = 0x80 // 4.00 Bad Request
	Code404 = 0x84 // 4.04 Not Found
	Code500 = 0xA0 // 5.00 Internal Server Error
)

// CoAP option numbers
const (
	OptURIPath       = 11
	OptContentFormat = 12
	OptURIQuery      = 15
)

// Content-Format values
const (
	ContentPlainText = 0
	ContentJSON      = 50
)

// EthOverhead is Ethernet (14) + IP (20) + UDP (8) header bytes.
const EthOverhead = 42

const coapVersion = 1

// Option represents a CoAP option (delta-encoded in wire format).
type Option struct {
	Number uint16
	Value  []byte
}

// Message represents a CoAP message as per RFC 7252 §3.
type Message struct {
	Type      uint8
	Code      uint8
	MessageID uint16
	Token     []byte
	Options   []Option
	Payload   []byte
}

// TypeName returns the human-readable name of the message type.
func (m *Message) TypeName() string {
	switch m.Type {
	case TypeCON:
		return "CON"
	case TypeNON:
		return "NON"
	case TypeACK:
		return "ACK"
	case TypeRST:
		return "RST"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", m.Type)
	}
}

// CodeString returns the dotted class.detail notation (e.g. "0.01", "2.05").
func (m *Message) CodeString() string {
	class := m.Code >> 5
	detail := m.Code & 0x1F
	return fmt.Sprintf("%d.%02d", class, detail)
}

// Encode serialises the message to bytes suitable for transmission over UDP.
func (m *Message) Encode() []byte {
	tkl := len(m.Token)
	if tkl > 8 {
		tkl = 8
	}

	buf := []byte{
		byte(coapVersion<<6) | (m.Type << 4) | uint8(tkl),
		m.Code,
		byte(m.MessageID >> 8),
		byte(m.MessageID),
	}
	buf = append(buf, m.Token[:tkl]...)

	var prevNum uint16
	for _, opt := range m.Options {
		delta := opt.Number - prevNum
		prevNum = opt.Number
		vLen := uint16(len(opt.Value))

		var hdr byte
		var extDelta, extLen []byte

		switch {
		case delta < 13:
			hdr = byte(delta) << 4
		case delta < 269:
			hdr = 13 << 4
			extDelta = []byte{byte(delta - 13)}
		default:
			hdr = 14 << 4
			d := delta - 269
			extDelta = []byte{byte(d >> 8), byte(d)}
		}

		switch {
		case vLen < 13:
			hdr |= byte(vLen)
		case vLen < 269:
			hdr |= 13
			extLen = []byte{byte(vLen - 13)}
		default:
			hdr |= 14
			l := vLen - 269
			extLen = []byte{byte(l >> 8), byte(l)}
		}

		buf = append(buf, hdr)
		buf = append(buf, extDelta...)
		buf = append(buf, extLen...)
		buf = append(buf, opt.Value...)
	}

	if len(m.Payload) > 0 {
		buf = append(buf, 0xFF) // payload marker
		buf = append(buf, m.Payload...)
	}

	return buf
}

// Decode parses a CoAP message from raw bytes.
func Decode(data []byte) (*Message, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("coap: message too short (%d bytes)", len(data))
	}

	ver := data[0] >> 6
	if ver != coapVersion {
		return nil, fmt.Errorf("coap: unsupported version %d", ver)
	}

	m := &Message{
		Type:      (data[0] >> 4) & 0x03,
		Code:      data[1],
		MessageID: binary.BigEndian.Uint16(data[2:4]),
	}

	tkl := int(data[0] & 0x0F)
	if len(data) < 4+tkl {
		return nil, fmt.Errorf("coap: token truncated")
	}
	m.Token = make([]byte, tkl)
	copy(m.Token, data[4:4+tkl])

	pos := 4 + tkl
	var prevNum uint16

	for pos < len(data) {
		if data[pos] == 0xFF {
			if pos+1 < len(data) {
				m.Payload = make([]byte, len(data)-pos-1)
				copy(m.Payload, data[pos+1:])
			}
			break
		}

		hdr := data[pos]
		pos++

		delta := uint16(hdr >> 4)
		vLen := uint16(hdr & 0x0F)

		if delta == 13 {
			if pos >= len(data) {
				return nil, fmt.Errorf("coap: truncated option delta ext")
			}
			delta = uint16(data[pos]) + 13
			pos++
		} else if delta == 14 {
			if pos+1 >= len(data) {
				return nil, fmt.Errorf("coap: truncated option delta ext2")
			}
			delta = binary.BigEndian.Uint16(data[pos:pos+2]) + 269
			pos += 2
		} else if delta == 15 {
			return nil, fmt.Errorf("coap: reserved option delta 15")
		}

		if vLen == 13 {
			if pos >= len(data) {
				return nil, fmt.Errorf("coap: truncated option len ext")
			}
			vLen = uint16(data[pos]) + 13
			pos++
		} else if vLen == 14 {
			if pos+1 >= len(data) {
				return nil, fmt.Errorf("coap: truncated option len ext2")
			}
			vLen = binary.BigEndian.Uint16(data[pos:pos+2]) + 269
			pos += 2
		} else if vLen == 15 {
			return nil, fmt.Errorf("coap: reserved option len 15")
		}

		optNum := prevNum + delta
		prevNum = optNum

		if pos+int(vLen) > len(data) {
			return nil, fmt.Errorf("coap: option value truncated")
		}
		opt := Option{Number: optNum, Value: make([]byte, vLen)}
		copy(opt.Value, data[pos:pos+int(vLen)])
		m.Options = append(m.Options, opt)
		pos += int(vLen)
	}

	return m, nil
}

// URIPath reconstructs the request URI path from Uri-Path options.
func (m *Message) URIPath() string {
	path := ""
	for _, opt := range m.Options {
		if opt.Number == OptURIPath {
			path += "/" + string(opt.Value)
		}
	}
	return path
}

// NewACKContent creates a 2.05 Content ACK (response to a CON request).
func NewACKContent(msgID uint16, token []byte, payload []byte) *Message {
	return &Message{
		Type:      TypeACK,
		Code:      Code205,
		MessageID: msgID,
		Token:     token,
		Options:   []Option{{Number: OptContentFormat, Value: []byte{ContentPlainText}}},
		Payload:   payload,
	}
}
