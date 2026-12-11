package signal

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// legacyMACSize is the truncated MAC a legacy WhisperMessage ends with.
const legacyMACSize = 8

// Header reads the Double Ratchet header of data, what Session.Decrypt
// takes: the message's number in its sending chain and the ratchet key
// that chain hangs off. For ProtocolV2 data is an OMEMOAuthenticatedMessage
// (XEP-0384 §12), for ProtocolV1 a WhisperMessage (a version byte, its
// protobuf, a MAC).
func Header(protocol Protocol, data []byte) (counter uint32, ratchetKey []byte, err error) {
	if protocol == ProtocolV1 {
		if len(data) <= 1+legacyMACSize {
			return 0, nil, errors.New("WhisperMessage too short")
		}
		return headerFields(data[1:len(data)-legacyMACSize], 2, 1)
	}
	var message []byte
	err = protoWalk(data, func(field int, _ uint64, bytes []byte) {
		if field == 2 {
			message = bytes
		}
	})
	if err != nil {
		return 0, nil, err
	}
	if message == nil {
		return 0, nil, errors.New("OMEMOAuthenticatedMessage has no message")
	}
	return headerFields(message, 1, 3)
}

// headerFields reads the counter and ratchet key fields of a header.
func headerFields(data []byte, counterField, keyField int) (counter uint32, ratchetKey []byte, err error) {
	hasCounter := false
	err = protoWalk(data, func(field int, varint uint64, bytes []byte) {
		switch field {
		case counterField:
			counter, hasCounter = uint32(varint), true
		case keyField:
			ratchetKey = bytes
		}
	})
	if err == nil && (!hasCounter || ratchetKey == nil) {
		err = errors.New("ratchet header misses its counter or key")
	}
	return counter, ratchetKey, err
}

// protoWalk calls fn with each protobuf field of data: its varint, or its
// bytes when length-delimited.
func protoWalk(data []byte, fn func(field int, varint uint64, bytes []byte)) error {
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return errors.New("malformed protobuf tag")
		}
		data = data[n:]
		field := int(tag >> 3)
		switch tag & 7 {
		case 0:
			v, n := binary.Uvarint(data)
			if n <= 0 {
				return errors.New("malformed protobuf varint")
			}
			fn(field, v, nil)
			data = data[n:]
		case 2:
			l, n := binary.Uvarint(data)
			if n <= 0 || l > uint64(len(data)-n) {
				return errors.New("malformed protobuf length")
			}
			fn(field, 0, data[n:n+int(l)])
			data = data[n+int(l):]
		case 1:
			if len(data) < 8 {
				return errors.New("truncated protobuf fixed64")
			}
			data = data[8:]
		case 5:
			if len(data) < 4 {
				return errors.New("truncated protobuf fixed32")
			}
			data = data[4:]
		default:
			return fmt.Errorf("unsupported protobuf wire type %d", tag&7)
		}
	}
	return nil
}
