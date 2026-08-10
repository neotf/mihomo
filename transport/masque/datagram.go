package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/quicvarint"
)

// datagramCapsuleType is the DATAGRAM capsule type registered by RFC 9297.
const datagramCapsuleType uint64 = 0

// capsuleProtocolHeaderValue is the structured field boolean "true", the only
// valid value of the Capsule-Protocol header (RFC 9297, section 3.4).
const capsuleProtocolHeaderValue = "?1"

// checkCapsuleProtocol validates the Capsule-Protocol header of a request.
//
// RFC 9297 mandates the header on requests that carry capsules, but we only
// reject explicit negatives: clients that omit it are still able to connect.
func checkCapsuleProtocol(request *http.Request) error {
	values := request.Header.Values(CapsuleProtocolHeader)
	if len(values) == 0 {
		return nil
	}
	if len(values) > 1 || strings.TrimSpace(values[0]) != capsuleProtocolHeaderValue {
		return fmt.Errorf("masque: invalid %s header: %q", CapsuleProtocolHeader, values)
	}
	return nil
}

// datagramStream is the transport agnostic surface used by the MASQUE proxying
// modes to exchange HTTP Datagrams (RFC 9297).
//
// Over HTTP/3 it is satisfied directly by *http3.Stream, which maps datagrams
// onto QUIC DATAGRAM frames. HTTP/2 has no datagram support, so capsuleStream
// carries them inside DATAGRAM capsules sent on the request/response bodies.
type datagramStream interface {
	SendDatagram(b []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	Close() error
}

// capsuleStream implements datagramStream on top of an HTTP/2 request/response
// body pair. It serves both peers: a client writes capsules into the request
// body and reads them from the response body, a server does the reverse.
type capsuleStream struct {
	writer      io.Writer
	flusher     http.Flusher // nil when the writer needs no explicit flush
	writeCloser io.Closer    // closer for the writer side, may be nil
	reader      io.ReadCloser
	cancel      context.CancelFunc // may be nil

	readMu sync.Mutex
	varint quicvarint.Reader

	writeMu sync.Mutex
}

// newClientCapsuleStream builds a capsuleStream for the requesting peer.
// The pipe writer feeds the request body, so no flushing is needed.
func newClientCapsuleStream(requestBody *io.PipeWriter, responseBody io.ReadCloser, cancel context.CancelFunc) *capsuleStream {
	return &capsuleStream{
		writer:      requestBody,
		writeCloser: requestBody,
		reader:      responseBody,
		cancel:      cancel,
		varint:      quicvarint.NewReader(responseBody),
	}
}

// newServerCapsuleStream builds a capsuleStream for the responding peer.
// Capsules are written to the response writer, which must be flushed after
// every capsule to avoid the HTTP/2 server buffering them.
func newServerCapsuleStream(writer io.Writer, flusher http.Flusher, requestBody io.ReadCloser) *capsuleStream {
	return &capsuleStream{
		writer:  writer,
		flusher: flusher,
		reader:  requestBody,
		varint:  quicvarint.NewReader(requestBody),
	}
}

func (s *capsuleStream) ReceiveDatagram(_ context.Context) ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		capsuleType, err := quicvarint.Read(s.varint)
		if err != nil {
			return nil, err
		}
		payloadLen, err := quicvarint.Read(s.varint)
		if err != nil {
			return nil, err
		}
		if capsuleType != datagramCapsuleType {
			// unknown capsule types must be skipped, not treated as an error
			if _, err = io.CopyN(io.Discard, s.varint, int64(payloadLen)); err != nil {
				return nil, err
			}
			continue
		}
		payload := make([]byte, payloadLen)
		if _, err = io.ReadFull(s.varint, payload); err != nil {
			return nil, err
		}
		return payload, nil
	}
}

func (s *capsuleStream) SendDatagram(data []byte) error {
	frame := make([]byte, 0, quicvarint.Len(datagramCapsuleType)+quicvarint.Len(uint64(len(data)))+len(data))
	frame = quicvarint.Append(frame, datagramCapsuleType)
	frame = quicvarint.Append(frame, uint64(len(data)))
	frame = append(frame, data...)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if _, err := s.writer.Write(frame); err != nil {
		return fmt.Errorf("masque: failed to send datagram capsule: %w", err)
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

func (s *capsuleStream) Close() error {
	var errorArr []error
	if s.writeCloser != nil {
		errorArr = append(errorArr, s.writeCloser.Close())
	}
	errorArr = append(errorArr, s.reader.Close())
	if s.cancel != nil {
		s.cancel()
	}
	return errors.Join(errorArr...)
}

var _ datagramStream = (*capsuleStream)(nil)
