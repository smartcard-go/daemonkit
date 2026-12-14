package connectipc

import (
	"context"
	"fmt"

	"buf.build/go/protovalidate"
	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"
)

// NewValidateInterceptor returns a Connect-RPC v2 ServerInterceptor that validates
// every incoming proto.Message with protovalidate without pulling connect v1.
func NewValidateInterceptor(validators ...protovalidate.Validator) (connect.ServerInterceptor, error) {
	var v protovalidate.Validator
	for _, cand := range validators {
		if cand != nil {
			v = cand
			break
		}
	}
	if v == nil {
		var err error
		v, err = protovalidate.New()
		if err != nil {
			return nil, fmt.Errorf("connectipc: initialize protovalidate: %w", err)
		}
	}

	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			return next(ctx, spec, &validatingServerStream{
				ServerStream: stream,
				validator:    v,
			})
		}
	}, nil
}

// MustNewValidateInterceptor calls NewValidateInterceptor and panics if
// initializing protovalidate fails.
func MustNewValidateInterceptor(validators ...protovalidate.Validator) connect.ServerInterceptor {
	ic, err := NewValidateInterceptor(validators...)
	if err != nil {
		panic(err)
	}
	return ic
}

type validatingServerStream struct {
	connect.ServerStream
	validator protovalidate.Validator
}

func (s *validatingServerStream) Receive(msg any) error {
	if err := s.ServerStream.Receive(msg); err != nil {
		return err
	}
	if msg == nil {
		return nil
	}
	if pm, ok := msg.(proto.Message); ok {
		if err := s.validator.Validate(pm); err != nil {
			return connect.NewError(connect.CodeInvalidArgument, err.Error())
		}
	}
	return nil
}
